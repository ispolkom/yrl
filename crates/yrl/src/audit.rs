//! The audit process: keeps the journals (see auditlog.rs). It listens on a local socket and nowhere else, does nothing but append, and holds the only copy of the signing key.
//! Gatekeeper, executor, broker and the owner's own programs each connect with their OWN key; the source written into a record is the one that key belongs to, and each
//! source may only report the operations it could actually have seen. A taken-over gatekeeper therefore cannot write in the name of the broker, and none of them can
//! change an old record: the only way into the files is this process's append.
use crate::auditlog::*;
use crate::auditsegments::{self, Active, RotationPolicy, SegmentSeal};
use crate::ipc::{exe_of_pid, judge_peer, ExecutorIpc, PeerVerdict};
use crate::ipc_admission::{AdmissionLimits, IpcAdmission, IpcPermit};
use crate::keys::{Authorized, KeyPair};
use crate::session::{
    client_handshake, read_msg, server_handshake, write_msg, Secure, REKEY_EVERY,
};
use crate::wire::Frame;
use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use crate::auditsign::{Public, Purpose, Secret, Sign};
use std::collections::HashSet;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

pub const AUDIT_EVENT: u8 = 90;
pub const AUDIT_ACK: u8 = 91;
pub const AUDIT_REJECT: u8 = 92;
pub const AUDIT_ANCHOR_REQUEST: u8 = 93;
pub const AUDIT_ANCHOR_RESPONSE: u8 = 94;
pub const AUDIT_EXPORT_SIGN_REQUEST: u8 = 95;
pub const AUDIT_EXPORT_SIGN_RESPONSE: u8 = 96;

#[derive(Debug)]
pub(crate) struct AuditExportRefused;

impl std::fmt::Display for AuditExportRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the Audit service refused export signing")
    }
}

impl std::error::Error for AuditExportRefused {}

fn export_signing_response(frame: Frame) -> Result<Vec<u8>> {
    match frame.kind {
        AUDIT_EXPORT_SIGN_RESPONSE => Ok(frame.payload),
        AUDIT_REJECT if frame.stream == 0 && frame.payload.is_empty() => Err(AuditExportRefused.into()),
        _ => bail!("unexpected Audit export signing response"),
    }
}

struct J {
    path: PathBuf,
    head: PathBuf,
    prev: Hash,
    next: u64,
    since_cp: u64,
    active: Active,
}

/// Owned, bounded synthetic evidence; does not contain any signing key
/// or ordinary journal. Never exposed from the installed Audit process.
#[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
pub(crate) struct SourceClosureFixtureSnapshot {
    pub active: Vec<u8>,
    pub head: Vec<u8>,
    pub log: Vec<u8>,
}

struct Inner {
    journals: [J; 2],
    seen: HashSet<(Source, Vec<u8>, u64, String)>,
    /// a failed write: the chain must not go on from a place nobody knows
    broken: bool,
}

/// A future CP2 binding must be authenticated outside of owner IPC. Never
/// construct this from an owner frame, UID, or the `current` symlink.
#[derive(Clone, Copy, PartialEq, Eq)]
struct OwnerGenerationBinding {
    epoch: u64,
    manifest_sha256: [u8; 32],
}

/// Local admission seam. OPEN is unavailable in the installed path until
/// CP2 supplies the authoritative gate and a lifetime-bound permit.
#[derive(Default)]
struct OwnerAuditGate(Mutex<Option<OwnerGenerationBinding>>);

struct OwnerAuditPermit<'a> {
    _admission: std::sync::MutexGuard<'a, Option<OwnerGenerationBinding>>,
}

impl OwnerAuditGate {
    fn run<T>(
        &self,
        bound: Option<OwnerGenerationBinding>,
        work: impl FnOnce(&OwnerAuditPermit<'_>) -> Result<T>,
    ) -> Result<T> {
        let open = self.0.lock().map_err(|_| anyhow::anyhow!("Audit owner admission unavailable"))?;
        if bound.is_none() || *open != bound {
            bail!("Audit owner generation not admitted");
        }
        // The operation cannot call the mutating dispatcher without the
        // typed lease that continues to own the lock.
        work(&OwnerAuditPermit { _admission: open })
    }
}

enum OwnerAuditRequest {
    Anchor,
    SignExport([u8; 32]),
}

impl OwnerAuditRequest {
    fn from_authenticated_frame(source: Source, frame: &Frame) -> Option<Self> {
        if source != Source::Owner {
            return None;
        }
        match frame.kind {
            AUDIT_ANCHOR_REQUEST if frame.payload.is_empty() => Some(Self::Anchor),
            AUDIT_EXPORT_SIGN_REQUEST => {
                Some(Self::SignExport(frame.payload.as_slice().try_into().ok()?))
            }
            _ => None,
        }
    }

    fn perform(self, svc: &AuditService, bound: Option<OwnerGenerationBinding>) -> Result<Frame> {
        svc.owner_gate.run(bound, |permit| self.mutate_under_gate(svc, permit))
    }

    fn mutate_under_gate(self, svc: &AuditService, _permit: &OwnerAuditPermit<'_>) -> Result<Frame> {
        match self {
            Self::Anchor => Ok(Frame::new(AUDIT_ANCHOR_RESPONSE, 0, svc.trust_anchor()?)),
            Self::SignExport(digest) => Ok(Frame::new(AUDIT_EXPORT_SIGN_RESPONSE, 0, svc.sign_export(&digest)?)),
        }
    }

    fn online(self, svc: &AuditService) -> Frame {
        // This revision has no authoritative CP2 binding. Owner identity is
        // necessary but is not a substitute; return the existing reject frame.
        self.perform(svc, None).unwrap_or_else(|_| Frame::new(AUDIT_REJECT, 0, vec![]))
    }
}

pub struct AuditService {
    key: Secret,
    every: u64,
    base: PathBuf,
    rotation: RotationPolicy,
    inner: Mutex<Inner>,
    owner_gate: OwnerAuditGate,
    _lock: std::fs::File,
}

/// Both normal startup and restricted preparation must contend for
/// the same non-linked lock in the existing Audit store. An existing
/// pathname is never permission to follow a link or accept another
/// owner's file. This does not claim protection against a host root
/// or service owner deliberately replacing its files afterward.
fn lock_audit_store(base: &Path, create: bool) -> Result<std::fs::File> {
    use std::{fs::{File, Metadata, OpenOptions}, os::fd::{AsRawFd, FromRawFd, OwnedFd},
        os::unix::fs::{MetadataExt, OpenOptionsExt}};
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(base)?;
    let owner = unsafe { libc::geteuid() };
    let parent = directory.metadata()?;
    if !parent.is_dir() || parent.uid() != owner || parent.mode() & 0o022 != 0 {
        bail!("unexpected existing Audit store directory");
    }
    let open = |make| -> Result<File> {
        let flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
            | if make { libc::O_CREAT } else { 0 };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), c"lock".as_ptr(), flags, 0o600) };
        if fd < 0 { return Err(std::io::Error::last_os_error()).context("cannot open canonical Audit lock"); }
        let lock = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let m = lock.metadata()?;
        if !m.is_file() || m.uid() != owner || m.mode() & 0o7777 != 0o600
            || m.nlink() != 1 || m.dev() != parent.dev()
        {
            bail!("unexpected existing Audit lock identity");
        }
        Ok(lock)
    };
    let lock = open(create)?;
    let before = lock.metadata()?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("another audit process holds this journal");
    }
    let observe = |m: &Metadata| (m.dev(), m.ino(), m.uid(), m.mode(), m.nlink());
    let current = open(false)?;
    let parent_now = std::fs::symlink_metadata(base)?;
    if observe(&before) != observe(&current.metadata()?) || observe(&before) != observe(&lock.metadata()?)
        || observe(&parent) != observe(&parent_now)
    {
        bail!("canonical Audit lock or directory changed while acquiring the journal");
    }
    Ok(lock)
}

/// Laboratory-only restricted writer: starts from an already sealed
/// exact old point; never initializes, repairs, rotates, or emits a
/// regular startup event. Product authorization does not exist yet.
#[cfg(all(test, target_os = "linux"))]
pub(crate) struct AuditHFixtureWriter {
    svc: AuditService,
    intent: crate::activation_audit_h::AuditHWriteIntent,
}

#[cfg(all(test, target_os = "linux"))]
impl AuditHFixtureWriter {
    pub(crate) fn open_existing(dir: &Path,
        expected: &crate::auditsegments::CheckedAuditPreparationAnchor,
        intent: crate::activation_audit_h::AuditHWriteIntent,
        rotation: RotationPolicy) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        if !intent.matches_fixture_handoff_anchor(expected) {
            bail!("Audit H fixture intent is not bound to the retained anchor");
        }
        let base = dir.join("audit");
        let parent = std::fs::symlink_metadata(&base)?;
        if !parent.is_dir() || parent.uid() != unsafe { libc::geteuid() } || parent.mode() & 0o7777 != 0o700 {
            bail!("unexpected existing Audit store layout");
        }
        let lock = lock_audit_store(&base, false)?;
        // Never run the ordinary bootstrap/recovery constructor here.
        for entry in std::fs::read_dir(&base)? {
            if entry?.file_name().as_encoded_bytes().ends_with(b".pending") {
                bail!("pending Audit mutation needs independent recovery");
            }
        }
        let anchor = expected.fixture_retained_anchor();
        let history = crate::auditkeys::load(dir)?;
        if history.current.to_bytes() != anchor.key {
            bail!("Audit H fixture requires the retained signer");
        }
        if std::env::var_os("YRL_AUDIT_REQUIRE_HYBRID").is_some()
            && matches!(history.current, Public::Classical(_))
        {
            bail!("Audit requires a provisioned hybrid signing key");
        }
        auditsegments::verify_chain(dir, Some(anchor))?;
        let mut states = Vec::new();
        for journal in [Journal::Ordinary, Journal::Security] {
            let path = base.join(format!("{}.log", journal.file()));
            let head = base.join(format!("{}.head", journal.file()));
            let active_path = base.join(format!("{}.active", journal.file()));
            auditsegments::open_optional_file(&active_path)?.context("missing existing signed Audit descriptor")?;
            let active = auditsegments::read_active(&base, journal, &history.current, now())?;
            let point = &anchor.points[journal as usize];
            let checked = crate::auditlog::verify_file(&path, &head, journal, &history.current, |_, _| {})?;
            if checked.fault.is_some() || checked.unsealed != 0 || active.generation != point.generation
                || checked.last != point.seq.map(|seq| (seq, point.hash))
            {
                bail!("Audit store moved past the exact retained handoff point");
            }
            let (prev, next) = match checked.last {
                Some((seq, hash)) => (hash, seq.checked_add(1).context("Audit sequence exhausted")?),
                None => ([0; 32], 0),
            };
            states.push(J { path, head, prev, next, since_cp: 0, active });
        }
        let [ordinary, security]: [J; 2] = states.try_into().ok().context("missing Audit journal states")?;
        let key = Secret::load(&base.join("sign.key"), &history.current, Purpose::Journal)?;
        if key.verifying_key() != history.current {
            bail!("existing Audit key does not match the retained signer");
        }
        Ok(Self { intent, svc: AuditService {
            key, every: 1, base, rotation,
            inner: Mutex::new(Inner { journals: [ordinary, security], seen: HashSet::new(), broken: false }),
            owner_gate: OwnerAuditGate::default(), _lock: lock,
        } })
    }

    pub(crate) fn publish(self) -> Result<u64> {
        let expected = self.intent.expected_event();
        self.svc.append_record_with(expected.source(), expected.event().clone(), |svc, g, journal| {
            if journal != Journal::Security {
                bail!("Audit H handoff can only write the Security journal");
            }
            let j = &g.journals[journal as usize];
            let len = auditsegments::open_optional_file(&j.path)?
                .map(|file| file.metadata().map(|m| m.len())).transpose()?.unwrap_or(0);
            let budget = 4 * MAX_RECORD as u64;
            if j.next.checked_add(2).is_none()
                || len.saturating_add(budget) > svc.rotation.max_bytes
                || (len > 0 && now().saturating_sub(j.active.started) >= svc.rotation.max_age_secs)
                || auditsegments::free_bytes(&svc.base)? < svc.rotation.min_free_bytes.saturating_add(budget)
                || auditsegments::total_bytes(&svc.base)?.saturating_add(budget) > svc.rotation.max_total_bytes
            {
                bail!("Audit H fixture requires space without repair or rotation");
            }
            Ok(())
        })
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl AuditService {
    /// Opens (or creates) the journals in `<dir>/audit`. A journal that does not verify - a changed record, a damaged tail, a bad signature, a log cut short - is NOT
    /// continued: the process refuses to start until the owner has looked at it and run `repair`.
    pub fn open(dir: &Path, every: u64) -> Result<Arc<AuditService>> {
        Self::open_with_policy(dir, every, RotationPolicy::from_env()?)
    }

    pub fn open_with_policy(
        dir: &Path,
        every: u64,
        rotation: RotationPolicy,
    ) -> Result<Arc<AuditService>> {
        use std::os::unix::fs::PermissionsExt;
        let base = dir.join("audit");
        // The journals are for the owner (who reads them as root) and for nobody else: the part that faces the network must not be able to look at who logs in and when.
        // A directory that is already there is the installation's: its owner and mode are not touched. A new one is private.
        if !base.exists() {
            std::fs::create_dir_all(&base)?;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))?;
        }
        // The same protected lock is used by restricted preparation.
        let lock = lock_audit_store(&base, true)?;
        let key_path = base.join("sign.key");
        let require_hybrid = std::env::var_os("YRL_AUDIT_REQUIRE_HYBRID").is_some();
        let key = if key_path.exists() {
            let public = load_verifying_key(dir)?;
            if require_hybrid && matches!(public, Public::Classical(_)) {
                bail!("Audit requires a provisioned hybrid signing key");
            }
            Secret::load(&key_path, &public, Purpose::Journal)?
        } else {
            if require_hybrid || base.join("sign.pub").exists() || base.join("root.pub").exists() {
                bail!("Audit signing key is missing");
            }
            let k = SigningKey::generate(&mut argon2::password_hash::rand_core::OsRng);
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&key_path)?;
            f.write_all_hex(&k.to_bytes())?;
            f.sync_all()?;
            auditsegments::atomic_write(&base.join("sign.pub"), hex::encode(k.verifying_key().to_bytes()).as_bytes(), 0o644)?;
            Secret::Classical(k)
        };
        crate::auditkeys::initialize(&base, &key.verifying_key())?;
        crate::auditkeys::reconcile_private(dir, &key.verifying_key())?;
        let history = crate::auditkeys::load(dir)?;
        if history.current != key.verifying_key() {
            bail!("Audit signing key generation is inconsistent");
        }
        let vk = key.verifying_key();
        recover_rotation(&base, &key, &history)?;
        let mut journals = vec![];
        for j in [Journal::Ordinary, Journal::Security] {
            let path = base.join(format!("{}.log", j.file()));
            let head = base.join(format!("{}.head", j.file()));
            let rep = crate::auditlog::verify_file(&path, &head, j, &vk, |_, _| {})?;
            if let Some(f) = rep.fault {
                bail!("the {} journal does not verify ({f:?}); it is not continued. Look at it, then run `yrld audit repair`", j.file());
            }
            let (prev, next) = rep.last.map(|(s, h)| (h, s + 1)).unwrap_or(([0u8; 32], 0));
            let active = auditsegments::read_active(&base, j, &vk, now())?;
            if !base.join(format!("{}.active", j.file())).exists() {
                auditsegments::write_active(&base, j, &active, &key)?;
            }
            journals.push(J {
                path,
                head,
                prev,
                next,
                since_cp: rep.unsealed,
                active,
            });
        }
        let [a, b]: [J; 2] = journals.try_into().ok().context("journals")?;
        auditsegments::verify_chain(dir, None).context("Audit segment chain does not verify")?;
        let svc = Arc::new(AuditService {
            key,
            every: every.max(1),
            base,
            rotation,
            inner: Mutex::new(Inner {
                journals: [a, b],
                seen: HashSet::new(),
                broken: false,
            }),
            owner_gate: OwnerAuditGate::default(),
            _lock: lock,
        });
        svc.append(Source::Audit, Event::new("start", LEVEL_NONE, RESULT_OK))?;
        Ok(svc)
    }

    pub fn verifying_key(&self) -> Public {
        self.key.verifying_key()
    }

    /// Produces a portable signed checkpoint after sealing both current tails.
    pub fn trust_anchor(&self) -> Result<Vec<u8>> {
        self.trust_anchor_locked(&mut self.inner.lock().unwrap())
    }

    fn trust_anchor_locked(&self, g: &mut Inner) -> Result<Vec<u8>> {
        if g.broken {
            bail!("the Audit journal is closed");
        }
        for journal in [Journal::Ordinary, Journal::Security] {
            if g.journals[journal as usize].since_cp > 0 {
                self.checkpoint_locked(g, journal)?;
            }
        }
        let anchor = auditsegments::TrustAnchor {
            created: now(),
            key: self.key.verifying_key().to_bytes(),
            points: Self::anchor_points(g),
        };
        anchor.encode(&self.key)
    }

    fn anchor_points(g: &Inner) -> [auditsegments::AnchorPoint; 2] {
        [Journal::Ordinary, Journal::Security].map(|journal| {
            let j = &g.journals[journal as usize];
            auditsegments::AnchorPoint {
                journal,
                generation: j.active.generation,
                seq: j.next.checked_sub(1),
                hash: if j.next == 0 { [0; 32] } else { j.prev },
            }
        })
    }

    /// The test signer captures the portable anchor before releasing the
    /// same mutex that admits the exact closure append. No public method
    /// or Owner request obtains this path.
    #[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
    pub(crate) fn append_anchored_source_closure_fixture(
        &self, intent: &crate::activation_lock::SourceAuditClosureIntent,
        prior: &auditsegments::CheckedAuditPreparationAnchor,
    ) -> Result<(u64, Vec<u8>)> {
        let mut g = self.inner.lock().unwrap();
        let before = prior.fixture_retained_anchor();
        if g.broken || !intent.matches_fixture_prior(prior)
            || before.key != self.key.verifying_key().to_bytes()
            || before.points != Self::anchor_points(&g)
            || g.journals.iter().any(|j| j.since_cp != 0)
        {
            bail!("source closure requires the exact still-current sealed prior");
        }
        let sequence = self.append_record_locked(&mut g, Source::Audit, intent.fixture_event(),
            Self::prepare_locked)?;
        // A failure here leaves the result indeterminate, never a request
        // to append again. Close the writer even if only signing failed.
        match self.trust_anchor_locked(&mut g) {
            Ok(anchor) => Ok((sequence, anchor)),
            Err(err) => {
                g.broken = true;
                Err(err)
            }
        }
    }

    pub fn sign_export(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let anchor = self.trust_anchor()?;
        let mut message = b"yrl-audit-export-v1".to_vec();
        message.extend_from_slice(digest);
        message.extend_from_slice(blake3::hash(&anchor).as_bytes());
        let mut out = (anchor.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(&anchor);
        out.extend_from_slice(&self.key.sign_bytes(&message)?);
        Ok(out)
    }

    /// writes one event; returns its number. Errors are real: the caller decides what that means for what it was about to do.
    pub fn append(&self, src: Source, ev: Event) -> Result<u64> {
        // Owner IPC credentials authorize ordinary events, not a managed
        // transition. Reject before prepare_locked can rotate or prune.
        if crate::auditlog::is_reserved_managed_update(&ev) {
            bail!("managed Audit transition requires independent authorization");
        }
        self.append_record(src, ev)
    }

    /// The production server has no managed writer until an independent
    /// coordinator authorization is wired. Only the local history fixture
    /// can synthesize one of these records to exercise verification.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn append_managed_transition_fixture(
        &self, expected: &crate::activation_audit::ExpectedManagedTransitionAudit,
    ) -> Result<u64> {
        assert!(crate::auditlog::is_reserved_managed_update(expected.event()));
        self.append_record(expected.source(), expected.event().clone())
    }

    #[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
    pub(crate) fn append_source_closure_fixture(
        &self, intent: &crate::activation_lock::SourceAuditClosureIntent,
    ) -> Result<u64> {
        self.append_record(Source::Audit, intent.fixture_event())
    }

    /// Capture only the test Security evidence while the existing writer
    /// keeps its exclusive file lock. Does not write or seal the store.
    #[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
    pub(crate) fn snapshot_source_closure_fixture(&self) -> Result<SourceClosureFixtureSnapshot> {
        use std::{io::Read, os::unix::fs::MetadataExt};
        let inner = self.inner.lock().map_err(|_| anyhow::anyhow!("Audit fixture lock unavailable"))?;
        let journal = &inner.journals[Journal::Security as usize];
        if inner.broken || journal.active.generation != 0 || journal.active.previous_seal != [0; 32] {
            bail!("source closure fixture requires intact initial Security segment");
        }
        for kind in ["seal", "seal.pending"] {
            match std::fs::symlink_metadata(auditsegments::archived(&self.base, Journal::Security, 0, kind)) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
                Ok(_) => bail!("source closure fixture has pending or finished rotation"),
            }
        }
        let read = |path: &Path, max: u64| -> Result<Vec<u8>> {
            let file = std::fs::OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
            let info = file.metadata()?;
            if !info.is_file() || info.nlink() != 1 || info.len() > max {
                bail!("unsafe or oversized source closure fixture artifact");
            }
            let mut bytes = Vec::new();
            file.take(max + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != info.len() {
                bail!("fixture artifact changed while capturing");
            }
            Ok(bytes)
        };
        Ok(SourceClosureFixtureSnapshot {
            active: read(&self.base.join("security.active"), 64 << 10)?,
            head: read(&journal.head, 64 << 10)?,
            log: read(&journal.path, 1 << 20)?,
        })
    }

    #[cfg(all(target_os = "linux", feature = "lab-installed-audit"))]
    pub(crate) fn append_installed_lab_closed(
        &self, grant: &crate::installed_audit_lab::CheckedClosure,
    ) -> Result<u64> {
        self.append_record(Source::Audit, grant.event())
    }

    fn append_record(&self, src: Source, ev: Event) -> Result<u64> {
        self.append_record_with(src, ev, Self::prepare_locked)
    }

    fn append_record_with(&self, src: Source, ev: Event,
        prepare: impl FnOnce(&Self, &mut Inner, Journal) -> Result<()>) -> Result<u64> {
        self.append_record_locked(&mut self.inner.lock().unwrap(), src, ev, prepare)
    }

    fn append_record_locked(&self, g: &mut Inner, src: Source, mut ev: Event,
        prepare: impl FnOnce(&Self, &mut Inner, Journal) -> Result<()>) -> Result<u64> {
        if !src.may_report(&ev.op) {
            bail!("{} cannot report '{}'", src.name(), ev.op);
        }
        ev.user = ev
            .user
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let journal = Journal::of(&ev.op);
        if g.broken {
            bail!("the journal could not be written earlier and is closed");
        }
        if prepare(self, g, journal).is_err() {
            g.broken = true;
            bail!("Audit storage budget or rotation failed");
        }
        let mut flags = 0u8;
        if ev.request_id != 0 {
            if g.seen.len() > 200_000 {
                g.seen.clear();
            }
            if !g
                .seen
                .insert((src, ev.session.clone(), ev.request_id, ev.op.clone()))
            {
                flags |= FLAG_REPEAT;
            }
        }
        let idx = journal as usize;
        let rec = Record {
            kind: KIND_EVENT,
            journal,
            source: src,
            seq: g.journals[idx].next,
            time: now(),
            flags,
            ev,
            extra: vec![],
        };
        let (bytes, h) = frame(&rec, &g.journals[idx].prev)?;
        if append_file(&g.journals[idx].path, &bytes).is_err() {
            g.broken = true;
            bail!("cannot write the journal");
        }
        let seq = rec.seq;
        g.journals[idx].prev = h;
        g.journals[idx].next += 1;
        g.journals[idx].since_cp += 1;
        if g.journals[idx].since_cp >= self.every
            && self.checkpoint_locked(g, journal).is_err()
        {
            g.broken = true;
            bail!("cannot write the checkpoint");
        }
        Ok(seq)
    }

    fn prepare_locked(&self, g: &mut Inner, journal: Journal) -> Result<()> {
        let idx = journal as usize;
        let age = now().saturating_sub(g.journals[idx].active.started);
        let size = std::fs::metadata(&g.journals[idx].path)
            .map(|m| m.len())
            .unwrap_or(0);
        if size >= self.rotation.max_bytes || (size > 0 && age >= self.rotation.max_age_secs) {
            self.rotate_locked(g, journal)?;
        }
        self.prune_locked(journal)?;
        if auditsegments::free_bytes(&self.base)?
            < self
                .rotation
                .min_free_bytes
                .saturating_add(MAX_RECORD as u64)
            || auditsegments::total_bytes(&self.base)? >= self.rotation.max_total_bytes
        {
            bail!("Audit disk budget exhausted");
        }
        Ok(())
    }

    fn rotate_locked(&self, g: &mut Inner, journal: Journal) -> Result<()> {
        let idx = journal as usize;
        if g.journals[idx].next == 0 {
            return Ok(());
        }
        if g.journals[idx].since_cp > 0 {
            self.checkpoint_locked(g, journal)?;
        }
        let j = &g.journals[idx];
        let file_hash = auditsegments::hash_active_log(&j.path)?;
        let seal = SegmentSeal {
            journal,
            generation: j.active.generation,
            started: j.active.started,
            ended: now(),
            records: j.next,
            last_seq: j.next - 1,
            last_hash: j.prev,
            file_hash,
            previous_seal: j.active.previous_seal,
        };
        let pending = auditsegments::archived(&self.base, journal, seal.generation, "seal.pending");
        let encoded = seal.encode_signed(&self.key)?;
        auditsegments::atomic_write(&pending, &encoded, 0o600)?;
        finish_rotation(&self.base, &self.key, &seal)?;
        let j = &mut g.journals[idx];
        j.prev = [0; 32];
        j.next = 0;
        j.since_cp = 0;
        j.active = Active {
            generation: seal.generation + 1,
            started: now(),
            previous_seal: *blake3::hash(&encoded).as_bytes(),
        };
        self.prune_locked(journal)?;
        Ok(())
    }

    fn prune_locked(&self, journal: Journal) -> Result<()> {
        let state_dir = self
            .base
            .parent()
            .context("Audit directory has no state parent")?;
        let history = crate::auditkeys::load(state_dir)?;
        let mut seals = Vec::new();
        for entry in std::fs::read_dir(&self.base)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let prefix = format!("{}.", journal.file());
            if name.starts_with(&prefix) && name.ends_with(".seal") {
                let (seal, _, _) =
                    auditsegments::decode_seal_any(&std::fs::read(entry.path())?, &history)?;
                seals.push((seal.generation, entry.path(), seal));
            }
        }
        seals.sort_by_key(|x| x.0);
        while seals.len() > 2
            && (seals.len() as u64 > self.rotation.retain_segments
                || auditsegments::total_bytes(&self.base)? > self.rotation.max_total_bytes)
        {
            let (_, seal_path, seal) = seals.remove(0);
            let log = auditsegments::archived(&self.base, journal, seal.generation, "log");
            let head = auditsegments::archived(&self.base, journal, seal.generation, "head");
            auditsegments::safe_regular(&seal_path)?;
            auditsegments::safe_regular(&log)?;
            let encoded = std::fs::read(&seal_path)?;
            auditsegments::append_deletion(
                &self.base,
                journal,
                seal.generation,
                *blake3::hash(&encoded).as_bytes(),
                seal.file_hash,
                &self.key,
                now(),
            )?;
            std::fs::remove_file(&log)?;
            if head.exists() {
                auditsegments::safe_regular(&head)?;
                std::fs::remove_file(head)?;
            }
            std::fs::remove_file(seal_path)?;
            std::fs::File::open(&self.base)?.sync_all()?;
        }
        Ok(())
    }

    fn checkpoint_locked(&self, g: &mut Inner, journal: Journal) -> Result<()> {
        if g.broken {
            bail!("the Audit journal is closed");
        }
        let result = self.write_checkpoint_locked(g, journal);
        if result.is_err() {
            // The log write, signed head write, or their sync may already
            // have changed the durable prefix. Do not write from stale state.
            g.broken = true;
        }
        result
    }

    fn write_checkpoint_locked(&self, g: &mut Inner, journal: Journal) -> Result<()> {
        let idx = journal as usize;
        let j = &g.journals[idx];
        if j.next == 0 {
            return Ok(());
        }
        let (last_seq, last_hash) = (j.next - 1, j.prev);
        let sig = self
            .key
            .sign_bytes(&checkpoint_message(journal, last_seq, &last_hash))?;
        let rec = Record {
            kind: KIND_CHECKPOINT,
            journal,
            source: Source::Audit,
            seq: j.next,
            time: now(),
            flags: 0,
            ev: Event::new("checkpoint", LEVEL_NONE, RESULT_OK),
            extra: sig,
        };
        let (bytes, h) = frame(&rec, &j.prev)?;
        append_file(&j.path, &bytes)?;
        let head = make_signed_head(journal, rec.seq, &h, &self.key)?;
        auditsegments::atomic_write(&j.head, &head, 0o600)?;
        let j = &mut g.journals[idx];
        j.prev = h;
        j.next += 1;
        j.since_cp = 0;
        Ok(())
    }

    /// seals everything written so far (on a clean stop, and for tests)
    pub fn seal(&self) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.broken {
            bail!("the Audit journal is closed");
        }
        for j in [Journal::Ordinary, Journal::Security] {
            if g.journals[j as usize].since_cp > 0 {
                self.checkpoint_locked(&mut g, j)?;
            }
        }
        Ok(())
    }

    pub fn rotate_all(&self) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if g.broken {
            bail!("the Audit journal is closed");
        }
        for journal in [Journal::Ordinary, Journal::Security] {
            if let Err(error) = self.rotate_locked(&mut g, journal) {
                g.broken = true;
                return Err(error);
            }
        }
        Ok(())
    }
}

fn finish_rotation(base: &Path, key: &Secret, seal: &SegmentSeal) -> Result<()> {
    let live_log = base.join(format!("{}.log", seal.journal.file()));
    let live_head = base.join(format!("{}.head", seal.journal.file()));
    let archive_log = auditsegments::archived(base, seal.journal, seal.generation, "log");
    let archive_head = auditsegments::archived(base, seal.journal, seal.generation, "head");
    let pending = auditsegments::archived(base, seal.journal, seal.generation, "seal.pending");
    let final_seal = auditsegments::archived(base, seal.journal, seal.generation, "seal");
    if !archive_log.exists() {
        std::fs::rename(&live_log, &archive_log)?;
    }
    if auditsegments::hash_archived_log(&archive_log)? != seal.file_hash {
        bail!("rotated Audit segment changed");
    }
    if live_head.exists() && !archive_head.exists() {
        std::fs::rename(&live_head, &archive_head)?;
    }
    if !final_seal.exists() {
        std::fs::rename(&pending, &final_seal)?;
    }
    if !live_log.exists() {
        auditsegments::atomic_write(&live_log, &[], 0o600)?;
    }
    let active = Active {
        generation: seal.generation + 1,
        started: now(),
        previous_seal: *blake3::hash(&std::fs::read(&final_seal)?).as_bytes(),
    };
    auditsegments::write_active(base, seal.journal, &active, key)?;
    std::fs::File::open(base)?.sync_all()?;
    Ok(())
}

fn recover_rotation(base: &Path, key: &Secret, history: &crate::auditkeys::KeyHistory) -> Result<()> {
    let vk = key.verifying_key();
    for journal in [Journal::Ordinary, Journal::Security] {
        let prefix = format!("{}.", journal.file());
        let mut pending = Vec::new();
        let mut completed = Vec::new();
        for entry in std::fs::read_dir(base)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && name.ends_with(".seal.pending") {
                pending.push(SegmentSeal::decode(&std::fs::read(entry.path())?, &vk)?);
            } else if name.starts_with(&prefix) && name.ends_with(".seal") {
                let bytes = std::fs::read(entry.path())?;
                let (seal, _, _) = auditsegments::decode_seal_any(&bytes, history)?;
                completed.push((seal.generation, *blake3::hash(&bytes).as_bytes(), seal));
            }
        }
        pending.sort_by_key(|s| s.generation);
        for seal in pending {
            finish_rotation(base, key, &seal)?;
        }
        if let Some((generation, digest, _)) = completed.into_iter().max_by_key(|x| x.0) {
            let active = auditsegments::read_active(base, journal, &vk, now())?;
            if active.generation <= generation {
                if !base.join(format!("{}.log", journal.file())).exists() {
                    auditsegments::atomic_write(
                        &base.join(format!("{}.log", journal.file())),
                        &[],
                        0o600,
                    )?;
                }
                auditsegments::write_active(
                    base,
                    journal,
                    &Active {
                        generation: generation + 1,
                        started: now(),
                        previous_seal: digest,
                    },
                    key,
                )?;
            }
        }
    }
    Ok(())
}

trait WriteHex {
    fn write_all_hex(&mut self, b: &[u8]) -> std::io::Result<()>;
}
impl WriteHex for std::fs::File {
    fn write_all_hex(&mut self, b: &[u8]) -> std::io::Result<()> {
        let text = zeroize::Zeroizing::new(hex::encode(b));
        std::io::Write::write_all(self, text.as_bytes())
    }
}

// ---------------------------------------------------------------- the local door

#[derive(Clone)]
pub struct AuditIpc {
    pub socket: PathBuf,
    pub key: KeyPair,
    /// which key is which part of the system
    pub sources: Vec<(Source, Vec<u8>)>,
    pub expected_uid: Option<u32>,
    pub expected_exe: Option<PathBuf>,
}

pub fn encode_event(ev: &Event) -> Result<Vec<u8>> {
    Record {
        kind: KIND_EVENT,
        journal: Journal::Ordinary,
        source: Source::Audit,
        seq: 0,
        time: 0,
        flags: 0,
        ev: ev.clone(),
        extra: vec![],
    }
    .canonical()
}

pub fn decode_event(b: &[u8]) -> Result<Event> {
    let r = Record::parse(b)?;
    if r.kind != KIND_EVENT || r.seq != 0 || r.time != 0 || r.flags != 0 || !r.extra.is_empty() {
        bail!("not a plain event");
    }
    Ok(r.ev)
}

pub const IPC_LIMITS: AdmissionLimits = AdmissionLimits {
    handshakes: 16,
    handshakes_per_peer: 4,
    active: 32,
    active_per_principal: 8,
};
const IPC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IPC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const BACKGROUND_EVENTS: usize = 256;

pub async fn serve_ipc(
    listener: UnixListener,
    svc: Arc<AuditService>,
    ipc: AuditIpc,
    log: Arc<dyn Fn(String) + Send + Sync>,
) {
    serve_ipc_with_limits(listener, svc, ipc, log, IPC_LIMITS).await
}

pub async fn serve_ipc_with_limits(
    listener: UnixListener,
    svc: Arc<AuditService>,
    ipc: AuditIpc,
    log: Arc<dyn Fn(String) + Send + Sync>,
    limits: AdmissionLimits,
) {
    let admission = IpcAdmission::new(limits);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        let Some(handshake) = admission.try_handshake(cred.uid()) else {
            continue;
        };
        let (svc, ipc, log) = (svc.clone(), ipc.clone(), log.clone());
        let admission = admission.clone();
        let peer = crate::ipc::Peer {
            uid: cred.uid(),
            pid: cred.pid(),
        };
        tokio::spawn(
            async move { handle(stream, peer, handshake, admission, svc, ipc, log).await },
        );
    }
}

async fn handle(
    mut stream: UnixStream,
    peer: crate::ipc::Peer,
    handshake: IpcPermit,
    admission: IpcAdmission,
    svc: Arc<AuditService>,
    ipc: AuditIpc,
    log: Arc<dyn Fn(String) + Send + Sync>,
) {
    let as_exec = ExecutorIpc {
        socket: ipc.socket.clone(),
        key: ipc.key.clone(),
        gatekeeper_public: vec![],
        expected_uid: ipc.expected_uid,
        expected_exe: ipc.expected_exe.clone(),
    };
    let verdict = judge_peer(&as_exec, &peer, exe_of_pid);
    if verdict != PeerVerdict::Ok {
        log(format!("audit: connection refused: {verdict:?}"));
        return;
    }
    let authorized: Vec<Authorized> = ipc
        .sources
        .iter()
        .map(|(s, k)| Authorized {
            public: k.clone(),
            label: s.name().into(),
            rights: vec![],
        })
        .collect();
    let Ok(Ok((sec, who))) = tokio::time::timeout(
        IPC_HANDSHAKE_TIMEOUT,
        server_handshake(&mut stream, &ipc.key, &authorized, REKEY_EVERY),
    )
    .await
    else {
        log("audit: connection refused: handshake".into());
        return;
    };
    // the source is the key that connected
    let Some((src, _)) = ipc.sources.iter().find(|(_, k)| *k == who.public) else {
        return;
    };
    let src = *src;
    let Some(_active) = admission.try_active(&who.public) else {
        log(format!(
            "audit: connection refused: {:?} source capacity exhausted",
            src
        ));
        return;
    };
    drop(handshake);
    let (mut rd, mut wr) = stream.into_split();
    while let Ok(Ok(msg)) = tokio::time::timeout(IPC_IDLE_TIMEOUT, read_msg(&mut rd)).await {
        let Ok(f) = sec.open(&msg) else { break };
        if matches!(f.kind, AUDIT_ANCHOR_REQUEST | AUDIT_EXPORT_SIGN_REQUEST) {
            let Some(request) = OwnerAuditRequest::from_authenticated_frame(src, &f) else { break; };
            let svc = svc.clone();
            // The admission guard belongs to the blocking job. Dropping its
            // async waiter cannot let a running checkpoint outlive admission.
            let out = tokio::task::spawn_blocking(move || request.online(&svc))
                .await
                .unwrap_or_else(|_| Frame::new(AUDIT_REJECT, 0, vec![]));
            let Ok(m) = sec.seal(&out) else { break; };
            if !matches!(
                tokio::time::timeout(IPC_WRITE_TIMEOUT, write_msg(&mut wr, &m)).await,
                Ok(Ok(()))
            ) {
                break;
            }
            continue;
        } else if f.kind != AUDIT_EVENT {
            break;
        }
        // Journal I/O and its process-wide chain lock must not occupy an async worker. Admission
        // bounds the number of blocking jobs, and awaiting completion preserves the ACK contract.
        let appended = match decode_event(&f.payload) {
            Ok(ev) => {
                let svc = svc.clone();
                tokio::task::spawn_blocking(move || svc.append(src, ev))
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("audit append task failed")))
            }
            Err(e) => Err(e),
        };
        let out = match appended {
            Ok(seq) => Frame::new(AUDIT_ACK, 0, seq.to_be_bytes().to_vec()),
            Err(_) => Frame::new(AUDIT_REJECT, 0, vec![]),
        };
        let Ok(m) = sec.seal(&out) else { break };
        if !matches!(
            tokio::time::timeout(IPC_WRITE_TIMEOUT, write_msg(&mut wr, &m)).await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
}

// ---------------------------------------------------------------- the part that reports

type AuditConnection = (
    Secure,
    tokio::net::unix::OwnedReadHalf,
    tokio::net::unix::OwnedWriteHalf,
);

type AuditConnectionCache = tokio::sync::Mutex<Option<AuditConnection>>;

/// An exchange owns the stream until its response has been checked. Dropping
/// this value (including async cancellation) closes the stream before another
/// exchange can acquire the cache; an unfinished response is never reused.
struct ConnectionExchange<'a, T> {
    connection: Option<T>,
    cache: tokio::sync::MutexGuard<'a, Option<T>>,
}

impl<'a, T> ConnectionExchange<'a, T> {
    fn take(mut cache: tokio::sync::MutexGuard<'a, Option<T>>) -> Self {
        let connection = cache.take();
        Self { connection, cache }
    }

    fn keep(mut self) {
        *self.cache = self.connection.take();
    }
}

/// The legacy ACK reports a segment-local sequence, not a durable receipt.
/// A transport or peer failure after starting the write is ambiguous even
/// when no ACK arrived: the journal may already contain the event.
pub(crate) enum AuditEventFailure {
    BeforeSend(anyhow::Error),
    Unconfirmed(anyhow::Error),
}

impl AuditEventFailure {
    pub(crate) fn into_error(self) -> anyhow::Error {
        match self {
            Self::BeforeSend(error) => error.context("Audit event was not sent"),
            Self::Unconfirmed(error) => error.context("Audit event persistence unconfirmed"),
        }
    }
}

pub struct AuditClient {
    socket: PathBuf,
    key: KeyPair,
    audit_public: Vec<u8>,
    conn: AuditConnectionCache,
    /// Critical records never wait behind the bounded ordinary-event backlog.
    critical_conn: AuditConnectionCache,
    /// events that could not be delivered while the audit process was away
    lost: AtomicU64,
    timeout: Duration,
    background: Arc<Semaphore>,
}

impl AuditClient {
    pub fn new(socket: PathBuf, key: KeyPair, audit_public: Vec<u8>) -> Arc<AuditClient> {
        Arc::new(AuditClient {
            socket,
            key,
            audit_public,
            conn: tokio::sync::Mutex::new(None),
            critical_conn: tokio::sync::Mutex::new(None),
            lost: AtomicU64::new(0),
            timeout: Duration::from_secs(2),
            background: Arc::new(Semaphore::new(BACKGROUND_EVENTS)),
        })
    }

    async fn begin_exchange<'a>(
        &self,
        cache: &'a AuditConnectionCache,
    ) -> Result<ConnectionExchange<'a, AuditConnection>> {
        let mut exchange = ConnectionExchange::take(cache.lock().await);
        if exchange.connection.is_none() {
            let mut s =
                tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket)).await??;
            let sec = tokio::time::timeout(
                self.timeout,
                client_handshake(&mut s, &self.key, &self.audit_public, REKEY_EVERY),
            )
            .await??;
            let (r, w) = s.into_split();
            exchange.connection = Some((sec, r, w));
        }
        Ok(exchange)
    }

    async fn send_once_on(
        &self, cache: &AuditConnectionCache, ev: &Event,
    ) -> std::result::Result<u64, AuditEventFailure> {
        let payload = encode_event(ev).map_err(AuditEventFailure::BeforeSend)?;
        let mut exchange = self.begin_exchange(cache).await.map_err(AuditEventFailure::BeforeSend)?;
        let (sec, rd, wr) = exchange.connection.as_mut().expect("exchange has a connection");
        let bytes = sec.seal(&Frame::new(AUDIT_EVENT, 0, payload))
            .map_err(AuditEventFailure::BeforeSend)?;
        let result: Result<u64> = async {
            // From here even a write error may leave the peer with a complete
            // request. REJECT can also follow an append/checkpoint failure.
            tokio::time::timeout(self.timeout, write_msg(wr, &bytes)).await??;
            let response = tokio::time::timeout(self.timeout, read_msg(rd)).await??;
            let f = sec.open(&response)?;
            if f.kind != AUDIT_ACK || f.stream != 0 || f.payload.len() != 8 {
                bail!("missing valid legacy Audit ACK");
            }
            Ok(u64::from_be_bytes(f.payload[..8].try_into().unwrap()))
        }.await;
        if result.is_ok() {
            exchange.keep();
        }
        result.map_err(AuditEventFailure::Unconfirmed)
    }

    async fn send_with_pre_dispatch_retry(
        &self, cache: &AuditConnectionCache, ev: &Event,
    ) -> std::result::Result<u64, AuditEventFailure> {
        match self.send_once_on(cache, ev).await {
            Err(AuditEventFailure::BeforeSend(_)) => self.send_once_on(cache, ev).await,
            result => result,
        }
    }

    pub(crate) async fn record_critical_classified(
        &self, ev: Event,
    ) -> std::result::Result<u64, AuditEventFailure> {
        self.send_with_pre_dispatch_retry(&self.critical_conn, &ev).await
    }

    /// Critical callers must not proceed on error. Receipt ambiguity
    /// cannot be repaired by dispatching the same request again.
    pub async fn record_critical(&self, ev: Event) -> Result<u64> {
        self.record_critical_classified(ev).await.map_err(AuditEventFailure::into_error)
    }

    /// Submit an ordinary event in the background. Count unavailable or
    /// unconfirmed results for later diagnostic reporting; never replay an
    /// event whose bytes could already have reached the writer.
    pub fn record(self: &Arc<Self>, ev: Event) {
        let Ok(slot) = self.background.clone().try_acquire_owned() else {
            self.lost.fetch_add(1, SeqCst);
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            let lost = me.lost.load(SeqCst);
            if lost > 0 {
                let mut d = Event::new("audit_degraded", LEVEL_NONE, RESULT_ERROR);
                d.code = lost.min(65535) as u16;
                if me.send_once_on(&me.conn, &d).await.is_ok() {
                    me.lost.fetch_sub(lost.min(me.lost.load(SeqCst)), SeqCst);
                }
            }
            if me.send_with_pre_dispatch_retry(&me.conn, &ev).await.is_err() {
                me.lost.fetch_add(1, SeqCst);
            }
            drop(slot);
        });
    }

    pub fn lost(&self) -> u64 {
        self.lost.load(SeqCst)
    }

    /// Fetches a signed checkpoint over the authenticated local Noise channel.
    pub async fn fetch_anchor(&self) -> Result<Vec<u8>> {
        let mut exchange = self.begin_exchange(&self.critical_conn).await?;
        let (sec, rd, wr) = exchange.connection.as_mut().expect("exchange has a connection");
        let result: Result<Vec<u8>> = async {
            tokio::time::timeout(
                self.timeout,
                write_msg(wr, &sec.seal(&Frame::new(AUDIT_ANCHOR_REQUEST, 0, vec![]))?),
            )
            .await??;
            let f = sec.open(&tokio::time::timeout(self.timeout, read_msg(rd)).await??)?;
            if f.kind != AUDIT_ANCHOR_RESPONSE {
                bail!("the Audit service refused the checkpoint request");
            }
            Ok(f.payload)
        }
        .await;
        if result.is_ok() {
            exchange.keep();
        }
        result
    }

    pub async fn sign_export_digest(&self, digest: [u8; 32]) -> Result<Vec<u8>> {
        let mut exchange = self.begin_exchange(&self.critical_conn).await?;
        let (sec, rd, wr) = exchange.connection.as_mut().expect("exchange has a connection");
        let result: Result<Vec<u8>> = async {
            tokio::time::timeout(
                self.timeout,
                write_msg(
                    wr,
                    &sec.seal(&Frame::new(AUDIT_EXPORT_SIGN_REQUEST, 0, digest.to_vec()))?,
                ),
            )
            .await??;
            let f = sec.open(&tokio::time::timeout(self.timeout, read_msg(rd)).await??)?;
            export_signing_response(f)
        }
        .await;
        if result.is_ok() {
            exchange.keep();
        }
        result
    }
}

/// who reports for each part (filled in by the part that runs; in the single-process mode all three exist)
#[derive(Clone, Default)]
pub struct AuditHandles {
    pub gate: Option<Arc<AuditClient>>,
    pub exec: Option<Arc<AuditClient>>,
    pub broker: Option<Arc<AuditClient>>,
    pub owner: Option<Arc<AuditClient>>,
    pub firewall: Option<Arc<AuditClient>>,
}

pub fn exists(dir: &Path) -> bool {
    dir.join("audit/sign.pub").exists()
}

#[cfg(test)]
mod overload_tests {
    use super::*;

    fn owner_generation() -> OwnerGenerationBinding {
        OwnerGenerationBinding { epoch: 7, manifest_sha256: [0x11; 32] }
    }

    fn owner_requests() -> [OwnerAuditRequest; 2] {
        [OwnerAuditRequest::Anchor, OwnerAuditRequest::SignExport([0x21; 32])]
    }

    fn owner_test_snapshot(dir: &Path) -> Vec<Option<Vec<u8>>> {
        ["ordinary.log", "ordinary.head", "ordinary.active", "security.log", "security.head", "security.active"]
            .iter()
            .map(|name| match std::fs::read(dir.join("audit").join(name)) {
                Ok(data) => Some(data),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => panic!("cannot read synthetic Audit evidence: {e}"),
            })
            .collect()
    }

    fn owner_test_service(dir: &Path) -> Arc<AuditService> {
        let svc = AuditService::open(dir, 100).unwrap();
        svc.append(Source::Executor, Event::new("exec", LEVEL_NONE, RESULT_OK)).unwrap();
        svc
    }

    #[test]
    fn owner_fence_missing_and_mixed_generations_leave_exact_journals_unchanged() {
        let d = tempfile::tempdir().unwrap();
        let svc = owner_test_service(d.path());
        let before = owner_test_snapshot(d.path());
        let generation = owner_generation();

        for frame in [
            Frame::new(AUDIT_ANCHOR_REQUEST, 0, vec![]),
            Frame::new(AUDIT_EXPORT_SIGN_REQUEST, 0, vec![0x21; 32]),
        ] {
            for source in [Source::Executor, Source::Gatekeeper, Source::Broker, Source::Firewall] {
                assert!(OwnerAuditRequest::from_authenticated_frame(source, &frame).is_none());
            }
            let request = OwnerAuditRequest::from_authenticated_frame(Source::Owner, &frame).unwrap();
            assert_eq!(request.online(&svc), Frame::new(AUDIT_REJECT, 0, vec![]));
        }
        assert!(OwnerAuditRequest::from_authenticated_frame(
            Source::Owner, &Frame::new(AUDIT_EXPORT_SIGN_REQUEST, 0, vec![0x21; 31]),
        ).is_none());
        for request in owner_requests() {
            assert!(request.perform(&svc, Some(generation)).is_err());
        }
        assert_eq!(owner_test_snapshot(d.path()), before);

        *svc.owner_gate.0.lock().unwrap() = Some(generation);
        for request in owner_requests() {
            assert_eq!(request.online(&svc), Frame::new(AUDIT_REJECT, 0, vec![]));
        }
        for candidate in [
            OwnerGenerationBinding { epoch: generation.epoch + 1, ..generation },
            OwnerGenerationBinding { manifest_sha256: [0x44; 32], ..generation },
        ] {
            for request in owner_requests() {
                assert!(request.perform(&svc, Some(candidate)).is_err());
            }
        }
        assert_eq!(owner_test_snapshot(d.path()), before);
    }

    #[test]
    fn owner_fence_matching_binding_allows_both_operations() {
        for (request, response_type) in owner_requests()
            .into_iter().zip([AUDIT_ANCHOR_RESPONSE, AUDIT_EXPORT_SIGN_RESPONSE])
        {
            let d = tempfile::tempdir().unwrap();
            let svc = owner_test_service(d.path());
            let before = owner_test_snapshot(d.path());
            let generation = owner_generation();
            *svc.owner_gate.0.lock().unwrap() = Some(generation);
            let result = request.perform(&svc, Some(generation)).unwrap();
            assert_eq!(result.kind, response_type);
            assert!(!result.payload.is_empty());
            let after = owner_test_snapshot(d.path());
            for i in [0, 1, 3, 4] {
                assert_ne!(before[i], after[i], "journal/checkpoint head {i}");
            }
            for i in [2, 5] {
                assert_eq!(before[i], after[i], "active generation metadata {i}");
            }
        }
    }

    #[test]
    fn owner_fence_waits_for_an_admitted_job_and_denies_writers_after_close() {
        for request in owner_requests() {
            let d = tempfile::tempdir().unwrap();
            let svc = owner_test_service(d.path());
            let generation = owner_generation();
            *svc.owner_gate.0.lock().unwrap() = Some(generation);
            let pre = owner_test_snapshot(d.path());

            let timeout = Duration::from_secs(2);
            let (admitted, entered) = std::sync::mpsc::channel();
            let (proceed, released) = std::sync::mpsc::channel();
            let (waiting, close_attempt) = std::sync::mpsc::channel();
            std::thread::scope(|threads| {
                let svc_ref = &svc;
                let running = threads.spawn(move || svc_ref.owner_gate.run(Some(generation), |permit| {
                    admitted.send(())?;
                    released.recv_timeout(timeout)?;
                    request.mutate_under_gate(svc_ref, permit)
                }));
                entered.recv_timeout(timeout).expect("owner job not admitted");
                let svc_ref = &svc;
                let closing = threads.spawn(move || {
                    let busy = matches!(svc_ref.owner_gate.0.try_lock(), Err(std::sync::TryLockError::WouldBlock));
                    let _ = waiting.send(busy);
                    *svc_ref.owner_gate.0.lock().unwrap() = None;
                });
                let busy = close_attempt.recv_timeout(timeout);
                let before_releasing = owner_test_snapshot(d.path());
                let _ = proceed.send(());
                assert!(running.join().unwrap().is_ok());
                closing.join().unwrap();
                assert!(busy.unwrap(), "close must wait for the in-flight owner job");
                assert_eq!(before_releasing, pre);
            });

            let checkpoint = owner_test_snapshot(d.path());
            assert_ne!(checkpoint, pre);
            for request in owner_requests() {
                assert!(request.perform(&svc, Some(generation)).is_err());
            }
            assert_eq!(owner_test_snapshot(d.path()), checkpoint);
        }
    }

    #[tokio::test]
    async fn audit_exchange_closes_on_cancellation_and_reuses_only_completed_work() {
        struct Probe(Arc<AtomicU64>);
        impl Drop for Probe {
            fn drop(&mut self) {
                self.0.fetch_add(1, SeqCst);
            }
        }

        let dropped = Arc::new(AtomicU64::new(0));
        let cache = Arc::new(tokio::sync::Mutex::new(Some(Probe(dropped.clone()))));
        // A successful exchange can return the same resource for reuse.
        ConnectionExchange::take(cache.lock().await).keep();
        assert_eq!(dropped.load(SeqCst), 0);
        let (began, running) = tokio::sync::oneshot::channel();
        let working_cache = cache.clone();
        let task = tokio::spawn(async move {
            let _unfinished = ConnectionExchange::take(working_cache.lock().await);
            began.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        tokio::time::timeout(Duration::from_secs(2), running).await.unwrap().unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(cache.lock().await.is_none());
        assert_eq!(dropped.load(SeqCst), 1);
    }

    #[test]
    fn failed_checkpoint_publication_closes_all_direct_mutation_paths() {
        let actions: [fn(&AuditService) -> Result<()>; 4] = [
            |svc| svc.trust_anchor().map(|_| ()),
            |svc| svc.sign_export(&[0xAA; 32]).map(|_| ()),
            AuditService::seal,
            AuditService::rotate_all,
        ];
        for (i, action) in actions.into_iter().enumerate() {
            let temp = tempfile::tempdir().unwrap();
            let svc = AuditService::open(temp.path(), 100).unwrap();
            let path = temp.path().join("audit/security.log");
            let head = path.with_extension("head");
            // Deterministic local publish error: the fixture cannot replace a directory.
            std::fs::create_dir(&head).unwrap();
            let before = std::fs::metadata(&path).unwrap().len();
            assert!(action(&svc).is_err());
            let after = std::fs::metadata(&path).unwrap().len();
            assert!(after > before, "the checkpoint record was appended before the head failed");
            assert!(svc.inner.lock().unwrap().broken, "mutation path {i} must close the journal");
            assert!(svc.append(Source::Audit, Event::new("repair", LEVEL_NONE, RESULT_OK)).is_err());
            assert!(svc.trust_anchor().is_err());
            assert!(svc.sign_export(&[0xAA; 32]).is_err());
            assert!(svc.seal().is_err());
            assert!(svc.rotate_all().is_err());
            assert_eq!(std::fs::metadata(&path).unwrap().len(), after);
        }
    }

    #[tokio::test]
    async fn critical_append_is_not_replayed_when_the_ack_is_unconfirmed() {
        for reply in [None, Some(AUDIT_REJECT), Some(AUDIT_ACK)] {
            let d = tempfile::tempdir().unwrap();
            let socket = d.path().join("test-audit.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let journal = AuditService::open(d.path(), 100).unwrap();
            let sender = crate::keys::generate();
            let key = crate::keys::generate();
            let authorized = [Authorized { public: sender.public.clone(), label: "fixture".into(), rights: vec![] }];
            let client = AuditClient::new(socket, sender, key.public.clone());
            let request = Event::new("repair", LEVEL_NONE, RESULT_OK);
            let caller = client.record_critical(request.clone());
            let peer = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (mut sec, _) = server_handshake(&mut stream, &key, &authorized, REKEY_EVERY).await.unwrap();
                let frame = sec.open(&read_msg(&mut stream).await.unwrap()).unwrap();
                assert_eq!(frame.kind, AUDIT_EVENT);
                let actual = decode_event(&frame.payload).unwrap();
                assert_eq!(actual, request);
                let seq = journal.append(Source::Audit, actual).unwrap();
                if let Some(kind) = reply {
                    let payload = if kind == AUDIT_ACK { seq.to_be_bytes().to_vec() } else { vec![] };
                    let encoded = sec.seal(&Frame::new(kind, 0, payload)).unwrap();
                    write_msg(&mut stream, &encoded).await.unwrap();
                }
                drop(stream);
                seq
            };
            let (result, seq) = tokio::time::timeout(Duration::from_secs(8), async {
                tokio::join!(caller, peer)
            }).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(30), listener.accept()).await.is_err(),
                "a dispatched event must not open another attempt when its receipt is absent");
            if reply == Some(AUDIT_ACK) {
                assert_eq!(result.unwrap(), seq);
            } else {
                assert_eq!(result.unwrap_err().to_string(), "Audit event persistence unconfirmed");
            }
            assert!(std::fs::metadata(d.path().join("audit/security.log")).unwrap().len() > 0);
        }
    }

    #[tokio::test]
    async fn ordinary_append_is_not_replayed_when_the_ack_is_unconfirmed() {
        for reply in [None, Some(AUDIT_REJECT), Some(AUDIT_ACK)] {
            let d = tempfile::tempdir().unwrap();
            let socket = d.path().join("test-audit.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let writer = AuditService::open(d.path(), 100).unwrap();
            let sender = crate::keys::generate();
            let server = crate::keys::generate();
            let authorized = [Authorized { public: sender.public.clone(), label: "fixture".into(), rights: vec![] }];
            let client = AuditClient::new(socket, sender, server.public.clone());
            let expected = Event::new("repair", LEVEL_NONE, RESULT_OK);
            client.record(expected.clone());
            tokio::time::timeout(Duration::from_secs(8), async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (mut sec, _) = server_handshake(&mut stream, &server, &authorized, REKEY_EVERY).await.unwrap();
                let frame = sec.open(&read_msg(&mut stream).await.unwrap()).unwrap();
                assert_eq!(frame.kind, AUDIT_EVENT);
                let actual = decode_event(&frame.payload).unwrap();
                assert_eq!(actual, expected);
                let seq = writer.append(Source::Audit, actual).unwrap();
                if let Some(kind) = reply {
                    let payload = if kind == AUDIT_ACK { seq.to_be_bytes().to_vec() } else { vec![] };
                    let encoded = sec.seal(&Frame::new(kind, 0, payload)).unwrap();
                    write_msg(&mut stream, &encoded).await.unwrap();
                }
                drop(stream);
                tokio::select! {
                    second = listener.accept() => panic!("ordinary event opened a second connection after append: {}", second.is_ok()),
                    () = async {
                        while client.background.available_permits() != BACKGROUND_EVENTS {
                            tokio::task::yield_now().await;
                        }
                    } => {}
                }
                assert_eq!(client.lost(), u64::from(reply != Some(AUDIT_ACK)));
            }).await.unwrap();
        }
    }

    #[tokio::test]
    async fn ordinary_append_can_retry_a_pre_dispatch_handshake_failure() {
        let d = tempfile::tempdir().unwrap();
        let socket = d.path().join("test-audit.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let sender = crate::keys::generate();
        let server = crate::keys::generate();
        let authorized = [Authorized { public: sender.public.clone(), label: "fixture".into(), rights: vec![] }];
        let client = AuditClient::new(socket, sender, server.public.clone());
        let expected = Event::new("repair", LEVEL_NONE, RESULT_OK);
        client.record(expected.clone());
        tokio::time::timeout(Duration::from_secs(8), async {
            let (mut first, _) = listener.accept().await.unwrap();
            // The first exchange never completes Noise setup; there is
            // no authenticated application request to replay here.
            read_msg(&mut first).await.unwrap();
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            let (mut sec, _) = server_handshake(&mut second, &server, &authorized, REKEY_EVERY).await.unwrap();
            let frame = sec.open(&read_msg(&mut second).await.unwrap()).unwrap();
            assert_eq!(frame.kind, AUDIT_EVENT);
            assert_eq!(decode_event(&frame.payload).unwrap(), expected);
            let ack = sec.seal(&Frame::new(AUDIT_ACK, 0, 7u64.to_be_bytes().to_vec())).unwrap();
            write_msg(&mut second, &ack).await.unwrap();
            while client.background.available_permits() != BACKGROUND_EVENTS {
                tokio::task::yield_now().await;
            }
            assert_eq!(client.lost(), 0);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_backlog_is_bounded_and_critical_lane_is_reserved() {
        let client = AuditClient::new(
            PathBuf::from("/does/not/exist"),
            crate::keys::generate(),
            vec![0; 32],
        );
        let mut held = Vec::new();
        for _ in 0..BACKGROUND_EVENTS {
            held.push(client.background.clone().try_acquire_owned().unwrap());
        }
        client.record(Event::new("session", LEVEL_NONE, RESULT_OK));
        assert_eq!(
            client.lost(),
            1,
            "ordinary overload is explicit and counted"
        );

        let _ordinary_busy = client.conn.lock().await;
        assert!(
            client.critical_conn.try_lock().is_ok(),
            "mandatory records have an independent connection lane"
        );
        drop(held);
    }
}

/// the owner's repair after a damaged tail: only a partial record at the very end may be cut off, and the cut is written down. Anything else is not repaired here.
pub fn repair(dir: &Path) -> Result<String> {
    let vk = load_verifying_key(dir)?;
    let mut said = String::new();
    for j in [Journal::Ordinary, Journal::Security] {
        let path = dir.join("audit").join(format!("{}.log", j.file()));
        let bytes = auditsegments::read_optional_file(&path)?.unwrap_or_default();
        let rep = verify(&bytes, j, &vk, None);
        match rep.fault {
            None => said.push_str(&format!("{}: fine\n", j.file())),
            Some(Fault::DamagedTail) => {
                // cut back to the end of the last good record
                let keep = good_prefix(&bytes, j, &vk);
                std::fs::write(&path, &bytes[..keep])?;
                let _ = std::fs::remove_file(dir.join("audit").join(format!("{}.head", j.file())));
                said.push_str(&format!(
                    "{}: cut {} damaged bytes at the end\n",
                    j.file(),
                    bytes.len() - keep
                ));
            }
            Some(f) => said.push_str(&format!(
                "{}: {f:?} - NOT repaired (this is not a damaged tail; it needs a person)\n",
                j.file()
            )),
        }
    }
    Ok(said)
}

fn good_prefix(bytes: &[u8], j: Journal, vk: &impl crate::auditsign::Verify) -> usize {
    let (mut at, mut last_ok) = (0usize, 0usize);
    while at + 4 <= bytes.len() {
        let n = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        if n < 64 || n > MAX_RECORD || bytes.len() < at + 4 + n {
            break;
        }
        let end = at + 4 + n;
        if verify(&bytes[..end], j, vk, None).fault.is_some() {
            break;
        }
        last_ok = end;
        at = end;
    }
    last_ok
}


#[cfg(test)]
mod audit_store_lock_tests {
    use super::*;
    use std::{fs, os::unix::fs::{symlink, PermissionsExt}};

    #[test]
    fn audit_store_lock_refuses_aliases_and_never_replaces_existing_identity() {
        let t = tempfile::tempdir().unwrap();
        let base = t.path().join("audit");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let lock = base.join("lock");
        assert!(lock_audit_store(&base, false).is_err());
        assert!(!lock.exists());
        let ordinary = lock_audit_store(&base, true).unwrap();
        assert!(lock_audit_store(&base, false).is_err());
        assert!(lock_audit_store(&base, true).is_err());
        drop(ordinary);
        let prepare = lock_audit_store(&base, false).unwrap();
        assert!(lock_audit_store(&base, true).is_err());
        drop(prepare);

        let other = t.path().join("synthetic-other-lock");
        fs::rename(&lock, &other).unwrap();
        symlink(&other, &lock).unwrap();
        assert!(lock_audit_store(&base, true).is_err());
        assert!(lock_audit_store(&base, false).is_err());
        assert_eq!(fs::read_link(&lock).unwrap(), other);
        fs::remove_file(&lock).unwrap();
        fs::hard_link(&other, &lock).unwrap();
        assert!(lock_audit_store(&base, true).is_err());
        assert!(lock_audit_store(&base, false).is_err());
        fs::remove_file(&lock).unwrap();
        fs::rename(&other, &lock).unwrap();
        let alias = t.path().join("synthetic-alternate-store");
        symlink(&base, &alias).unwrap();
        assert!(lock_audit_store(&alias, true).is_err());
        assert!(lock_audit_store(&base, false).is_ok());
    }
}
