//! The audit journal: what the journal IS (records, chain, signed checkpoints, verification). The process that keeps it is in `audit.rs`.
//!
//! Each journal is a chain: `H[n] = BLAKE3(H[n-1] || canonical_record[n])`. The record is a fixed binary layout (not JSON: order of fields, spaces or a different serializer
//! must not change a hash). Every `checkpoint_every` events a CHECKPOINT record is added whose signature (Ed25519, by a key that only the audit process holds) covers the
//! sequence number and hash of the record before it; so history up to a checkpoint cannot be rewritten by anybody who gets at the file but not at the key.
//! A small signed `head` file follows the newest checkpoint, to notice a log that was cut short.
//! Nothing secret is ever put in a record: no passwords, phrases, keys, file contents or output. Sensitive targets are stored as a hash.
use anyhow::{bail, Context, Result};
use crate::auditsign::{Public, Purpose, Sign, Verify};
use ed25519_dalek::SigningKey;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"YAR1";
pub const KIND_EVENT: u8 = 1;
pub const KIND_CHECKPOINT: u8 = 2;
pub const MAX_FIELD: usize = 4096;
pub const MAX_RECORD: usize = 64 * 1024;

/// who wrote the event, decided by WHICH KEY connected to the audit process, never by what the event claims
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Gatekeeper = 1,
    Executor = 2,
    Broker = 3,
    Owner = 4,
    Audit = 5,
    Firewall = 6,
}

impl Source {
    pub fn from_code(c: u8) -> Option<Source> {
        Some(match c {
            1 => Source::Gatekeeper,
            2 => Source::Executor,
            3 => Source::Broker,
            4 => Source::Owner,
            5 => Source::Audit,
            6 => Source::Firewall,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Source::Gatekeeper => "gatekeeper",
            Source::Executor => "executor",
            Source::Broker => "broker",
            Source::Owner => "owner",
            Source::Audit => "audit",
            Source::Firewall => "firewall",
        }
    }
    /// the operations each part may report (a taken-over gatekeeper cannot write what only the broker could have seen)
    pub fn may_report(self, op: &str) -> bool {
        #[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
        if op == SOURCE_CLOSED_FIXTURE_OP {
            return self == Source::Audit;
        }
        #[cfg(all(target_os = "linux", feature = "lab-installed-audit"))]
        if op == INSTALLED_LAB_CLOSED_OP {
            return self == Source::Audit;
        }
        match self {
            Source::Gatekeeper => matches!(op, "enroll_guest" | "audit_degraded" | "spa_ok" | "spa_rejected" | "spa_error"),
            Source::Executor => matches!(op, "login" | "resume" | "session_open" | "session_close" | "exec" | "pty" | "file" | "fs" | "tunnel" | "denied" | "stepup_sudo" | "peer_refused" | "replay" | "lockout_tamper" | "audit_degraded" | "fido_credential_import" | "fido_credential_revoke"),
            Source::Broker => matches!(op, "stepup_root" | "broker_op" | "peer_refused" | "replay" | "lockout_tamper" | "global_root_off" | "audit_degraded" | "fido_credential_import" | "fido_credential_revoke"),
            Source::Owner => matches!(op, "unlock" | "enroll_open" | "enroll_decision" | "word_set" | "device_revoke" | "init" | "audit_degraded" | "update_prepare" | "update_activate" | "update_rollback" | "update_failed"),
            Source::Firewall => matches!(op, "firewall_open" | "firewall_close" | "firewall_refused" | "firewall_reset" | "peer_refused" | "audit_degraded"),
            Source::Audit => matches!(op, "checkpoint" | "start" | "audit_degraded" | "repair" | "audit_ready"),
        }
    }
}

/// which of the two journals an operation belongs to; decided here, by the operation
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Journal {
    /// what users did, at USER / SUDO / ROOT
    Ordinary = 0,
    /// how the protection itself fared: pairing, unlocks, policy changes, damaged stores, refused peers, replays, the global ROOT switch
    Security = 1,
}

impl Journal {
    pub fn of(op: &str) -> Journal {
        #[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
        if op == SOURCE_CLOSED_FIXTURE_OP {
            return Journal::Security;
        }
        #[cfg(all(target_os = "linux", feature = "lab-installed-audit"))]
        if op == INSTALLED_LAB_CLOSED_OP {
            return Journal::Security;
        }
        match op {
            "peer_refused" | "lockout_tamper" | "unlock" | "enroll_open" | "enroll_decision" | "enroll_guest" | "word_set" | "device_revoke" | "fido_credential_import" | "fido_credential_revoke" | "global_root_off" | "replay" | "audit_degraded" | "repair" | "init" | "start" | "spa_ok" | "spa_rejected" | "spa_error" | "firewall_open" | "firewall_close" | "firewall_refused" | "firewall_reset" | "update_prepare" | "update_activate" | "update_rollback" | "update_failed" | "audit_ready" => Journal::Security,
            _ => Journal::Ordinary,
        }
    }
    pub fn file(self) -> &'static str {
        match self {
            Journal::Ordinary => "ordinary",
            Journal::Security => "security",
        }
    }
}

pub const LEVEL_NONE: u8 = 0;
pub const LEVEL_USER: u8 = 1;
pub const LEVEL_SUDO: u8 = 2;
pub const LEVEL_ROOT: u8 = 3;

pub const RESULT_OK: u8 = 0;
pub const RESULT_DENIED: u8 = 1;
pub const RESULT_ERROR: u8 = 2;
pub const RESULT_LOCKED: u8 = 3;

pub const FLAG_REPEAT: u8 = 1;

/// Reserved in the existing update event payload, not a wire change.
pub(crate) const MANAGED_UPDATE_TARGET_PREFIX: &str = "rev009:v1;";

#[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
pub(crate) const SOURCE_CLOSED_FIXTURE_OP: &str = "audit_closed_fixture";

#[cfg(all(target_os = "linux", feature = "lab-installed-audit"))]
pub(crate) const INSTALLED_LAB_CLOSED_OP: &str = "audit_closed_installed_lab";

pub(crate) fn is_reserved_managed_update(event: &Event) -> bool {
    #[cfg(all(target_os = "linux", feature = "lab-installed-audit"))]
    if event.op == INSTALLED_LAB_CLOSED_OP {
        return true;
    }
    #[cfg(all(test, target_os = "linux", feature = "lab-local-prepare"))]
    if event.op == SOURCE_CLOSED_FIXTURE_OP {
        return true;
    }
    event.op == "audit_ready" || (matches!(event.op.as_str(),
        "update_prepare" | "update_activate" | "update_rollback" | "update_failed")
        && event.target.starts_with(MANAGED_UPDATE_TARGET_PREFIX.as_bytes()))
}

/// what a part of the system reports (it does not choose the number, the time, the source, or the hashes)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub session: Vec<u8>,
    pub device: Vec<u8>,
    pub user: String,
    pub level: u8,
    pub op: String,
    pub target: Vec<u8>,
    pub request_id: u64,
    pub cap: Vec<u8>,
    pub result: u8,
    pub code: u16,
}

impl Event {
    pub fn new(op: &str, level: u8, result: u8) -> Event {
        Event { session: vec![], device: vec![], user: String::new(), level, op: op.into(), target: vec![], request_id: 0, cap: vec![], result, code: 0 }
    }
    pub fn session(mut self, s: &[u8]) -> Event {
        self.session = s.to_vec();
        self
    }
    pub fn device(mut self, d: &[u8]) -> Event {
        self.device = d.to_vec();
        self
    }
    pub fn user(mut self, u: &str) -> Event {
        self.user = u.chars().filter(|c| !c.is_control()).take(64).collect();
        self
    }
    pub fn request(mut self, id: u64) -> Event {
        self.request_id = id;
        self
    }
    pub fn cap(mut self, c: &[u8]) -> Event {
        self.cap = c.to_vec();
        self
    }
    pub fn code(mut self, c: u16) -> Event {
        self.code = c;
        self
    }
    /// a plain, harmless description of the target (a program name, a service name)
    pub fn target(mut self, t: &str) -> Event {
        self.target = t.as_bytes().iter().copied().take(256).collect();
        self
    }
    /// a target that may be sensitive (a path, an address, a command line): only its hash is kept
    /// a short plain name and the hash of the sensitive detail: `ls|h:3fa9...` (who ran what, without what they typed)
    pub fn named_hidden_target(mut self, name: &str, secret: &[u8]) -> Event {
        let mut v: Vec<u8> = name.bytes().filter(|c| !c.is_ascii_control() && *c != b'|').take(48).collect();
        v.extend_from_slice(b"|h:");
        v.extend_from_slice(hex::encode(&blake3::hash(secret).as_bytes()[..16]).as_bytes());
        self.target = v;
        self
    }
    pub fn hidden_target(mut self, t: &[u8]) -> Event {
        let mut v = b"h:".to_vec();
        v.extend_from_slice(hex::encode(&blake3::hash(t).as_bytes()[..16]).as_bytes());
        self.target = v;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: u8,
    pub journal: Journal,
    pub source: Source,
    pub seq: u64,
    pub time: u64,
    pub flags: u8,
    pub ev: Event,
    /// the signature of a checkpoint
    pub extra: Vec<u8>,
}

fn put(v: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    if b.len() > MAX_FIELD {
        bail!("a field is too long");
    }
    v.extend_from_slice(&(b.len() as u16).to_be_bytes());
    v.extend_from_slice(b);
    Ok(())
}

impl Record {
    /// the canonical bytes: fixed order, fixed widths, length-prefixed fields, nothing optional
    pub fn canonical(&self) -> Result<Vec<u8>> {
        let mut v = MAGIC.to_vec();
        v.push(self.kind);
        v.push(self.journal as u8);
        v.push(self.source as u8);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&self.time.to_be_bytes());
        v.push(self.ev.level);
        v.push(self.flags);
        v.push(self.ev.result);
        v.extend_from_slice(&self.ev.code.to_be_bytes());
        v.extend_from_slice(&self.ev.request_id.to_be_bytes());
        put(&mut v, &self.ev.session)?;
        put(&mut v, &self.ev.device)?;
        put(&mut v, self.ev.user.as_bytes())?;
        put(&mut v, self.ev.op.as_bytes())?;
        put(&mut v, &self.ev.target)?;
        put(&mut v, &self.ev.cap)?;
        put(&mut v, &self.extra)?;
        Ok(v)
    }

    pub fn parse(b: &[u8]) -> Result<Record> {
        struct R<'a>(&'a [u8], usize);
        impl<'a> R<'a> {
            fn take(&mut self, n: usize) -> Result<&'a [u8]> {
                if self.0.len() < self.1 + n {
                    bail!("record is cut short");
                }
                self.1 += n;
                Ok(&self.0[self.1 - n..self.1])
            }
            fn u8(&mut self) -> Result<u8> {
                Ok(self.take(1)?[0])
            }
            fn u16(&mut self) -> Result<u16> {
                Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
            }
            fn u64(&mut self) -> Result<u64> {
                Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
            }
            fn field(&mut self) -> Result<Vec<u8>> {
                let n = self.u16()? as usize;
                if n > MAX_FIELD {
                    bail!("a field is too long");
                }
                Ok(self.take(n)?.to_vec())
            }
        }
        let mut r = R(b, 0);
        if r.take(4)? != MAGIC {
            bail!("not a record");
        }
        let kind = r.u8()?;
        if kind != KIND_EVENT && kind != KIND_CHECKPOINT {
            bail!("unknown record kind");
        }
        let journal = match r.u8()? {
            0 => Journal::Ordinary,
            1 => Journal::Security,
            _ => bail!("unknown journal"),
        };
        let source = Source::from_code(r.u8()?).context("unknown source")?;
        let (seq, time) = (r.u64()?, r.u64()?);
        let (level, flags, result, code, request_id) = (r.u8()?, r.u8()?, r.u8()?, r.u16()?, r.u64()?);
        let session = r.field()?;
        let device = r.field()?;
        let user = String::from_utf8(r.field()?).context("user is not text")?;
        let op = String::from_utf8(r.field()?).context("operation is not text")?;
        let target = r.field()?;
        let cap = r.field()?;
        let extra = r.field()?;
        if r.1 != b.len() {
            bail!("trailing bytes in a record");
        }
        Ok(Record { kind, journal, source, seq, time, flags, ev: Event { session, device, user, level, op, target, request_id, cap, result, code }, extra })
    }
}

pub type Hash = [u8; 32];

pub fn chain_hash(prev: &Hash, canonical: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(canonical);
    *h.finalize().as_bytes()
}

/// what a checkpoint signs: the journal, and the number and hash of the last record before the checkpoint
pub fn checkpoint_message(journal: Journal, seq: u64, hash: &Hash) -> Vec<u8> {
    let mut m = b"yrl-audit-checkpoint-v1".to_vec();
    m.push(journal as u8);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(hash);
    m
}

/// on disk: `[u32 length][canonical record][prev hash 32][hash 32]`
pub fn frame(rec: &Record, prev: &Hash) -> Result<(Vec<u8>, Hash)> {
    let c = rec.canonical()?;
    let h = chain_hash(prev, &c);
    let mut out = ((c.len() + 64) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&c);
    out.extend_from_slice(prev);
    out.extend_from_slice(&h);
    Ok((out, h))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fault {
    /// the record at this place has been changed, or one is missing or inserted or moved (its hash does not follow from the one before)
    BrokenChain(u64),
    /// the numbers do not go 0,1,2...
    BadNumber(u64),
    /// a checkpoint whose signature is not by the audit key
    BadSignature(u64),
    /// the file ends in the middle of a record, or in garbage
    DamagedTail,
    /// the log ends before a signed head says it must (it was cut short)
    Truncated { has: u64, should_have: u64 },
    /// the signed head itself is wrong
    BadHead,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub records: u64,
    pub checkpoints: u64,
    /// the number and hash of the newest record that a checkpoint seals (None: no checkpoint yet)
    pub sealed: Option<(u64, Hash)>,
    /// records after the newest checkpoint: intact as a chain, but not yet sealed by a signature
    pub unsealed: u64,
    pub last: Option<(u64, Hash)>,
    pub fault: Option<Fault>,
}

/// Verify a complete journal already in memory.
pub fn verify(bytes: &[u8], journal: Journal, key: &impl Verify, head: Option<&[u8]>) -> Report {
    verify_reader(bytes, journal, key, head).expect("a slice cannot fail to read")
}

/// Fill one bounded field. A short count means EOF, not an I/O failure.
fn read_field(reader: &mut impl Read, mut dst: &mut [u8]) -> io::Result<usize> {
    let len = dst.len();
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(len - dst.len())
}

/// Verify a journal one frame at a time. Return read errors separately from
/// verification faults; callers must not treat a failed read as an empty log.
fn verify_reader(reader: impl Read, journal: Journal, key: &impl Verify, head: Option<&[u8]>) -> io::Result<Report> {
    verify_reader_observing(reader, journal, key, head, |_, _| {})
}

/// The observer sees only records whose chain and checkpoint signature
/// (where applicable) have been verified. A later fault still rejects the log.
pub(crate) fn verify_reader_observing(
    reader: impl Read, journal: Journal, key: &impl Verify, head: Option<&[u8]>,
    mut observe: impl FnMut(u64, Hash),
) -> io::Result<Report> {
    verify_reader_detail(reader, journal, key, head, |record, hash| {
        observe(record.seq, hash);
    }).map(|(report, _)| report)
}

fn verify_reader_detail(
    mut reader: impl Read, journal: Journal, key: &impl Verify, head: Option<&[u8]>,
    mut observe: impl FnMut(&Record, Hash),
) -> io::Result<(Report, Option<(u64, Hash)>)> {
    let mut rep = Report { records: 0, checkpoints: 0, sealed: None, unsealed: 0, last: None, fault: None };
    let head_claim = match head {
        None => None,
        Some(h) => match parse_head(h, journal, key) {
            None => {
                rep.fault = Some(Fault::BadHead);
                return Ok((rep, None));
            }
            Some(c) => Some(c),
        },
    };
    let mut hash_at_head: Option<Hash> = None;
    let mut prev = [0u8; 32];
    let mut expect = 0u64;
    let mut last_hash_before_cp: Option<(u64, Hash)> = None;
    let mut len = [0; 4];
    let mut frame = Vec::new();
    loop {
        match read_field(&mut reader, &mut len)? {
            0 => break,
            4 => {}
            _ => {
                rep.fault = Some(Fault::DamagedTail);
                return Ok((rep, None));
            }
        }
        let n = u32::from_be_bytes(len) as usize;
        if !(64..=MAX_RECORD).contains(&n) {
            rep.fault = Some(Fault::DamagedTail);
            return Ok((rep, None));
        }
        frame.resize(n, 0);
        if read_field(&mut reader, &mut frame)? != n {
            rep.fault = Some(Fault::DamagedTail);
            return Ok((rep, None));
        }
        let (body, hashes) = frame.split_at(n - 64);
        let (p, h) = hashes.split_at(32);
        let Ok(rec) = Record::parse(body) else {
            rep.fault = Some(Fault::BrokenChain(expect));
            return Ok((rep, None));
        };
        if rec.seq != expect {
            rep.fault = Some(Fault::BadNumber(rec.seq));
            return Ok((rep, None));
        }
        if rec.journal != journal || p != prev || chain_hash(&prev, body).as_slice() != h {
            rep.fault = Some(Fault::BrokenChain(rec.seq));
            return Ok((rep, None));
        }
        if rec.kind == KIND_CHECKPOINT {
            let ok = last_hash_before_cp.is_some_and(|(s, lh)| {
                key.verify_bytes(&checkpoint_message(journal, s, &lh), &rec.extra).is_ok()
            });
            if !ok {
                rep.fault = Some(Fault::BadSignature(rec.seq));
                return Ok((rep, None));
            }
            rep.checkpoints += 1;
            rep.sealed = last_hash_before_cp;
            rep.unsealed = 0;
        } else {
            rep.unsealed += 1;
        }
        rep.records += 1;
        prev = h.try_into().unwrap();
        if head_claim.is_some_and(|(hs, _)| hs == rec.seq) {
            hash_at_head = Some(prev);
        }
        last_hash_before_cp = Some((rec.seq, prev));
        rep.last = Some((rec.seq, prev));
        observe(&rec, prev);
        expect += 1;
    }
    if let Some((hs, hh)) = head_claim {
        // the log must still contain the record the head vouches for, with that very hash
        if hs >= rep.records {
            rep.fault = Some(Fault::Truncated { has: rep.records, should_have: hs + 1 });
        } else if hash_at_head != Some(hh) {
            rep.fault = Some(Fault::BrokenChain(hs));
        }
    }
    // A valid head signature alone is not enough: it must be tied to
    // this fully checked chain, and no later structural fault may survive.
    let verified_head = if rep.fault.is_none() { head_claim } else { None };
    Ok((rep, verified_head))
}

/// `head` file: `journal seq hash signature`, signed like a checkpoint
pub fn make_head(journal: Journal, seq: u64, hash: &Hash, key: &SigningKey) -> Vec<u8> {
    make_signed_head(journal, seq, hash, key).expect("Ed25519 signing is infallible")
}

pub(crate) fn make_signed_head(journal: Journal, seq: u64, hash: &Hash, key: &impl Sign) -> Result<Vec<u8>> {
    let sig = key.sign_bytes(&checkpoint_message(journal, seq, hash))?;
    Ok(format!("{} {} {} {}\n", journal.file(), seq, hex::encode(hash), hex::encode(sig)).into_bytes())
}

pub fn parse_head(b: &[u8], journal: Journal, key: &impl Verify) -> Option<(u64, Hash)> {
    let t = std::str::from_utf8(b).ok()?;
    let mut fields = t.split_whitespace();
    if fields.next()? != journal.file() {
        return None;
    }
    let seq: u64 = fields.next()?.parse().ok()?;
    let hash = fields.next()?;
    let signature = fields.next()?;
    if hash.len() != 64 || signature.len() > MAX_FIELD * 2 || fields.next().is_some() {
        return None;
    }
    let hash: Hash = hex::decode(hash).ok()?.try_into().ok()?;
    let sig = hex::decode(signature).ok()?;
    key.verify_bytes(&checkpoint_message(journal, seq, &hash), &sig).ok()?;
    Some((seq, hash))
}

pub fn load_verifying_key(dir: &Path) -> Result<Public> {
    let bytes = std::fs::read(dir.join("audit/sign.pub"))?;
    if bytes.starts_with(b"YHP1") {
        Public::decode(&bytes, Purpose::Journal, None)
    } else {
        Public::decode(&hex::decode(std::str::from_utf8(&bytes)?.trim())?, Purpose::Journal, None)
    }
}

/// verifies a journal of a directory with the public key written next to it
pub fn verify_dir(dir: &Path, journal: Journal) -> Result<Report> {
    let key = load_verifying_key(dir)?;
    let base = dir.join("audit");
    let path = base.join(format!("{}.log", journal.file()));
    let head_path = base.join(format!("{}.head", journal.file()));
    verify_file(&path, &head_path, journal, &key, |_, _| {})
}

pub(crate) fn verify_file(
    path: &Path, head_path: &Path, journal: Journal, key: &impl Verify,
    observe: impl FnMut(u64, Hash),
) -> Result<Report> {
    let file = crate::auditsegments::open_optional_file(path)?;
    let head = crate::auditsegments::read_optional_head(head_path)?;
    match file {
        Some(file) => verify_reader_observing(BufReader::new(file), journal, key, head.as_deref(), observe)
            .with_context(|| format!("reading Audit file {}", path.display())),
        None => Ok(verify(&[], journal, key, head.as_deref())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedCheckpointPrefix {
    journal: Journal,
    last_seq: u64,
    last_hash: Hash,
}

impl PublishedCheckpointPrefix {
    pub fn journal(&self) -> Journal {
        self.journal
    }

    pub fn covered_through(&self) -> (u64, Hash) {
        (self.last_seq, self.last_hash)
    }
}

/// Read-only, segment-local evidence: the last record covered by both a
/// verified in-log checkpoint and a verified persisted head in the same scan.
/// The caller supplies the pinned verification key and a stable snapshot of
/// both files. This does not establish a generation, an independent Audit
/// floor, persistence across power loss, or a CP4 receipt.
pub fn verify_published_checkpoint_prefix(
    path: &Path, head_path: &Path, journal: Journal, key: &impl Verify,
) -> Result<Option<PublishedCheckpointPrefix>> {
    verify_published_prefix_observing(path, head_path, journal, key, |_, _| {})
}

fn verify_published_prefix_observing(
    path: &Path,
    head_path: &Path,
    journal: Journal,
    key: &impl Verify,
    observe: impl FnMut(&Record, Hash),
) -> Result<Option<PublishedCheckpointPrefix>> {
    let file = crate::auditsegments::open_optional_file(path)?;
    let head = crate::auditsegments::read_optional_head(head_path)?;
    match file {
        Some(file) => verify_prefix_reader(BufReader::new(file), journal, key, head.as_deref(), observe),
        None => verify_prefix_reader(&[][..], journal, key, head.as_deref(), observe),
    }.map(|(_, prefix)| prefix)
}

pub(crate) fn verify_prefix_reader(
    reader: impl Read, journal: Journal, key: &impl Verify, head: Option<&[u8]>,
    observe: impl FnMut(&Record, Hash),
) -> Result<(Report, Option<PublishedCheckpointPrefix>)> {
    let (report, verified_head) = verify_reader_detail(reader, journal, key, head, observe)
        .context("reading Audit checkpoint prefix")?;
    if let Some(fault) = report.fault {
        bail!("Audit checkpoint prefix cannot be verified: {fault:?}");
    }
    let prefix = report.sealed.zip(verified_head).map(|(checkpoint, head)| {
        let (last_seq, last_hash) = if checkpoint.0 <= head.0 { checkpoint } else { head };
        PublishedCheckpointPrefix { journal, last_seq, last_hash }
    });
    Ok((report, prefix))
}

/// Exact record location within one independently selected Audit segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedRecordProof {
    prefix: PublishedCheckpointPrefix,
    sequence: u64,
    record_hash: Hash,
}

impl PublishedRecordProof {
    pub fn location(&self) -> (Journal, u64, Hash) {
        (self.prefix.journal(), self.sequence, self.record_hash)
    }

    pub fn covered_through(&self) -> (u64, Hash) {
        self.prefix.covered_through()
    }
}

/// Check an expected sequence and chain hash against the fully verified
/// common in-log and head checkpoint prefix of a stable single-segment snapshot.
/// None means "not proven", not "not written". A later fault rejects the
/// whole scan, even if it already passed the requested position.
/// Snapshot selection, segment identity, signer trust, event binding, Audit
/// floor and power-loss durability are separate caller responsibilities.
pub fn verify_published_record(
    path: &Path,
    head_path: &Path,
    journal: Journal,
    key: &impl Verify,
    sequence: u64,
    record_hash: &Hash,
) -> Result<Option<PublishedRecordProof>> {
    verify_published_record_matching(path, head_path, journal, key, sequence, record_hash, |_| true)
}

/// Expected event as persisted, after any producer or Audit normalization.
/// Construct this from independent intent; do not reconstruct it from the
/// same record being checked.
pub struct ExpectedPublishedEvent<'a> {
    pub sequence: u64,
    pub record_hash: Hash,
    pub source: Source,
    pub event: &'a Event,
}

/// The expected contents matched, not only the chain position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedEventProof(PublishedRecordProof);

impl PublishedEventProof {
    pub fn location(&self) -> (Journal, u64, Hash) {
        self.0.location()
    }

    pub fn covered_through(&self) -> (u64, Hash) {
        self.0.covered_through()
    }
}

/// Checks an exact event (not a checkpoint), including the responsible
/// source and every persisted event field, in one verified checkpoint prefix.
/// This read-only result is segment-local. As with `verify_published_record`,
/// it does not select a segment, establish signer trust or prove a generation,
/// transaction freshness, IPC acceptance, or power-loss durability.
pub fn verify_published_event(
    path: &Path,
    head_path: &Path,
    journal: Journal,
    key: &impl Verify,
    expected: &ExpectedPublishedEvent<'_>,
) -> Result<Option<PublishedEventProof>> {
    let file = crate::auditsegments::open_optional_file(path)?;
    let head = crate::auditsegments::read_optional_head(head_path)?;
    match file {
        Some(file) => verify_event_reader(BufReader::new(file), journal, key, head.as_deref(), expected),
        None => verify_event_reader(&[][..], journal, key, head.as_deref(), expected),
    }.map(|(_, proof)| proof)
}

pub(crate) fn verify_event_reader(
    reader: impl Read, journal: Journal, key: &impl Verify, head: Option<&[u8]>,
    expected: &ExpectedPublishedEvent<'_>,
) -> Result<(Report, Option<PublishedEventProof>)> {
    let mut matched = false;
    let (report, prefix) = verify_prefix_reader(reader, journal, key, head, |record, hash| {
        if record.seq == expected.sequence {
            matched = hash == expected.record_hash && record.kind == KIND_EVENT
                && record.source == expected.source && &record.ev == expected.event;
        }
    })?;
    let proof = prefix.filter(|p| matched && expected.sequence <= p.last_seq).map(|prefix| {
        PublishedEventProof(PublishedRecordProof {
            prefix, sequence: expected.sequence, record_hash: expected.record_hash,
        })
    });
    Ok((report, proof))
}

/// Search one snapshot for the independently known source and exact
/// normalized event when the local sequence/hash were never acknowledged.
pub(crate) fn resolve_event_reader(
    reader: impl Read,
    journal: Journal,
    key: &impl Verify,
    head: Option<&[u8]>,
    source: Source,
    expected: &Event,
) -> Result<(Report, Option<PublishedEventProof>)> {
    let mut matched = None;
    let mut observed_identity = false;
    let mut ambiguous = false;
    let (report, prefix) = verify_prefix_reader(reader, journal, key, head, |record, hash| {
        if record.kind == KIND_EVENT && record.source == source
            && record.ev.session == expected.session && record.ev.request_id == expected.request_id
            && record.ev.op == expected.op
        {
            if observed_identity || &record.ev != expected {
                ambiguous = true;
            } else {
                matched = Some((record.seq, hash));
            }
            observed_identity = true;
        }
    })?;
    let proof = prefix.and_then(|prefix| {
        let (sequence, record_hash) = matched?;
        (!ambiguous && sequence <= prefix.last_seq).then_some(PublishedEventProof(
            PublishedRecordProof { prefix, sequence, record_hash },
        ))
    });
    Ok((report, proof))
}

fn verify_published_record_matching(
    path: &Path,
    head_path: &Path,
    journal: Journal,
    key: &impl Verify,
    sequence: u64,
    record_hash: &Hash,
    matches: impl Fn(&Record) -> bool,
) -> Result<Option<PublishedRecordProof>> {
    let mut matched = false;
    let prefix = verify_published_prefix_observing(path, head_path, journal, key, |record, hash| {
        if record.seq == sequence {
            matched = &hash == record_hash && matches(record);
        }
    })?;
    Ok(prefix.filter(|p| matched && sequence <= p.last_seq).map(|p| PublishedRecordProof {
        prefix: p,
        sequence,
        record_hash: *record_hash,
    }))
}

pub fn append_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_data()?;
    Ok(())
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    use std::io::ErrorKind;

    struct Fragments<'a> {
        remaining: &'a [u8],
        eof_error: Option<ErrorKind>,
        interrupted: bool,
    }

    impl Read for Fragments<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            assert!(out.len() <= MAX_RECORD, "unbounded frame read");
            if std::mem::take(&mut self.interrupted) {
                return Err(ErrorKind::Interrupted.into());
            }
            if self.remaining.is_empty() {
                return self.eof_error.map_or(Ok(0), |kind| Err(kind.into()));
            }
            let n = out.len().min(3);
            self.remaining.read(&mut out[..n])
        }
    }

    #[test]
    fn short_reads_keep_report_and_distinguish_io_from_incomplete_frame() {
        let sk = SigningKey::from_bytes(&[39; 32]);
        let key = sk.verifying_key();
        let journal = Journal::Ordinary;
        let rec = Record {
            kind: KIND_EVENT, journal, source: Source::Audit, seq: 0, time: 0, flags: 0,
            ev: Event::new("start", LEVEL_NONE, RESULT_OK), extra: Vec::new(),
        };
        let (bytes, hash) = frame(&rec, &[0; 32]).unwrap();
        let full = verify_reader(Fragments {
            remaining: &bytes, eof_error: None, interrupted: true,
        }, journal, &key, None).unwrap();
        assert_eq!(full.last, Some((0, hash)));
        assert_eq!(full.records, 1);
        assert!(full.fault.is_none());

        // Cover partial length and partial body, and distinguish a fault after
        // the final frame from clean EOF (which is required for verification).
        for cut in [2, bytes.len() - 1, bytes.len()] {
            let damaged = verify_reader(Fragments {
                remaining: &bytes[..cut], eof_error: None, interrupted: false,
            }, journal, &key, None).unwrap();
            assert_eq!(damaged.fault, (cut != bytes.len()).then_some(Fault::DamagedTail));
            let err = verify_reader(Fragments {
                remaining: &bytes[..cut], eof_error: Some(ErrorKind::PermissionDenied), interrupted: false,
            }, journal, &key, None).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn published_prefix_requires_both_evidence_sources_and_caps_at_older_head() {
        let sk = SigningKey::from_bytes(&[59; 32]);
        let key = sk.verifying_key();
        let journal = Journal::Ordinary;
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("journal.log");
        let head = temp.path().join("journal.head");
        let event = |seq| Record {
            kind: KIND_EVENT, journal, source: Source::Audit, seq, time: 0, flags: 0,
            ev: Event::new("start", LEVEL_NONE, RESULT_OK), extra: Vec::new(),
        };
        let checkpoint = |seq, prev: &Hash| Record {
            kind: KIND_CHECKPOINT, journal, source: Source::Audit, seq, time: 0, flags: 0,
            ev: Event::new("checkpoint", LEVEL_NONE, RESULT_OK),
            extra: sk.sign_bytes(&checkpoint_message(journal, seq - 1, prev)).unwrap(),
        };
        let check = || {
            verify_published_checkpoint_prefix(&log, &head, journal, &key).map(|p| p.map(|p| {
                assert_eq!(p.journal(), journal);
                p.covered_through()
            }))
        };
        let (first, h0) = frame(&event(0), &[0; 32]).unwrap();
        std::fs::write(&log, &first).unwrap();
        std::fs::write(&head, make_head(journal, 0, &h0, &sk)).unwrap();
        assert_eq!(check().unwrap(), None, "no in-log checkpoint");
        let (cp1, h1) = frame(&checkpoint(1, &h0), &h0).unwrap();
        let (second, h2) = frame(&event(2), &h1).unwrap();
        let (cp2, h3) = frame(&checkpoint(3, &h2), &h2).unwrap();
        let (tail, h4) = frame(&event(4), &h3).unwrap();
        let verify_record = |seq, hash: &Hash| {
            verify_published_record(&log, &head, journal, &key, seq, hash)
        };
        let bytes = [first, cp1, second, cp2, tail].concat();
        std::fs::write(&log, &bytes).unwrap();
        std::fs::remove_file(&head).unwrap();
        assert_eq!(check().unwrap(), None, "no persisted head");
        assert!(verify_record(0, &h0).unwrap().is_none());
        std::fs::write(&head, make_head(journal, 0, &h0, &sk)).unwrap();
        assert_eq!(check().unwrap(), Some((0, h0)), "older checked head caps coverage");
        assert!(verify_record(2, &h2).unwrap().is_none(), "intact beyond older head");
        let proof = verify_record(0, &h0).unwrap().unwrap();
        assert_eq!(proof.location(), (journal, 0, h0));
        assert_eq!(proof.covered_through(), (0, h0));
        std::fs::write(&head, make_head(journal, 2, &h2, &sk)).unwrap();
        assert_eq!(check().unwrap(), Some((2, h2)), "tail is not covered");
        let proof = verify_record(0, &h0).unwrap().unwrap();
        assert_eq!(proof.location(), (journal, 0, h0));
        assert_eq!(proof.covered_through(), (2, h2));
        assert!(verify_record(4, &h4).unwrap().is_none(), "intact but no checkpoint");
        assert!(verify_record(2, &h0).unwrap().is_none(), "different record");
        assert!(verify_record(500, &h0).unwrap().is_none(), "no such record");
        let mut incomplete = bytes;
        incomplete.pop();
        std::fs::write(&log, &incomplete).unwrap();
        assert!(check().unwrap_err().to_string().contains("DamagedTail"));
        assert!(verify_record(0, &h0).is_err(), "later fault invalidates earlier hit");
    }

    #[test]
    fn published_event_binds_exact_contents_and_source_under_common_checkpoint() {
        let sk = SigningKey::from_bytes(&[72; 32]);
        let key = sk.verifying_key();
        let journal = Journal::Security;
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("journal.log");
        let head = temp.path().join("journal.head");
        let expected = Event::new("update_activate", LEVEL_NONE, RESULT_OK)
            .target("release=42").request(17);
        let rec = Record {
            kind: KIND_EVENT, journal, source: Source::Owner, seq: 0, time: 0,
            flags: 0, ev: expected.clone(), extra: vec![],
        };
        let (first, h0) = frame(&rec, &[0; 32]).unwrap();
        let seal = |seq, previous: &Hash| Record {
            kind: KIND_CHECKPOINT, journal, source: Source::Audit, seq, time: 0, flags: 0,
            ev: Event::new("checkpoint", LEVEL_NONE, RESULT_OK),
            extra: sk.sign_bytes(&checkpoint_message(journal, seq - 1, previous)).unwrap(),
        };
        let cp = seal(1, &h0);
        let (second, h1) = frame(&cp, &h0).unwrap();
        let (third, _) = frame(&seal(2, &h1), &h1).unwrap();
        let bytes = [first, second, third].concat();
        std::fs::write(&log, &bytes).unwrap();
        let verify = |sequence, record_hash, source, event: &Event| {
            verify_published_event(&log, &head, journal, &key, &ExpectedPublishedEvent {
                sequence, record_hash, source, event,
            })
        };
        assert!(verify(0, h0, Source::Owner, &expected).unwrap().is_none(), "no head");
        std::fs::write(&head, make_head(journal, 1, &h1, &sk)).unwrap();
        let proof = verify(0, h0, Source::Owner, &expected).unwrap().unwrap();
        assert_eq!(proof.location(), (journal, 0, h0));
        assert_eq!(proof.covered_through(), (1, h1));
        for other in [
            expected.clone().target("release=43"),
            expected.clone().request(18),
            Event { result: RESULT_DENIED, ..expected.clone() },
            Event { op: "update_rollback".into(), ..expected.clone() },
            Event { cap: vec![42], ..expected.clone() },
        ] {
            assert!(verify(0, h0, Source::Owner, &other).unwrap().is_none(), "same locus is not same event");
        }
        assert!(verify(0, h0, Source::Executor, &expected).unwrap().is_none(), "source is bound");
        assert!(verify(0, h1, Source::Owner, &expected).unwrap().is_none(), "chain hash is bound");
        assert!(verify_published_record(&log, &head, journal, &key, 1, &h1).unwrap().is_some());
        assert!(verify(1, h1, Source::Audit, &cp.ev).unwrap().is_none(), "a checkpoint is not an event");
        std::fs::write(&log, &bytes[..bytes.len()-1]).unwrap();
        assert!(verify(0, h0, Source::Owner, &expected).is_err(), "later fault invalidates a hit");
    }

    #[test]
    fn invalid_length_or_head_is_rejected_without_another_read() {
        let key = SigningKey::from_bytes(&[39; 32]).verifying_key();
        let journal = Journal::Ordinary;
        for len in [63, MAX_RECORD as u32 + 1] {
            let raw = len.to_be_bytes();
            let rep = verify_reader(Fragments {
                remaining: &raw, eof_error: Some(ErrorKind::Other), interrupted: false,
            }, journal, &key, None).unwrap();
            assert_eq!(rep.fault, Some(Fault::DamagedTail));
        }
        let rep = verify_reader(Fragments {
            remaining: &[], eof_error: Some(ErrorKind::Other), interrupted: false,
        }, journal, &key, Some(b"not a head")).unwrap();
        assert_eq!(rep.fault, Some(Fault::BadHead));
    }
}
