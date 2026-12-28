//! Single-event, offline Debian test service. Not the production dispatcher.
//! Root provisions a synthetic CLOSED grant before starting the service.
//! The grant is not CP2 or stop-cohort evidence.
use crate::{
    audit::AuditService,
    auditlog::{Event, Source, INSTALLED_LAB_CLOSED_OP, LEVEL_NONE, RESULT_OK},
    auditsegments::{self, ActiveCheckpointPin, AuditReceiptWindow, TrustAnchor},
    auditsign::{Public, Purpose},
};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::{Duration, Instant},
};

const COORDINATOR_UID: u32 = 61031;
const LAB_AUDIT_UID: u32 = 61032;
const STATE: &str = "/var/lib/bsi-installed-audit";
const SOCKET: &str = "/run/bsi-installed-audit/close.sock";
const GRANT: &str = "/etc/bsi-installed-audit/closed";

fn hash(bytes: &[u8]) -> [u8; 32] { Sha256::digest(bytes).into() }

fn opened(path: &Path) -> Result<File> {
    Ok(OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?)
}

fn bounded(file: &File, uid: u32, limit: u64) -> Result<Vec<u8>> {
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != uid || m.mode() & 0o022 != 0 || m.len() > limit {
        bail!("invalid isolated Audit input");
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() { bail!("isolated Audit input changed"); }
    Ok(bytes)
}

fn retain(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().context("missing parent")?)?.sync_all()?;
    Ok(())
}

pub(crate) struct CheckedClosure {
    tx: [u8; 16],
    sequence: u64,
    grant: [u8; 32],
    prior: [u8; 32],
}
impl CheckedClosure {
    fn parse(bytes: &[u8], boot: &str, prior: [u8; 32]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let words: Vec<_> = text.split_whitespace().collect();
        let ["YRL-OFFLINE-AUDIT-CLOSED-1", claimed_boot, tag, raw_sequence] = words.as_slice() else {
            bail!("invalid isolated CLOSED grant");
        };
        let mut tx = [0; 16];
        hex::decode_to_slice(tag, &mut tx)?;
        let sequence: u64 = raw_sequence.parse()?;
        if *claimed_boot != boot || tx == [0; 16] || sequence == 0
            || text != format!("YRL-OFFLINE-AUDIT-CLOSED-1 {boot} {} {sequence}\n", hex::encode(tx))
        {
            bail!("noncanonical isolated CLOSED grant or wrong boot");
        }
        Ok(Self { tx, sequence, grant: hash(bytes), prior })
    }
    pub(crate) fn event(&self) -> Event {
        Event::new(INSTALLED_LAB_CLOSED_OP, LEVEL_NONE, RESULT_OK)
            .session(&self.tx).request(self.sequence)
            .target(&format!("closed;grant={};prior={}", hex::encode(self.grant), hex::encode(self.prior)))
    }
    fn request(&self) -> [u8; 64] {
        let mut request = [0; 64];
        request[..32].copy_from_slice(&self.grant);
        request[32..].copy_from_slice(&self.prior);
        request
    }
}

fn peer_uid(socket: &UnixStream) -> Result<u32> {
    let mut creds = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
            (&mut creds as *mut libc::ucred).cast(), &mut len)
    };
    if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() || creds.pid <= 0 {
        bail!("isolated Audit peer credentials unavailable");
    }
    Ok(creds.uid)
}

fn peer_request(socket: &mut UnixStream, expected: &[u8; 64]) -> Result<bool> {
    if peer_uid(socket)? != COORDINATOR_UID {
        return Ok(false);
    }
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut request = [0; 65];
    let mut len = 0;
    while len < request.len() {
        match socket.read(&mut request[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(_) => return Ok(false),
        }
    }
    Ok(len == expected.len() && &request[..len] == expected)
}

fn serve(state: &Path, boot: &str) -> Result<()> {
    // Refuse restart before opening the Audit writer: even its normal
    // startup event would otherwise change this experiment's journal.
    match fs::symlink_metadata(state.join("attempt")) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
        Err(err) => return Err(err.into()),
        Ok(_) => bail!("existing attempt requires receipt verification, not a second start"),
    }
    let grant_path = Path::new(GRANT);
    let mut grant = opened(grant_path)?;
    let bytes = bounded(&grant, 0, 256)?;
    let metadata = grant.metadata()?;
    let audit = AuditService::open(state, 100)?;
    let anchor = audit.trust_anchor()?;
    let prior = hash(&anchor);
    let checked = CheckedClosure::parse(&bytes, boot, prior)?;
    if !crate::auditlog::is_reserved_managed_update(&checked.event()) {
        bail!("isolated event is not blocked by the ordinary dispatcher");
    }
    retain(&state.join("before"), &anchor)?;
    retain(&state.join("signer"), &audit.verifying_key().to_bytes())?;
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let (mut socket, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        if !peer_request(&mut socket, &checked.request())? {
            let _ = socket.write_all(b"REFUSED\n");
            continue;
        }
        // Acquire gate only after peer I/O. Hold it across persistence and
        // checkpoint coverage, and release it before the socket response.
        if unsafe { libc::flock(grant.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            bail!("isolated CLOSED grant is no longer available");
        }
        let current = opened(grant_path)?;
        let now = current.metadata()?;
        grant.rewind()?;
        if (now.dev(), now.ino()) != (metadata.dev(), metadata.ino())
            || bounded(&current, 0, 256)? != bytes || bounded(&grant, 0, 256)? != bytes
        {
            bail!("isolated CLOSED grant changed before append");
        }
        retain(&state.join("attempt"), &checked.request())?;
        audit.append_installed_lab_closed(&checked)?;
        audit.seal()?;
        let journal = state.join("audit");
        let mut terminal = hash(&bounded(&opened(&journal.join("security.active"))?, LAB_AUDIT_UID, 65536)?).to_vec();
        terminal.extend(hash(&bounded(&opened(&journal.join("security.head"))?, LAB_AUDIT_UID, 65536)?));
        retain(&state.join("terminal"), &terminal)?;
        drop(grant);
        // An ACK that is not delivered does not result in re-dispatch.
        let _ = socket.write_all(b"RECORDED\n");
        println!("INSTALLED_LAB_CLOSED_ONE_EVENT");
        return Ok(());
    }
    bail!("isolated coordinator did not supply the granted event")
}

fn verify(state: &Path, boot: &str, signer_sha: &str, before_sha: &str) -> Result<()> {
    let signer = bounded(&opened(&state.join("signer"))?, LAB_AUDIT_UID, 16384)?;
    let before = bounded(&opened(&state.join("before"))?, LAB_AUDIT_UID, 65536)?;
    let bytes = bounded(&opened(Path::new(GRANT))?, 0, 256)?;
    let attempt = bounded(&opened(&state.join("attempt"))?, LAB_AUDIT_UID, 64)?;
    let terminal = bounded(&opened(&state.join("terminal"))?, LAB_AUDIT_UID, 64)?;
    verify_interval(&state.join("audit"), boot, signer_sha, before_sha,
        &signer, &before, &bytes, &attempt, &terminal).map(|_| ())
}

/// Verified coordinates of exactly one synthetic installed-g closure.
struct VerifiedClosurePoint {
    tx: [u8; 16],
    generation: u64,
    sequence: u64,
    event_hash: [u8; 32],
    head: (u64, [u8; 32]),
}

#[allow(clippy::too_many_arguments)]
fn verify_interval(
    journal: &Path, boot: &str, signer_sha: &str, before_sha: &str, signer: &[u8],
    before: &[u8], grant: &[u8], attempt: &[u8], terminal: &[u8],
) -> Result<VerifiedClosurePoint> {
    if hex::encode(hash(signer)) != signer_sha || hex::encode(hash(before)) != before_sha {
        bail!("isolated Audit signer or previous checkpoint differs from retained pin");
    }
    let key = Public::decode(signer, Purpose::Journal, None)?;
    let signed = TrustAnchor::decode(before, Some(&key))?;
    let point = &signed.points[1];
    let prior = auditsegments::verify_preparation_anchor(
        before, &key, hash(before), point.seq.map(|seq| (seq, point.hash)),
    )?;
    let expected = CheckedClosure::parse(grant, boot, hash(before))?;
    if attempt != expected.request() { bail!("attempt differs from retained intent"); }
    if terminal.len() != 64 { bail!("incomplete terminal pin"); }
    let pin = ActiveCheckpointPin { generation: point.generation,
        active_sha256: terminal[..32].try_into()?, head_sha256: terminal[32..].try_into()? };
    let window = auditsegments::observe_security_receipt_window(
        journal, &prior, pin, &key, Source::Audit, &expected.event(),
    )?;
    let AuditReceiptWindow::Observed { generation, sequence, hash, terminal_head, .. } = window else {
        bail!("exact covered isolated closure receipt missing or ambiguous");
    };
    println!("INSTALLED_LAB_EXACT_RECEIPT segment={generation} event={sequence} head={}", terminal_head.0);
    println!("INSTALLED_LAB_RECEIPT_DIGESTS event={} head={}", hex::encode(hash), hex::encode(terminal_head.1));
    Ok(VerifiedClosurePoint { tx: expected.tx, generation, sequence, event_hash: hash, head: terminal_head })
}

fn verify_readback(
    dir: &Path, signer_sha: &str, before_sha: &str, grant_sha: &str,
    exact_retired: bool, test_prepare_boundary: bool,
) -> Result<()> {
    // The exported artifacts never carry a writable Audit lock or a key.
    // The shared observer opens only a private diagnostic lock we create.
    // No installation is mutated; both original and copy are separated
    // from every managed writer entry point.
    let uid = unsafe { libc::geteuid() };
    let read = |name, max| bounded(&opened(&dir.join(name))?, uid, max);
    let grant = read("grant", 256)?;
    if hex::encode(hash(&grant)) != grant_sha {
        bail!("off-guest readback differs from the pre-dispatch grant pin");
    }
    let boot = std::str::from_utf8(&grant)?.split_whitespace().nth(1).context("missing grant boot")?;
    let signer = read("signer.pub", 16384)?;
    let before = read("before", 65536)?;
    let attempt = read("attempt", 64)?;
    let terminal = read("terminal", 64)?;
    let scratch = tempfile::tempdir()?;
    retain(&scratch.path().join("lock"), &[])?;
    for (name, cap) in [("security.active", 65536), ("security.head", 65536), ("security.log", 1 << 20)] {
        retain(&scratch.path().join(name), &read(name, cap)?)?;
    }
    let closure = verify_interval(scratch.path(), boot, signer_sha, before_sha,
        &signer, &before, &grant, &attempt, &terminal)?;
    if exact_retired {
        for name in ["ordinary.head", "ordinary.log"] {
            match fs::symlink_metadata(dir.join(name)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
                Ok(_) => bail!("exact lab retired view expects an empty ordinary journal"),
            }
        }
        retain(&scratch.path().join("ordinary.active"), &read("ordinary.active", 65536)?)?;
        verify_supplied_retired_tails(scratch.path(), &signer, &before, &closure)?;
        if test_prepare_boundary {
            // Validate the genuine prior anchor at its original floor first.
            // Reuse it at the independently verified post-close floor only
            // as a refusal test, never as an authorization.
            let key = Public::decode(&signer, Purpose::Journal, None)?;
            let previous = TrustAnchor::decode(&before, Some(&key))?;
            let point = &previous.points[1];
            auditsegments::verify_preparation_anchor(
                &before, &key, hash(&before), point.seq.map(|seq| (seq, point.hash)),
            )?;
            let result = auditsegments::verify_preparation_anchor(
                &before, &key, hash(&before), Some(closure.head),
            );
            match result {
                Err(err) if err.to_string() ==
                    "retained Audit anchor differs from stopped security Audit floor" => (),
                Err(err) => return Err(err.context("unexpected prior anchor refusal")),
                Ok(_) => bail!("pre-close anchor accepted at the post-close floor"),
            }
            // Supply a matching bytes hash to exercise the envelope check.
            // A digest computed here is not an independent authorization pin.
            let head = read("security.head", 65536)?;
            let result = auditsegments::verify_preparation_anchor(
                &head, &key, hash(&head), Some(closure.head),
            );
            match result {
                Err(err) if err.to_string() == "invalid Audit trust anchor" => (),
                Err(err) => return Err(err.context("unexpected signed head refusal")),
                Ok(_) => bail!("signed Security head accepted as a portable anchor"),
            }
            println!("PREPARE_ANCHOR_PRIOR_FLOOR_OK_POST_CLOSE_REFUSED");
            println!("PREPARE_ANCHOR_SIGNED_HEAD_NOT_PORTABLE_REFUSED");
        }
        println!("INSTALLED_LAB_RETIRED_HANDOFF_V1 tx={} segment={} event={} event_hash={} head={} head_hash={}",
            hex::encode(closure.tx), closure.generation, closure.sequence, hex::encode(closure.event_hash),
            closure.head.0, hex::encode(closure.head.1));
    }
    println!("INSTALLED_LAB_READBACK_ONLY_NO_SETTLEMENT");
    Ok(())
}

fn verify_supplied_retired_tails(
    dir: &Path, signer: &[u8], before: &[u8], closure: &VerifiedClosurePoint,
) -> Result<()> {
    use crate::auditlog::{self, Journal};
    let key = Public::decode(signer, Purpose::Journal, None)?;
    let anchor = TrustAnchor::decode(before, Some(&key))?;
    let ordinary = &anchor.points[0];
    if ordinary.generation != 0 || ordinary.seq.is_some() || ordinary.hash != [0; 32] {
        bail!("an empty independently pinned ordinary anchor is required for this exact lab handoff");
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    for (journal, generation, tail) in [
        (Journal::Ordinary, ordinary.generation, None),
        (Journal::Security, closure.generation, Some(closure.head)),
    ] {
        let name = journal.file();
        let active = auditsegments::read_active(dir, journal, &key, now)?;
        let checked = auditlog::verify_file(&dir.join(format!("{name}.log")),
            &dir.join(format!("{name}.head")), journal, &key, |_, _| {})?;
        if active.generation != generation || active.previous_seal != [0; 32]
            || checked.fault.is_some() || checked.unsealed != 0 || checked.last != tail
        {
            bail!("supplied lab {name} journal does not end at the exact retired tail");
        }
    }
    Ok(())
}

pub fn entry() -> Result<()> {
    use std::env;
    let args: Vec<_> = env::args().skip(1).collect();
    if let [cmd, dir, signer_sha, before_sha, grant_sha] = args.as_slice() {
        if matches!(cmd.as_str(), "verify-readback" | "verify-retired-readback" | "test-prepare-anchor-boundary") {
            return verify_readback(
                Path::new(dir), signer_sha, before_sha, grant_sha,
                cmd != "verify-readback", cmd == "test-prepare-anchor-boundary",
            );
        }
    }
    if unsafe { libc::geteuid() } != LAB_AUDIT_UID { bail!("isolated Audit service identity required"); }
    let state = Path::new(STATE);
    let info = fs::symlink_metadata(state)?;
    if !info.is_dir() || info.uid() != LAB_AUDIT_UID || info.mode() & 0o077 != 0 {
        bail!("invalid isolated Audit state directory");
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    match args.as_slice() {
        [cmd] if cmd == "serve" => serve(state, boot.trim()),
        [cmd, signer_sha, before_sha] if cmd == "verify" => verify(state, boot.trim(), signer_sha, before_sha),
        _ => bail!("expected serve or verify with independently retained hashes"),
    }
}
