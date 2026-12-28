//! Offline Audit verification and authenticated, non-blocking snapshot export.
use crate::auditlog::{Journal, Record, MAX_RECORD};
use crate::auditsegments::{self, TrustAnchor};
use anyhow::{bail, Context, Result};
use crate::auditsign::{Public, Purpose, Verify};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
#[path = "auditexport_sealed.rs"]
mod sealed;
#[cfg(target_os = "linux")]
pub use sealed::copy_sealed_pinned;
#[cfg(target_os = "linux")]
pub(crate) use sealed::with_private_sealed_copy;

/// Open a verified, bounded private copy with a scratch-only reader lock.
#[cfg(target_os = "linux")]
pub(crate) fn with_private_sealed_journal<T>(
    source: &Path, scratch: &Path, signer: &Public, manifest_sha256: [u8; 32],
    inspect: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    use std::os::unix::fs::PermissionsExt;
    const DIAGNOSTIC_PACKAGE_LIMIT: u64 = 256 << 20;
    with_private_sealed_copy(source, scratch, signer, manifest_sha256, DIAGNOSTIC_PACKAGE_LIMIT, |copy| {
        let audit = copy.join("audit");
        let lock = OpenOptions::new().create_new(true).write(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(audit.join("lock"))?;
        lock.set_permissions(fs::Permissions::from_mode(0o600))?;
        drop(lock);
        inspect(&audit)
    })
}

/// Check an exact ordinary event in a previously signed portable export.
/// A successful observation does not act as a live ACK, retry permission,
/// retention guarantee or absence proof outside the pinned interval.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn observe_ordinary_receipt_from_sealed_copy(
    source: &Path, scratch: &Path, manifest_sha256: [u8; 32], signer: &Public,
    prior: &auditsegments::CheckedOrdinaryReceiptAnchor, terminal: auditsegments::ActiveCheckpointPin,
    event_source: crate::auditlog::Source, expected: &crate::auditlog::Event,
) -> Result<auditsegments::AuditReceiptWindow> {
    with_private_sealed_journal(source, scratch, signer, manifest_sha256, |audit| {
        auditsegments::observe_ordinary_receipt_window(audit, prior, terminal, signer, event_source, expected)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Full,
    Partial,
    Damaged,
    Unverifiable,
}

pub fn verify(dir: &Path, anchor: Option<&TrustAnchor>) -> (Outcome, String) {
    if crate::auditlog::load_verifying_key(dir).is_err() {
        return (
            Outcome::Unverifiable,
            "public verification key is unavailable or invalid".into(),
        );
    }
    match auditsegments::verify_chain(dir, anchor) {
        Ok(r) if r.deleted == 0 && r.revoked_key_segments == 0 => (Outcome::Full, format!("complete: {} archives and {} active records verify", r.archived, r.active_records)),
        Ok(r) => (Outcome::Partial, format!("partial: {} retained archives, {} witnessed deletions, {} revoked-key segments and {} active records verify", r.archived, r.deleted, r.revoked_key_segments, r.active_records)),
        Err(e) if e.is::<auditsegments::MissingRetainedAnchor>() => (Outcome::Unverifiable, format!("unverifiable: {e}")),
        Err(e) => (Outcome::Damaged, format!("damaged: {e}")),
    }
}

fn json(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn visit_records(input: impl Read, mut visit: impl FnMut(Record) -> Result<()>) -> Result<()> {
    let mut input = BufReader::new(input);
    let mut frame = Vec::new();
    while !input.fill_buf()?.is_empty() {
        let mut length = [0; 4];
        input.read_exact(&mut length).context("cut Audit frame length")?;
        let n = u32::from_be_bytes(length) as usize;
        if !(64..=MAX_RECORD).contains(&n) {
            bail!("invalid Audit frame length");
        }
        frame.resize(n, 0);
        input.read_exact(&mut frame).context("cut Audit frame body")?;
        visit(Record::parse(&frame[..n - 64])?)?;
    }
    Ok(())
}

// The export is an evidence format, not a backup of the Audit directory.
fn generation_name(name: &str) -> bool {
    name.len() == 20 && name.bytes().all(|b| b.is_ascii_digit())
}

fn journal_file(name: &str, extensions: &[&str], live: &[&str]) -> bool {
    let Some((journal, suffix)) = name.split_once('.') else { return false };
    if journal != Journal::Ordinary.file() && journal != Journal::Security.file() {
        return false;
    }
    live.contains(&suffix) || suffix.split_once('.').is_some_and(|(generation, ext)| {
        generation_name(generation) && extensions.contains(&ext)
    })
}

fn export_file(name: &str, depth: usize) -> bool {
    match depth {
        0 => matches!(name, "sign.pub" | "root.pub" | "recovery.pub" | "key-transitions.log"
                       | "key-revocations.log" | "deletions.log")
            || journal_file(name, &["log", "head", "seal"], &["log", "head", "active"]),
        1 => name.strip_suffix(".pub").is_some_and(generation_name),
        _ => false,
    }
}

fn copy_snapshot_file(input: impl Read, mut output: impl Write, expected: u64) -> Result<()> {
    let mut input = input;
    if std::io::copy(&mut (&mut input).take(expected), &mut output)? != expected
        || input.read(&mut [0u8; 1])? != 0
    {
        bail!("Audit file changed during export");
    }
    Ok(())
}

struct OwnedAuditStage {
    path: PathBuf,
    published: bool,
}

impl OwnedAuditStage {
    fn create(path: PathBuf) -> Result<Self> {
        // Only a directory this call actually created may be cleaned up.
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path, published: false })
    }

    fn publish_to(&mut self, destination: &Path) -> Result<()> {
        publish_export_without_replacement(&self.path, destination)?;
        self.published = true;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn publish_export_without_replacement(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // The paths stay live until the syscall returns. No check-then-rename
    // fallback: it would make the destination protection racy again.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2, libc::AT_FDCWD, from.as_ptr(),
            libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(not(target_os = "linux"))]
fn publish_export_without_replacement(_from: &Path, _to: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "atomic Audit export publication unavailable"))
}

impl Drop for OwnedAuditStage {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn populate_snapshot(source: &Path, stage: &OwnedAuditStage) -> Result<()> {
    let out = stage.path.join("audit");
    fs::DirBuilder::new().mode(0o700).create(&out)?;
    fn copy_dir(
        src: &Path,
        dst: &Path,
        count: &mut usize,
        total: &mut u64,
        depth: usize,
    ) -> Result<()> {
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_text) = name.to_str() else { continue };
            let path = entry.path();
            if depth == 0 && name_text == "keys" {
                if !fs::symlink_metadata(&path)?.is_dir() {
                    bail!("unsafe Audit public-key directory");
                }
                let child = dst.join(&name);
                fs::create_dir(&child)?;
                copy_dir(&path, &child, count, total, depth + 1)?;
                continue;
            }
            if !export_file(name_text, depth) {
                continue;
            }
            let mut input = OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&path)?;
            let meta = input.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                bail!("unsafe Audit export source {}", path.display());
            }
            *count += 1;
            *total = total
                .checked_add(meta.len())
                .context("Audit export size overflow")?;
            if *count > 4096 || *total > 8 << 30 {
                bail!("Audit export limit exceeded");
            }
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(dst.join(name))?;
            copy_snapshot_file(&mut input, &mut f, meta.len())?;
            f.sync_all()?;
        }
        Ok(())
    }
    let (mut count, mut total) = (0usize, 0u64);
    copy_dir(&source.join("audit"), &out, &mut count, &mut total, 0)?;
    File::open(&out)?.sync_all()?;
    Ok(())
}

fn write_ndjson(stage: &Path) -> Result<()> {
    let mut paths: Vec<_> = fs::read_dir(stage.join("audit"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.file_name().and_then(|n| n.to_str())
            .is_some_and(|name| journal_file(name, &["log"], &["log"])))
        .collect();
    paths.sort();
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(stage.join("events.ndjson"))?;
    for path in paths {
        let journal = if path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("ordinary")
        {
            Journal::Ordinary
        } else {
            Journal::Security
        };
        visit_records(File::open(&path)?, |r| {
            writeln!(out, "{{\"journal\":{},\"segment\":{},\"seq\":{},\"time\":{},\"kind\":{},\"source\":{},\"user\":{},\"op\":{},\"target_hex\":\"{}\",\"request_id\":{},\"result\":{},\"code\":{}}}", json(journal.file()), json(&path.file_name().unwrap().to_string_lossy()), r.seq, r.time, r.kind, json(r.source.name()), json(&r.ev.user), json(&r.ev.op), hex::encode(r.ev.target), r.ev.request_id, r.ev.result, r.ev.code)?;
            Ok(())
        })?;
    }
    out.sync_all()?;
    Ok(())
}

fn hash_export_file(input: impl Read, expected: u64) -> Result<[u8; 32]> {
    let mut input = input;
    let mut hasher = blake3::Hasher::new();
    if std::io::copy(&mut (&mut input).take(expected), &mut hasher)? != expected
        || std::io::copy(&mut input.take(1), &mut std::io::sink())? != 0
    {
        bail!("Audit export file changed during hashing");
    }
    Ok(*hasher.finalize().as_bytes())
}

fn inventory(stage: &Path) -> Result<Vec<(String, u64, [u8; 32])>> {
    fn walk(base: &Path, at: &Path, out: &mut Vec<(String, u64, [u8; 32])>) -> Result<()> {
        for e in fs::read_dir(at)? {
            let e = e?;
            let p = e.path();
            let m = fs::symlink_metadata(&p)?;
            if m.is_dir() {
                walk(base, &p, out)?;
            } else if m.is_file() {
                let rel = p
                    .strip_prefix(base)?
                    .to_str()
                    .context("non-UTF8 export path")?
                    .to_owned();
                if rel != "manifest.txt" && rel != "manifest.auth" {
                    out.push((rel, m.len(), hash_export_file(File::open(&p)?, m.len())?));
                }
            } else {
                bail!("special file in Audit export");
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(stage, stage, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn manifest(stage: &Path) -> Result<Vec<u8>> {
    let mut text = String::from("YRL-AUDIT-EXPORT-MANIFEST-1\n");
    for (path, size, hash) in inventory(stage)? {
        text.push_str(&format!("{} {} {}\n", size, hex::encode(hash), path));
    }
    Ok(text.into_bytes())
}

pub fn verify_export(dir: &Path) -> Result<()> {
    verify_export_inner(dir, None)
}

/// Read-only verification against an independently supplied Audit signer.
/// The caller must obtain this key from the existing trusted key history or
/// a trusted retained checkpoint, never from the export being verified.
pub fn verify_export_pinned(dir: &Path, trusted: &Public) -> Result<()> {
    verify_export_inner(dir, Some(trusted))
}

// A valid writer emits at most 4096 Audit paths of known shape. One MiB
// comfortably covers their manifest plus every currently supported signature
// envelope. Keep these limits on the pinned, deliberately narrow reader.
const PINNED_EXPORT_METADATA_MAX: u64 = 1024 * 1024;

fn check_pinned_export_layout(dir: &Path) -> Result<()> {
    fn walk(at: &Path, depth: usize, count: &mut usize, bytes: &mut u64) -> Result<()> {
        for entry in fs::read_dir(at)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().context("unexpected Audit export path encoding")?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if (depth == 0 && name == "audit") || (depth == 1 && name == "keys") {
                if !meta.is_dir() {
                    bail!("invalid Audit export directory");
                }
                walk(&path, depth + 1, count, bytes)?;
                continue;
            }

            let root_file = depth == 0 && matches!(name, "manifest.txt" | "manifest.auth" | "events.ndjson");
            if !root_file && (depth == 0 || !export_file(name, depth - 1)) {
                bail!("unexpected file in pinned Audit export");
            }
            if !meta.is_file() || meta.nlink() != 1 {
                bail!("unsafe file in pinned Audit export");
            }
            if !root_file {
                *count += 1;
                *bytes = bytes.checked_add(meta.len()).context("pinned Audit size overflow")?;
                if *count > 4096 || *bytes > 8 << 30 {
                    bail!("pinned Audit export limit exceeded");
                }
            }
        }
        Ok(())
    }

    if !fs::symlink_metadata(dir)?.is_dir() {
        bail!("invalid Audit export root");
    }
    walk(dir, 0, &mut 0, &mut 0)
}

fn read_pinned_export_metadata(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    read_pinned_export_metadata_file(file)
}

fn read_pinned_export_metadata_file(file: File) -> Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > PINNED_EXPORT_METADATA_MAX {
        bail!("invalid pinned Audit export metadata size or type");
    }
    let mut bytes = Vec::new();
    file.take(PINNED_EXPORT_METADATA_MAX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > PINNED_EXPORT_METADATA_MAX {
        bail!("pinned Audit export metadata limit exceeded");
    }
    Ok(bytes)
}

fn verify_export_inner(dir: &Path, trusted: Option<&Public>) -> Result<()> {
    if trusted.is_some() {
        check_pinned_export_layout(dir)?;
    }
    let read_metadata = |name| -> Result<Vec<u8>> {
        let path = dir.join(name);
        if trusted.is_some() { read_pinned_export_metadata(&path) } else { Ok(fs::read(path)?) }
    };
    let manifest = read_metadata("manifest.txt")?;
    if manifest != self::manifest(dir)? {
        bail!("Audit export manifest does not match files");
    }
    let auth = read_metadata("manifest.auth")?;
    let anchor = authenticated_export_anchor(&manifest, &auth, trusted)?;
    let (outcome, detail) = verify(dir, Some(&anchor));
    if matches!(outcome, Outcome::Damaged | Outcome::Unverifiable) {
        bail!("exported journal does not verify: {detail}");
    }
    Ok(())
}

fn authenticated_export_anchor(manifest: &[u8], auth: &[u8], trusted: Option<&Public>) -> Result<TrustAnchor> {
    if auth.len() < 4 + 64 {
        bail!("invalid export authentication");
    }
    let n = u32::from_be_bytes(auth[..4].try_into().unwrap()) as usize;
    if n > auth.len() - 4 - 64 {
        bail!("invalid export authentication length");
    }
    let anchor = TrustAnchor::decode(&auth[4..4 + n], trusted)?;
    let key = Public::decode(&anchor.key, Purpose::Journal, None)?;
    let mut msg = b"yrl-audit-export-v1".to_vec();
    msg.extend_from_slice(blake3::hash(manifest).as_bytes());
    msg.extend_from_slice(blake3::hash(&auth[4..4 + n]).as_bytes());
    key.verify_bytes(&msg, &auth[4 + n..])
        .context("invalid export manifest signature")?;
    Ok(anchor)
}

pub async fn export(
    source: &Path,
    destination: &Path,
    client: &crate::audit::AuditClient,
) -> Result<()> {
    export_with_signer(source, destination, |digest| client.sign_export_digest(digest)).await
}

async fn export_with_signer<F, Fut>(source: &Path, destination: &Path, sign: F) -> Result<()>
where
    F: Fn([u8; 32]) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>>>,
{
    if destination.exists() {
        bail!("Audit export destination already exists");
    }
    for attempt in 0..3u32 {
        let stage =
            destination.with_extension(format!("audit-export-{}-{attempt}", std::process::id()));
        let mut stage = OwnedAuditStage::create(stage).context("cannot reserve Audit export staging")?;
        let result = async {
            populate_snapshot(source, &stage)?;
            let (outcome, detail) = verify(&stage.path, None);
            if matches!(outcome, Outcome::Damaged | Outcome::Unverifiable) {
                bail!("inconsistent live snapshot: {detail}");
            }
            write_ndjson(&stage.path)?;
            let body = manifest(&stage.path)?;
            let auth = sign(*blake3::hash(&body).as_bytes()).await?;
            auditsegments::atomic_write(&stage.path.join("manifest.txt"), &body, 0o600)?;
            auditsegments::atomic_write(&stage.path.join("manifest.auth"), &auth, 0o600)?;
            verify_export(&stage.path)?;
            stage.publish_to(destination)?;
            File::open(
                destination
                    .parent()
                    .context("export destination needs parent")?,
            )?
            .sync_all()?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(e) => {
                // A definite refusal is not a racing snapshot. Repeating it
                // would copy and parse the same potentially large journal.
                let terminal_io = e.downcast_ref::<std::io::Error>().is_some_and(|e|
                    matches!(e.kind(), std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::Unsupported)
                );
                if stage.published || terminal_io || e.is::<crate::audit::AuditExportRefused>() || attempt == 2 {
                    return Err(e);
                }
            }
        }
    }
    unreachable!()
}


#[cfg(test)]
mod snapshot_diagnostic_tests {
    use super::*;
    use crate::{audit::AuditService, auditlog::{Event, Source, LEVEL_USER, RESULT_OK}};

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn updater_receipt_reads_only_preexisting_sealed_audit_and_cleans_private_copy() {
        use sha2::{Digest, Sha256};
        use crate::{auditlog::LEVEL_NONE, auditsegments::ActiveCheckpointPin, update::verify_activation_audit_intent};
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let dest = root.path().join("export");
        let scratch = root.path().join("scratch");
        fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        let svc = AuditService::open(&state, 100).unwrap();
        let signer = svc.verifying_key();
        let anchor = svc.trust_anchor().unwrap();
        let signed = TrustAnchor::decode(&anchor, Some(&signer)).unwrap();
        let start = &signed.points[1];
        let floor = start.seq.map(|n| (n, start.hash));
        let hash = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
        let intent = format!("YRL-UPDATE-ACTIVATION-AUDIT-2 9 2 {} {}\n", "a".repeat(64), "b".repeat(32));
        let checked = verify_activation_audit_intent(intent.as_bytes(), hash(intent.as_bytes())).unwrap();
        let event = Event::new("update_activate", LEVEL_NONE, RESULT_OK).target("release=9")
            .session(&hash(intent.as_bytes())).request(9);
        let seq = svc.append(Source::Owner, event).unwrap();
        svc.rotate_all().unwrap();
        svc.append(Source::Owner, Event::new("update_prepare", LEVEL_NONE, RESULT_OK).target("fixture")).unwrap();
        svc.seal().unwrap();
        export_with_signer(&state, &dest, |digest| std::future::ready(svc.sign_export(&digest))).await.unwrap();
        drop(svc);
        let archive = dest.join("audit");
        let endpoint = ActiveCheckpointPin { generation: 1,
            active_sha256: hash(&fs::read(archive.join("security.active")).unwrap()),
            head_sha256: hash(&fs::read(archive.join("security.head")).unwrap()) };
        let before = || (fs::read(dest.join("manifest.txt")).unwrap(),
            fs::read(dest.join("manifest.auth")).unwrap(), manifest(&dest).unwrap());
        let snapshot = before();
        let export_hash = hash(&snapshot.0);
        let inspect = |parent: &Path, pinned, signer: &Public| checked.observe_exact_security_receipt_from_sealed_copy(
            &dest, parent, pinned, &anchor, hash(&anchor), start.generation, floor, endpoint, signer,
        );
        assert!(!archive.join("lock").exists());
        let (segment, observed, _) = inspect(&scratch, export_hash, &signer).unwrap().location();
        assert_eq!((segment, observed), (0, seq));
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
        assert!(inspect(&scratch, [0x33; 32], &signer).unwrap_err().to_string().contains("pinned manifest"));
        assert!(inspect(&dest, export_hash, &signer).unwrap_err().to_string().contains("outside its source"));
        let wrong_dir = root.path().join("wrong-signer-test");
        let wrong = AuditService::open(&wrong_dir, 100).unwrap().verifying_key();
        assert!(inspect(&scratch, export_hash, &wrong).is_err());
        let limit: Result<()> = with_private_sealed_copy(&dest, &scratch, &signer, export_hash, 1, |_| {
            panic!("size refusal must precede inspection");
        });
        assert!(limit.unwrap_err().to_string().contains("copy limits"));
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
        assert_eq!(before(), snapshot);
        assert!(!archive.join("lock").exists(), "no lock may be created in the signed source");
        verify_export_pinned(&dest, &signer).unwrap();
    }

    #[tokio::test]
    async fn refused_audit_export_cleans_staging_and_does_not_repeat_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let dest = root.path().join("export");
        let svc = AuditService::open(&state, 100).unwrap();
        svc.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
        svc.seal().unwrap();
        let head = state.join("audit/ordinary.head");
        let signed_head = fs::read(&head).unwrap();
        let calls = std::cell::Cell::new(0);
        let error = export_with_signer(&state, &dest, |_| {
            calls.set(calls.get() + 1);
            std::future::ready(Err(crate::audit::AuditExportRefused.into()))
        }).await.unwrap_err();
        assert!(error.is::<crate::audit::AuditExportRefused>());
        assert_eq!(calls.get(), 1);
        assert!(root.path().read_dir().unwrap().all(|e| e.unwrap().file_name() == "state"));
        assert_eq!(fs::read(head).unwrap(), signed_head);
    }

    #[tokio::test]
    async fn transient_audit_export_error_can_retry_before_success() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let dest = root.path().join("export");
        let svc = AuditService::open(&state, 100).unwrap();
        svc.seal().unwrap();
        let calls = std::cell::Cell::new(0);
        export_with_signer(&state, &dest, |digest| {
            let count = calls.get();
            calls.set(count + 1);
            std::future::ready(if count == 0 {
                Err(anyhow::anyhow!("synthetic transient transport error"))
            } else {
                svc.sign_export(&digest)
            })
        }).await.unwrap();
        assert_eq!(calls.get(), 2);
        verify_export_pinned(&dest, &svc.verifying_key()).unwrap();
    }

    #[tokio::test]
    async fn audit_export_cancellation_removes_only_its_created_staging() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let dest = root.path().join("export");
        let svc = AuditService::open(&state, 100).unwrap();
        svc.seal().unwrap();
        let stage = dest.with_extension(format!("audit-export-{}-0", std::process::id()));
        let entered_signer = std::cell::Cell::new(false);
        {
            let pending = export_with_signer(&state, &dest, |_| {
                entered_signer.set(true);
                std::future::pending()
            });
            tokio::pin!(pending);
            tokio::select! {
                biased;
                _ = &mut pending => panic!("fixture signer should be pending"),
                _ = std::future::ready(()) => {}
            }
            assert!(entered_signer.get());
            assert!(stage.join("events.ndjson").is_file());
        }
        assert!(!stage.exists());
        assert!(!dest.exists());
        assert!(state.join("audit/security.head").is_file());
    }

    #[tokio::test]
    async fn audit_export_never_cleans_unowned_staging() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let dest = root.path().join("export");
        let stage = dest.with_extension(format!("audit-export-{}-0", std::process::id()));
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("keep"), b"independent output").unwrap();
        let refused = export_with_signer(&state, &dest, |_| {
            panic!("a staging conflict must be rejected before attempting signing");
            #[allow(unreachable_code)]
            std::future::ready(Err(anyhow::anyhow!("unexpected signer call")))
        }).await;
        let error = refused.unwrap_err();
        assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(stage.join("keep")).unwrap(), b"independent output");
        assert!(!dest.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn audit_export_preserves_a_destination_created_before_publish() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let dest = root.path().join("export");
        let svc = AuditService::open(&state, 100).unwrap();
        svc.seal().unwrap();
        let original_inode = std::cell::Cell::new(None);
        let calls = std::cell::Cell::new(0);
        let output = export_with_signer(&state, &dest, |digest| {
            calls.set(calls.get() + 1);
            fs::create_dir(&dest).unwrap();
            original_inode.set(Some(fs::metadata(&dest).unwrap().ino()));
            std::future::ready(svc.sign_export(&digest))
        }).await;
        assert!(output.is_err());
        assert_eq!(calls.get(), 1);
        assert_eq!(Some(fs::metadata(&dest).unwrap().ino()), original_inode.get());
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
        assert!(!dest.with_extension(format!("audit-export-{}-0", std::process::id())).exists());
    }

    fn sample_audit_frame() -> Vec<u8> {
        crate::auditlog::frame(&Record {
            kind: crate::auditlog::KIND_EVENT,
            journal: Journal::Ordinary,
            source: Source::Executor,
            seq: 1,
            time: 0,
            flags: 0,
            ev: Event::new("exec", LEVEL_USER, RESULT_OK),
            extra: vec![],
        }, &[0; 32]).unwrap().0
    }

    #[test]
    fn audit_ndjson_visits_records_before_reading_the_tail() {
        struct ErrorAtEnd<'a>(&'a [u8]);
        impl Read for ErrorAtEnd<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::Error::other("unexpected tail read"));
                }
                self.0.read(buf)
            }
        }
        let bytes = sample_audit_frame();
        let err = visit_records(ErrorAtEnd(&bytes), |record| {
            assert_eq!(record.ev.op, "exec");
            bail!("stop at first record")
        }).unwrap_err();
        assert_eq!(err.to_string(), "stop at first record");
    }

    #[test]
    fn audit_ndjson_frame_boundaries_are_checked() {
        let bytes = sample_audit_frame();
        let mut count = 0;
        visit_records(&bytes[..], |_| { count += 1; Ok(()) }).unwrap();
        assert_eq!(count, 1);
        for bad in [&bytes[..2], &bytes[..bytes.len() - 1]] {
            let error = visit_records(bad, |_| Ok(())).unwrap_err();
            assert!(error.to_string().contains("Audit frame"));
        }
        let out_of_bounds = ((MAX_RECORD + 1) as u32).to_be_bytes();
        assert!(visit_records(&out_of_bounds[..], |_| Ok(())).is_err());
    }

    #[test]
    fn audit_manifest_hash_matches_blake3_with_bounded_reads() {
        struct BoundedReader<R>(R);
        impl<R: Read> Read for BoundedReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if buf.len() > 64 * 1024 {
                    return Err(std::io::Error::other("manifest hash requested an oversized read"));
                }
                self.0.read(buf)
            }
        }
        let bytes = (0..256).cycle().take(1024 * 1024 + 17)
            .map(|n| n as u8).collect::<Vec<_>>();
        let got = hash_export_file(BoundedReader(bytes.as_slice()), bytes.len() as u64).unwrap();
        assert_eq!(got, *blake3::hash(&bytes).as_bytes());
        assert_eq!(hash_export_file(&b""[..], 0).unwrap(), *blake3::hash(b"").as_bytes());
    }

    #[test]
    fn audit_manifest_hash_refuses_changed_length() {
        assert!(hash_export_file(&b"abc"[..], 4).is_err());
        assert!(hash_export_file(&b"abc"[..], 2).is_err());
    }

    #[test]
    fn audit_manifest_preserves_exact_sorted_encoding() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("z"), b"last").unwrap();
        fs::write(dir.path().join("a"), b"first").unwrap();
        fs::write(dir.path().join("manifest.auth"), b"excluded").unwrap();
        fs::write(dir.path().join("manifest.txt"), b"excluded").unwrap();
        let exact = format!(
            "YRL-AUDIT-EXPORT-MANIFEST-1\n5 {} a\n4 {} z\n",
            blake3::hash(b"first").to_hex(),
            blake3::hash(b"last").to_hex(),
        );
        assert_eq!(manifest(dir.path()).unwrap(), exact.as_bytes());
    }

    #[test]
    fn audit_snapshot_copy_bounds_individual_writes() {
        struct BoundedWriter(u64);
        impl Write for BoundedWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if data.len() > 64 * 1024 {
                    return Err(std::io::Error::other("snapshot copy requested an oversized write"));
                }
                self.0 += data.len() as u64;
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let size = 1024 * 1024;
        let mut writer = BoundedWriter(0);
        let source = std::io::repeat(0).take(size);
        copy_snapshot_file(source, &mut writer, size).unwrap();
        assert_eq!(writer.0, size);
    }

    #[test]
    fn audit_snapshot_copy_refuses_changed_length() {
        assert!(copy_snapshot_file(&b"abc"[..], std::io::sink(), 4).is_err());
        assert!(copy_snapshot_file(&b"abc"[..], std::io::sink(), 2).is_err());
    }

    #[test]
    fn pinned_export_verification_accepts_existing_signer_without_writing() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let stage = root.path().join("sealed-copy");
        let svc = AuditService::open(&state, 100).unwrap();
        svc.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
        svc.seal().unwrap();
        let reservation = OwnedAuditStage::create(stage.clone()).unwrap();
        populate_snapshot(&state, &reservation).unwrap();
        write_ndjson(&stage).unwrap();
        let body = manifest(&stage).unwrap();
        let auth = svc.sign_export(blake3::hash(&body).as_bytes()).unwrap();
        fs::write(stage.join("manifest.txt"), &body).unwrap();
        fs::write(stage.join("manifest.auth"), &auth).unwrap();
        assert!(!stage.join("audit/sign.key").exists());

        let retained = inventory(&stage).unwrap();
        verify_export_pinned(&stage, &svc.verifying_key()).unwrap();
        let before = inventory(&stage).unwrap();
        assert_eq!(before, retained);

        let other = AuditService::open(&root.path().join("different-fixture"), 100).unwrap();
        assert!(verify_export_pinned(&stage, &other.verifying_key()).is_err());
        assert_eq!(inventory(&stage).unwrap(), retained);
        assert_eq!(fs::read(stage.join("manifest.txt")).unwrap(), body);
        assert_eq!(fs::read(stage.join("manifest.auth")).unwrap(), auth);

        let unrelated = stage.join("unrelated-fixture.txt");
        fs::write(&unrelated, b"not part of an Audit export").unwrap();
        let error = verify_export_pinned(&stage, &svc.verifying_key()).unwrap_err();
        assert_eq!(error.to_string(), "unexpected file in pinned Audit export");
        assert_eq!(fs::read(&unrelated).unwrap(), b"not part of an Audit export");
        fs::remove_file(unrelated).unwrap();
        assert_eq!(inventory(&stage).unwrap(), retained);
    }

    #[test]
    fn pinned_export_reader_refuses_out_of_budget_metadata() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("manifest.txt");
        let file = File::create(&path).unwrap();
        file.set_len(PINNED_EXPORT_METADATA_MAX + 1).unwrap();
        assert!(read_pinned_export_metadata(&path).is_err());
        assert_eq!(file.metadata().unwrap().len(), PINNED_EXPORT_METADATA_MAX + 1);
    }

    #[test]
    fn audit_snapshot_exports_evidence_but_not_unrelated_operator_files() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        let svc = AuditService::open(&state, 10).unwrap();
        svc.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
        svc.rotate_all().unwrap();
        fs::write(state.join("audit/operator-copy.bak"), [0u8; 32]).unwrap();
        fs::write(state.join("audit/keys/operator-copy.bak"), [0u8; 32]).unwrap();
        let stage = root.path().join("snapshot");
        let reservation = OwnedAuditStage::create(stage.clone()).unwrap();
        populate_snapshot(&state, &reservation).unwrap();
        assert!(!stage.join("audit/operator-copy.bak").exists(), "unexpected file crossed Audit export boundary");
        assert!(!stage.join("audit/keys/operator-copy.bak").exists(), "unexpected file crossed Audit export boundary");
        assert!(!stage.join("audit/sign.key").exists(), "Audit private key crossed export boundary");
        assert_eq!(verify(&stage, None).0, Outcome::Full);
        assert!(stage.join("audit/ordinary.00000000000000000000.seal").exists());
        assert!(stage.join("audit/keys/00000000000000000000.pub").exists());
        // Transition logs belong in the snapshot but are not event frames.
        fs::write(stage.join("audit/key-transitions.log"), b"synthetic transition metadata").unwrap();
        write_ndjson(&stage).unwrap();
        assert!(fs::read_to_string(stage.join("events.ndjson")).unwrap().contains("\"op\":\"exec\""));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod sealed_copy_tests {
    use super::*;
    use crate::{
        audit::AuditService,
        auditlog::{Event, Source, LEVEL_USER, RESULT_OK},
    };
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

    fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    walk(root, &p, out);
                } else {
                    out.insert(
                        p.strip_prefix(root).unwrap().to_path_buf(),
                        fs::read(&p).unwrap(),
                    );
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    fn fixture() -> (tempfile::TempDir, PathBuf, Public) {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("synthetic-service-state");
        let retained = temp.path().join("signed-input");
        let svc = AuditService::open(&state, 100).unwrap();
        svc.append(
            Source::Executor,
            Event::new("exec", LEVEL_USER, RESULT_OK),
        )
        .unwrap();
        svc.seal().unwrap();
        let mut reserved = OwnedAuditStage::create(retained.clone()).unwrap();
        populate_snapshot(&state, &reserved).unwrap();
        write_ndjson(&retained).unwrap();
        let body = manifest(&retained).unwrap();
        let auth = svc.sign_export(blake3::hash(&body).as_bytes()).unwrap();
        fs::write(retained.join("manifest.txt"), body).unwrap();
        fs::write(retained.join("manifest.auth"), auth).unwrap();
        reserved.published = true;
        (temp, retained, svc.verifying_key())
    }

    fn no_private_stage(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".yrl-sealed-export-")
        })
    }

    #[test]
    fn sealed_diagnostic_budget_refusal_preserves_source_and_scratch() {
        use sha2::{Digest, Sha256};
        let (temp, source, trusted) = fixture();
        let before = files(&source);
        let scratch = temp.path().join("bounded-scratch");
        fs::create_dir(&scratch).unwrap();
        let pin: [u8; 32] = Sha256::digest(fs::read(source.join("manifest.txt")).unwrap()).into();
        let result = sealed::with_private_sealed_copy(&source, &scratch, &trusted, pin,
            1, |_| -> anyhow::Result<()> { panic!("a refused copy cannot be inspected") });
        assert!(result.is_err());
        assert_eq!(files(&source), before);
        assert_eq!(fs::read_dir(scratch).unwrap().count(), 0);
    }

    #[test]
    fn sealed_copy_preserves_every_signed_source_byte_and_leaves_no_stage() {
        let (temp, source, pin) = fixture();
        let retained = files(&source);
        let output = temp.path().join("copy");
        copy_sealed_pinned(&source, &output, &pin).unwrap();
        assert_eq!(files(&source), retained);
        assert_eq!(files(&output), retained);
        assert!(!output.join("audit/sign.key").exists());
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o700
        );
        verify_export_pinned(&output, &pin).unwrap();
        assert!(no_private_stage(temp.path()));
    }

    #[test]
    fn sealed_copy_refuses_unknown_signer_without_publishing() {
        let (temp, source, _) = fixture();
        let (_, _, other) = fixture();
        let retained = files(&source);
        let output = temp.path().join("copy");
        assert!(copy_sealed_pinned(&source, &output, &other).is_err());
        assert!(!output.exists());
        assert_eq!(files(&source), retained);
        assert!(no_private_stage(temp.path()));
    }

    #[test]
    fn sealed_copy_preserves_existing_destination() {
        let (temp, source, pin) = fixture();
        let output = temp.path().join("copy");
        fs::create_dir(&output).unwrap();
        fs::write(output.join("keep.txt"), b"user-owned fixture").unwrap();
        let existing = files(&output);
        let retained = files(&source);
        assert!(copy_sealed_pinned(&source, &output, &pin).is_err());
        assert_eq!(files(&output), existing);
        assert_eq!(files(&source), retained);
        assert!(no_private_stage(temp.path()));
    }

    #[test]
    fn sealed_copy_leaves_source_untouched_even_when_destination_is_inside_it() {
        let (temp, source, pin) = fixture();
        let retained = files(&source);
        let output = source.join("copy");
        assert!(copy_sealed_pinned(&source, &output, &pin).is_err());
        assert!(!output.exists());
        assert_eq!(files(&source), retained);
        assert!(no_private_stage(&source));
        assert!(no_private_stage(temp.path()));
    }

    #[test]
    fn sealed_copy_does_not_publish_mismatched_contents_or_unknown_files() {
        let (temp, source, pin) = fixture();
        let output = temp.path().join("copy");
        let events = source.join("events.ndjson");
        let mut payload = fs::read(&events).unwrap();
        assert!(!payload.is_empty());
        payload[0] ^= 1;
        fs::write(&events, &payload).unwrap();
        let retained = files(&source);
        assert!(copy_sealed_pinned(&source, &output, &pin).is_err());
        assert!(!output.exists());
        assert_eq!(files(&source), retained);
        assert!(no_private_stage(temp.path()));

        let (temp, source, pin) = fixture();
        let output = temp.path().join("copy");
        let unrelated = source.join("audit/operator-copy.bak");
        fs::write(&unrelated, b"synthetic unrelated file").unwrap();
        let retained = files(&source);
        assert!(copy_sealed_pinned(&source, &output, &pin).is_err());
        assert!(!output.exists());
        assert_eq!(files(&source), retained);
        assert!(no_private_stage(temp.path()));
    }
}
