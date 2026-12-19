//! Transactional activation of already signed YRL release bundles.
use crate::auditlog::{Event, LEVEL_NONE, RESULT_ERROR, RESULT_OK};
use anyhow::{bail, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
struct State {
    max: u64,
    current: Option<u64>,
    previous: Option<u64>,
    time_floor: u64,
    data_format: u32,
    metadata_expiry: u64,
}
impl Default for State {
    fn default() -> Self {
        Self {
            max: 0,
            current: None,
            previous: None,
            time_floor: 0,
            data_format: 1,
            metadata_expiry: 0,
        }
    }
}
impl State {
    fn encode(&self) -> Vec<u8> {
        format!(
            "YRL-UPDATE-STATE-1 {} {} {} {} {} {}\n",
            self.max,
            opt(self.current),
            opt(self.previous),
            self.time_floor,
            self.data_format,
            self.metadata_expiry
        )
        .into_bytes()
    }
    fn parse(b: &[u8]) -> Result<Self> {
        let binding = std::str::from_utf8(b)?;
        let f: Vec<_> = binding.split_whitespace().collect();
        if f.len() != 7 || f[0] != "YRL-UPDATE-STATE-1" {
            bail!("invalid update state")
        };
        let state = Self {
            max: f[1].parse()?,
            current: unopt(f[2])?,
            previous: unopt(f[3])?,
            time_floor: f[4].parse()?,
            data_format: f[5].parse()?,
            metadata_expiry: f[6].parse()?,
        };
        if state.data_format != 1
            || [state.current, state.previous]
                .into_iter()
                .flatten()
                .any(|n| n > state.max)
            || state.previous.is_some()
                && (state.current.is_none() || state.current == state.previous)
        {
            bail!("inconsistent update state");
        }
        Ok(state)
    }
}
fn opt(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "-".into())
}
fn unopt(v: &str) -> Result<Option<u64>> {
    Ok(if v == "-" { None } else { Some(v.parse()?) })
}

fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let published = (|| -> std::io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if let Err(error) = published {
        // Only clean up a temporary file that this invocation created.
        // Once rename succeeds, never undo publication on a later sync error.
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    File::open(path.parent().context("no parent")?)?.sync_all()?;
    Ok(())
}
fn read_private(path: &Path) -> std::io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.permissions().mode() & 0o077 != 0
        || m.len() > 4096
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsafe update metadata file",
        ));
    }
    Ok(f)
}

fn read_metadata(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    read_private(path)?.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversized update metadata file",
        ));
    }
    Ok(text)
}

fn load_state(dir: &Path) -> Result<State> {
    State::parse(read_metadata(&dir.join("state"))?.as_bytes())
}

fn entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn pointer(n: u64) -> PathBuf {
    PathBuf::from(format!("releases/{n:020}/artifacts"))
}

fn active_pointer(root: &Path) -> Result<Option<PathBuf>> {
    match fs::read_link(root.join("current")) {
        Ok(path) if path == Path::new("unconfigured") => Ok(None),
        Ok(path) => Ok(Some(path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn require_current(root: &Path, expected: Option<u64>) -> Result<()> {
    if active_pointer(root)? != expected.map(pointer) {
        bail!("active release pointer disagrees with update ledger");
    }
    Ok(())
}

fn load_for_apply(root: &Path, ledger: &Path) -> Result<State> {
    if entry_exists(&ledger.join("state"))? {
        let state = load_state(ledger)?;
        require_current(root, state.current)?;
        return Ok(state);
    }
    let active = active_pointer(root)?;
    if active.as_ref().is_some_and(|path| *path != pointer(0)) {
        bail!("update ledger missing for an initialized installation");
    }
    for entry in fs::read_dir(root.join("releases"))? {
        if entry?.file_name() != "00000000000000000000" {
            bail!("update ledger missing with existing release directories");
        }
    }
    for entry in fs::read_dir(root)? {
        if entry?
            .file_name()
            .to_string_lossy()
            .starts_with(".staging-")
        {
            bail!("update ledger missing with existing staging directories");
        }
    }
    Ok(State {
        current: active.map(|_| 0),
        ..State::default()
    })
}
fn save_state(dir: &Path, s: &State) -> Result<()> {
    atomic(&dir.join("state"), &s.encode())
}

fn lock_ledger(ledger: &Path) -> Result<File> {
    ensure_dir(ledger, 0o700)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        // Validate the opened object without waiting on a non-regular file.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(ledger.join("lock"))?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!("unsafe update lock file");
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot lock update ledger");
    }
    Ok(lock)
}

fn clear_transaction(ledger: &Path) -> Result<()> {
    fs::remove_file(ledger.join("transaction"))?;
    File::open(ledger)?.sync_all()?;
    Ok(())
}
fn discard_unpublished_stage(root: &Path, stage: &Path, ledger: &Path) -> Result<()> {
    match fs::remove_dir_all(stage) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("cannot remove incomplete staging directory"),
    }
    File::open(root)?.sync_all()?;
    clear_transaction(ledger)
}

fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    check_dir(path)
}

fn check_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.permissions().mode() & 0o022 != 0 {
        bail!("unsafe update directory {}", path.display())
    }
    Ok(())
}

fn bundle_paths(bundle: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    (
        bundle.join("artifacts"),
        bundle.join("manifest.txt"),
        bundle.join("manifest.sig"),
        bundle.join("delegation.txt"),
    )
}
fn release_dir(root: &Path, n: u64) -> PathBuf {
    root.join("releases").join(format!("{n:020}"))
}

fn copy_exact(source: impl Read, dest: &mut impl Write, len: u64) -> Result<()> {
    let mut limited = source.take(len);
    if std::io::copy(&mut limited, dest)? != len
        || std::io::copy(&mut limited.into_inner().take(1), &mut std::io::sink())? != 0
    {
        bail!("artifact changed while staging");
    }
    Ok(())
}

fn copy_file(from: &Path, to: &Path, expected: Option<u64>) -> Result<()> {
    let source = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(from)?;
    let meta = source.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        bail!("unsafe update artifact");
    }
    let len = meta.len();
    if expected.is_some_and(|size| size != len) {
        bail!("artifact changed while staging");
    }
    // Only bundle artifacts, not metadata, can retain executable bits.
    let mode = if expected.is_some() && meta.permissions().mode() & 0o111 != 0 {
        0o755
    } else {
        0o644
    };
    let mut dest = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)?;
    let result = copy_exact(source, &mut dest, len).and_then(|_| dest.sync_all().map_err(Into::into));
    if result.is_err() {
        drop(dest);
        let _ = fs::remove_file(to);
    }
    result
}
fn stage_bundle(bundle: &Path, stage: &Path, m: &crate::release::Manifest) -> Result<()> {
    fs::create_dir(stage)?;
    fs::set_permissions(stage, fs::Permissions::from_mode(0o755))?;
    let art = stage.join("artifacts");
    fs::create_dir(&art)?;
    for (path, size, _) in &m.files {
        copy_file(&bundle.join("artifacts").join(path), &art.join(path), Some(*size))?;
    }
    let meta = stage.join("metadata");
    fs::create_dir(&meta)?;
    for name in ["manifest.txt", "manifest.sig", "delegation.txt"] {
        copy_file(&bundle.join(name), &meta.join(name), None)?;
    }
    File::open(&art)?.sync_all()?;
    File::open(&meta)?.sync_all()?;
    File::open(stage)?.sync_all()?;
    Ok(())
}

fn health(release: &Path, yrl_state: &Path) -> Result<()> {
    let yrld = release.join("artifacts/yrld");
    if !yrld.exists() {
        bail!("release has no yrld health-check binary")
    };
    let mut command = Command::new(yrld);
    command.args(["install", "check"]).arg(yrl_state);
    if std::env::var_os("YRL_UPDATE_RESTRICTED_HEALTH").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        command.args(["/run/yrl", "--restricted-update-health"]);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            bail!("new release health check failed")
        };
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            bail!("new release health check timed out")
        };
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn switch(root: &Path, target: Option<u64>) -> Result<()> {
    let current = root.join("current");
    let tmp = root.join(format!(".current-{}", std::process::id()));
    match target {
        Some(n) => std::os::unix::fs::symlink(format!("releases/{n:020}/artifacts"), &tmp)?,
        None => std::os::unix::fs::symlink("unconfigured", &tmp)?,
    }
    if let Err(error) = fs::rename(&tmp, &current) {
        // This call created the stage exclusively. Never unlink a stage
        // left by a different invocation, or undo a successful rename.
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    File::open(root)?.sync_all()?;
    Ok(())
}

async fn note(audit: &crate::audit::AuditClient, op: &str, n: u64, result: u8) -> Result<()> {
    audit
        .record_critical(Event::new(op, LEVEL_NONE, result).target(&format!("release={n}")))
        .await?;
    Ok(())
}

fn verify_installed(
    root: &Path,
    n: u64,
    trust: &Path,
    now: u64,
) -> Result<crate::release::Manifest> {
    let dir = release_dir(root, n);
    let manifest = verify_staged(&dir, trust, now)?;
    if manifest.number != n {
        bail!("release directory number differs from signed metadata");
    }
    Ok(manifest)
}

fn verify_staged(dir: &Path, trust: &Path, now: u64) -> Result<crate::release::Manifest> {
    verify_staged_with_manifest_bytes(dir, trust, now).map(|(manifest, _)| manifest)
}

fn verify_staged_with_manifest_bytes(
    dir: &Path,
    trust: &Path,
    now: u64,
) -> Result<(crate::release::Manifest, Vec<u8>)> {
    for path in [
        dir.to_path_buf(),
        dir.join("metadata"),
        dir.join("artifacts"),
    ] {
        check_dir(&path)?;
    }
    let meta = dir.join("metadata");
    crate::release::verify_release_with_manifest_bytes(
        &dir.join("artifacts"),
        &meta.join("manifest.txt"),
        &meta.join("manifest.sig"),
        &meta.join("delegation.txt"),
        trust,
        now,
    )
}

fn verify_rollback(root: &Path, n: u64, trust: &Path) -> Result<crate::release::Manifest> {
    let dir = release_dir(root, n);
    check_dir(&dir)?;
    let meta = dir.join("metadata");
    check_dir(&meta)?;
    let manifest = crate::release::Manifest::parse(&fs::read(meta.join("manifest.txt"))?)?;
    let store = crate::release::load_trust(trust)?;
    let delegation = crate::release::parse_delegation(&meta.join("delegation.txt"), &store)?;
    let at = manifest.created.max(delegation.valid_from);
    if at > manifest.expires.min(delegation.valid_until) {
        bail!("rollback release never had a common valid metadata interval")
    }
    verify_installed(root, n, trust, at)
}

/// Read-only preflight of the *legacy* source of a future CP2 migration.
/// The operator must supply the pinned trust path and a root-controlled,
/// quiescent installation (or its stable snapshot). This checks the
/// existing ledger, pointer and signed release; it establishes no CP2
/// authority, proves no process stopped, and never opens admission.
pub fn inspect_activation_source(
    trust: &Path,
    root: &Path,
    ledger: &Path,
    now: u64,
) -> Result<u64> {
    observe_activation_source(trust, root, ledger, now).map(|source| source.release)
}

/// Read-only comparison input from the independently pinned legacy source.
/// The verified signature binds the exact manifest bytes, not the unsigned
/// local ledger and not a running process. This is not a service permit.
#[derive(Debug)]
pub struct VerifiedActivationSource {
    release: u64,
    manifest_sha256: [u8; 32],
    ledger_sha256: [u8; 32],
    max_release: u64,
    time_floor: u64,
    metadata_expiry: u64,
    data_format: u32,
}

impl VerifiedActivationSource {
    pub fn release_identity(&self) -> (u64, [u8; 32]) {
        (self.release, self.manifest_sha256)
    }

    /// The digest and parsed limits of the current canonical legacy ledger.
    /// These are observations of the supplied installation, not signed floors.
    pub fn ledger_snapshot(&self) -> ([u8; 32], u64, u64, u64, u32) {
        (
            self.ledger_sha256,
            self.max_release,
            self.time_floor,
            self.metadata_expiry,
            self.data_format,
        )
    }
}

/// Inspect the active release and its current ledger on a trusted quiescent
/// installation or immutable snapshot. Do not call under a CP2 gate as
/// part of service admission: this performs synchronous verification.
pub fn observe_activation_source(
    trust: &Path,
    root: &Path,
    ledger: &Path,
    now: u64,
) -> Result<VerifiedActivationSource> {
    use sha2::{Digest, Sha256};
    check_dir(root)?;
    // The local package bootstrap is generation zero, not a signed source.
    // Diagnose it even on a fresh package with no update ledger.
    if active_pointer(root)?.as_deref() == Some(pointer(0).as_path()) {
        bail!("package bootstrap generation zero is not a signed activation source");
    }
    check_dir(&root.join("releases"))?;
    check_dir(ledger)?;
    let lock = read_private(&ledger.join("lock")).context("existing update lock required")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).context("update ledger is not quiescent");
    }
    if entry_exists(&ledger.join("transaction"))? {
        bail!("pending update must be resolved before inspecting an activation source");
    }
    let bytes = read_metadata(&ledger.join("state"))?;
    let state = State::parse(bytes.as_bytes())?;
    if state.encode() != bytes.as_bytes() {
        bail!("legacy update ledger is not canonical");
    }
    require_current(root, state.current)?;
    let release = state
        .current
        .filter(|n| *n != 0)
        .context("no signed active generation")?;
    if now < state.time_floor {
        bail!("system time moved behind the trusted update time floor");
    }
    let (manifest, signed_bytes) =
        verify_staged_with_manifest_bytes(&release_dir(root, release), trust, now)?;
    if manifest.number != release {
        bail!("release directory number differs from signed metadata");
    }
    if manifest.data_target != state.data_format
        || !(manifest.data_min..=manifest.data_max).contains(&state.data_format)
    {
        bail!("signed source is incompatible with the installed data format");
    }
    Ok(VerifiedActivationSource {
        release,
        manifest_sha256: Sha256::digest(&signed_bytes).into(),
        ledger_sha256: Sha256::digest(bytes.as_bytes()).into(),
        max_release: state.max,
        time_floor: state.time_floor,
        metadata_expiry: state.metadata_expiry,
        data_format: state.data_format,
    })
}

pub async fn apply(
    bundle: &Path,
    trust: &Path,
    root: &Path,
    ledger: &Path,
    yrl_state: &Path,
    now: u64,
    audit: &crate::audit::AuditClient,
) -> Result<()> {
    ensure_dir(root, 0o755)?;
    ensure_dir(&root.join("releases"), 0o755)?;
    let _lock = lock_ledger(ledger)?;
    if entry_exists(&ledger.join("transaction"))? {
        bail!("an interrupted update exists; run yrl-update recover first")
    }
    let mut state = load_for_apply(root, ledger)?;
    if now < state.time_floor {
        bail!("system time moved behind the trusted update time floor")
    }
    let (a, m, s, d) = bundle_paths(bundle);
    let manifest = crate::release::verify_release(&a, &m, &s, &d, trust, now)?;
    if manifest.number <= state.max {
        bail!("release is not newer than the maximum trusted release")
    }
    if state.data_format < manifest.data_min || state.data_format > manifest.data_max {
        bail!("release is incompatible with persistent data format")
    }
    if manifest.data_target != state.data_format {
        bail!("release requires a persistent-state migration that this updater does not implement")
    }
    if manifest.expires < state.metadata_expiry {
        bail!("release metadata expiry regressed")
    }
    state.time_floor = now;
    state.metadata_expiry = state.metadata_expiry.max(manifest.expires);
    save_state(ledger, &state)?;
    note(audit, "update_prepare", manifest.number, RESULT_OK).await?;
    let stage = root.join(format!(".staging-{:020}", manifest.number));
    if stage.exists() || release_dir(root, manifest.number).exists() {
        bail!("release staging or destination already exists")
    }
    let manifest_digest = blake3::hash(&manifest.encode());
    let tx = format!(
        "YRL-UPDATE-TXN-1 {} {} {}\n",
        manifest.number,
        opt(state.current),
        manifest_digest.to_hex()
    );
    atomic(&ledger.join("transaction"), tx.as_bytes())?;
    if let Err(e) = stage_bundle(bundle, &stage, &manifest).and_then(|_| {
        if verify_staged(&stage, trust, now)? != manifest {
            bail!("release metadata changed while staging");
        }
        health(&stage, yrl_state)
    }) {
        let cleanup = discard_unpublished_stage(root, &stage, ledger);
        let _ = note(audit, "update_failed", manifest.number, RESULT_ERROR).await;
        return match cleanup {
            Ok(()) => Err(e),
            Err(error) => Err(e.context(format!("update staging cleanup was not confirmed: {error:#}"))),
        };
    }
    let final_dir = release_dir(root, manifest.number);
    fs::rename(&stage, &final_dir)?;
    File::open(root.join("releases"))?.sync_all()?;
    File::open(root)?.sync_all()?;
    switch(root, Some(manifest.number))?;
    let old = state.current;
    state.previous = old;
    state.current = Some(manifest.number);
    state.max = manifest.number;
    state.data_format = manifest.data_target;
    state.time_floor = state.time_floor.max(now);
    save_state(ledger, &state)?;
    let accepted = health(&final_dir, yrl_state).and_then(|_| Ok(()));
    if let Err(e) = accepted {
        switch(root, old)?;
        state.current = old;
        state.previous = None;
        save_state(ledger, &state)?;
        let _ = note(audit, "update_failed", manifest.number, RESULT_ERROR).await;
        let _ = clear_transaction(ledger);
        return Err(e);
    }
    if let Err(e) = note(audit, "update_activate", manifest.number, RESULT_OK).await {
        switch(root, old)?;
        state.current = old;
        state.previous = None;
        save_state(ledger, &state)?;
        let _ = clear_transaction(ledger);
        return Err(e);
    }
    clear_transaction(ledger)?;
    Ok(())
}

fn pending_digest(digest: &str) -> Result<&str> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        bail!("invalid update transaction digest");
    }
    Ok(digest)
}

fn pending_apply<'a>(fields: &[&'a str]) -> Result<(u64, Option<u64>, &'a str)> {
    let ["YRL-UPDATE-TXN-1", n, old, digest] = fields else {
        bail!("invalid update transaction");
    };
    let n: u64 = n.parse()?;
    let old = unopt(old)?;
    if n == 0 || old.is_some_and(|previous| previous >= n) {
        bail!("invalid interrupted release bounds");
    }
    Ok((n, old, pending_digest(digest)?))
}

fn quarantine_stage(root: &Path, stage: &Path, number: u64) -> Result<()> {
    let quarantine = root.join(format!(".failed-{number:020}-{}", std::process::id()));
    if entry_exists(&quarantine)? {
        bail!("update quarantine destination already exists");
    }
    fs::rename(stage, &quarantine)?;
    // The staging rename and transaction removal may be on different
    // filesystems. Persist the rename before recovery can clear the marker.
    File::open(root)?.sync_all()?;
    Ok(())
}

pub async fn recover(
    trust: &Path,
    root: &Path,
    ledger: &Path,
    yrl_state: &Path,
    now: u64,
    audit: &crate::audit::AuditClient,
) -> Result<()> {
    check_dir(root)?;
    check_dir(&root.join("releases"))?;
    let _lock = lock_ledger(ledger)?;
    let tx = read_metadata(&ledger.join("transaction"))?;
    let f: Vec<_> = tx.split_whitespace().collect();
    if f.len() == 5 && f[0] == "YRL-UPDATE-ROLLBACK-1" {
        return finish_rollback(
            root,
            ledger,
            trust,
            f[1].parse()?,
            f[2].parse()?,
            f[3].parse()?,
            pending_digest(f[4])?,
        );
    }
    // Reject a damaged description before touching the stage, even when
    // there is no final release directory yet.
    let (n, old, digest) = pending_apply(&f)?;
    let mut state = load_state(ledger)?;
    if n < state.max || now < state.time_floor {
        bail!("interrupted release is behind the trusted release or time floor");
    }
    let active = active_pointer(root)?;
    if (state.current != old && state.current != Some(n))
        || (active != old.map(pointer) && active != Some(pointer(n)))
    {
        bail!("interrupted update disagrees with active release or ledger");
    }
    let final_dir = release_dir(root, n);
    if !entry_exists(&final_dir)? {
        require_current(root, old)?;
        if state.current != old || state.max >= n {
            bail!("published update is missing its release directory");
        }
        let stage = root.join(format!(".staging-{n:020}"));
        if !entry_exists(&stage)? {
            // An earlier attempt may already have renamed or removed the
            // stage without successfully syncing the containing directory.
            File::open(root)?.sync_all()?;
            note(audit, "update_failed", n, RESULT_ERROR).await?;
            clear_transaction(ledger)?;
            bail!("update interrupted before staging; active release unchanged")
        }
        let manifest = verify_staged(&stage, trust, now);
        match manifest {
            Ok(manifest)
                if manifest.number == n
                    && blake3::hash(&manifest.encode()).to_hex().as_str() == digest =>
            {
                health(&stage, yrl_state)?;
                fs::rename(&stage, &final_dir)?;
                File::open(root.join("releases"))?.sync_all()?;
                File::open(root)?.sync_all()?;
            }
            _ => {
                quarantine_stage(root, &stage, n)?;
                note(audit, "update_failed", n, RESULT_ERROR).await?;
                clear_transaction(ledger)?;
                bail!("incomplete staged release was quarantined")
            }
        }
    }
    let manifest = verify_installed(root, n, trust, now)?;
    if blake3::hash(&manifest.encode()).to_hex().as_str() != digest {
        bail!("published manifest differs from transaction")
    }
    health(&final_dir, yrl_state)?;
    switch(root, Some(n))?;
    state.max = state.max.max(n);
    state.current = Some(n);
    state.previous = old;
    state.time_floor = state.time_floor.max(now);
    state.metadata_expiry = state.metadata_expiry.max(manifest.expires);
    save_state(ledger, &state)?;
    if let Err(error) = note(audit, "update_activate", n, RESULT_OK).await {
        switch(root, old)?;
        state.current = old;
        state.previous = None;
        save_state(ledger, &state)?;
        return Err(error);
    }
    clear_transaction(ledger)?;
    Ok(())
}

pub async fn rollback(
    trust: &Path,
    root: &Path,
    ledger: &Path,
    yrl_state: &Path,
    audit: &crate::audit::AuditClient,
) -> Result<()> {
    check_dir(root)?;
    check_dir(&root.join("releases"))?;
    let _lock = lock_ledger(ledger)?;
    if entry_exists(&ledger.join("transaction"))? {
        bail!("an interrupted update exists; run yrl-update recover first");
    }
    let state = load_state(ledger)?;
    require_current(root, state.current)?;
    let source = state.current.context("no active release")?;
    let target = state
        .previous
        .context("no pre-authorized rollback release")?;
    let manifest = verify_rollback(root, target, trust)?;
    health(&release_dir(root, target), yrl_state)?;
    let digest = blake3::hash(&manifest.encode()).to_hex();
    // Audit acknowledges the authorized transition before the journal can
    // publish it. Recovery must still verify the target under current trust.
    note(audit, "update_rollback", target, RESULT_OK).await?;
    begin_rollback(ledger, source, target, state.max, digest.as_str())?;
    finish_rollback(
        root,
        ledger,
        trust,
        source,
        target,
        state.max,
        digest.as_str(),
    )
}

fn begin_rollback(ledger: &Path, source: u64, target: u64, max: u64, digest: &str) -> Result<()> {
    atomic(
        &ledger.join("transaction"),
        format!("YRL-UPDATE-ROLLBACK-1 {source} {target} {max} {digest}\n").as_bytes(),
    )
}

fn rollback_state(root: &Path, state: &State, source: u64, target: u64, max: u64) -> Result<()> {
    let active = active_pointer(root)?;
    if source == target || source > max || target > max || max != state.max {
        bail!("rollback transaction has invalid release bounds");
    }
    match (state.current, state.previous) {
        (Some(current), Some(previous))
            if current == source
                && previous == target
                && (active == Some(pointer(source)) || active == Some(pointer(target))) =>
        {
            Ok(())
        }
        (Some(current), None) if current == target && active == Some(pointer(target)) => Ok(()),
        _ => bail!("rollback transaction disagrees with active release or ledger"),
    }
}

fn finish_rollback(
    root: &Path,
    ledger: &Path,
    trust: &Path,
    source: u64,
    target: u64,
    max: u64,
    digest: &str,
) -> Result<()> {
    let mut state = load_state(ledger)?;
    rollback_state(root, &state, source, target, max)?;
    let manifest = verify_rollback(root, target, trust)?;
    if blake3::hash(&manifest.encode()).to_hex().as_str() != digest {
        bail!("rollback target differs from verified transaction");
    }
    if state.current != Some(target) {
        switch(root, Some(target))?;
        #[cfg(test)]
        if std::env::var_os("YRL_TEST_KILL_AFTER_ROLLBACK_SWITCH").as_deref()
            == Some(root.as_os_str())
        {
            unsafe { libc::raise(libc::SIGKILL) };
        }
        state.current = Some(target);
        state.previous = None;
        save_state(ledger, &state)?;
    }
    clear_transaction(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpublished_cleanup_keeps_marker_until_the_stage_can_be_discarded() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("release-root");
        let ledger = d.path().join("ledger");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&ledger).unwrap();
        let marker = ledger.join("transaction");
        let stage = root.join(".staging-fixture");
        fs::write(&marker, b"synthetic transaction").unwrap();
        fs::write(&stage, b"unexpected non-directory stage").unwrap();
        let err = discard_unpublished_stage(&root, &stage, &ledger).unwrap_err();
        assert_eq!(err.to_string(), "cannot remove incomplete staging directory");
        assert_eq!(fs::read(&marker).unwrap(), b"synthetic transaction");
        assert_eq!(fs::read(&stage).unwrap(), b"unexpected non-directory stage");

        fs::remove_file(&stage).unwrap();
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("synthetic"), b"temporarily staged").unwrap();
        discard_unpublished_stage(&root, &stage, &ledger).unwrap();
        assert!(!entry_exists(&stage).unwrap());
        assert!(!entry_exists(&marker).unwrap());
    }

    #[test]
    fn quarantine_moves_the_incomplete_stage_without_overwriting_evidence() {
        let d = tempfile::tempdir().unwrap();
        let stage = d.path().join(".staging-00000000000000000007");
        let quarantine = d.path().join(format!(".failed-00000000000000000007-{}", std::process::id()));
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("synthetic"), b"keep only in quarantine").unwrap();
        fs::create_dir(&quarantine).unwrap();
        assert!(quarantine_stage(d.path(), &stage, 7).is_err());
        assert_eq!(fs::read(stage.join("synthetic")).unwrap(), b"keep only in quarantine");
        assert!(quarantine.is_dir(), "an existing quarantine stays untouched");
        assert_eq!(fs::read_dir(&quarantine).unwrap().count(), 0);

        fs::remove_dir(&quarantine).unwrap();
        quarantine_stage(d.path(), &stage, 7).unwrap();
        assert!(!entry_exists(&stage).unwrap());
        assert_eq!(fs::read(quarantine.join("synthetic")).unwrap(), b"keep only in quarantine");
    }

    #[test]
    fn failed_pointer_publish_does_not_leave_a_dangling_stage() {
        let d = tempfile::tempdir().unwrap();
        let current = d.path().join("current");
        let stage = d.path().join(format!(".current-{}", std::process::id()));
        fs::create_dir(&current).unwrap();
        assert!(switch(d.path(), Some(4)).is_err());
        assert!(current.is_dir());
        assert!(!entry_exists(&stage).unwrap(), "failed switch must remove its own dangling stage");

        fs::remove_dir(&current).unwrap();
        std::os::unix::fs::symlink("test-preexisting-target", &stage).unwrap();
        assert!(switch(d.path(), Some(4)).is_err());
        assert_eq!(fs::read_link(&stage).unwrap(), Path::new("test-preexisting-target"));
        assert!(!entry_exists(&current).unwrap());

        fs::remove_file(&stage).unwrap();
        switch(d.path(), Some(4)).unwrap();
        assert_eq!(active_pointer(d.path()).unwrap(), Some(pointer(4)));
        assert!(!entry_exists(&stage).unwrap());
    }

    #[test]
    fn pending_apply_accepts_writer_shapes_and_rejects_bad_descriptor_fields() {
        let good = "1".repeat(64);
        assert_eq!(pending_apply(&["YRL-UPDATE-TXN-1", "1", "-", &good]).unwrap(), (1, None, good.as_str()));
        assert_eq!(pending_apply(&["YRL-UPDATE-TXN-1", "9", "2", &good]).unwrap(), (9, Some(2), good.as_str()));
        for (next, previous) in [("0", "-"), ("1", "1"), ("1", "3"), ("x", "2")] {
            assert!(pending_apply(&["YRL-UPDATE-TXN-1", next, previous, &good]).is_err());
        }
        let malformed = ["f".repeat(63), "F".repeat(64), "z".repeat(64), "é".repeat(32)];
        for bad in &malformed {
            assert!(pending_digest(bad).is_err());
            assert!(pending_apply(&["YRL-UPDATE-TXN-1", "9", "2", bad]).is_err());
        }
    }

    #[test]
    fn exact_stage_copy_rejects_short_or_growing_input_without_writing_extra_bytes() {
        let data = vec![b'X'; 192 * 1024];
        let mut copied = Vec::new();
        copy_exact(&data[..], &mut copied, data.len() as u64).unwrap();
        assert_eq!(copied, data);
        copied.clear();
        assert!(copy_exact(&data[..], &mut copied, data.len() as u64 + 1).is_err());
        assert_eq!(copied, data);
        copied.clear();
        assert!(copy_exact(&data[..], &mut copied, 4096).is_err());
        assert_eq!(copied, data[..4096]);
    }

    #[test]
    fn stage_copy_checks_artifact_length_and_preserves_existing_destination() {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("source");
        fs::write(&source, b"synthetic release bytes").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        let size = fs::metadata(&source).unwrap().len();
        let artifact = d.path().join("artifact");
        assert!(copy_file(&source, &artifact, Some(size + 1)).is_err());
        assert!(!artifact.exists());
        copy_file(&source, &artifact, Some(size)).unwrap();
        assert_ne!(fs::metadata(&artifact).unwrap().permissions().mode() & 0o111, 0);
        let meta = d.path().join("meta");
        copy_file(&source, &meta, None).unwrap();
        assert_eq!(fs::metadata(&meta).unwrap().permissions().mode() & 0o111, 0);
        assert!(copy_file(&source, &artifact, Some(size)).is_err());
        assert_eq!(fs::read(artifact).unwrap(), b"synthetic release bytes");
    }

    #[test]
    fn r66_rollback_pointer_never_lowers_the_trusted_high_water_mark() {
        let state = State {
            max: 9,
            current: Some(8),
            previous: None,
            time_floor: 100,
            data_format: 1,
            metadata_expiry: 200,
        };
        let decoded = State::parse(&state.encode()).unwrap();
        assert_eq!(decoded.max, 9);
        assert_eq!(decoded.current, Some(8));
    }

    #[test]
    fn r66_activation_switches_one_release_directory_pointer() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("releases")).unwrap();
        switch(d.path(), Some(17)).unwrap();
        assert_eq!(
            fs::read_link(d.path().join("current")).unwrap(),
            PathBuf::from("releases/00000000000000000017/artifacts")
        );
    }

    #[test]
    fn r66_update_ledger_refuses_symlinks() {
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("missing", d.path().join("state")).unwrap();
        assert!(load_state(d.path()).is_err());
    }

    #[test]
    fn ledger_lock_opens_without_waiting_on_the_file_type() {
        let temp = tempfile::tempdir().unwrap();
        let lock = lock_ledger(&temp.path().join("ledger")).unwrap();
        // Inspect a real regular-file descriptor: no blocking negative
        // control or special file is needed to detect a regression here.
        let flags = unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert!(flags & libc::O_NONBLOCK != 0, "ledger open must be nonblocking before type validation");
    }

    #[test]
    fn ledger_atomic_write_removes_its_temp_file_after_failed_publish() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap(); // Cannot replace a directory by renaming a file.
        assert!(atomic(&state, b"synthetic new ledger").is_err());
        assert!(state.is_dir());
        assert!(
            !entry_exists(&state.with_extension(format!("tmp-{}", std::process::id()))).unwrap(),
            "updater left its temporary file after failed publication"
        );
        fs::remove_dir(&state).unwrap();
        atomic(&state, b"synthetic ledger after retry").unwrap();
        assert!(fs::read(state).unwrap() == b"synthetic ledger after retry");
    }

    #[test]
    fn ledger_atomic_write_preserves_a_temp_file_it_did_not_create() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let existing = state.with_extension(format!("tmp-{}", std::process::id()));
        fs::write(&existing, b"preexisting placeholder").unwrap();
        assert!(atomic(&state, b"synthetic new ledger").is_err());
        assert!(fs::read(existing).unwrap() == b"preexisting placeholder");
        assert!(!entry_exists(&state).unwrap());
    }

    #[test]
    fn update_transactions_cannot_race_on_the_same_ledger() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = tmp.path().join("ledger");
        let first = lock_ledger(&ledger).unwrap();
        assert!(lock_ledger(&ledger).is_err());
        drop(first);
        lock_ledger(&ledger).unwrap();
    }

    #[test]
    fn rev009_missing_ledger_must_not_reset_a_previous_release_floor() {
        let d = tempfile::tempdir().unwrap();
        let ledger = d.path().join("ledger");
        fs::create_dir(&ledger).unwrap();
        fs::create_dir(d.path().join("releases")).unwrap();
        assert_eq!(load_for_apply(d.path(), &ledger).unwrap().max, 0);
        fs::create_dir(release_dir(d.path(), 2)).unwrap();
        assert!(load_for_apply(d.path(), &ledger).is_err());
    }

    #[test]
    fn rev009_interrupted_rollback_keeps_the_release_floor() {
        let d = tempfile::tempdir().unwrap();
        let ledger = d.path().join("ledger");
        fs::create_dir(&ledger).unwrap();
        let mut state = State {
            max: 3,
            current: Some(2),
            previous: Some(1),
            time_floor: 100,
            data_format: 1,
            metadata_expiry: 200,
        };
        save_state(&ledger, &state).unwrap();
        switch(d.path(), Some(2)).unwrap();
        begin_rollback(&ledger, 2, 1, 3, "test").unwrap();
        switch(d.path(), Some(1)).unwrap();
        assert!(require_current(d.path(), state.current).is_err());
        assert!(rollback_state(d.path(), &state, 2, 1, 3).is_ok());
        assert!(rollback_state(d.path(), &state, 2, 1, 2).is_err());
        state.current = Some(1);
        state.previous = None;
        save_state(&ledger, &state).unwrap();
        assert!(rollback_state(d.path(), &load_state(&ledger).unwrap(), 2, 1, 3).is_ok());
    }
    #[test]
    fn inspect_activation_source_refuses_unsigned_package_bootstrap_without_writing() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        fs::create_dir(&root).unwrap();
        switch(&root, Some(0)).unwrap();
        let err = inspect_activation_source(&d.path().join("trust"), &root, &ledger, 30)
            .unwrap_err();
        assert!(err.to_string().contains("generation zero"));
        assert!(!ledger.exists());
        assert_eq!(fs::read_link(root.join("current")).unwrap(), pointer(0));
    }

    #[test]
    fn inspect_activation_source_verifies_existing_signed_release_without_publishing() {
        use crate::release::*;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        let trust = d.path().join("trust");
        let release = release_dir(&root, 1);
        let artifacts = release.join("artifacts");
        let metadata = release.join("metadata");
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir(&metadata).unwrap();
        let (root_key, root_pub) = (d.path().join("root.key"), d.path().join("root.pub"));
        let (delegate_key, delegate_pub) = (d.path().join("delegate.key"), d.path().join("delegate.pub"));
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &trust).unwrap();
        generate_key(&delegate_key, &delegate_pub).unwrap();
        let cert = metadata.join("delegation.txt");
        let manifest = metadata.join("manifest.txt");
        let signature = metadata.join("manifest.sig");
        delegate(&trust, &root_key, &delegate_pub, 1, 10, 100, 1, 2, &cert).unwrap();
        fs::write(artifacts.join("yrld"), b"synthetic release").unwrap();
        create_manifest(&artifacts, 1, "1", "linux", std::env::consts::ARCH,
            1, 1, 1, 20, 90, 1, &manifest).unwrap();
        sign_manifest(&manifest, &cert, &delegate_key, &signature, &trust).unwrap();
        fs::create_dir(&ledger).unwrap();
        let before = State { max: 1, current: Some(1), time_floor: 25, metadata_expiry: 90,
            ..State::default() }.encode();
        atomic(&ledger.join("state"), &before).unwrap();
        switch(&root, Some(1)).unwrap();
        let check = |at| inspect_activation_source(&trust, &root, &ledger, at);
        assert!(format!("{:#}", check(30).unwrap_err()).contains("existing update lock required"));
        assert!(!ledger.join("lock").exists(), "inspection creates no lock");
        let active_writer = lock_ledger(&ledger).unwrap();
        assert!(format!("{:#}", check(30).unwrap_err()).contains("ledger is not quiescent"));
        drop(active_writer);
        assert_eq!(check(30).unwrap(), 1);
        assert!(check(24).unwrap_err().to_string().contains("time floor"));
        assert!(check(91).is_err(), "expired metadata is not accepted");
        atomic(&ledger.join("transaction"), b"operator recovery pending").unwrap();
        assert!(check(30).unwrap_err().to_string().contains("pending update"));
        assert_eq!(fs::read(ledger.join("transaction")).unwrap(), b"operator recovery pending");
        fs::remove_file(ledger.join("transaction")).unwrap();
        switch(&root, Some(2)).unwrap();
        assert!(check(30).unwrap_err().to_string().contains("pointer disagrees"));
        switch(&root, Some(1)).unwrap();
        assert_eq!(check(30).unwrap(), 1);
        assert_eq!(fs::read(ledger.join("state")).unwrap(), before);
        assert_eq!(fs::read_link(root.join("current")).unwrap(), pointer(1));
        assert_eq!(fs::read_dir(&ledger).unwrap().count(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn activation_source_bootstrap_matches_exact_signed_bytes_and_legacy_ledger() {
        use crate::activation_codec::canonical;
        use crate::activation_slot::{BootstrapSourceError, BootstrapSourceObservation};
        use crate::release::*;
        use serde_json::{Value, json};
        use sha2::{Digest, Sha256};

        fn envelope(magic: &str, value: &Value) -> Vec<u8> {
            let mut body = Vec::new();
            canonical(value, &mut body).unwrap();
            let mut bytes = format!(
                "{magic}\n{}\n{}\n",
                body.len(),
                hex::encode(Sha256::digest(&body))
            )
            .into_bytes();
            bytes.extend_from_slice(&body);
            bytes.push(b'\n');
            bytes
        }
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        let trust = d.path().join("trust");
        let release = release_dir(&root, 1);
        let artifacts = release.join("artifacts");
        let metadata = release.join("metadata");
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir(&metadata).unwrap();
        let (root_key, root_pub) = (d.path().join("root.key"), d.path().join("root.pub"));
        let (delegate_key, delegate_pub) =
            (d.path().join("delegate.key"), d.path().join("delegate.pub"));
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &trust).unwrap();
        generate_key(&delegate_key, &delegate_pub).unwrap();
        let cert = metadata.join("delegation.txt");
        let manifest = metadata.join("manifest.txt");
        let signature = metadata.join("manifest.sig");
        delegate(&trust, &root_key, &delegate_pub, 1, 10, 100, 1, 2, &cert).unwrap();
        fs::write(artifacts.join("yrld"), b"synthetic release").unwrap();
        create_manifest(
            &artifacts,
            1,
            "1",
            "linux",
            std::env::consts::ARCH,
            1,
            1,
            1,
            20,
            90,
            1,
            &manifest,
        )
        .unwrap();
        let usual_encoding = fs::read(&manifest).unwrap();
        let signed_encoding = [b" ".as_slice(), &usual_encoding].concat();
        // Alternate whitespace is already supported by the legacy format.
        // The digest must refer to the bytes verified, not the re-encoding.
        fs::write(&manifest, &signed_encoding).unwrap();
        sign_manifest(&manifest, &cert, &delegate_key, &signature, &trust).unwrap();
        fs::create_dir(&ledger).unwrap();
        let original = State {
            max: 1,
            current: Some(1),
            time_floor: 25,
            metadata_expiry: 90,
            ..State::default()
        }
        .encode();
        atomic(&ledger.join("state"), &original).unwrap();
        switch(&root, Some(1)).unwrap();
        drop(lock_ledger(&ledger).unwrap());

        let source = observe_activation_source(&trust, &root, &ledger, 30).unwrap();
        assert_eq!(
            hex::encode(source.manifest_sha256),
            hex::encode(Sha256::digest(&signed_encoding))
        );
        assert_ne!(
            hex::encode(source.manifest_sha256),
            hex::encode(Sha256::digest(&usual_encoding))
        );
        assert_eq!(
            hex::encode(source.ledger_sha256),
            hex::encode(Sha256::digest(&original))
        );
        let generation =
            json!({"manifest_sha256":hex::encode(Sha256::digest(&signed_encoding)),"number":1});
        let original_slot = json!({
            "ack":null,"allowed_start":generation,"audit_floor_seq":0,"audit_floor_sha256":null,
            "data_format":1,"epoch":1,"ledger_sha256":hex::encode(Sha256::digest(&original)),
            "max_release":1,"metadata_expiry":90,"outcome":"bootstrap","phase":"SERVING",
            "resume_phase":null,"rollback_closed_seq":null,"rollback_sha256":null,"seq":1,
            "serving":generation,"source":null,"target":null,"time_floor":25,"transaction_id":null,
            "trust_sha256":"a".repeat(64)
        });
        let compare = |odd: &Value| {
            let mut even = odd.clone();
            even["seq"] = json!(2);
            let fence = json!({"base_seq":2,"epoch":1,"generation":odd["serving"],
                "mode":"OPEN","transaction_id":null});
            BootstrapSourceObservation::compare(
                &envelope("YRL-ADMISSION-FENCE-1", &fence),
                [
                    &envelope("YRL-ACTIVATION-3", &even),
                    &envelope("YRL-ACTIVATION-3", odd),
                ],
                &source,
            )
        };
        assert!(matches!(
            compare(&original_slot),
            Ok(BootstrapSourceObservation::MatchesCurrentBootstrapSource(_))
        ));
        let mut v = original_slot.clone();
        let generation =
            json!({"manifest_sha256":hex::encode(Sha256::digest(&usual_encoding)),"number":1});
        v["serving"] = generation.clone();
        v["allowed_start"] = generation;
        assert_eq!(compare(&v), Err(BootstrapSourceError::Release));
        for (field, value) in [
            ("ledger_sha256", json!("b".repeat(64))),
            ("time_floor", json!(26)),
            ("max_release", json!(2)),
            ("metadata_expiry", json!(91)),
            ("data_format", json!(2)),
        ] {
            let mut v = original_slot.clone();
            v[field] = value;
            assert_eq!(compare(&v), Err(BootstrapSourceError::Ledger), "{field}");
        }
        let mut historical = original_slot;
        historical["audit_floor_seq"] = json!(2);
        historical["audit_floor_sha256"] = json!("c".repeat(64));
        assert_eq!(
            compare(&historical),
            Err(BootstrapSourceError::HistoricalEvidenceRequired)
        );
        assert_eq!(fs::read(ledger.join("state")).unwrap(), original);
        assert_eq!(fs::read(&manifest).unwrap(), signed_encoding);
        assert_eq!(fs::read_dir(&ledger).unwrap().count(), 2);
    }

    #[test]
    fn rev009_recover_signed_rollback() {
        use crate::release::*;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let trust = root.join("trust");
        let ledger = root.join("ledger");
        let release = release_dir(root, 1);
        let artifacts = release.join("artifacts");
        let metadata = release.join("metadata");
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir(&metadata).unwrap();
        fs::create_dir(&ledger).unwrap();
        let (root_key, root_pub) = (root.join("root.key"), root.join("root.pub"));
        let (delegate_key, delegate_pub) = (root.join("delegate.key"), root.join("delegate.pub"));
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &trust).unwrap();
        generate_key(&delegate_key, &delegate_pub).unwrap();
        let cert = metadata.join("delegation.txt");
        let manifest = metadata.join("manifest.txt");
        let signature = metadata.join("manifest.sig");
        delegate(&trust, &root_key, &delegate_pub, 1, 10, 100, 1, 2, &cert).unwrap();
        fs::write(artifacts.join("yrld"), b"synthetic artifact").unwrap();
        create_manifest(
            &artifacts,
            1,
            "1",
            "linux",
            std::env::consts::ARCH,
            1,
            1,
            1,
            20,
            90,
            1,
            &manifest,
        )
        .unwrap();
        sign_manifest(&manifest, &cert, &delegate_key, &signature, &trust).unwrap();

        let state = State {
            max: 2,
            current: Some(2),
            previous: Some(1),
            time_floor: 100,
            data_format: 1,
            metadata_expiry: 200,
        };
        save_state(&ledger, &state).unwrap();
        switch(root, Some(2)).unwrap();
        let digest = blake3::hash(&verify_rollback(root, 1, &trust).unwrap().encode()).to_hex();
        begin_rollback(&ledger, 2, 1, 2, digest.as_str()).unwrap();
        use std::os::unix::process::ExitStatusExt;
        for _ in 0..2 {
            let exit = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "update::tests::rev009_rollback_child",
                    "--ignored",
                ])
                .env("YRL_TEST_KILL_AFTER_ROLLBACK_SWITCH", root)
                .env("YRL_TEST_ROLLBACK_DIGEST", digest.as_str())
                .status()
                .unwrap();
            assert_eq!(exit.signal(), Some(libc::SIGKILL));
            require_current(root, Some(1)).unwrap();
            assert_eq!(load_state(&ledger).unwrap().current, Some(2));
            assert!(entry_exists(&ledger.join("transaction")).unwrap());
        }

        finish_rollback(root, &ledger, &trust, 2, 1, 2, digest.as_str()).unwrap();
        let recovered = load_for_apply(root, &ledger).unwrap();
        assert_eq!(recovered.current, Some(1));
        assert_eq!(recovered.previous, None);
        assert_eq!(recovered.max, 2);
        assert_eq!(recovered.time_floor, 100);
        assert_eq!(recovered.metadata_expiry, 200);
        assert!(!entry_exists(&ledger.join("transaction")).unwrap());
    }
    #[test]
    #[ignore = "subprocess for rev009_recover_signed_rollback"]
    fn rev009_rollback_child() {
        let root = PathBuf::from(std::env::var_os("YRL_TEST_KILL_AFTER_ROLLBACK_SWITCH").unwrap());
        let digest = std::env::var("YRL_TEST_ROLLBACK_DIGEST").unwrap();
        let ledger = root.join("ledger");
        let _lock = lock_ledger(&ledger).unwrap();
        finish_rollback(&root, &ledger, &root.join("trust"), 2, 1, 2, &digest).unwrap();
        panic!("rollback subprocess did not stop at pointer publication");
    }
}
