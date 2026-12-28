//! Transactional activation of already signed YRL release bundles.
use crate::audit::AuditEventFailure;
use crate::auditlog::{Event, LEVEL_NONE, RESULT_ERROR, RESULT_OK};
use anyhow::{bail, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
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

#[cfg(target_os = "linux")]
use crate::activation_lock::require_legacy_layout_absent;

fn require_ordinary_update_mode() -> Result<()> {
    #[cfg(target_os = "linux")]
    crate::activation_lock::require_ordinary_mode()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn lock_ordinary_ledger_at(ledger: &Path, activation: &Path) -> Result<File> {
    lock_ordinary_ledger_with(ledger, activation, lock_ledger)
}

#[cfg(target_os = "linux")]
fn lock_ordinary_ledger_with(
    ledger: &Path, activation: &Path, take_lock: impl FnOnce(&Path) -> Result<File>,
) -> Result<File> {
    require_legacy_layout_absent(activation)?;
    let lock = take_lock(ledger)?;
    // Recheck after the existing EX lock. Do not retain or take an
    // activation lock here: the managed writer owns the lock ordering.
    require_legacy_layout_absent(activation)?;
    Ok(lock)
}

fn lock_ordinary_ledger(ledger: &Path) -> Result<File> {
    #[cfg(target_os = "linux")]
    { lock_ordinary_ledger_at(ledger, Path::new(crate::activation_lock::CANONICAL_ACTIVATION_ROOT)) }
    #[cfg(not(target_os = "linux"))]
    { lock_ledger(ledger) }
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
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)?;
    let result = copy_exact(source, &mut dest, len).and_then(|_| {
        // The published mode is a release contract, not the updater's
        // inherited umask. Keep the incomplete file private until this.
        dest.set_permissions(fs::Permissions::from_mode(mode))?;
        dest.sync_all().map_err(Into::into)
    });
    if result.is_err() {
        drop(dest);
        let _ = fs::remove_file(to);
    }
    result
}
fn create_release_directory(path: &Path) -> Result<File> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    directory.set_permissions(fs::Permissions::from_mode(0o755))?;
    Ok(directory)
}

fn stage_bundle(bundle: &Path, stage: &Path, m: &crate::release::Manifest) -> Result<()> {
    let root = create_release_directory(stage)?;
    let art = stage.join("artifacts");
    let artifacts = create_release_directory(&art)?;
    for (path, size, _) in &m.files {
        copy_file(&bundle.join("artifacts").join(path), &art.join(path), Some(*size))?;
    }
    let meta = stage.join("metadata");
    let metadata = create_release_directory(&meta)?;
    for name in ["manifest.txt", "manifest.sig", "delegation.txt"] {
        copy_file(&bundle.join(name), &meta.join(name), None)?;
    }
    artifacts.sync_all()?;
    metadata.sync_all()?;
    root.sync_all()?;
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
    verify_staged_with_manifest_bytes(dir, trust, now).map(|(manifest, _, _)| manifest)
}

fn verify_staged_with_manifest_bytes(
    dir: &Path,
    trust: &Path,
    now: u64,
) -> Result<(crate::release::Manifest, Vec<u8>, crate::release::TrustStore)> {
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
    verify_rollback_with_manifest_bytes(root, n, trust).map(|(manifest, _, _)| manifest)
}

fn verify_rollback_with_manifest_bytes(
    root: &Path, n: u64, trust: &Path,
) -> Result<(crate::release::Manifest, Vec<u8>, crate::release::TrustStore)> {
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
    let verified = verify_staged_with_manifest_bytes(&dir, trust, at)?;
    if verified.0.number != n {
        bail!("release directory number differs from signed metadata");
    }
    Ok(verified)
}

// Signed manifest entries bind artifact bytes, not local executable modes.
fn verify_activation_executables(
    manifest: &crate::release::Manifest,
    artifacts: &Path,
    role: &str,
) -> Result<()> {
    for required in ["yrld", "yrl-update"] {
        if !manifest.files.iter().any(|(name, _, _)| name == required) {
            bail!("{role} missing required component: {required}");
        }
        let metadata = fs::symlink_metadata(artifacts.join(required))?;
        let mode = metadata.permissions().mode();
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || mode & 0o111 != 0o111
            || mode & 0o7022 != 0
        {
            bail!("unsafe {role} executable permissions: {required}");
        }
    }
    Ok(())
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
    trust_policy_sha256: [u8; 32],
    max_release: u64,
    time_floor: u64,
    metadata_expiry: u64,
    data_format: u32,
    daemon_length: u64,
    daemon_digest: [u8; 32],
}

impl VerifiedActivationSource {
    #[cfg(test)]
    pub(crate) fn test_evidence(
        release: u64,
        manifest_sha256: [u8; 32],
        ledger_sha256: [u8; 32],
        max_release: u64,
        time_floor: u64,
        metadata_expiry: u64,
        data_format: u32,
    ) -> Self {
        Self {
            release, manifest_sha256, ledger_sha256, max_release, time_floor, metadata_expiry,
            data_format, daemon_length: 0, daemon_digest: [0; 32], trust_policy_sha256: [0xcc; 32],
        }
    }

    pub fn release_identity(&self) -> (u64, [u8; 32]) {
        (self.release, self.manifest_sha256)
    }

    /// Identity of the policy that verified the signed source.
    pub fn trust_policy_sha256(&self) -> [u8; 32] {
        self.trust_policy_sha256
    }

    /// Signed length and digest of the expected yrld. These describe the
    /// verified release's artifact, not the current process or its role.
    pub(crate) fn daemon_artifact(&self) -> (u64, [u8; 32]) {
        (self.daemon_length, self.daemon_digest)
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
    let (source, _lock) = observe_activation_source_locked(trust, root, ledger, now)?;
    Ok(source)
}

fn observe_activation_source_locked(
    trust: &Path,
    root: &Path,
    ledger: &Path,
    now: u64,
) -> Result<(VerifiedActivationSource, File)> {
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
    let (manifest, signed_bytes, trust_used) =
        verify_staged_with_manifest_bytes(&release_dir(root, release), trust, now)?;
    if manifest.number != release {
        bail!("release directory number differs from signed metadata");
    }
    if manifest.platform != std::env::consts::OS || manifest.arch != std::env::consts::ARCH {
        bail!("signed source targets a different OS or architecture");
    }
    if manifest.data_target != state.data_format
        || !(manifest.data_min..=manifest.data_max).contains(&state.data_format)
    {
        bail!("signed source is incompatible with the installed data format");
    }
    verify_activation_executables(
        &manifest,
        &release_dir(root, release).join("artifacts"),
        "signed source",
    )?;
    let (_, daemon_length, daemon_digest) = manifest.files
        .iter()
        .find(|(name, _, _)| name == "yrld")
        .context("verified source has no daemon artifact")?;
    let source = VerifiedActivationSource {
        daemon_length: *daemon_length,
        daemon_digest: *daemon_digest,
        release,
        manifest_sha256: Sha256::digest(&signed_bytes).into(),
        trust_policy_sha256: trust_used.activation_policy_sha256(),
        ledger_sha256: Sha256::digest(bytes.as_bytes()).into(),
        max_release: state.max,
        time_floor: state.time_floor,
        metadata_expiry: state.metadata_expiry,
        data_format: state.data_format,
    };
    verify_held_activation_source(root, ledger, &lock, &source)?;
    Ok((source, lock))
}

// Tied to the existing shared ledger lock, not to an activation fence.
// This detects an inconsistent read; it is not proof of future quiescence.
fn verify_held_activation_source(
    root: &Path,
    ledger: &Path,
    lock: &File,
    source: &VerifiedActivationSource,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let pinned = lock.metadata()?;
    let require_same_lock = || -> Result<()> {
        let current = read_private(&ledger.join("lock"))?.metadata()?;
        if (pinned.dev(), pinned.ino()) != (current.dev(), current.ino()) {
            bail!("activation source update lock changed during preflight");
        }
        Ok(())
    };
    require_same_lock()?;
    if entry_exists(&ledger.join("transaction"))? {
        bail!("an update appeared during activation preflight");
    }
    let bytes = read_metadata(&ledger.join("state"))?;
    if <[u8; 32]>::from(Sha256::digest(bytes.as_bytes())) != source.ledger_sha256 {
        bail!("activation source ledger changed during preflight");
    }
    require_current(root, Some(source.release))?;
    require_same_lock()?;
    Ok(())
}

/// Excludes cooperating ordinary updater writes while the dedicated
/// bootstrap maintainer confirms a short selector publication. This
/// guard does not identify a coordinator image, own the maintenance
/// writer mutex, prove CLOSED, or grant authorization. Do not retain it
/// across manager, Audit, compatibility probes or other external waits.
#[must_use]
pub struct BootstrapLegacyQuiescence<'a> {
    root: &'a Path,
    ledger: &'a Path,
    lock: File,
    source: &'a VerifiedActivationSource,
    directories: [(u64, u64); 2],
}

fn bootstrap_legacy_directories(root: &Path, ledger: &Path) -> Result<[(u64, u64); 2]> {
    let identity = |path: &Path| -> Result<_> {
        check_dir(path)?;
        let m = fs::symlink_metadata(path)?;
        Ok((m.dev(), m.ino()))
    };
    Ok([identity(root)?, identity(ledger)?])
}

impl BootstrapLegacyQuiescence<'_> {
    pub fn reconfirm(&self) -> Result<()> {
        let directories = || bootstrap_legacy_directories(self.root, self.ledger);
        if directories()? != self.directories {
            bail!("ordinary updater directory changed during bootstrap observation");
        }
        verify_held_activation_source(self.root, self.ledger, &self.lock, self.source)?;
        if directories()? != self.directories {
            bail!("ordinary updater directory changed during bootstrap readback");
        }
        Ok(())
    }
}

/// Require the exact existing legacy source previously observed against
/// verified release trust. The legacy current pointer is consulted only
/// to exclude an ordinary update; it never chooses a bootstrap slot.
/// This reads no candidate artifact and creates no ledger or lock.
pub fn retain_bootstrap_legacy_quiescence<'a>(
    root: &'a Path, ledger: &'a Path, source: &'a VerifiedActivationSource,
) -> Result<BootstrapLegacyQuiescence<'a>> {
    let directories = bootstrap_legacy_directories(root, ledger)?;
    let lock = read_private(&ledger.join("lock")).context("existing ordinary updater lock required")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).context("ordinary updater is not quiescent");
    }
    let guard = BootstrapLegacyQuiescence { root, ledger, lock, source, directories };
    guard.reconfirm()?;
    Ok(guard)
}

/// Supplied by trusted bootstrap/recovery outside the ordinary release
/// pointer, never learned from the candidate bundle itself.
#[derive(Clone, Copy, Debug)]
pub struct StableCoordinatorReleasePin {
    pub number: u64,
    pub manifest_sha256: [u8; 32],
    pub trust_policy_sha256: [u8; 32],
    pub minimum_release: u64,
    pub time_floor: u64,
}

const STABLE_COORDINATOR_ARTIFACT: &str = "yrl-activation-coordinator";

/// Authentic artifact bytes under the existing release trust; not a
/// selector write, inode pin, schema compatibility or any launch authority.
#[must_use]
#[derive(Debug)]
pub struct VerifiedStableCoordinatorRelease {
    identity: (u64, [u8; 32]),
    artifact: (u64, [u8; 32]),
    trust_policy_sha256: [u8; 32],
    #[cfg(target_os = "linux")]
    recovery_claims_artifact: Option<(u64, [u8; 32])>,
}

impl VerifiedStableCoordinatorRelease {
    pub fn identity(&self) -> (u64, [u8; 32]) { self.identity }
    pub fn artifact(&self) -> (u64, [u8; 32]) { self.artifact }
    pub fn trust_policy_sha256(&self) -> [u8; 32] { self.trust_policy_sha256 }
    #[cfg(target_os = "linux")]
    pub(crate) fn recovery_claims_artifact(&self) -> Option<(u64, [u8; 32])> { self.recovery_claims_artifact }
}

/// Bootstrap metadata verification uses the existing signed release
/// format and delegated trust. The trusted caller supplies static
/// owner-controlled paths or an immutable snapshot, the expected
/// release identity and policy and a non-regressing floor. This is
/// independent of both current and the legacy updater's writable ledger.
/// It must not be called under the activation gate.
pub fn verify_stable_coordinator_release(
    bundle: &Path,
    trust: &Path,
    now: u64,
    expected: StableCoordinatorReleasePin,
) -> Result<VerifiedStableCoordinatorRelease> {
    use sha2::{Digest, Sha256};
    if expected.number == 0 || expected.number < expected.minimum_release || now < expected.time_floor {
        bail!("stable coordinator release is below the retained bootstrap floor");
    }
    check_dir(bundle)?;
    let (artifacts, manifest, signature, delegation) = bundle_paths(bundle);
    check_dir(&artifacts)?;
    for path in [&manifest, &signature, &delegation] {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o022 != 0
            || metadata.len() > 1024 * 1024
        {
            bail!("unsafe stable coordinator release metadata");
        }
    }
    let (release, bytes, trust) = crate::release::verify_release_with_manifest_bytes(
        &artifacts, &manifest, &signature, &delegation, trust, now,
    )?;
    let manifest_sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let policy = trust.activation_policy_sha256();
    if release.number != expected.number || manifest_sha256 != expected.manifest_sha256
        || policy != expected.trust_policy_sha256
    {
        bail!("stable coordinator bundle differs from the independent bootstrap pin");
    }
    if release.platform != std::env::consts::OS || release.arch != std::env::consts::ARCH {
        bail!("stable coordinator bundle targets a different OS or architecture");
    }
    let (_, length, digest) = release.files.iter()
        .find(|(name, _, _)| name == STABLE_COORDINATOR_ARTIFACT)
        .context("stable coordinator release has no named coordinator artifact")?;
    if *length == 0 {
        bail!("stable coordinator artifact is empty");
    }
    Ok(VerifiedStableCoordinatorRelease {
        identity: (release.number, manifest_sha256),
        artifact: (*length, *digest),
        trust_policy_sha256: policy,
        #[cfg(target_os = "linux")]
        recovery_claims_artifact: release.files.iter()
            .find(|(name, _, _)| name == crate::activation_recovery_claims::ARTIFACT)
            .map(|(_, length, digest)| (*length, *digest)),
    })
}

/// Read-only observation of a newer signed bundle and a signed source,
/// checked against one quiescent owner-provided trust view. This is not a
/// transition intent or permission to write: the coordinator must pin the
/// staged bytes and obtain the durable intent ledger and exact Audit proof.
#[derive(Debug)]
pub struct VerifiedActivationUpgrade {
    source: VerifiedActivationSource,
    target_release: u64,
    target_manifest_sha256: [u8; 32],
    target_daemon_length: u64,
    target_daemon_digest: [u8; 32],
}

impl VerifiedActivationUpgrade {
    pub fn source(&self) -> &VerifiedActivationSource {
        &self.source
    }

    pub fn target_identity(&self) -> (u64, [u8; 32]) {
        (self.target_release, self.target_manifest_sha256)
    }

    pub(crate) fn target_daemon_artifact(&self) -> (u64, [u8; 32]) {
        (self.target_daemon_length, self.target_daemon_digest)
    }
}

/// For use before the close boundary only. The supplied paths must be
/// owner-controlled and quiescent (or stable snapshots); this runs no
/// candidate binary, creates none of these paths, and does not write state.
pub fn observe_activation_upgrade(
    bundle: &Path,
    trust: &Path,
    root: &Path,
    ledger: &Path,
    now: u64,
) -> Result<VerifiedActivationUpgrade> {
    observe_activation_upgrade_with(bundle, trust, root, ledger, now, || Ok(()))
}

fn observe_activation_upgrade_with(
    bundle: &Path,
    trust: &Path,
    root: &Path,
    ledger: &Path,
    now: u64,
    after_source: impl FnOnce() -> Result<()>,
) -> Result<VerifiedActivationUpgrade> {
    use sha2::{Digest, Sha256};
    let (source, lock) = observe_activation_source_locked(trust, root, ledger, now)?;
    // Keep the legacy shared lock through both verifications. No activation
    // lock is held, and the cooperating writer fails immediately if busy.
    after_source()?;
    check_dir(bundle)?;
    let (artifacts, manifest, signature, delegation) = bundle_paths(bundle);
    check_dir(&artifacts)?;
    for path in [&manifest, &signature, &delegation] {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o022 != 0
            || metadata.len() > 1024 * 1024
        {
            bail!("unsafe activation bundle metadata");
        }
    }
    let (target, signed_bytes, target_trust) = crate::release::verify_release_with_manifest_bytes(
        &artifacts, &manifest, &signature, &delegation, trust, now,
    )?;
    if target_trust.activation_policy_sha256() != source.trust_policy_sha256() {
        bail!("source and target were checked under different release trust policies");
    }
    if target.number <= source.max_release {
        bail!("candidate is not newer than the trusted release floor");
    }
    if target.platform != std::env::consts::OS || target.arch != std::env::consts::ARCH {
        bail!("candidate targets a different OS or architecture");
    }
    if target.data_target != source.data_format
        || !(target.data_min..=target.data_max).contains(&source.data_format)
    {
        bail!("candidate requires an unsupported data format change");
    }
    if target.expires < source.metadata_expiry {
        bail!("candidate metadata expiry regresses the trusted floor");
    }
    verify_activation_executables(&target, &artifacts, "candidate")?;
    let (_, target_daemon_length, target_daemon_digest) = target.files.iter()
        .find(|(name, _, _)| name == "yrld")
        .context("verified target has no daemon artifact")?;
    verify_held_activation_source(root, ledger, &lock, &source)?;
    Ok(VerifiedActivationUpgrade {
        source,
        target_daemon_length: *target_daemon_length,
        target_daemon_digest: *target_daemon_digest,
        target_release: target.number,
        target_manifest_sha256: Sha256::digest(&signed_bytes).into(),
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
    require_ordinary_update_mode()?;
    ensure_dir(root, 0o755)?;
    ensure_dir(&root.join("releases"), 0o755)?;
    let _lock = lock_ordinary_ledger(ledger)?;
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
    finish_activation_audit(root, ledger, &mut state, old, &tx, false, audit).await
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

const ACTIVATION_AUDIT_PENDING: &str = "YRL-UPDATE-ACTIVATION-AUDIT-2";
const ACTIVATION_AUDIT_PENDING_V1: &str = "YRL-UPDATE-ACTIVATION-AUDIT-1";

fn parse_pending_activation_audit_record(record: &str) -> Result<(u64, Option<u64>, &str)> {
    let parts: Vec<_> = record.split_whitespace().collect();
    let [kind, release, old, digest, tag] = parts.as_slice() else {
        bail!("invalid pending activation Audit record");
    };
    let (release_number, previous, manifest) =
        pending_apply(&["YRL-UPDATE-TXN-1", release, old, digest])?;
    if *kind != ACTIVATION_AUDIT_PENDING || tag.len() != 32
        || !tag.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("invalid pending activation Audit identity");
    }
    let mut nonce = [0; 16];
    hex::decode_to_slice(tag, &mut nonce)?;
    if nonce == [0; 16] || record != format!(
        "{ACTIVATION_AUDIT_PENDING} {release_number} {} {manifest} {tag}\n", opt(previous),
    ) {
        bail!("noncanonical pending activation Audit identity");
    }
    Ok((release_number, previous, manifest))
}

fn pending_activation_audit_event(record: &str) -> Result<Event> {
    let (release_number, _, _) = parse_pending_activation_audit_record(record)?;
    // Keep the legacy descriptive target. The public correlation tag
    // commits to the complete canonical intent, not just its nonce.
    use sha2::{Digest, Sha256};
    let correlation = Sha256::digest(record.as_bytes());
    Ok(Event::new("update_activate", LEVEL_NONE, RESULT_OK)
        .target(&format!("release={release_number}")).session(&correlation).request(release_number))
}

#[cfg(target_os = "linux")]
#[must_use]
pub struct CheckedActivationAuditIntent {
    event: Event,
    intent_sha256: [u8; 32],
}

/// Read-only computation from an independently retained intent copy. It
/// does not accept a replacement digest inferred from supplied bytes,
/// acquire the private updater ledger, or authorize clearing an intent.
#[cfg(target_os = "linux")]
pub fn verify_activation_audit_intent(
    bytes: &[u8], expected_sha256: [u8; 32],
) -> Result<CheckedActivationAuditIntent> {
    use sha2::{Digest, Sha256};
    if bytes.len() > 4096 || <[u8; 32]>::from(Sha256::digest(bytes)) != expected_sha256 {
        bail!("activation Audit intent does not match the retained digest");
    }
    let event = pending_activation_audit_event(std::str::from_utf8(bytes)?)?;
    Ok(CheckedActivationAuditIntent { event, intent_sha256: expected_sha256 })
}

#[cfg(target_os = "linux")]
impl CheckedActivationAuditIntent {
    /// Compare the independently pinned prior signer/segment/floor and
    /// terminal endpoint; a positive result observes the exact Security
    /// event but does not publish an approval or complete the updater.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_security_interval(
        &self, base: &Path, anchor_bytes: &[u8], anchor_sha256: [u8; 32], start_generation: u64,
        start: Option<(u64, [u8; 32])>, end: crate::auditsegments::ActiveCheckpointPin,
        signer: &crate::auditsign::Public,
    ) -> Result<crate::auditsegments::AuditReceiptWindow> {
        use crate::auditsegments as segments;
        let prior = segments::verify_preparation_anchor(anchor_bytes, signer, anchor_sha256, start)?;
        if prior.security_point().generation != start_generation {
            bail!("activation Audit interval uses a different retained segment");
        }
        segments::observe_security_receipt_window(base, &prior, end, signer,
            crate::auditlog::Source::Owner, &self.event)
    }
}

#[cfg(target_os = "linux")]
mod settlement;
#[cfg(target_os = "linux")]
pub use settlement::{
    inspect_activation_audit_settlement, ActivationAuditSettlementInspection,
    ActivationAuditSettlementPin, ObservedActivationAuditReceipt,
};

async fn attempt_activation_audit<F, Fut>(
    ledger: &Path, expected: &str, nonce: [u8; 16], dispatch: F,
) -> Result<std::result::Result<u64, AuditEventFailure>>
where
    F: FnOnce(Event) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<u64, AuditEventFailure>>,
{
    let path = ledger.join("transaction");
    if read_metadata(&path)? != expected {
        bail!("activation transaction changed before retaining the Audit intent");
    }
    let parts: Vec<_> = expected.split_whitespace().collect();
    let (release, old, manifest) = pending_apply(&parts)?;
    let retained = format!(
        "{ACTIVATION_AUDIT_PENDING} {release} {} {manifest} {}\n", opt(old), hex::encode(nonce),
    );
    let event = pending_activation_audit_event(&retained)?;
    // The marker is written before dispatch. If the rename is visible but
    // durability is uncertain, return without sending; recovery still
    // refuses the visible marker rather than deriving permission to retry.
    atomic(&path, retained.as_bytes()).context("cannot retain activation Audit intent")?;
    Ok(dispatch(event).await)
}

async fn finish_activation_audit(
    root: &Path, ledger: &Path, state: &mut State, old: Option<u64>, tx: &str,
    keep_retryable_if_not_sent: bool, audit: &crate::audit::AuditClient,
) -> Result<()> {
    let mut nonce = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    match attempt_activation_audit(ledger, tx, nonce, |event| audit.record_critical_classified(event)).await? {
        // Keep the legacy ACK contract. This is not a verified CP4
        // checkpoint and cannot be fed into a managed serving decision.
        Ok(_) => clear_transaction(ledger),
        Err(error @ AuditEventFailure::BeforeSend(_)) => {
            switch(root, old)?;
            state.current = old;
            state.previous = None;
            save_state(ledger, state)?;
            if keep_retryable_if_not_sent {
                atomic(&ledger.join("transaction"), tx.as_bytes())?;
            } else {
                clear_transaction(ledger)?;
            }
            Err(error.into_error())
        }
        Err(error @ AuditEventFailure::Unconfirmed(_)) => {
            // Neither automatic rollback nor automatic retry resolves the
            // already-published release and possibly persisted Audit event.
            // Preserve the actual pointer, ledger floor and pending intent.
            Err(error.into_error().context("activation Audit is unresolved; retain the transaction and verify the journal before manual recovery"))
        }
    }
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
    require_ordinary_update_mode()?;
    check_dir(root)?;
    check_dir(&root.join("releases"))?;
    let _lock = lock_ordinary_ledger(ledger)?;
    let tx = read_metadata(&ledger.join("transaction"))?;
    let f: Vec<_> = tx.split_whitespace().collect();
    if f.first() == Some(&ACTIVATION_AUDIT_PENDING_V1) {
        bail!("older activation Audit intent still requires independent reconciliation; no automatic replay");
    }
    if f.first() == Some(&ACTIVATION_AUDIT_PENDING) {
        pending_activation_audit_event(&tx)?;
        bail!("activation Audit is unresolved; retained intent must be reconciled without a new dispatch");
    }
    if f.first() == Some(&ROLLBACK_AUDIT_PENDING) {
        pending_rollback_audit_event(&tx)?;
        bail!("rollback Audit is unresolved; retained intent must be reconciled without a new dispatch");
    }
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
    finish_activation_audit(root, ledger, &mut state, old, &tx, true, audit).await
}

pub async fn rollback(
    trust: &Path,
    root: &Path,
    ledger: &Path,
    yrl_state: &Path,
    audit: &crate::audit::AuditClient,
) -> Result<()> {
    require_ordinary_update_mode()?;
    check_dir(root)?;
    check_dir(&root.join("releases"))?;
    let _lock = lock_ordinary_ledger(ledger)?;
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
    let mut nonce = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    prepare_rollback_audit(ledger, source, target, state.max, digest.as_str(), nonce,
        |event| audit.record_critical_classified(event)).await?;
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

const ROLLBACK_AUDIT_PENDING: &str = "YRL-UPDATE-ROLLBACK-AUDIT-1";

fn parse_pending_rollback_audit_record(record: &str) -> Result<(u64, u64, u64, &str)> {
    let parts: Vec<_> = record.split_whitespace().collect();
    let [kind, source, target, max, digest, tag] = parts.as_slice() else {
        bail!("invalid pending rollback Audit record");
    };
    let (source, target, max): (u64, u64, u64) = (source.parse()?, target.parse()?, max.parse()?);
    pending_digest(digest)?;
    let mut nonce = [0; 16];
    hex::decode_to_slice(tag, &mut nonce)?;
    if *kind != ROLLBACK_AUDIT_PENDING || target >= source || source > max
        || nonce == [0; 16] || record != format!(
            "{ROLLBACK_AUDIT_PENDING} {source} {target} {max} {digest} {}\n", hex::encode(nonce),
        )
    {
        bail!("noncanonical pending rollback Audit identity");
    }
    Ok((source, target, max, digest))
}

fn pending_rollback_audit_event(record: &str) -> Result<Event> {
    let (_, target, _, _) = parse_pending_rollback_audit_record(record)?;
    use sha2::{Digest, Sha256};
    let correlation = Sha256::digest(record.as_bytes());
    Ok(Event::new("update_rollback", LEVEL_NONE, RESULT_OK)
        .target(&format!("release={target}")).session(&correlation).request(target))
}

/// Independent diagnosis of an already retained rollback intent. This
/// observes a signed interval only; it cannot clear, retry, or finish it.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn observe_rollback_audit_receipt(
    intent: &[u8], intent_sha256: [u8; 32], base: &Path,
    anchor: &[u8], anchor_sha256: [u8; 32], start_generation: u64,
    start: Option<(u64, [u8; 32])>, end: crate::auditsegments::ActiveCheckpointPin,
    signer: &crate::auditsign::Public,
) -> Result<crate::auditsegments::AuditReceiptWindow> {
    use crate::auditsegments as segments;
    use sha2::{Digest, Sha256};
    if intent.len() > 4096 || <[u8; 32]>::from(Sha256::digest(intent)) != intent_sha256 {
        bail!("rollback Audit intent does not match the retained digest");
    }
    let event = pending_rollback_audit_event(std::str::from_utf8(intent)?)?;
    let prior = segments::verify_preparation_anchor(anchor, signer, anchor_sha256, start)?;
    if prior.security_point().generation != start_generation {
        bail!("rollback Audit interval uses a different retained segment");
    }
    segments::observe_security_receipt_window(base, &prior, end, signer,
        crate::auditlog::Source::Owner, &event)
}

#[cfg(target_os = "linux")]
mod rollback_inspection;
#[cfg(target_os = "linux")]
pub use rollback_inspection::{
    inspect_rollback_audit_installation, observe_exact_rollback_audit_receipt,
    ObservedRollbackAuditReceipt, RollbackAuditInstallationInspection, RollbackAuditInstallationPin,
};

/// Called with the existing exclusive updater ledger lock. A pending
/// intent is never a marker that recovery can use to switch releases.
async fn prepare_rollback_audit<F, Fut>(
    ledger: &Path, source: u64, target: u64, max: u64, digest: &str, nonce: [u8; 16], dispatch: F,
) -> Result<()>
where
    F: FnOnce(Event) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<u64, AuditEventFailure>>,
{
    let path = ledger.join("transaction");
    if entry_exists(&path)? {
        bail!("rollback transaction already exists; reconcile it before dispatch");
    }
    let pending = format!(
        "{ROLLBACK_AUDIT_PENDING} {source} {target} {max} {digest} {}\n", hex::encode(nonce),
    );
    let event = pending_rollback_audit_event(&pending)?;
    atomic(&path, pending.as_bytes()).context("cannot retain rollback Audit intent")?;
    let result = dispatch(event).await;
    if read_metadata(&path)? != pending {
        bail!("retained rollback Audit intent changed; no switch authorized");
    }
    match result {
        // Preserve the ordinary rollback contract. The legacy ACK is
        // not independent CP4 checkpoint evidence or a managed permit.
        Ok(_) => begin_rollback(ledger, source, target, max, digest),
        Err(error @ AuditEventFailure::BeforeSend(_)) => {
            clear_transaction(ledger)?;
            Err(error.into_error())
        }
        Err(error @ AuditEventFailure::Unconfirmed(_)) => Err(error.into_error()
            .context("rollback Audit is unresolved; retain the transaction and verify the journal before manual recovery")),
    }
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
    #[cfg(target_os = "linux")]
    fn legacy_update_mode_refuses_existing_or_indeterminate_layout_before_ledger() {
        let d = tempfile::tempdir().unwrap();
        let layout = d.path().join("activation");
        let ledger = d.path().join("ledger");
        assert!(require_legacy_layout_absent(&layout).is_ok());
        fs::create_dir(&layout).unwrap();
        assert!(lock_ordinary_ledger_at(&ledger, &layout).is_err());
        assert!(!ledger.exists(), "refusal must precede ledger creation");
        fs::remove_dir(&layout).unwrap();
        fs::write(&layout, b"synthetic invalid layout").unwrap();
        assert!(lock_ordinary_ledger_at(&ledger, &layout).is_err());
        assert_eq!(fs::read(&layout).unwrap(), b"synthetic invalid layout");
        assert!(!ledger.exists());
        fs::remove_file(&layout).unwrap();
        std::os::unix::fs::symlink(d.path().join("absent"), &layout).unwrap();
        assert!(lock_ordinary_ledger_at(&ledger, &layout).is_err());
        assert!(fs::symlink_metadata(&layout).unwrap().file_type().is_symlink());
        assert!(!ledger.exists());
        fs::remove_file(&layout).unwrap();
        assert!(require_legacy_layout_absent(&layout.join("child")).is_err());
        let locked = lock_ordinary_ledger_at(&ledger, &layout).unwrap();
        assert!(lock_ordinary_ledger_at(&ledger, &layout).is_err());
        drop(locked);
        assert!(lock_ordinary_ledger_at(&ledger, &layout).is_ok());
        let lock_bytes = fs::read(ledger.join("lock")).unwrap();
        let before = fs::metadata(ledger.join("lock")).unwrap();
        fs::create_dir(&layout).unwrap();
        assert!(lock_ordinary_ledger_at(&ledger, &layout).is_err());
        let after = fs::metadata(ledger.join("lock")).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert_eq!(lock_bytes, fs::read(ledger.join("lock")).unwrap());
        assert!(!ledger.join("state").exists());

        // Simulate the layout appearing at the boundary, with no real
        // managed installation or another operating process involved.
        fs::remove_dir(&layout).unwrap();
        let err = lock_ordinary_ledger_with(&ledger, &layout, |path| {
            let lock = lock_ledger(path)?;
            fs::create_dir(&layout)?;
            Ok(lock)
        }).unwrap_err();
        assert!(err.to_string().contains("managed activation layout exists"));
        assert!(!ledger.join("state").exists());
        assert!(lock_ledger(&ledger).is_ok(), "refusal releases existing lock");
    }

    #[test]
    fn release_staging_permissions_do_not_depend_on_a_private_umask() {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--ignored", "--exact", "update::tests::release_private_umask_child"])
            .env("YRL_TEST_STAGE_PRIVATE_UMASK", "1")
            .stdin(Stdio::null());
        // Set only the child's process umask. Do not change it for
        // unrelated tests or any installed service.
        unsafe { command.pre_exec(|| { libc::umask(0o077); Ok(()) }); }
        let status = command.status().unwrap();
        assert!(status.success());
    }

    #[test]
    #[ignore = "fixture child with a process-local umask"]
    fn release_private_umask_child() {
        assert_eq!(std::env::var("YRL_TEST_STAGE_PRIVATE_UMASK").as_deref(), Ok("1"));
        let d = tempfile::tempdir().unwrap();
        let bundle = d.path().join("bundle");
        fs::create_dir(&bundle).unwrap();
        fs::create_dir(bundle.join("artifacts")).unwrap();
        let payload = b"synthetic release artifact";
        let files = ["yrld", "yrl-update", "public-note"];
        for name in files {
            let path = bundle.join("artifacts").join(name);
            fs::write(&path, payload).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(
                if name == "public-note" { 0o600 } else { 0o700 })).unwrap();
        }
        let manifest = crate::release::Manifest {
            number: 2, version: "fixture".into(), platform: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(), data_min: 1, data_max: 1, data_target: 1,
            created: 1, expires: 2, delegation: 1,
            files: files.into_iter().map(|name|
                (name.into(), payload.len() as u64, *blake3::hash(payload).as_bytes())).collect(),
        };
        for name in ["manifest.txt", "manifest.sig", "delegation.txt"] {
            fs::write(bundle.join(name), b"synthetic metadata").unwrap();
        }
        let stage = d.path().join("stage");
        stage_bundle(&bundle, &stage, &manifest).unwrap();
        for path in [&stage, &stage.join("artifacts"), &stage.join("metadata")] {
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o7777, 0o755);
        }
        for path in ["artifacts/yrld", "artifacts/yrl-update"] {
            assert_eq!(fs::metadata(stage.join(path)).unwrap().permissions().mode() & 0o7777, 0o755);
        }
        for path in ["metadata/manifest.txt", "metadata/manifest.sig", "metadata/delegation.txt", "artifacts/public-note"] {
            assert_eq!(fs::metadata(stage.join(path)).unwrap().permissions().mode() & 0o7777, 0o644);
        }
        verify_activation_executables(&manifest, &stage.join("artifacts"), "fixture").unwrap();
    }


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

    #[tokio::test]
    async fn activation_audit_retains_intent_before_dispatch_and_recovery_does_not_repeat() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        ensure_dir(&root, 0o700).unwrap();
        ensure_dir(&root.join("releases"), 0o700).unwrap();
        ensure_dir(&ledger, 0o700).unwrap();
        switch(&root, Some(9)).unwrap();
        let state = State { current: Some(9), previous: Some(2), max: 9, time_floor: 7, ..State::default() };
        save_state(&ledger, &state).unwrap();
        let tx = format!("YRL-UPDATE-TXN-1 9 2 {}\n", "a".repeat(64));
        let path = ledger.join("transaction");
        atomic(&path, tx.as_bytes()).unwrap();
        let unknown = attempt_activation_audit(&ledger, &tx, [5; 16], |event| {
            let pending = read_metadata(&path).unwrap();
            assert!(pending.starts_with(ACTIVATION_AUDIT_PENDING));
            assert_eq!(pending_activation_audit_event(&pending).unwrap(), event);
            assert_eq!(event.session.len(), 32);
            async { Err(AuditEventFailure::Unconfirmed(anyhow::anyhow!("synthetic response loss"))) }
        }).await.unwrap();
        assert!(matches!(unknown, Err(AuditEventFailure::Unconfirmed(_))));
        let retained = fs::read(&path).unwrap();
        let forbidden = attempt_activation_audit(&ledger, &tx, [6; 16], |_| async {
            panic!("a retained activation intent must not send another event");
        }).await;
        assert!(forbidden.is_err());
        let client = crate::audit::AuditClient::new(
            d.path().join("unused.sock"), crate::keys::generate(), vec![0; 32],
        );
        let error = recover(&d.path().join("missing-trust"), &root, &ledger, d.path(), 7, &client).await.unwrap_err();
        assert!(error.to_string().contains("retained intent must be reconciled"));
        assert_eq!(fs::read(&path).unwrap(), retained);
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(9)));
        assert_eq!(load_state(&ledger).unwrap().encode(), state.encode());
    }

    #[tokio::test]
    async fn activation_audit_refuses_dispatch_when_marker_cannot_be_published() {
        let d = tempfile::tempdir().unwrap();
        let tx = format!("YRL-UPDATE-TXN-1 3 - {}\n", "b".repeat(64));
        let path = d.path().join("transaction");
        atomic(&path, tx.as_bytes()).unwrap();
        let conflict = path.with_extension(format!("tmp-{}", std::process::id()));
        fs::write(&conflict, b"case-owned conflicting stage").unwrap();
        let result = attempt_activation_audit(d.path(), &tx, [7; 16], |_| async {
            panic!("a failed durable marker must not permit dispatch");
        }).await;
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), tx.as_bytes());
        assert_eq!(fs::read(&conflict).unwrap(), b"case-owned conflicting stage");
    }

    #[tokio::test]
    async fn activation_audit_finish_preserves_unknown_and_accepts_only_the_legacy_ack() {
        use crate::audit::{decode_event, AuditClient, AuditService, AUDIT_ACK, AUDIT_EVENT};
        use crate::auditlog::Source;
        use crate::keys::Authorized;
        use crate::session::{read_msg, server_handshake, write_msg, REKEY_EVERY};
        use crate::wire::Frame;
        use tokio::net::UnixListener;
        for reply in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let root = d.path().join("install");
            let ledger = d.path().join("ledger");
            ensure_dir(&root, 0o700).unwrap();
            ensure_dir(&root.join("releases"), 0o700).unwrap();
            ensure_dir(&ledger, 0o700).unwrap();
            switch(&root, Some(9)).unwrap();
            let mut state = State { current: Some(9), previous: Some(2), max: 9, time_floor: 7, ..State::default() };
            save_state(&ledger, &state).unwrap();
            let tx = format!("YRL-UPDATE-TXN-1 9 2 {}\n", "a".repeat(64));
            let path = ledger.join("transaction");
            atomic(&path, tx.as_bytes()).unwrap();
            let socket = d.path().join("audit.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let client_key = crate::keys::generate();
            let server_key = crate::keys::generate();
            let auth = [Authorized { public: client_key.public.clone(), label: "fixture".into(), rights: vec![] }];
            let client = AuditClient::new(socket, client_key, server_key.public.clone());
            let writer = AuditService::open(d.path(), 100).unwrap();
            let peer = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (mut sec, _) = server_handshake(&mut stream, &server_key, &auth, REKEY_EVERY).await.unwrap();
                let frame = sec.open(&read_msg(&mut stream).await.unwrap()).unwrap();
                assert_eq!(frame.kind, AUDIT_EVENT);
                let actual = decode_event(&frame.payload).unwrap();
                let intent = read_metadata(&path).unwrap();
                assert_eq!(pending_activation_audit_event(&intent).unwrap(), actual);
                let seq = writer.append(Source::Owner, actual).unwrap();
                writer.seal().unwrap();
                if reply {
                    let ack = sec.seal(&Frame::new(AUDIT_ACK, 0, seq.to_be_bytes().to_vec())).unwrap();
                    write_msg(&mut stream, &ack).await.unwrap();
                }
                intent
            };
            let (result, retained) = tokio::time::timeout(Duration::from_secs(8), async {
                tokio::join!(finish_activation_audit(&root, &ledger, &mut state, Some(2), &tx, false, &client), peer)
            }).await.unwrap();
            if reply {
                assert!(result.is_ok());
                assert!(!path.exists());
            } else {
                assert!(result.unwrap_err().to_string().contains("activation Audit is unresolved"));
                drop(writer);
                assert!(recover(d.path(), &root, &ledger, d.path(), 7, &client).await.is_err());
                assert_eq!(read_metadata(&path).unwrap(), retained);
                assert!(tokio::time::timeout(Duration::from_millis(30), listener.accept()).await.is_err());
            }
            assert_eq!(active_pointer(&root).unwrap(), Some(pointer(9)));
            assert_eq!(load_state(&ledger).unwrap().encode(), state.encode());
        }
    }

    #[tokio::test]
    async fn activation_audit_finish_restores_old_pointer_only_for_proven_no_send() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        ensure_dir(&root, 0o700).unwrap();
        ensure_dir(&ledger, 0o700).unwrap();
        let tx = format!("YRL-UPDATE-TXN-1 9 2 {}\n", "a".repeat(64));
        let path = ledger.join("transaction");
        let client = crate::audit::AuditClient::new(
            d.path().join("unavailable.sock"), crate::keys::generate(), vec![0; 32],
        );
        for retryable in [false, true] {
            switch(&root, Some(9)).unwrap();
            let mut state = State { current: Some(9), previous: Some(2), max: 9, time_floor: 7, ..State::default() };
            save_state(&ledger, &state).unwrap();
            atomic(&path, tx.as_bytes()).unwrap();
            let result = finish_activation_audit(&root, &ledger, &mut state, Some(2), &tx, retryable, &client).await;
            assert_eq!(result.unwrap_err().to_string(), "Audit event was not sent");
            assert_eq!(active_pointer(&root).unwrap(), Some(pointer(2)));
            assert_eq!(load_state(&ledger).unwrap().max, 9);
            if retryable {
                assert_eq!(read_metadata(&path).unwrap(), tx);
            } else {
                assert!(!path.exists());
            }
        }
    }

    #[tokio::test]
    async fn activation_audit_survives_updater_sigkill_after_append_before_reply() {
        use crate::audit::{decode_event, AuditClient, AuditService, AUDIT_EVENT};
        use crate::auditlog::Source;
        use crate::keys::Authorized;
        use crate::session::{read_msg, server_handshake, REKEY_EVERY};
        use std::{os::unix::process::ExitStatusExt, process::Child};
        use tokio::net::UnixListener;

        struct FixtureProcess(Child);
        impl Drop for FixtureProcess {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        let root = base.join("install");
        let ledger = base.join("ledger");
        ensure_dir(&root, 0o700).unwrap();
        ensure_dir(&root.join("releases"), 0o700).unwrap();
        ensure_dir(&ledger, 0o700).unwrap();
        switch(&root, Some(9)).unwrap();
        let state = State { current: Some(9), previous: Some(2), max: 9, time_floor: 7, ..State::default() };
        save_state(&ledger, &state).unwrap();
        let tx = format!("YRL-UPDATE-TXN-1 9 2 {}\n", "a".repeat(64));
        let path = ledger.join("transaction");
        atomic(&path, tx.as_bytes()).unwrap();
        let client_dir = base.join("fixture-client");
        ensure_dir(&client_dir, 0o700).unwrap();
        let client_key = crate::keys::init(&client_dir).unwrap();
        let server_key = crate::keys::generate();
        let socket = base.join("audit.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let auth = [Authorized { public: client_key.public.clone(), label: "fixture".into(), rights: vec![] }];
        let writer = AuditService::open(base, 100).unwrap();
        fs::write(base.join("fixture-audit.pub"), hex::encode(&server_key.public)).unwrap();
        let mut child = FixtureProcess(Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "update::tests::activation_audit_sigkill_child"])
            .env("YRL_TEST_UPDATER_AUDIT_CRASH_BASE", base)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
        let intent = tokio::time::timeout(Duration::from_secs(8), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (mut sec, _) = server_handshake(&mut stream, &server_key, &auth, REKEY_EVERY).await.unwrap();
            let frame = sec.open(&read_msg(&mut stream).await.unwrap()).unwrap();
            assert_eq!(frame.kind, AUDIT_EVENT);
            let actual = decode_event(&frame.payload).unwrap();
            let retained = read_metadata(&path).unwrap();
            assert_eq!(pending_activation_audit_event(&retained).unwrap(), actual);
            assert!(lock_ledger(&ledger).is_err(), "child owns the update ledger during dispatch");
            writer.append(Source::Owner, actual).unwrap();
            writer.seal().unwrap();
            // The updater never gets a response: kill the known synthetic
            // child while this peer still owns the live connection.
            child.0.kill().unwrap();
            assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
            drop(stream);
            retained
        }).await.unwrap();
        drop(writer);
        drop(lock_ledger(&ledger).unwrap());
        let client = AuditClient::new(socket, client_key, server_key.public);
        assert!(recover(base, &root, &ledger, base, 7, &client).await
            .unwrap_err().to_string().contains("retained intent must be reconciled"));
        assert!(tokio::time::timeout(Duration::from_millis(30), listener.accept()).await.is_err());
        assert_eq!(read_metadata(&path).unwrap(), intent);
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(9)));
        assert_eq!(load_state(&ledger).unwrap().encode(), state.encode());
    }

    #[tokio::test]
    #[ignore = "spawn only from the isolated updater Audit SIGKILL fixture"]
    async fn activation_audit_sigkill_child() {
        let base = PathBuf::from(std::env::var_os("YRL_TEST_UPDATER_AUDIT_CRASH_BASE").expect("fixture base"));
        let root = base.join("install");
        let ledger = base.join("ledger");
        let _hold = lock_ledger(&ledger).unwrap();
        let mut state = load_state(&ledger).unwrap();
        let tx = read_metadata(&ledger.join("transaction")).unwrap();
        let audit_public = hex::decode(fs::read_to_string(base.join("fixture-audit.pub")).unwrap()).unwrap();
        let client_key = crate::keys::load(&base.join("fixture-client")).unwrap();
        let client = crate::audit::AuditClient::new(base.join("audit.sock"), client_key, audit_public);
        finish_activation_audit(&root, &ledger, &mut state, Some(2), &tx, false, &client).await.unwrap();
        panic!("the fixture child was not stopped before the reply");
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

    #[tokio::test]
    async fn rollback_audit_pending_is_not_authority_and_never_redispatches() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        ensure_dir(&root, 0o700).unwrap();
        ensure_dir(&root.join("releases"), 0o700).unwrap();
        ensure_dir(&ledger, 0o700).unwrap();
        switch(&root, Some(9)).unwrap();
        let state = State { current: Some(9), previous: Some(2), max: 10, ..State::default() };
        save_state(&ledger, &state).unwrap();
        let path = ledger.join("transaction");
        let digest = "a".repeat(64);
        let refused = prepare_rollback_audit(&ledger, 9, 2, 10, &digest, [5; 16], |event| {
            let pending = read_metadata(&path).unwrap();
            assert!(pending.starts_with(ROLLBACK_AUDIT_PENDING));
            assert_eq!(pending_rollback_audit_event(&pending).unwrap(), event);
            assert_ne!(pending_rollback_audit_event(&pending.replace("9 2 10", "9 2 11")).unwrap(), event);
            async { Err(AuditEventFailure::Unconfirmed(anyhow::anyhow!("synthetic uncertain outcome"))) }
        }).await.unwrap_err();
        assert!(refused.to_string().contains("rollback Audit is unresolved"));
        let retained = fs::read(&path).unwrap();
        assert!(prepare_rollback_audit(&ledger, 9, 2, 10, &digest, [6; 16], |_| async {
            panic!("existing intent must not send")
        }).await.is_err());
        let client = crate::audit::AuditClient::new(
            d.path().join("unused.sock"), crate::keys::generate(), vec![0; 32],
        );
        let error = recover(&d.path().join("missing-trust"), &root, &ledger, d.path(), 7, &client).await.unwrap_err();
        assert!(error.to_string().contains("retained intent must be reconciled"));
        assert_eq!(fs::read(&path).unwrap(), retained);
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(9)));
        assert_eq!(load_state(&ledger).unwrap().encode(), state.encode());
    }

    #[tokio::test]
    async fn rollback_audit_only_known_outcomes_change_the_pending_marker() {
        let d = tempfile::tempdir().unwrap();
        let ledger = d.path();
        let digest = "b".repeat(64);
        let path = ledger.join("transaction");
        assert!(prepare_rollback_audit(ledger, 9, 2, 10, &digest, [0; 16], |_| async {
            panic!("invalid intent must not send")
        }).await.is_err());
        assert!(!entry_exists(&path).unwrap());
        assert!(prepare_rollback_audit(ledger, 9, 2, 10, &digest, [5; 16], |_| async {
            Err(AuditEventFailure::BeforeSend(anyhow::anyhow!("synthetic definitely not sent")))
        }).await.is_err());
        assert!(!entry_exists(&path).unwrap());
        prepare_rollback_audit(ledger, 9, 2, 10, &digest, [6; 16], |_| async { Ok(7) }).await.unwrap();
        assert_eq!(read_metadata(&path).unwrap(), format!("YRL-UPDATE-ROLLBACK-1 9 2 10 {digest}\n"));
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
    fn activation_coordinator_legacy_quiescence_is_held_without_choosing_the_selector() {
        use sha2::{Digest, Sha256};
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("install");
        let ledger = d.path().join("ledger");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&ledger).unwrap();
        let state = State { max: 1, current: Some(1), time_floor: 25, metadata_expiry: 90, ..State::default() };
        let bytes = state.encode();
        atomic(&ledger.join("state"), &bytes).unwrap();
        switch(&root, Some(1)).unwrap();
        let source = VerifiedActivationSource::test_evidence(
            1, [0x33; 32], Sha256::digest(&bytes).into(), 1, 25, 90, 1,
        );
        let read = || retain_bootstrap_legacy_quiescence(&root, &ledger, &source);
        assert!(read().is_err());
        assert!(!ledger.join("lock").exists());
        let ordinary = lock_ledger(&ledger).unwrap();
        assert!(read().is_err());
        drop(ordinary);
        let guard = read().unwrap();
        assert!(lock_ledger(&ledger).is_err());
        guard.reconfirm().unwrap();
        let changed = State { time_floor: 26, ..state }.encode();
        atomic(&ledger.join("state"), &changed).unwrap();
        assert!(guard.reconfirm().is_err());
        assert_eq!(fs::read(ledger.join("state")).unwrap(), changed);
        atomic(&ledger.join("state"), &bytes).unwrap();
        guard.reconfirm().unwrap();
        let other = d.path().join("original-ledger");
        fs::rename(&ledger, &other).unwrap();
        fs::create_dir(&ledger).unwrap();
        assert!(guard.reconfirm().unwrap_err().to_string().contains("directory changed"));
        fs::remove_dir(&ledger).unwrap();
        fs::rename(&other, &ledger).unwrap();
        guard.reconfirm().unwrap();
        drop(guard);
        let ordinary = lock_ledger(&ledger).unwrap();
        drop(ordinary);
        assert_eq!(fs::read(ledger.join("state")).unwrap(), bytes);
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(1)));
    }

    #[test]
    fn activation_coordinator_has_a_signed_artifact_independent_of_current() {
        use crate::release::*;
        use sha2::{Digest, Sha256};
        let d = tempfile::tempdir().unwrap();
        let trust = d.path().join("trust");
        let bundle = d.path().join("bootstrap-bundle");
        let artifacts = bundle.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let (root_key, root_pub) = (d.path().join("root.key"), d.path().join("root.pub"));
        let (signer, signer_pub) = (d.path().join("delegate.key"), d.path().join("delegate.pub"));
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &trust).unwrap();
        generate_key(&signer, &signer_pub).unwrap();
        let (manifest, signature, delegation) =
            (bundle.join("manifest.txt"), bundle.join("manifest.sig"), bundle.join("delegation.txt"));
        delegate(&trust, &root_key, &signer_pub, 1, 1, 200, 1, 8, &delegation).unwrap();
        let write_manifest = |arch: &str| {
            for file in [&manifest, &signature] {
                if file.exists() { fs::remove_file(file).unwrap(); }
            }
            create_manifest(&artifacts, 4, "1", std::env::consts::OS, arch,
                1, 1, 1, 10, 100, 1, &manifest).unwrap();
            sign_manifest(&manifest, &delegation, &signer, &signature, &trust).unwrap();
            StableCoordinatorReleasePin {
                number: 4, manifest_sha256: Sha256::digest(fs::read(&manifest).unwrap()).into(),
                trust_policy_sha256: load_trust(&trust).unwrap().activation_policy_sha256(),
                minimum_release: 3, time_floor: 20,
            }
        };
        let payload = b"synthetic dedicated coordinator bytes";
        let image = artifacts.join(STABLE_COORDINATOR_ARTIFACT);
        fs::write(&image, payload).unwrap();
        let pin = write_manifest(std::env::consts::ARCH);
        let verify = |now, expected| verify_stable_coordinator_release(&bundle, &trust, now, expected);
        let checked = verify(30, pin).unwrap();
        assert_eq!(checked.identity(), (4, pin.manifest_sha256));
        assert_eq!(checked.artifact(), (payload.len() as u64, *blake3::hash(payload).as_bytes()));
        assert_eq!(checked.trust_policy_sha256(), pin.trust_policy_sha256);
        assert!(verify(19, pin).is_err());
        assert!(verify(101, pin).is_err());
        assert!(verify(30, StableCoordinatorReleasePin { minimum_release: 5, ..pin }).is_err());
        assert!(verify(30, StableCoordinatorReleasePin { trust_policy_sha256: [0; 32], ..pin }).is_err());
        assert!(verify(30, StableCoordinatorReleasePin { manifest_sha256: [0; 32], ..pin }).is_err());
        assert!(verify(30, write_manifest("unsupported-test-architecture")).is_err());
        let signed = write_manifest(std::env::consts::ARCH);
        fs::write(&image, b"changed artificial bytes").unwrap();
        assert!(verify(30, signed).is_err());
        fs::rename(&image, artifacts.join("yrld")).unwrap();
        assert!(verify(30, write_manifest(std::env::consts::ARCH)).is_err());
        assert!(!d.path().join("current").exists());
    }

    #[test]
    fn activation_upgrade_requires_a_newer_compatible_signed_and_executable_bundle() {
        use crate::release::*;
        use sha2::{Digest,Sha256};
        let d = tempfile::tempdir().unwrap();
        let root=d.path().join("install");
        let ledger=d.path().join("ledger");
        let trust=d.path().join("trust");
        let source=release_dir(&root,1);
        let source_metadata=source.join("metadata");
        let bundle=d.path().join("bundle");
        let (root_key,root_pub)=(d.path().join("root.key"),d.path().join("root.pub"));
        let (signer,signer_pub)=(d.path().join("delegate.key"),d.path().join("delegate.pub"));
        generate_key(&root_key,&root_pub).unwrap();
        init_trust(&root_pub,&trust).unwrap();
        generate_key(&signer,&signer_pub).unwrap();
        for dirs in [&source,&bundle] {
            let artifacts=dirs.join("artifacts");
            fs::create_dir_all(&artifacts).unwrap();
            for name in ["yrld","yrl-update"] {
                let path=artifacts.join(name);
                fs::write(&path,format!("synthetic {name}")).unwrap();
                fs::set_permissions(path,fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        fs::create_dir(&source_metadata).unwrap();
        for metadata in [&source_metadata,&bundle] {
            delegate(&trust,&root_key,&signer_pub,1,1,200,1,5,&metadata.join("delegation.txt")).unwrap();
        }
        let sign = |base:&Path, meta:&Path, number:u64, arch:&str, data:u32, expiry:u64| {
            let manifest=meta.join("manifest.txt");
            let cert=meta.join("delegation.txt");
            // The product signer is create-only. Each case rotates only
            // these fixture outputs inside this test's TempDir.
            for path in [&manifest, &meta.join("manifest.sig")] {
                if path.exists() {
                    fs::remove_file(path).unwrap();
                }
            }
            create_manifest(&base.join("artifacts"),number,"1",std::env::consts::OS,arch,
                data,data,data,10,expiry,1,&manifest).unwrap();
            sign_manifest(&manifest,&cert,&signer,&meta.join("manifest.sig"),&trust).unwrap();
        };
        let arch=std::env::consts::ARCH;
        let target_yrld = b"different candidate synthetic yrld";
        fs::write(bundle.join("artifacts/yrld"), target_yrld).unwrap();
        sign(&source,&source_metadata,1,arch,1,90);
        fs::create_dir(&ledger).unwrap();
        let ledger_bytes=State {max:2,current:Some(1),time_floor:25,metadata_expiry:90,..State::default()}.encode();
        atomic(&ledger.join("state"),&ledger_bytes).unwrap();
        drop(lock_ledger(&ledger).unwrap());
        switch(&root,Some(1)).unwrap();
        let observe=|| observe_activation_upgrade(&bundle,&trust,&root,&ledger,30);
        sign(&bundle,&bundle,3,arch,1,100);
        let verified=observe().unwrap();
        let exact: [u8;32]=Sha256::digest(fs::read(bundle.join("manifest.txt")).unwrap()).into();
        assert_eq!(verified.target_identity(),(3,exact));
        assert_eq!(verified.source().release_identity().0,1);
        let under_same_lock = observe_activation_upgrade_with(&bundle, &trust, &root, &ledger, 30, || {
            let competing = lock_ledger(&ledger).unwrap_err();
            assert_eq!(competing.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::WouldBlock);
            Ok(())
        }).unwrap();
        assert_eq!(under_same_lock.target_identity(), verified.target_identity());

        // The lock does not certify external changes. Even a canonical
        // edited ledger in this TempDir must invalidate the observation.
        let edited = State {time_floor: 26, ..State::parse(&ledger_bytes).unwrap()}.encode();
        let moved = observe_activation_upgrade_with(&bundle, &trust, &root, &ledger, 30, || {
            atomic(&ledger.join("state"), &edited)
        }).unwrap_err();
        assert!(moved.to_string().contains("ledger changed during preflight"));
        assert_eq!(fs::read(ledger.join("state")).unwrap(), edited);
        atomic(&ledger.join("state"), &ledger_bytes).unwrap();
        assert_eq!(verified.target_daemon_artifact(),
            (target_yrld.len() as u64, *blake3::hash(target_yrld).as_bytes()));
        assert_ne!(verified.target_daemon_artifact(), verified.source().daemon_artifact());
        #[cfg(target_os = "linux")]
        {
            let installed = verified.source();
            let intent = crate::activation_slot::PreparedStateIntent {
                fence: crate::activation_codec::ClosingFenceClaim {
                    base_seq: 4, source_epoch: 2, source_generation: 1,
                    source_manifest_sha256: installed.release_identity().1,
                    transaction_id: [0xab; 16],
                },
                target_generation: 3, target_manifest_sha256: exact,
                source_ledger_sha256: installed.ledger_snapshot().0,
                retained_audit_floor: crate::activation_slot::RetainedAuditFloor::Genesis,
                ledger_sha256: [0x55; 32], trust_sha256: installed.trust_policy_sha256(),
            };
            use crate::activation_lock::prepared_peer_artifact;
            assert_eq!(prepared_peer_artifact(&verified, &intent).unwrap(), verified.target_daemon_artifact());
            for wrong in [
                crate::activation_slot::PreparedStateIntent { target_generation: 1, ..intent.clone() },
                crate::activation_slot::PreparedStateIntent { target_manifest_sha256: [0x29; 32], ..intent.clone() },
                crate::activation_slot::PreparedStateIntent { trust_sha256: [0x29; 32], ..intent.clone() },
                crate::activation_slot::PreparedStateIntent { source_ledger_sha256: [0x29; 32], ..intent.clone() },
            ] {
                assert_eq!(prepared_peer_artifact(&verified, &wrong).unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied);
            }
        }
        for (number, target_arch, data, expiry, diagnostic) in [
            (2,arch,1,100,"trusted release floor"),
            (3,"not-this-arch",1,100,"different OS or architecture"),
            (3,arch,2,100,"data format"),
            (3,arch,1,89,"expiry"),
        ] {
            sign(&bundle,&bundle,number,target_arch,data,expiry);
            assert!(observe().unwrap_err().to_string().contains(diagnostic),"{diagnostic}");
        }
        sign(&bundle,&bundle,3,arch,1,100);
        let source_executable = source.join("artifacts/yrld");
        for bad_mode in [0o644, 0o775, 0o4755] {
            fs::set_permissions(&source_executable, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(observe().unwrap_err().to_string().contains("unsafe signed source executable permissions"));
        }
        fs::set_permissions(&source_executable, fs::Permissions::from_mode(0o755)).unwrap();
        let source_updater = source.join("artifacts/yrl-update");
        let updater_bytes = fs::read(&source_updater).unwrap();
        fs::remove_file(&source_updater).unwrap();
        sign(&source, &source_metadata, 1, arch, 1, 90);
        assert!(observe().unwrap_err().to_string().contains("signed source missing required component: yrl-update"));
        fs::write(&source_updater, updater_bytes).unwrap();
        fs::set_permissions(&source_updater, fs::Permissions::from_mode(0o755)).unwrap();
        sign(&source, &source_metadata, 1, arch, 1, 90);
        assert!(observe().is_ok());
        let executable=bundle.join("artifacts/yrld");
        // Manifest authenticates the unchanged bytes; unsafe local mode is
        // still refused by preflight.
        fs::set_permissions(&executable,fs::Permissions::from_mode(0o644)).unwrap();
        assert!(observe().unwrap_err().to_string().contains("executable permissions"));
        fs::set_permissions(&executable,fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&executable,b"changed after signing").unwrap();
        assert!(observe().is_err());
        assert_eq!(fs::read(ledger.join("state")).unwrap(),ledger_bytes);
        assert_eq!(active_pointer(&root).unwrap(),Some(pointer(1)));
        assert!(!ledger.join("transaction").exists());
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
        for name in ["yrld", "yrl-update"] {
            let path = artifacts.join(name);
            fs::write(&path, format!("synthetic {name}")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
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
        for name in ["yrld", "yrl-update"] {
            let path = artifacts.join(name);
            fs::write(&path, format!("synthetic {name}")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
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
        let daemon_digest = *blake3::hash(b"synthetic yrld").as_bytes();
        assert_eq!(source.daemon_artifact(), (b"synthetic yrld".len() as u64, daemon_digest));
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
            "trust_sha256":hex::encode(source.trust_policy_sha256())
        });
        let compare = |odd: &Value, observed: &VerifiedActivationSource| {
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
                observed,
            )
        };
        assert!(matches!(
            compare(&original_slot, &source),
            Ok(BootstrapSourceObservation::MatchesCurrentBootstrapSource(_))
        ));
        let mut v = original_slot.clone();
        let generation =
            json!({"manifest_sha256":hex::encode(Sha256::digest(&usual_encoding)),"number":1});
        v["serving"] = generation.clone();
        v["allowed_start"] = generation;
        assert_eq!(compare(&v, &source), Err(BootstrapSourceError::Release));
        for (field, value) in [
            ("ledger_sha256", json!("b".repeat(64))),
            ("time_floor", json!(26)),
            ("max_release", json!(2)),
            ("metadata_expiry", json!(91)),
            ("data_format", json!(2)),
        ] {
            let mut v = original_slot.clone();
            v[field] = value;
            assert_eq!(compare(&v, &source), Err(BootstrapSourceError::Ledger), "{field}");
        }
        let mut wrong_policy = original_slot.clone();
        wrong_policy["trust_sha256"] = json!("f".repeat(64));
        assert_eq!(compare(&wrong_policy, &source), Err(BootstrapSourceError::Trust));
        // A signed revocation of a different delegate leaves the same
        // source and ledger valid, but the verified public policy changes.
        let other_private = d.path().join("other.key");
        let other_public = d.path().join("other.pub");
        generate_key(&other_private, &other_public).unwrap();
        revoke_delegate(&trust, &root_key, 2, &other_public, 29).unwrap();
        let changed = observe_activation_source(&trust, &root, &ledger, 30).unwrap();
        assert_eq!(source.release_identity(), changed.release_identity());
        assert_eq!(source.ledger_snapshot(), changed.ledger_snapshot());
        assert_ne!(source.trust_policy_sha256(), changed.trust_policy_sha256());
        assert_eq!(compare(&original_slot, &changed), Err(BootstrapSourceError::Trust));
        let mut historical = original_slot;
        historical["audit_floor_seq"] = json!(2);
        historical["audit_floor_sha256"] = json!("c".repeat(64));
        assert_eq!(
            compare(&historical, &source),
            Err(BootstrapSourceError::HistoricalEvidenceRequired)
        );
        assert_eq!(fs::read(ledger.join("state")).unwrap(), original);
        assert_eq!(fs::read(&manifest).unwrap(), signed_encoding);
        assert_eq!(fs::read_dir(&ledger).unwrap().count(), 2);
    }

    #[test]
    fn activation_signed_source_matches_the_running_managed_image() {
        signed_source_running_image_case(false);
    }

    #[test]
    #[ignore = "requires a disposable offline Linux VM and a private mount namespace"]
    fn activation_managed_bootstrap_readonly_guest_preflight() {
        assert_eq!(unsafe { libc::geteuid() }, 0, "offline guest root required");
        for ns in ["mnt", "net"] {
            let mine = fs::metadata(format!("/proc/self/ns/{ns}")).unwrap().ino();
            let init = fs::metadata(format!("/proc/1/ns/{ns}")).unwrap().ino();
            assert_ne!(mine, init, "create a private {ns} namespace first");
        }
        assert!(!Path::new("/var/lib/yrl-activation").exists());
        signed_source_running_image_case(true);
    }

    fn signed_source_running_image_case(check_mount: bool) {
        use crate::release::*;
        let proc_root = File::open("/proc").unwrap();
        let executable = Path::new("/proc/self/exe");
        let actual = fs::metadata(executable).unwrap();
        let installed_mode = actual.uid() == 0 && actual.nlink() == 1
            && actual.mode() & 0o111 == 0o111 && actual.mode() & 0o7022 == 0;
        assert!(!check_mount || installed_mode, "install the exact test binary root:0755");
        for matches_running_image in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let root = d.path().join("install");
            let trust = d.path().join("trust");
            let ledger = d.path().join("ledger");
            let release = release_dir(&root, 1);
            let artifacts = release.join("artifacts");
            let metadata = release.join("metadata");
            fs::create_dir_all(&artifacts).unwrap();
            fs::create_dir(&metadata).unwrap();
            fs::create_dir(&ledger).unwrap();
            let (root_key, root_pub) = (d.path().join("root.key"), d.path().join("root.pub"));
            let (delegate_key, delegate_pub) = (d.path().join("delegate.key"), d.path().join("delegate.pub"));
            generate_key(&root_key, &root_pub).unwrap();
            init_trust(&root_pub, &trust).unwrap();
            generate_key(&delegate_key, &delegate_pub).unwrap();
            let cert = metadata.join("delegation.txt");
            let manifest = metadata.join("manifest.txt");
            let signature = metadata.join("manifest.sig");
            delegate(&trust, &root_key, &delegate_pub, 1, 10, 100, 1, 2, &cert).unwrap();
            let daemon = artifacts.join("yrld");
            if matches_running_image {
                fs::copy(executable, &daemon).unwrap();
            } else {
                fs::write(&daemon, b"a valid signed fixture but not the running image").unwrap();
            }
            let updater = artifacts.join("yrl-update");
            fs::write(&updater, b"synthetic updater, never executed").unwrap();
            for path in [&daemon, &updater] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            create_manifest(
                &artifacts, 1, "1", std::env::consts::OS, std::env::consts::ARCH,
                1, 1, 1, 20, 90, 1, &manifest,
            ).unwrap();
            sign_manifest(&manifest, &cert, &delegate_key, &signature, &trust).unwrap();
            save_state(&ledger, &State { max: 1, current: Some(1), time_floor: 25,
                metadata_expiry: 90, data_format: 1, ..State::default() }).unwrap();
            switch(&root, Some(1)).unwrap();
            drop(lock_ledger(&ledger).unwrap());
            let before = fs::read(ledger.join("state")).unwrap();
            let source = observe_activation_source(&trust, &root, &ledger, 30).unwrap();
            let match_result = crate::activation_lock::verify_running_source_daemon(&proc_root, &source);
            assert_eq!(match_result.is_ok(), matches_running_image && installed_mode);
            if check_mount {
                let preparing = if !matches_running_image {
                    let bundle = d.path().join("candidate");
                    let target = bundle.join("artifacts");
                    fs::create_dir_all(&target).unwrap();
                    let h = target.join("yrld");
                    fs::copy(executable, &h).unwrap();
                    fs::set_permissions(&h, fs::Permissions::from_mode(0o755)).unwrap();
                    fs::copy(&updater, target.join("yrl-update")).unwrap();
                    fs::copy(&cert, bundle.join("delegation.txt")).unwrap();
                    let m = bundle.join("manifest.txt");
                    create_manifest(&target, 2, "2", std::env::consts::OS, std::env::consts::ARCH,
                        1, 1, 1, 20, 90, 1, &m).unwrap();
                    sign_manifest(&m, &bundle.join("delegation.txt"), &delegate_key,
                        &bundle.join("manifest.sig"), &trust).unwrap();
                    Some(observe_activation_upgrade(&bundle, &trust, &root, &ledger, 30).unwrap())
                } else {
                    None
                };
                crate::activation_lock::exercise_guest_bootstrap_preflight(
                    &proc_root, &source, matches_running_image, preparing.as_ref(),
                );
            }
            assert_eq!(fs::read(ledger.join("state")).unwrap(), before);
            assert!(!entry_exists(&ledger.join("transaction")).unwrap());
        }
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
