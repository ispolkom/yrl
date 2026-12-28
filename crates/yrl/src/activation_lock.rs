//! CP2 reader guards and bounded CLOSED/PREPARED publication primitives.
//!
//! The caller supplies an independently pinned layout and a directory
//! descriptor from the trusted bootstrap. This module does not select
//! that authority, bootstrap a layout, or admit any serving operation.
use crate::activation_codec::{FenceMarker, SyntaxError, MAX_RECORD as MAX_ACTIVATION_RECORD};
use crate::activation_slot::{
    close_prepared_slot, observe_drained_closed, observe_initial_audit_h_pair,
    observe_prepared_state, prepared_slot_index,
    BootstrapSourceError, BootstrapSourceObservation, PreparedStateIntent,
    PreparedStateObservation, SlotError, SlotRecord, SnapshotError, SnapshotObservation,
};
use crate::update::{VerifiedActivationSource, VerifiedActivationUpgrade};
use std::ffi::CStr;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
}

impl FileIdentity {
    fn matches(self, m: &Metadata) -> bool {
        self.device == m.dev() && self.inode == m.ino()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CgroupPopulation {
    Empty,
    Populated,
}

const CGROUP2_MAGIC: u64 = 0x6367_7270;
const CGROUP_EVENTS_LIMIT: u64 = 256;

/// Read one observation from an independently pinned cgroup-v2 directory
/// in the coordinator's trusted mount view. This is not a stop witness or a
/// generation decision: an empty group may be repopulated immediately.
pub fn observe_cgroup_population(
    directory: &File,
    expected: FileIdentity,
) -> io::Result<CgroupPopulation> {
    let identity = directory.metadata()?;
    if !identity.is_dir() || !expected.matches(&identity) {
        return Err(invalid("cgroup directory does not match the retained identity"));
    }
    require_cgroup_v2(directory)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"cgroup.events".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != identity.dev() {
        return Err(invalid("unexpected cgroup.events object"));
    }
    require_cgroup_v2(&file)?;
    let mut bytes = Vec::new();
    file.take(CGROUP_EVENTS_LIMIT + 1).read_to_end(&mut bytes)?;
    parse_cgroup_population(&bytes)
}

fn require_cgroup_v2(file: &File) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { stat.assume_init() }.f_type as u64 != CGROUP2_MAGIC {
        return Err(invalid("retained object is not on cgroup v2"));
    }
    Ok(())
}

fn read_cgroup_processes(directory: &File) -> io::Result<Vec<u8>> {
    require_cgroup_v2(directory)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(), c"cgroup.procs".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    require_cgroup_v2(&file)?;
    if !meta.is_file() || meta.dev() != directory.metadata()?.dev() {
        return Err(invalid("unexpected cgroup.procs descriptor"));
    }
    let mut contents = Vec::new();
    file.take(4097).read_to_end(&mut contents)?;
    if contents.len() > 4096 {
        return Err(invalid("cgroup.procs exceeds observation bound"));
    }
    Ok(contents)
}

#[derive(Debug, Eq, PartialEq)]
struct ExecutorDrainSample {
    main: FileIdentity,
    sessions: std::collections::BTreeMap<Vec<u8>, FileIdentity>,
}

fn read_executor_session_sample(
    root: &File,
    expected: FileIdentity,
    main: std::num::NonZeroU32,
) -> io::Result<ExecutorDrainSample> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt, path::PathBuf};
    const MAIN: &CStr = c"yrl-executor-main";
    const DIRECTORY_ENTRY_LIMIT: usize = 4096;
    let identity = root.metadata()?;
    if !identity.is_dir() || !expected.matches(&identity) {
        return Err(invalid("Executor delegation root differs from its pin"));
    }
    require_cgroup_v2(root)?;
    if !read_cgroup_processes(root)?.is_empty() {
        return Err(invalid("Executor delegation has direct processes"));
    }
    let main_dir = open_dir_at(root, MAIN)?;
    require_cgroup_v2(&main_dir)?;
    let main_meta = main_dir.metadata()?;
    if main_meta.dev() != identity.dev()
        || read_cgroup_processes(&main_dir)? != format!("{main}\n").as_bytes()
    {
        return Err(invalid("Executor main leaf does not contain only its retained PID"));
    }
    let fd_path = |dir: &File| PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    for (i, entry) in std::fs::read_dir(fd_path(&main_dir))?.enumerate() {
        if i >= DIRECTORY_ENTRY_LIMIT || entry?.file_type()?.is_dir() {
            return Err(invalid("Executor main leaf is not a single leaf"));
        }
    }
    let prefix = format!("yrl-session-{main}-");
    let mut sessions = std::collections::BTreeMap::new();
    for (i, entry) in std::fs::read_dir(fd_path(root))?.enumerate() {
        if i >= DIRECTORY_ENTRY_LIMIT {
            return Err(invalid("Executor delegation listing exceeds observation bound"));
        }
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Err(invalid("unexpected symlink in cgroup delegation"));
        }
        if !kind.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name = name.as_bytes();
        if name == MAIN.to_bytes() {
            continue;
        }
        let suffix = name.strip_prefix(prefix.as_bytes()).and_then(|b| std::str::from_utf8(b).ok())
            .ok_or_else(|| invalid("unknown subtree in Executor delegation"))?;
        if !suffix.parse::<u64>().is_ok_and(|n| n.to_string() == suffix) {
            return Err(invalid("unexpected session cgroup name"));
        }
        let dir = open_dir_at(root, &CString::new(name)?)?;
        let meta = dir.metadata()?;
        let pin = FileIdentity { device: meta.dev(), inode: meta.ino() };
        if meta.dev() != identity.dev() || observe_cgroup_population(&dir, pin)? != CgroupPopulation::Empty {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "an Executor session cgroup is populated or not in the pinned view"));
        }
        sessions.insert(name.to_vec(), pin);
    }
    Ok(ExecutorDrainSample {
        main: FileIdentity { device: main_meta.dev(), inode: main_meta.ino() },
        sessions,
    })
}

fn parse_cgroup_population(bytes: &[u8]) -> io::Result<CgroupPopulation> {
    let bad = || invalid("invalid or incomplete cgroup.events");
    if bytes.len() as u64 > CGROUP_EVENTS_LIMIT || !bytes.ends_with(b"\n") {
        return Err(bad());
    }
    let mut result = None;
    let mut frozen = false;
    for line in bytes[..bytes.len() - 1].split(|byte| *byte == b'\n') {
        match line {
            b"populated 0" if result.is_none() => result = Some(CgroupPopulation::Empty),
            b"populated 1" if result.is_none() => result = Some(CgroupPopulation::Populated),
            b"frozen 0" | b"frozen 1" if !frozen => frozen = true,
            _ => return Err(bad()),
        }
    }
    result.ok_or_else(bad)
}

const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const PROC_STAT_LIMIT: u64 = 4096;

fn require_procfs(file: &File) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { stat.assume_init() }.f_type as u64 != PROC_SUPER_MAGIC {
        return Err(invalid("process observation is not on procfs"));
    }
    Ok(())
}

/// Read the kernel boot ID from the coordinator's independently trusted
/// procfs root. This is an observation, not an installed start permit or
/// a guarantee that a previously held inhibitor survived a reboot.
pub fn observe_boot_id(proc_root: &File) -> io::Result<[u8; 16]> {
    require_procfs(proc_root)?;
    let root_device = proc_root.metadata()?.dev();
    let mut directory = proc_root.try_clone()?;
    for part in [c"sys", c"kernel", c"random"] {
        directory = open_dir_at(&directory, part)?;
        require_procfs(&directory)?;
        if directory.metadata()?.dev() != root_device {
            return Err(invalid("boot ID path crosses the trusted procfs view"));
        }
    }
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(), c"boot_id".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    require_procfs(&file)?;
    if !meta.is_file() || meta.dev() != root_device {
        return Err(invalid("unexpected boot ID object"));
    }
    let mut bytes = Vec::new();
    file.take(38).read_to_end(&mut bytes)?;
    parse_boot_id(&bytes)
}

fn parse_boot_id(bytes: &[u8]) -> io::Result<[u8; 16]> {
    let bad = || invalid("invalid or incomplete boot ID");
    if bytes.len() != 37 || bytes[36] != b'\n' {
        return Err(bad());
    }
    let mut parts = bytes[..36].split(|b| *b == b'-');
    let mut octets = [0; 16];
    let mut offset = 0;
    for len in [8, 4, 4, 4, 12] {
        let part = parts.next().ok_or_else(bad)?;
        if part.len() != len || !part.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)) {
            return Err(bad());
        }
        let end = offset + len / 2;
        hex::decode_to_slice(part, &mut octets[offset..end]).map_err(|_| bad())?;
        offset = end;
    }
    if parts.next().is_some() || octets == [0; 16] {
        return Err(bad());
    }
    Ok(octets)
}

/// Compare the running daemon's actual executable to the authenticated
/// source outside activation locks. The procfs descriptor must be from the
/// trusted PID namespace containing this process. Success is an image
/// observation, not a launch permit or a role/epoch/peer decision.
pub fn verify_running_source_daemon(
    proc_root: &File,
    source: &VerifiedActivationSource,
) -> io::Result<()> {
    let (length, digest) = source.daemon_artifact();
    verify_image_bytes(open_self_executable(proc_root)?, 0, length, digest)
}

fn open_self_executable(proc_root: &File) -> io::Result<File> {
    require_procfs(proc_root)?;
    let own_pid = unsafe { libc::getpid() };
    if own_pid <= 0 {
        return Err(invalid("invalid local process ID"));
    }
    let pid = std::num::NonZeroU32::new(own_pid as u32).ok_or_else(|| invalid("invalid PID"))?;
    open_process_executable(&open_process_directory(proc_root, pid)?)
}

fn open_process_directory(proc_root: &File, pid: std::num::NonZeroU32) -> io::Result<File> {
    require_procfs(proc_root)?;
    let name = std::ffi::CString::new(pid.to_string()).expect("decimal PID has no NUL");
    let process = open_dir_at(proc_root, &name)?;
    require_procfs(&process)?;
    if process.metadata()?.dev() != proc_root.metadata()?.dev() {
        return Err(invalid("PID directory crosses trusted procfs view"));
    }
    Ok(process)
}

fn open_process_executable(process: &File) -> io::Result<File> {
    // Intentional follow of procfs's fixed magic link: /opt/yrl/current
    // and a symlink's textual path are not evidence of executed bytes.
    let fd = unsafe {
        libc::openat(
            process.as_raw_fd(), c"exe".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn verify_image_bytes(
    file: File,
    expected_uid: u32,
    length: u64,
    expected_digest: [u8; 32],
) -> io::Result<()> {
    let before = file.metadata()?;
    if length == 0 || !before.is_file() || before.len() != length
        || before.uid() != expected_uid || before.nlink() != 1
        || before.mode() & 0o7022 != 0 || before.mode() & 0o111 != 0o111
    {
        return Err(invalid("running daemon image metadata differs from managed artifact"));
    }
    let observed = crate::release::digest_artifact(&file, length)
        .map_err(|_| invalid("running daemon image size or read verification failed"))?;
    let after = file.metadata()?;
    if after.len() != length
        || after.dev() != before.dev() || after.ino() != before.ino()
        || after.uid() != before.uid() || after.nlink() != before.nlink()
        || after.mode() != before.mode()
        || (after.mtime(), after.mtime_nsec(), after.ctime(), after.ctime_nsec())
            != (before.mtime(), before.mtime_nsec(), before.ctime(), before.ctime_nsec())
    {
        return Err(invalid("running daemon image changed during verification"));
    }
    if observed != expected_digest {
        return Err(invalid("running daemon image digest does not match signed artifact"));
    }
    Ok(())
}

/// Observe the start tick of one process in the coordinator's trusted PID
/// namespace. The caller must supply a trusted procfs root, and must bind
/// this sample to the boot and cgroup independently. Errors (including
/// ENOENT) are not evidence of termination. No signal is sent.
pub fn observe_process_start_ticks(
    proc_root: &File,
    pid: std::num::NonZeroU32,
) -> io::Result<std::num::NonZeroU64> {
    let process = open_process_directory(proc_root, pid)?;
    read_process_start_ticks(&process, pid)
}

fn read_process_start_ticks(
    process: &File,
    pid: std::num::NonZeroU32,
) -> io::Result<std::num::NonZeroU64> {
    let fd = unsafe {
        libc::openat(
            process.as_raw_fd(),
            c"stat".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    if !meta.is_file() || meta.dev() != process.metadata()?.dev() {
        return Err(invalid("unexpected process stat object"));
    }
    require_procfs(&file)?;
    let mut bytes = Vec::new();
    file.take(PROC_STAT_LIMIT + 1).read_to_end(&mut bytes)?;
    parse_process_start_ticks(&bytes, pid)
}

/// Fixed managed systemd roles. The coordinator's installed unit policy,
/// not an IPC string or the daemon's argv, selects these identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedServiceRole {
    Audit,
    Broker,
    Executor,
    Firewall,
    Gatekeeper,
}

impl ManagedServiceRole {
    fn systemd_unit(self) -> &'static CStr {
        match self {
            Self::Audit => c"yrl-audit.service",
            Self::Broker => c"yrl-broker.service",
            Self::Executor => c"yrl-executor.service",
            Self::Firewall => c"yrl-firewall.service",
            Self::Gatekeeper => c"yrl-gatekeeper.service",
        }
    }
    fn main_leaf(self) -> Option<&'static CStr> {
        match self {
            Self::Executor => Some(c"yrl-executor-main"),
            _ => None,
        }
    }

}

/// One read-only observation from the trusted system service manager.
/// This is not permission to start work or an IPC credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedUnitObservation {
    unit: [u8; 64],
    main_pid: std::num::NonZeroU32,
    invocation_id: [u8; 16],
}

impl ManagedUnitObservation {
    pub fn main_pid(self) -> std::num::NonZeroU32 {
        self.main_pid
    }

    pub fn invocation_id(self) -> [u8; 16] {
        self.invocation_id
    }
}

/// The manager reported the retained invocation active and job-free on
/// both sides of the cgroup/liveness check. Not a serving or start permit.
/// A basic PID/invocation observation cannot be converted into this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedReadyObservation(ManagedUnitObservation);

impl ManagedReadyObservation {
    pub fn main_pid(self) -> std::num::NonZeroU32 {
        self.0.main_pid()
    }

    pub fn invocation_id(self) -> [u8; 16] {
        self.0.invocation_id()
    }
}

/// Read the local installation's system manager. This relies on a
/// trusted OS/tool installation and the coordinator's host namespace.
/// Run outside EX; observations cannot grant a role or open serving.
pub fn observe_installed_manager_unit(role: ManagedServiceRole) -> io::Result<ManagedUnitObservation> {
    let unit = role.systemd_unit();
    decode_manager_unit(unit, &read_local_manager_unit(unit)?)
}

fn read_local_manager_unit(unit: &CStr) -> io::Result<Vec<u8>> {
    read_manager_properties(unit, "--property=Id,LoadState,MainPID,ControlPID,ControlGroup,InvocationID")
}

fn read_local_ready_manager_unit(unit: &CStr) -> io::Result<Vec<u8>> {
    read_manager_properties(unit, "--property=Id,LoadState,MainPID,ControlPID,ControlGroup,InvocationID,ActiveState,SubState,Result,Job")
}

fn read_local_stopped_unit(unit: &CStr) -> io::Result<Vec<u8>> {
    read_manager_properties(unit, "--property=Id,LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,InvocationID,Job")
}

fn read_local_persistently_masked_unit(unit: &CStr) -> io::Result<Vec<u8>> {
    read_manager_properties(unit, "--property=Id,LoadState,UnitFileState,MainPID,ControlPID,ActiveState,SubState,Job,FragmentPath")
}

/// Obtained independently during trusted deployment, never from a role
/// process or systemd environment. Masks refer to persistent /etc
/// entries for the Audit, Broker, Executor, Firewall and Gatekeeper units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentRoleInhibitPin {
    pub boot: [u8; 16],
    pub directory: FileIdentity,
    pub masks: [FileIdentity; 5],
}

/// This is a fixed recent observation, not ongoing enforcement,
/// selector-write permission, direct-binary protection or boot authority.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentRoleInhibitObservation(PersistentRoleInhibitPin);

impl PersistentRoleInhibitObservation {
    pub fn boot(&self) -> [u8; 16] { self.0.boot }
}

fn verify_persistently_masked_unit(unit: &CStr, report: &[u8]) -> io::Result<()> {
    let fields = decode_manager_fields(report)?;
    let canonical = [b"/etc/systemd/system/".as_slice(), unit.to_bytes()].concat();
    let expected: [(&[u8], &[u8]); 8] = [
        (b"Id", unit.to_bytes()), (b"LoadState", b"masked"), (b"UnitFileState", b"masked"),
        (b"MainPID", b"0"), (b"ControlPID", b"0"), (b"ActiveState", b"inactive"),
        (b"SubState", b"dead"), (b"Job", b""),
    ];
    let path_ok = fields.get(b"FragmentPath".as_slice()).is_some_and(|path| {
        *path == b"/dev/null" || *path == canonical.as_slice()
    });
    if fields.len() != expected.len() + 1 || !path_ok
        || expected.iter().any(|(key, value)| fields.get(key) != Some(value))
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "system manager did not report the canonical inactive persistent unit mask"));
    }
    Ok(())
}

fn read_persistent_mask_stat(directory: &File, unit: &CStr, expected: FileIdentity,
    owner: u32,
) -> io::Result<()> {
    let check = || -> io::Result<_> {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstatat(directory.as_raw_fd(), unit.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let st = unsafe { st.assume_init() };
        if st.st_uid != owner || st.st_mode & libc::S_IFMT != libc::S_IFLNK
            || st.st_nlink != 1 || st.st_dev as u64 != expected.device || st.st_ino as u64 != expected.inode
        {
            return Err(invalid("unexpected persistent mask inode or ownership"));
        }
        Ok((st.st_mtime, st.st_mtime_nsec, st.st_ctime, st.st_ctime_nsec))
    };
    let before = check()?;
    let mut target = [0u8; 32];
    let len = unsafe { libc::readlinkat(directory.as_raw_fd(), unit.as_ptr(), target.as_mut_ptr().cast(), target.len()) };
    if len != 9 || &target[..9] != b"/dev/null" || check()? != before {
        return Err(invalid("persistent mask must directly name /dev/null and stay unchanged"));
    }
    Ok(())
}

/// Verify the installed persistent *systemd* launch inhibit. This uses
/// fixed protected OS paths and pins, not the current release pointer,
/// an EnvironmentFile, a runtime-only mask or a snapshot of MainPID=0.
/// Run with no activation lock held; it asks the live manager about each
/// unit. Inhibition of manual starts and continuity require separate
/// installed controls and currently are not established by this API.
pub fn observe_installed_persistent_role_inhibit(
    proc_root: &File, pinned: PersistentRoleInhibitPin,
) -> io::Result<PersistentRoleInhibitObservation> {
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let root = directory_fd(fd)?;
    let open = || open_trusted_parents(root.try_clone()?, &[c"etc", c"systemd", c"system"], 0);
    let directory = open()?;
    let result = observe_persistent_role_inhibit_at(proc_root, &directory, pinned,
        STOP_ROLE_ORDER.map(ManagedServiceRole::systemd_unit), 0, read_local_persistently_masked_unit)?;
    if !pinned.directory.matches(&open()?.metadata()?) {
        return Err(invalid("canonical persistent systemd mask directory moved"));
    }
    Ok(result)
}

fn observe_persistent_role_inhibit_at(
    proc_root: &File, directory: &File, pinned: PersistentRoleInhibitPin,
    units: [&CStr; 5], owner: u32, mut manager: impl FnMut(&CStr) -> io::Result<Vec<u8>>,
) -> io::Result<PersistentRoleInhibitObservation> {
    require_start_boot(proc_root, pinned.boot)?;
    let check_directory = || -> io::Result<()> {
        let m = directory.metadata()?;
        if !m.is_dir() || !pinned.directory.matches(&m) || m.uid() != owner || m.mode() & 0o022 != 0 {
            return Err(invalid("unexpected protected persistent systemd mask directory"));
        }
        Ok(())
    };
    let masks = || -> io::Result<()> {
        for (i, unit) in units.iter().enumerate() {
            if pinned.masks[..i].contains(&pinned.masks[i]) || units[..i].contains(unit) {
                return Err(invalid("persistent role masks must all be distinct"));
            }
            read_persistent_mask_stat(directory, unit, pinned.masks[i], owner)?;
        }
        Ok(())
    };
    check_directory()?;
    masks()?;
    for unit in units { verify_persistently_masked_unit(unit, &manager(unit)?)?; }
    masks()?;
    check_directory()?;
    require_start_boot(proc_root, pinned.boot)?;
    Ok(PersistentRoleInhibitObservation(pinned))
}

fn read_manager_properties(unit: &CStr, properties: &'static str) -> io::Result<Vec<u8>> {
    use std::{os::unix::ffi::OsStrExt, process::{Command, Stdio}};
    let mut child = Command::new("/usr/bin/timeout").args([
        "--kill-after=1s", "3s", "/usr/bin/systemctl", "--system",
        "--no-ask-password", "--no-pager", "--all", "show", properties, "--",
    ]).arg(std::ffi::OsStr::from_bytes(unit.to_bytes()))
        .env_clear().env("LC_ALL", "C")
        .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut bytes = Vec::new();
    let read = child.stdout.take().expect("piped manager stdout")
        .take(1025).read_to_end(&mut bytes);
    let status = child.wait()?;
    read?;
    if !status.success() || bytes.len() > 1024 {
        return Err(invalid("local manager observation failed, timed out or exceeded its bound"));
    }
    Ok(bytes)
}

fn decode_manager_fields(bytes: &[u8]) -> io::Result<std::collections::BTreeMap<&[u8], &[u8]>> {
    let bad = || invalid("invalid managed systemd unit observation");
    if bytes.len() > 1024 || !bytes.ends_with(b"\n") {
        return Err(bad());
    }
    let mut fields = std::collections::BTreeMap::new();
    for line in bytes[..bytes.len() - 1].split(|b| *b == b'\n') {
        let i = line.iter().position(|b| *b == b'=').ok_or_else(bad)?;
        if fields.insert(&line[..i], &line[i + 1..]).is_some() {
            return Err(bad());
        }
    }
    Ok(fields)
}

fn decode_manager_unit(unit: &CStr, bytes: &[u8]) -> io::Result<ManagedUnitObservation> {
    let fields = decode_manager_fields(bytes)?;
    if fields.len() != 6 {
        return Err(invalid("invalid managed systemd unit observation"));
    }
    decode_manager_identity(unit, &fields)
}

fn decode_manager_ready_unit(unit: &CStr, bytes: &[u8]) -> io::Result<ManagedUnitObservation> {
    let fields = decode_manager_fields(bytes)?;
    let exact: [(&[u8], &[u8]); 4] = [
        (b"ActiveState", b"active"), (b"SubState", b"running"),
        (b"Result", b"success"), (b"Job", b""),
    ];
    if fields.len() != 10 || exact.iter().any(|(key, value)| fields.get(key) != Some(value)) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "system manager did not report an active, running and job-free role"));
    }
    decode_manager_identity(unit, &fields)
}

fn decode_manager_identity(unit: &CStr, fields: &std::collections::BTreeMap<&[u8], &[u8]>)
    -> io::Result<ManagedUnitObservation> {
    let bad = || invalid("invalid managed systemd unit observation");
    let get = |key: &[u8]| fields.get(key).copied().ok_or_else(bad);
    let path = [b"/system.slice/".as_slice(), unit.to_bytes()].concat();
    if get(b"Id")? != unit.to_bytes() || get(b"LoadState")? != b"loaded"
        || get(b"ControlGroup")? != path || get(b"ControlPID")? != b"0"
    {
        return Err(bad());
    }
    let main_pid: std::num::NonZeroU32 =
        std::str::from_utf8(get(b"MainPID")?).map_err(|_| bad())?.parse().map_err(|_| bad())?;
    if main_pid.get() > i32::MAX as u32 || main_pid.to_string().as_bytes() != get(b"MainPID")? {
        return Err(bad());
    }
    let invocation = get(b"InvocationID")?;
    if invocation.len() != 32 || !invocation.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad());
    }
    let mut invocation_id = [0; 16];
    hex::decode_to_slice(invocation, &mut invocation_id).map_err(|_| bad())?;
    if invocation_id == [0; 16] {
        return Err(bad());
    }
    Ok(ManagedUnitObservation { unit: fixed_unit_tag(unit)?, main_pid, invocation_id })
}

fn fixed_unit_tag(unit: &CStr) -> io::Result<[u8; 64]> {
    let name = unit.to_bytes_with_nul();
    if name.len() > 64 {
        return Err(invalid("managed systemd unit name exceeds its bound"));
    }
    let mut tag = [0; 64];
    tag[..name.len()].copy_from_slice(name);
    Ok(tag)
}

fn require_manager_inactive_dead(unit: &CStr, bytes: &[u8]) -> io::Result<()> {
    let fields = decode_manager_fields(bytes)?;
    let exact: [(&[u8], &[u8]); 9] = [
        (b"Id", unit.to_bytes()),
        (b"LoadState", b"loaded"),
        (b"ActiveState", b"inactive"),
        (b"SubState", b"dead"),
        (b"MainPID", b"0"),
        (b"ControlPID", b"0"),
        (b"ControlGroup", b""),
        (b"InvocationID", b""),
        (b"Job", b""),
    ];
    if fields.len() != exact.len() || exact.iter().any(|(k, v)| fields.get(k) != Some(v)) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "system manager has not reported the exact inactive, dead and job-free unit"));
    }
    Ok(())
}

fn open_role_cgroup(root: &File, unit: &CStr, expected: FileIdentity) -> io::Result<File> {
    require_cgroup_v2(root)?;
    let dir = open_dir_at(root, c"system.slice")?;
    let unit_dir = open_dir_at(&dir, unit)?;
    require_cgroup_v2(&unit_dir)?;
    let meta = unit_dir.metadata()?;
    if meta.dev() != root.metadata()?.dev() || !expected.matches(&meta) {
        return Err(invalid("managed unit cgroup differs from independent identity"));
    }
    Ok(unit_dir)
}

fn read_exact_process_cgroup(process: &File, unit: &CStr, leaf: Option<&CStr>) -> io::Result<()> {
    let fd = unsafe {
        libc::openat(
            process.as_raw_fd(), c"cgroup".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    require_procfs(&file)?;
    if !meta.is_file() || meta.dev() != process.metadata()?.dev() {
        return Err(invalid("unexpected process cgroup record"));
    }
    let mut bytes = Vec::new();
    file.take(513).read_to_end(&mut bytes)?;
    let mut expected = [b"0::/system.slice/".as_slice(), unit.to_bytes()].concat();
    if let Some(leaf) = leaf {
        expected.push(b'/');
        expected.extend_from_slice(leaf.to_bytes());
    }
    expected.push(b'\n');
    if bytes != expected {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "peer process is not in the exact managed unit cgroup"));
    }
    Ok(())
}

/// A live kernel handle retained before stopping an old process. Readiness
/// of this handle proves only exit of that exact process, not that control
/// jobs, session children or the launch inhibit are settled.
pub struct RetainedStopProcess {
    pidfd: OwnedFd,
    process: File,
    pid: std::num::NonZeroU32,
}

impl RetainedStopProcess {
    /// Reuse the authenticated release artifact observation for this retained
    /// process, not for a PID name resolved again. Compare the executable
    /// descriptor before and after the hash. This neither prevents exec
    /// after the observation nor attests a role or peer.
    pub fn verify_source_image(&self, source: &VerifiedActivationSource) -> io::Result<()> {
        self.verify_pinned_image(source.daemon_artifact())
    }

    /// Compare a preparing peer with the signed target in exactly the
    /// coordinator's retained transition intent. Keep the image hash
    /// outside activation locks. This does not read or authorize CLOSED
    /// or OPEN and does not permit effects.
    pub fn verify_preparation_target_image(
        &self,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
    ) -> io::Result<()> {
        self.verify_pinned_image(prepared_peer_artifact(candidate, intent)?)
    }

    fn verify_pinned_image(&self, image: (u64, [u8; 32])) -> io::Result<()> {
        if self.exited()? {
            return Err(invalid("retained process already exited"));
        }
        let file = open_process_executable(&self.process)?;
        let before = file.metadata()?;
        let (size, digest) = image;
        verify_image_bytes(file, 0, size, digest)?;
        let after = open_process_executable(&self.process)?.metadata()?;
        if (before.dev(), before.ino(), before.mode(), before.len(), before.uid(), before.nlink(),
            before.mtime(), before.mtime_nsec(), before.ctime(), before.ctime_nsec())
            != (after.dev(), after.ino(), after.mode(), after.len(), after.uid(), after.nlink(),
                after.mtime(), after.mtime_nsec(), after.ctime(), after.ctime_nsec())
            || self.exited()?
        {
            return Err(invalid("retained process image changed during verification"));
        }
        Ok(())
    }

    /// Observe membership of a retained process in its fixed managed unit.
    /// The coordinator supplies a trusted cgroup-v2 root and a unit inode
    /// retained independently from the process it is checking. Its PID and
    /// cgroup namespace views must describe the same installation.
    /// This does not identify MainPID, a systemd invocation or an IPC peer.
    pub fn verify_unit_membership(
        &self,
        root: &File,
        role: ManagedServiceRole,
        expected: FileIdentity,
    ) -> io::Result<()> {
        self.verify_pinned_unit(root, role.systemd_unit(), role.main_leaf(), expected)
    }

    /// Bracket the procfs/cgroup check with two read-only observations from
    /// the system manager, fetched by the coordinator from a trusted source.
    /// The launch decision must already have retained the expected invocation.
    /// Fetch manager data outside EX; never use role-supplied state here.
    pub fn verify_unit_invocation(
        &self,
        root: &File,
        role: ManagedServiceRole,
        expected_cgroup: FileIdentity,
        expected_invocation: [u8; 16],
        mut observe_manager: impl FnMut() -> io::Result<Vec<u8>>,
    ) -> io::Result<ManagedUnitObservation> {
        self.verify_pinned_invocation(
            root, role.systemd_unit(), role.main_leaf(), expected_cgroup, expected_invocation, &mut observe_manager,
        )
    }

    pub fn verify_locally_supervised(
        &self,
        root: &File,
        role: ManagedServiceRole,
        expected_cgroup: FileIdentity,
        expected_invocation: [u8; 16],
    ) -> io::Result<ManagedUnitObservation> {
        self.verify_unit_invocation(root, role, expected_cgroup,
            expected_invocation, || read_local_manager_unit(role.systemd_unit()))
    }

    /// Confirm only the operating system's ready lifecycle observation
    /// for the independently retained role invocation. A Type=notify
    /// START that still has a MainPID or an active unit with a queued
    /// job is not ready. This does not establish PREPARE/SERVE binding.
    /// No activation lock may be held across the manager/cgroup calls.
    pub fn verify_locally_supervised_ready(
        &self,
        root: &File,
        role: ManagedServiceRole,
        expected_cgroup: FileIdentity,
        expected_invocation: [u8; 16],
    ) -> io::Result<ManagedReadyObservation> {
        self.verify_pinned_ready_invocation(root, role.systemd_unit(), role.main_leaf(),
            expected_cgroup, expected_invocation)
    }

    fn verify_pinned_ready_invocation(
        &self,
        root: &File,
        unit: &CStr,
        main_leaf: Option<&CStr>,
        expected_cgroup: FileIdentity,
        expected_invocation: [u8; 16],
    ) -> io::Result<ManagedReadyObservation> {
        self.verify_pinned_invocation_with(root, unit, main_leaf, expected_cgroup,
            expected_invocation, || read_local_ready_manager_unit(unit), decode_manager_ready_unit)
            .map(ManagedReadyObservation)
    }

    fn verify_pinned_invocation(
        &self,
        root: &File,
        unit: &CStr,
        main_leaf: Option<&CStr>,
        expected_cgroup: FileIdentity,
        expected_invocation: [u8; 16],
        observe_manager: impl FnMut() -> io::Result<Vec<u8>>,
    ) -> io::Result<ManagedUnitObservation> {
        self.verify_pinned_invocation_with(root, unit, main_leaf, expected_cgroup,
            expected_invocation, observe_manager, decode_manager_unit)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_pinned_invocation_with(
        &self,
        root: &File,
        unit: &CStr,
        main_leaf: Option<&CStr>,
        expected_cgroup: FileIdentity,
        expected_invocation: [u8; 16],
        mut observe_manager: impl FnMut() -> io::Result<Vec<u8>>,
        decode: impl Fn(&CStr, &[u8]) -> io::Result<ManagedUnitObservation>,
    ) -> io::Result<ManagedUnitObservation> {
        let first = decode(unit, &observe_manager()?)?;
        if first.main_pid != self.pid || first.invocation_id != expected_invocation {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unexpected systemd invocation or MainPID"));
        }
        self.verify_pinned_unit(root, unit, main_leaf, expected_cgroup)?;
        let second = decode(unit, &observe_manager()?)?;
        if first != second || self.exited()? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "systemd invocation changed during observation"));
        }
        Ok(first)
    }

    fn verify_pinned_unit(
        &self,
        root: &File,
        unit: &CStr,
        main_leaf: Option<&CStr>,
        expected: FileIdentity,
    ) -> io::Result<()> {
        if self.exited()? {
            return Err(invalid("retained process already exited"));
        }
        let dir = open_role_cgroup(root, unit, expected)?;
        let open_main = |dir: &File| -> io::Result<Option<File>> {
            let Some(name) = main_leaf else { return Ok(None) };
            let leaf = open_dir_at(dir, name)?;
            require_cgroup_v2(&leaf)?;
            if leaf.metadata()?.dev() != dir.metadata()?.dev() {
                return Err(invalid("main cgroup is not under the pinned unit view"));
            }
            Ok(Some(leaf))
        };
        let main = open_main(&dir)?;
        read_exact_process_cgroup(&self.process, unit, main_leaf)?;
        let current = open_role_cgroup(root, unit, expected)?;
        if let (Some(first), Some(after)) = (main, open_main(&current)?) {
            let first = first.metadata()?;
            let after = after.metadata()?;
            if first.ino() != after.ino() || first.dev() != after.dev() {
                return Err(invalid("main cgroup changed during role verification"));
            }
        }
        if self.exited()? {
            return Err(invalid("retained process exited during cgroup observation"));
        }
        Ok(())
    }

    /// Match the kernel's connection-time identity on a newly accepted
    /// local stream to this exact retained process and the expected role's
    /// installed credentials. Use only a real connect/accept, not an
    /// inherited socketpair whose credentials describe its creator.
    /// This does not authenticate any IPC message or grant permission.
    pub fn verify_connected_peer_credentials(
        &self,
        stream: &std::os::unix::net::UnixStream,
        expected_uid: u32,
        expected_gid: u32,
    ) -> io::Result<()> {
        self.verify_peer_fd(stream, expected_uid, expected_gid)
    }

    fn verify_peer_fd(
        &self,
        stream: &impl AsRawFd,
        expected_uid: u32,
        expected_gid: u32,
    ) -> io::Result<()> {
        if self.exited()? {
            return Err(invalid("retained local peer already exited"));
        }
        let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe { libc::getsockopt(
            stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(), &mut size,
        ) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if size as usize != std::mem::size_of::<libc::ucred>() {
            return Err(invalid("unexpected local peer credential size"));
        }
        let credentials = unsafe { credentials.assume_init() };
        if u32::try_from(credentials.pid).ok() != Some(self.pid.get())
            || credentials.uid != expected_uid || credentials.gid != expected_gid
            || self.exited()?
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                "local IPC credentials do not match the retained process and role"));
        }
        Ok(())
    }

    /// Confirm that this retained invocation's process exited and the
    /// manager reports the exact loaded unit inactive/dead with no job
    /// or control process. Neither a missing unit nor zero MainPID
    /// alone is enough. This does not prove a continuous start inhibit
    /// or that an independently delegated session subtree is empty.
    pub fn verify_locally_retired_unit(
        &self,
        role: ManagedServiceRole,
        retained_invocation: ManagedUnitObservation,
    ) -> io::Result<()> {
        self.verify_pinned_retired_unit(role.systemd_unit(), retained_invocation)
    }

    fn verify_pinned_retired_unit(
        &self, unit: &CStr, retained_invocation: ManagedUnitObservation,
    ) -> io::Result<()> {
        if retained_invocation.main_pid != self.pid || retained_invocation.unit != fixed_unit_tag(unit)? {
            return Err(invalid("retired unit does not match the retained process"));
        }
        let first = read_local_stopped_unit(unit)?;
        require_manager_inactive_dead(unit, &first)?;
        if !self.exited()? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                "retained process has not exited"));
        }
        let last = read_local_stopped_unit(unit)?;
        require_manager_inactive_dead(unit, &last)?;
        if !self.exited()? {
            return Err(invalid("retained process exit observation became unavailable"));
        }
        Ok(())
    }

    pub fn exited(&self) -> io::Result<bool> {
        let mut poll = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let count = unsafe { libc::poll(&mut poll, 1, 0) };
            if count < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if poll.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(invalid("cannot observe retained process exit"));
            }
            if count == 0 {
                return Ok(false);
            }
            if poll.revents & libc::POLLIN != 0 {
                return Ok(true);
            }
            return Err(invalid("unexpected retained process event"));
        }
    }
}

/// Independent peer configuration supplied by the coordinator. It does
/// not infer a role or learn a key from the connecting process.
#[derive(Clone, Copy)]
pub struct ManagedIpcPeerPin {
    pub role: ManagedServiceRole,
    pub uid: u32,
    pub gid: u32,
    pub public_key: [u8; 32],
}

/// A local stream authenticated as the already retained peer, not an
/// activation permit. It deliberately does not expose a frame dispatcher.
#[must_use]
pub struct AuthenticatedManagedIpcPeer<'a> {
    stream: tokio::net::UnixStream,
    secure: crate::session::Secure,
    process: &'a RetainedStopProcess,
    pin: ManagedIpcPeerPin,
}

impl AuthenticatedManagedIpcPeer<'_> {
    pub fn role(&self) -> ManagedServiceRole {
        self.pin.role
    }

    /// The established implementation supplies this binding. This is not
    /// a PREPARE_BIND/SERVE_BIND message, lease or process liveness proof.
    pub fn channel_binding(&self) -> &[u8; 32] {
        self.secure.channel_binding()
    }

    /// One PREPARE exchange on the dedicated laboratory AF_UNIX connection.
    /// The caller rechecks its independently pinned CLOSED observation before
    /// and after I/O. It must not hold an activation lock across this call.
    #[cfg(feature = "lab-local-prepare")]
    pub async fn observe_lab_prepare(
        self,
        binding: &crate::lab_local_prepare::PrepareBinding,
        check_closed: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        self.observe_lab_prepare_checked(binding, |_| Ok(()), check_closed).await
    }

    /// The caller can add a read-only check on this exact retained process
    /// on either side of the exchange, outside all activation locks.
    #[cfg(feature = "lab-local-prepare")]
    async fn observe_lab_prepare_checked(
        mut self,
        binding: &crate::lab_local_prepare::PrepareBinding,
        check_image: impl Fn(&RetainedStopProcess) -> io::Result<()>,
        check_closed: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.pin.role != binding.role() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "PREPARE role changed"));
        }
        self.reconfirm_connected_process()?;
        check_image(self.process)?;
        check_closed()?;
        self.reconfirm_connected_process()?;
        crate::lab_local_prepare::exchange(&mut self.stream, &self.secure, binding).await?;
        self.reconfirm_connected_process()?;
        check_image(self.process)?;
        check_closed()?;
        self.reconfirm_connected_process()
    }

    pub fn reconfirm_connected_process(&self) -> io::Result<()> {
        self.process.verify_peer_fd(&self.stream, self.pin.uid, self.pin.gid)
    }
}

/// Accept an already connected AF_UNIX stream from the trusted listener.
/// No custom handshake, key derivation or frame format is introduced.
/// Use only outside activation locks. The same socket must identify the
/// retained process both before and after the closed-list local handshake.
/// This does not prove a systemd role, traffic origin after delegation
/// of the stream, or state/fence identity. Those checks belong to the
/// subsequent authenticated preparation or serving phase, not this helper.
pub async fn authenticate_retained_managed_ipc<'a>(
    mut stream: tokio::net::UnixStream,
    process: &'a RetainedStopProcess,
    pin: ManagedIpcPeerPin,
    coordinator_key: &crate::keys::KeyPair,
) -> io::Result<AuthenticatedManagedIpcPeer<'a>> {
    if process.pid.get() == std::process::id() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "a managed IPC peer must be a separate retained process"));
    }
    process.verify_peer_fd(&stream, pin.uid, pin.gid)?;
    let allowed = [crate::keys::Authorized {
        public: pin.public_key.to_vec(),
        label: String::new(),
        rights: Vec::new(),
    }];
    let (secure, authenticated) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::session::server_handshake(&mut stream, coordinator_key, &allowed,
            crate::session::REKEY_EVERY),
    ).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "managed IPC handshake timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "managed IPC identity refused"))?;
    if authenticated.public != pin.public_key {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unexpected managed IPC role key"));
    }
    process.verify_peer_fd(&stream, pin.uid, pin.gid)?;
    Ok(AuthenticatedManagedIpcPeer { stream, secure, process, pin })
}

/// Retains the exact checked executable object, not its path. This is
/// an image qualification, not permission to start any process.
#[must_use]
pub struct QualifiedPreparationImage {
    executable: File,
}

impl QualifiedPreparationImage {
    pub fn descriptor(&self) -> &File {
        &self.executable
    }
}

/// Qualify a descriptor already opened under the trusted install layout.
/// No running peer's procfs executable access is necessary. A caller
/// executing a qualified image later must use this exact descriptor
/// instead of reopening a pathname, and still separately verify launch
/// authority, current boot, role and generation phase.
pub fn qualify_preparation_launch_image(
    executable: File,
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
) -> io::Result<QualifiedPreparationImage> {
    let (size, digest) = prepared_peer_artifact(candidate, intent)?;
    require_read_only_mount(&executable)?;
    verify_image_bytes(executable.try_clone()?, 0, size, digest)?;
    require_read_only_mount(&executable)?;
    Ok(QualifiedPreparationImage { executable })
}

pub(crate) fn prepared_peer_artifact(
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
) -> io::Result<(u64, [u8; 32])> {
    let source = candidate.source();
    if candidate.target_identity() != (intent.target_generation, intent.target_manifest_sha256)
        || source.release_identity() != (intent.fence.source_generation, intent.fence.source_manifest_sha256)
        || source.ledger_snapshot().0 != intent.source_ledger_sha256
        || source.trust_policy_sha256() != intent.trust_sha256
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "verified preparation image does not match the retained intent"));
    }
    Ok(candidate.target_daemon_artifact())
}

/// Keep a pidfd for a process already identified by the trusted coordinator.
/// The caller supplies its trusted procfs mounted for its own PID namespace.
/// Establish the observed boot and process instance while the pidfd still
/// reports it alive. A missing process cannot be used to acquire a witness.
pub fn retain_stop_process(
    proc_root: &File,
    boot: [u8; 16],
    expected_pid: std::num::NonZeroU32,
    expected_ticks: std::num::NonZeroU64,
) -> io::Result<RetainedStopProcess> {
    require_start_boot(proc_root, boot)?;
    // pidfd_open resolves a number in this process's active PID namespace.
    // Refuse a procfs view which resolves our self PID differently.
    let pid_text = unsafe { libc::getpid() }.to_string();
    let mut link = [0u8; 32];
    let length = unsafe {
        libc::readlinkat(proc_root.as_raw_fd(), c"self".as_ptr(), link.as_mut_ptr().cast(), link.len())
    };
    if length <= 0 || link.get(..length as usize) != Some(pid_text.as_bytes()) {
        return Err(invalid("procfs does not name this coordinator in its PID namespace"));
    }

    let pid = libc::pid_t::try_from(expected_pid.get()).map_err(|_| invalid("invalid process id"))?;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    let process = open_process_directory(proc_root, expected_pid)?;
    let retained = RetainedStopProcess { pidfd, process, pid: expected_pid };
    if retained.exited()? || read_process_start_ticks(&retained.process, expected_pid)? != expected_ticks
        || retained.exited()?
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "pinned process instance is no longer live"));
    }
    Ok(retained)
}

fn parse_process_start_ticks(
    bytes: &[u8],
    pid: std::num::NonZeroU32,
) -> io::Result<std::num::NonZeroU64> {
    let bad = || invalid("invalid or incomplete process stat");
    let prefix = format!("{pid} (");
    if bytes.len() as u64 > PROC_STAT_LIMIT || !bytes.starts_with(prefix.as_bytes())
        || !bytes.ends_with(b"\n")
    {
        return Err(bad());
    }
    // Field 2 (comm) is unescaped and may contain ')' or whitespace. The
    // tail contains the state and numeric fields only.
    let end = bytes.iter().rposition(|b| *b == b')').ok_or_else(bad)?;
    let tail = bytes[end + 1..bytes.len() - 1].strip_prefix(b" ").ok_or_else(bad)?;
    let mut fields = tail.split(|b| *b == b' ');
    let state = fields.next().ok_or_else(bad)?;
    if state.len() != 1 || !state[0].is_ascii_alphabetic() {
        return Err(bad());
    }
    // After field 3 (state), skip fields 4 through 21.
    for field in fields.by_ref().take(18) {
        let digits = field.strip_prefix(b"-").unwrap_or(field);
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
    }
    let field = fields.next().ok_or_else(bad)?;
    if field.is_empty() || !field.iter().all(u8::is_ascii_digit) || fields.next().is_none() {
        return Err(bad());
    }
    std::str::from_utf8(field).ok().and_then(|s| s.parse().ok()).ok_or_else(bad)
}

/// Values obtained from an independent trusted bootstrap, not learned by
/// reading the same files at the moment of acquisition.
#[derive(Clone, Copy, Debug)]
pub struct ExistingActivationLayout {
    pub directory: FileIdentity,
    pub lock: FileIdentity,
    pub serving_gid: u32,
}

const DIRECTORY_OPEN_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Path specified by REV-009 CP0. This reader cannot redirect it, provision
/// it, or learn a trusted inode from the path it is supposed to verify.
pub const CANONICAL_ACTIVATION_ROOT: &str = "/var/lib/yrl-activation";

/// Conservative exclusion shared by ordinary mutating update operations
/// and role startup. This only refuses work; absence is not admission to
/// managed mode, and is not a continuous lifecycle or mount guarantee.
pub fn require_ordinary_mode() -> anyhow::Result<()> {
    require_legacy_layout_absent(std::path::Path::new(CANONICAL_ACTIVATION_ROOT))
}

// Private path injection for the ordinary updater's synthetic tests.
pub(crate) fn require_legacy_layout_absent(path: &std::path::Path) -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    let parent = path.parent().context("missing activation layout parent")?;
    let metadata = std::fs::symlink_metadata(parent)
        .context("cannot determine activation layout parent")?;
    if !metadata.is_dir() {
        bail!("activation layout parent is not a directory");
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => bail!("ordinary operation unavailable: managed activation layout exists"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context("cannot determine managed activation layout"),
    }
}

pub fn open_canonical_activation_directory(expected: ExistingActivationLayout) -> io::Result<File> {
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let root = directory_fd(fd)?;
    let parent = open_trusted_parents(root, &[c"var", c"lib"], 0)?;
    open_activation_at(&parent, c"yrl-activation", expected, 0)
}

/// Identity of the provisioned policy file obtained from the independent
/// installed bootstrap, never learned by rereading the file to be checked.
#[derive(Clone, Copy, Debug)]
pub struct InstallationPolicyPin {
    pub file: FileIdentity,
    pub sha256: [u8; 32],
}

/// Static, public layout and trust pins. These are not a boot ID, OPEN
/// marker, process/peer decision or service enablement.
#[derive(Clone, Copy, Debug)]
pub struct InstalledPolicyPins {
    pub layout: ExistingActivationLayout,
    pub transaction_lock: FileIdentity,
    pub trust_policy_sha256: [u8; 32],
}

/// The policy file is separate from the activation slots and `current`.
/// Missing storage is a refusal, not a way to select legacy mode.
pub const CANONICAL_INSTALLATION_PINS: &str = "/usr/libexec/yrl/activation/install.pins";

pub fn read_installation_pins(expected: InstallationPolicyPin) -> io::Result<InstalledPolicyPins> {
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let parent = open_trusted_parents(directory_fd(fd)?,
        &[c"usr", c"libexec", c"yrl", c"activation"], 0)?;
    require_read_only_mount(&parent)?;
    read_installation_pins_at(&parent, expected, 0, true)
}

/// The bootstrap deliberately does not resolve a path through "current".
/// No installed launcher is supplied by this reader.
pub const CANONICAL_COORDINATOR_IMAGE: &str = "/usr/libexec/yrl/activation/coordinator";

/// Pins come from the independent existing deployment authority, not
/// from the path or process being verified. The artifact digest uses
/// the same algorithm as the established signed release manifest.
#[derive(Clone, Copy, Debug)]
pub struct StableCoordinatorPin {
    pub installation: InstallationPolicyPin,
    pub executable: FileIdentity,
    pub length: u64,
    pub release_artifact_digest: [u8; 32],
}

// A future opt-in unit slot, not one of the five serving roles. No unit
// with this name is installed by the current package.
const STABLE_COORDINATOR_UNIT: &CStr = c"yrl-activation-coordinator.service";

/// Retained by the independent bootstrap/deployment authority for this
/// specific invocation. Never populate these from a reply by the process
/// being checked or from INVOCATION_ID in its environment.
#[derive(Clone, Copy, Debug)]
pub struct StableCoordinatorInvocationPin {
    pub boot: [u8; 16],
    pub invocation_id: [u8; 16],
    pub process_start_ticks: std::num::NonZeroU64,
    pub cgroup: FileIdentity,
}

/// A checked static executable descriptor and installation policy, not
/// permission to launch, write activation state, or admit any role.
#[must_use]
pub struct QualifiedStableCoordinator {
    executable: File,
    policy: InstalledPolicyPins,
    expected: StableCoordinatorPin,
}

impl QualifiedStableCoordinator {
    pub fn descriptor(&self) -> &File { &self.executable }
    pub fn policy(&self) -> InstalledPolicyPins { self.policy }

    /// Check that the current process is really running the pinned stable
    /// image. The trusted caller supplies the procfs and current boot pin.
    /// This does not read the environment or accept an image path from the
    /// process. Neither a matching file nor this live observation is a
    /// systemd invocation or an Audit, PREPARE, or SERVE authorization.
    pub fn verify_current_process(&self, proc_root: &File, boot: [u8; 16]) -> io::Result<()> {
        self.verify_current_process_with_owner(proc_root, boot, 0, true)
    }

    /// Confirm the exact fixed system-manager invocation of this
    /// coordinator, in addition to its running image. Use only a trusted
    /// host procfs and cgroup-v2 root in matching namespaces. No manager
    /// call or image hash may hold the activation lock. This does not
    /// establish readiness, authorize effects or change privileges.
    pub fn verify_current_supervision(
        &self, proc_root: &File, cgroup_root: &File, expected: StableCoordinatorInvocationPin,
    ) -> io::Result<ManagedUnitObservation> {
        let unit = STABLE_COORDINATOR_UNIT;
        let observe = || read_local_manager_unit(unit);
        let pid = std::num::NonZeroU32::new(std::process::id())
            .ok_or_else(|| invalid("invalid stable coordinator PID"))?;
        let first = decode_manager_unit(unit, &observe()?)?;
        require_coordinator_invocation(first, pid, expected)?;
        let process = retain_stop_process(proc_root, expected.boot, pid, expected.process_start_ticks)?;
        self.verify_current_process(proc_root, expected.boot)?;
        let last = process.verify_pinned_invocation(cgroup_root, unit, None, expected.cgroup,
            expected.invocation_id, observe)?;
        require_coordinator_invocation(last, pid, expected)?;
        require_start_boot(proc_root, expected.boot)?;
        Ok(last)
    }

    fn verify_current_process_with_owner(
        &self, proc_root: &File, boot: [u8; 16], owner: u32, readonly: bool,
    ) -> io::Result<()> {
        require_start_boot(proc_root, boot)?;
        if readonly { require_read_only_mount(&self.executable)?; }
        let live = open_self_executable(proc_root)?;
        let check = |file: &File| {
            if !self.expected.executable.matches(&file.metadata()?) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                    "running coordinator differs from the independently pinned inode"));
            }
            Ok(())
        };
        check(&self.executable)?;
        check(&live)?;
        verify_image_bytes(live, owner, self.expected.length, self.expected.release_artifact_digest)?;
        check(&open_self_executable(proc_root)?)?;
        if readonly { require_read_only_mount(&self.executable)?; }
        require_start_boot(proc_root, boot)
    }
}

fn require_coordinator_invocation(
    sample: ManagedUnitObservation, pid: std::num::NonZeroU32, expected: StableCoordinatorInvocationPin,
) -> io::Result<()> {
    if sample.unit != fixed_unit_tag(STABLE_COORDINATOR_UNIT)? || sample.main_pid() != pid
        || sample.invocation_id() != expected.invocation_id
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "stable coordinator manager invocation differs from the independent pin"));
    }
    Ok(())
}

/// Use a coordinator digest drawn from the existing verified release
/// rather than a candidate-supplied digest. The installed policy and
/// independently retained inode must still match. No load or admission.
pub fn inspect_release_verified_stable_coordinator(
    installation: InstallationPolicyPin,
    executable: FileIdentity,
    release: &crate::update::VerifiedStableCoordinatorRelease,
) -> io::Result<QualifiedStableCoordinator> {
    let (length, release_artifact_digest) = release.artifact();
    let checked = inspect_stable_coordinator(StableCoordinatorPin {
        installation, executable, length, release_artifact_digest,
    })?;
    if checked.policy().trust_policy_sha256 != release.trust_policy_sha256() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,
            "stable coordinator release trust does not match the installed policy"));
    }
    Ok(checked)
}

pub fn inspect_stable_coordinator(expected: StableCoordinatorPin)
    -> io::Result<QualifiedStableCoordinator>
{
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let parent = open_trusted_parents(directory_fd(fd)?,
        &[c"usr", c"libexec", c"yrl", c"activation"], 0)?;
    inspect_stable_coordinator_at(&parent, expected, 0, true)
}

fn inspect_stable_coordinator_at(
    parent: &File,
    expected: StableCoordinatorPin,
    owner_uid: u32,
    readonly: bool,
) -> io::Result<QualifiedStableCoordinator> {
    let dir = parent.metadata()?;
    if !dir.is_dir() || dir.uid() != owner_uid || dir.mode() & 0o022 != 0 {
        return Err(invalid("unexpected stable coordinator parent"));
    }
    if readonly { require_read_only_mount(parent)?; }
    let policy = read_installation_pins_at(parent, expected.installation, owner_uid, readonly)?;
    let executable = inspect_coordinator_image_at(parent, expected, owner_uid, readonly)?;
    read_installation_pins_at(parent, expected.installation, owner_uid, readonly)?;
    Ok(QualifiedStableCoordinator { executable, policy, expected })
}

fn inspect_coordinator_image_at(
    parent: &File, expected: StableCoordinatorPin, owner_uid: u32, readonly: bool,
) -> io::Result<File> {
    let dir = parent.metadata()?;
    if !dir.is_dir() || dir.uid() != owner_uid || dir.mode() & 0o022 != 0 {
        return Err(invalid("unexpected coordinator executable directory"));
    }
    if readonly { require_read_only_mount(parent)?; }
    let open = || -> io::Result<File> {
        let fd = unsafe {
            libc::openat(parent.as_raw_fd(), c"coordinator".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let meta = file.metadata()?;
        if meta.mode() & 0o7777 != 0o755 || !expected.executable.matches(&meta) {
            return Err(invalid("stable coordinator differs from the independent inode pin"));
        }
        if readonly { require_read_only_mount(&file)?; }
        Ok(file)
    };
    let executable = open()?;
    let before = executable.metadata()?;
    verify_image_bytes(executable.try_clone()?, owner_uid, expected.length,
        expected.release_artifact_digest)?;
    // Reopen only for the recheck. The result retains the original
    // observed descriptor, not the later path or an executable name.
    let after = open()?.metadata()?;
    if (before.mtime(), before.mtime_nsec(), before.ctime(), before.ctime_nsec())
        != (after.mtime(), after.mtime_nsec(), after.ctime(), after.ctime_nsec())
    {
        return Err(invalid("stable coordinator moved during the check"));
    }
    if readonly {
        require_read_only_mount(&executable)?;
        require_read_only_mount(parent)?;
    }
    Ok(executable)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinatorSlot { A, B }

impl CoordinatorSlot {
    fn directory(self) -> &'static CStr {
        match self { Self::A => c"slot-a", Self::B => c"slot-b" }
    }
}

const SELECTOR_MAGIC: &[u8] = b"YRL-COORDINATOR-SELECTION-1";
const SELECTOR_LEAVES: [&CStr; 2] = [c"selection.0", c"selection.1"];

/// All files and objects are pinned independently by the OS deployment
/// authority. File digests are commitments, not authentication.
#[derive(Clone, Copy, Debug)]
pub struct CoordinatorSelectorPin {
    pub parent: FileIdentity,
    pub copies: [InstallationPolicyPin; 2],
    pub installation: InstallationPolicyPin,
    pub selected_directory: FileIdentity,
    pub selected_executable: FileIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SelectorRecord {
    sequence: u64,
    slot: CoordinatorSlot,
    number: u64,
    manifest: [u8; 32],
    trust: [u8; 32],
    previous: Option<[u8; 32]>,
}

fn parse_selector(bytes: &[u8]) -> io::Result<SelectorRecord> {
    use crate::activation_codec::{decode, lower_hex, parse_envelope};
    let bad = || invalid("invalid stable coordinator selection record");
    let v = parse_envelope(bytes, SELECTOR_MAGIC, |v| v.as_object().is_some_and(|o| {
        let keys = ["sequence", "slot", "release", "manifest_sha256",
            "trust_policy_sha256", "previous_sha256"];
        o.len() == keys.len() && keys.iter().all(|key| o.contains_key(*key))
    })).map_err(|_| bad())?;
    let sequence = v["sequence"].as_u64().ok_or_else(bad)?;
    let hash = |key: &str| -> io::Result<[u8; 32]> {
        let value: &serde_json::Value = &v[key];
        if !lower_hex(value.as_str().ok_or_else(bad)?.as_bytes(), 64) {
            return Err(bad());
        }
        let bytes = decode::<32>(value).map_err(|_| bad())?;
        if bytes == [0; 32] { return Err(bad()); }
        Ok(bytes)
    };
    let slot = match v["slot"].as_str() {
        Some("a") => CoordinatorSlot::A, Some("b") => CoordinatorSlot::B, _ => return Err(bad()),
    };
    let previous = match (sequence == 0, v["previous_sha256"].is_null()) {
        (true, true) => None, (false, false) => Some(hash("previous_sha256")?), _ => return Err(bad()),
    };
    Ok(SelectorRecord {
        sequence, slot, previous,
        number: v["release"].as_u64().filter(|n| *n != 0).ok_or_else(bad)?,
        manifest: hash("manifest_sha256")?, trust: hash("trust_policy_sha256")?,
    })
}

fn observe_selector_pair(records: [SelectorRecord; 2], digests: [[u8; 32]; 2])
    -> io::Result<SelectorRecord>
{
    let bad = || invalid("inconsistent coordinator selection copies; do not fall back");
    if records[0].sequence % 2 != 0 || records[1].sequence % 2 != 1 {
        return Err(bad());
    }
    let (old, new) = if records[0].sequence < records[1].sequence { (0, 1) } else { (1, 0) };
    let previous = records[old];
    let chosen = records[new];
    if previous.sequence.checked_add(1) != Some(chosen.sequence)
        || chosen.previous != Some(digests[old]) || previous.trust != chosen.trust
    {
        return Err(bad());
    }
    // A one-time initial pair represents one verified A image twice.
    // The alternate remains unselected, not a rollback candidate.
    if previous.sequence == 0 {
        if previous.slot != CoordinatorSlot::A || chosen.slot != previous.slot
            || chosen.number != previous.number || chosen.manifest != previous.manifest
        { return Err(bad()); }
    } else if chosen.slot == previous.slot || chosen.number <= previous.number
        || chosen.manifest == previous.manifest {
        return Err(bad());
    }
    Ok(chosen)
}

/// Exact selected descriptor from the fixed protected two-copy layout.
/// This checks linkage and identity only. It is not proof of durable
/// provisioning, schema compatibility or permission to launch/serve.
pub fn inspect_pinned_coordinator_selector(
    pins: CoordinatorSelectorPin,
    release: &crate::update::VerifiedStableCoordinatorRelease,
) -> io::Result<QualifiedStableCoordinator> {
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let parent = open_trusted_parents(directory_fd(fd)?,
        &[c"usr", c"libexec", c"yrl", c"activation"], 0)?;
    inspect_pinned_coordinator_selector_at(
        &parent, pins, release.identity(), release.trust_policy_sha256(),
        release.artifact(), 0, true,
    )
}

fn read_coordinator_selector_pair(
    parent: &File, pins: CoordinatorSelectorPin, owner: u32, readonly: bool,
) -> io::Result<[SelectorRecord; 2]> {
    let dir = parent.metadata()?;
    if !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o022 != 0
        || !pins.parent.matches(&dir) || pins.copies[0].file == pins.copies[1].file
    {
        return Err(invalid("unexpected protected coordinator selector layout"));
    }
    if readonly { require_read_only_mount(parent)?; }
    let read = |i: usize| -> io::Result<SelectorRecord> {
        let bytes = read_pinned_bootstrap_record(parent, SELECTOR_LEAVES[i],
            pins.copies[i], owner, readonly)?;
        parse_selector(&bytes)
    };
    Ok([read(0)?, read(1)?])
}

fn inspect_pinned_coordinator_selector_at(
    parent: &File, pins: CoordinatorSelectorPin, signed: (u64, [u8; 32]),
    trust: [u8; 32], artifact: (u64, [u8; 32]), owner: u32, readonly: bool,
) -> io::Result<QualifiedStableCoordinator> {
    let pair = || read_coordinator_selector_pair(parent, pins, owner, readonly);
    let first = pair()?;
    let chosen = observe_selector_pair(first, [pins.copies[0].sha256, pins.copies[1].sha256])?;
    let policy = read_installation_pins_at(parent, pins.installation, owner, readonly)?;
    if (chosen.number, chosen.manifest) != signed || chosen.trust != trust
        || policy.trust_policy_sha256 != trust
    {
        return Err(invalid("selected coordinator does not match the independent signed release and policy"));
    }
    let open = || -> io::Result<File> {
        let slot = open_dir_at(parent, chosen.slot.directory())?;
        if !pins.selected_directory.matches(&slot.metadata()?) {
            return Err(invalid("selected coordinator slot directory changed"));
        }
        Ok(slot)
    };
    let slot = open()?;
    let (length, release_artifact_digest) = artifact;
    let expected = StableCoordinatorPin {
        installation: pins.installation, executable: pins.selected_executable,
        length, release_artifact_digest,
    };
    let executable = inspect_coordinator_image_at(&slot, expected, owner, readonly)?;
    open()?;
    read_installation_pins_at(parent, pins.installation, owner, readonly)?;
    if pair()? != first {
        return Err(invalid("coordinator selection changed during executable verification"));
    }
    Ok(QualifiedStableCoordinator { executable, policy, expected })
}

#[cfg(feature = "activation-bootstrap")]
const BOOTSTRAP_AUTHORITY_FILE: &CStr = c"bootstrap-selection.pins";

#[cfg(feature = "activation-bootstrap")]
fn bootstrap_authority_record(bytes: &[u8])
    -> io::Result<(CoordinatorSelectorPin, crate::update::StableCoordinatorReleasePin)>
{
    use crate::activation_codec::{decode, lower_hex, parse_envelope};
    use serde_json::Value;
    let bad = || invalid("invalid installed bootstrap authority record");
    let exact = |value: &Value, keys: &[&str]| value.as_object().is_some_and(|o| {
        o.len() == keys.len() && keys.iter().all(|key| o.contains_key(*key))
    });
    let v = parse_envelope(bytes, b"YRL-BOOTSTRAP-AUTHORITY-1", |v| v.as_object().is_some_and(|o| {
        o.len() == 2 && o.contains_key("selector") && o.contains_key("release")
    })).map_err(|_| bad())?;
    let selector = &v["selector"];
    let release = &v["release"];
    if !exact(selector, &["parent", "copies", "installation", "selected_directory", "selected_executable"])
        || !exact(release, &["number", "manifest_sha256", "trust_policy_sha256", "minimum_release", "time_floor"])
    { return Err(bad()); }
    let id = |v: &Value| -> io::Result<FileIdentity> {
        if !exact(v, &["device", "inode"]) { return Err(bad()); }
        Ok(FileIdentity {
            device: v["device"].as_u64().ok_or_else(bad)?,
            inode: v["inode"].as_u64().filter(|n| *n != 0).ok_or_else(bad)?,
        })
    };
    let hash = |v: &Value| -> io::Result<[u8; 32]> {
        if !lower_hex(v.as_str().ok_or_else(bad)?.as_bytes(), 64) { return Err(bad()); }
        let bytes = decode::<32>(v).map_err(|_| bad())?;
        if bytes == [0; 32] { return Err(bad()); }
        Ok(bytes)
    };
    let file = |v: &Value| -> io::Result<InstallationPolicyPin> {
        if !exact(v, &["file", "sha256"]) { return Err(bad()); }
        Ok(InstallationPolicyPin { file: id(&v["file"])?, sha256: hash(&v["sha256"])? })
    };
    let copies = selector["copies"].as_array().filter(|a| a.len() == 2).ok_or_else(bad)?;
    Ok((CoordinatorSelectorPin {
        parent: id(&selector["parent"])?,
        copies: [file(&copies[0])?, file(&copies[1])?],
        installation: file(&selector["installation"])?,
        selected_directory: id(&selector["selected_directory"])?,
        selected_executable: id(&selector["selected_executable"])?,
    }, crate::update::StableCoordinatorReleasePin {
        number: release["number"].as_u64().filter(|n| *n != 0).ok_or_else(bad)?,
        manifest_sha256: hash(&release["manifest_sha256"])?,
        trust_policy_sha256: hash(&release["trust_policy_sha256"])?,
        minimum_release: release["minimum_release"].as_u64().filter(|n| *n != 0).ok_or_else(bad)?,
        time_floor: release["time_floor"].as_u64().ok_or_else(bad)?,
    }))
}

// The public pins record is supplied by the deployment principal through
// the OS-owned configuration directory, not by a coordinator candidate.
// Do not use this as a setter or derive this record from the selected slot.
#[cfg(feature = "activation-bootstrap")]
fn read_bootstrap_authority(config: &File) -> io::Result<Vec<u8>> {
    require_read_only_mount(config)?;
    let fd = unsafe {
        libc::openat(config.as_raw_fd(), BOOTSTRAP_AUTHORITY_FILE.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
    };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let before = file.metadata()?;
    require_read_only_mount(&file)?;
    let limit = crate::activation_codec::MAX_RECORD as u64;
    let tuple = |m: &Metadata| (m.dev(), m.ino(), m.len(), m.nlink(), m.uid(), m.mode(),
        m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    if !before.is_file() || before.uid() != 0 || before.mode() & 0o7777 != 0o644
        || before.nlink() != 1 || before.len() > limit
    { return Err(invalid("unexpected bootstrap authority file")); }
    let mut bytes = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != before.len() || tuple(&file.metadata()?) != tuple(&before) {
        return Err(invalid("bootstrap authority changed during observation"));
    }
    Ok(bytes)
}

/// Entry point of the opt-in package. No input environment, selector
/// mutation, execution, gate change, daemon startup or failed-check fallback.
#[cfg(feature = "activation-bootstrap")]
pub fn check_installed_coordinator_bootstrap() -> io::Result<()> {
    check_installed_coordinator_bootstrap_inner(false)
}

/// Separate post-provisioning inspection. This command checks the existing
/// protected layout against the independently retained signed selection;
/// it never provisions, repairs, opens the fence, or starts a process.
#[cfg(feature = "activation-bootstrap")]
pub fn check_installed_coordinator_layout() -> io::Result<()> {
    check_installed_coordinator_bootstrap_inner(true)
}

#[cfg(feature = "activation-bootstrap")]
fn check_installed_coordinator_bootstrap_inner(check_layout: bool) -> io::Result<()> {
    use std::{path::Path, time::{SystemTime, UNIX_EPOCH}};
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let root = directory_fd(fd)?;
    let config = open_trusted_parents(root.try_clone()?, &[c"etc", c"yrl"], 0)?;
    let before = read_bootstrap_authority(&config)?;
    let (selector, release) = bootstrap_authority_record(&before)?;
    let activation = open_trusted_parents(root.try_clone()?, &[c"usr", c"libexec", c"yrl", c"activation"], 0)?;
    let records = || read_coordinator_selector_pair(&activation, selector, 0, true);
    let pair = records()?;
    let chosen = observe_selector_pair(pair, [selector.copies[0].sha256, selector.copies[1].sha256])?;
    if (chosen.number, chosen.manifest, chosen.trust)
        != (release.number, release.manifest_sha256, release.trust_policy_sha256)
    {
        return Err(invalid("selected slot carrier differs from the independent release pin"));
    }
    // Each slot retains its own signed carrier. A surviving binary
    // without its historical signed metadata is not a recovery slot.
    // Do not probe a common carrier or the alternate slot on failure.
    let carrier_path = match chosen.slot {
        CoordinatorSlot::A => Path::new("/usr/libexec/yrl/activation/slot-a/release"),
        CoordinatorSlot::B => Path::new("/usr/libexec/yrl/activation/slot-b/release"),
    };
    let open_carrier = || -> io::Result<File> {
        let slot = open_trusted_parents(activation.try_clone()?, &[chosen.slot.directory()], 0)?;
        if !selector.selected_directory.matches(&slot.metadata()?) {
            return Err(invalid("selected carrier slot directory changed"));
        }
        require_read_only_mount(&slot)?;
        open_trusted_parents(slot, &[c"release"], 0)
    };
    let open_trust = || open_trusted_parents(config.try_clone()?, &[c"release-trust"], 0);
    let carrier = open_carrier()?;
    let trust = open_trust()?;
    let artifacts = open_trusted_parents(carrier.try_clone()?, &[c"artifacts"], 0)?;
    let pin_dir = |dir: &File| -> io::Result<FileIdentity> {
        require_read_only_mount(dir)?;
        let m = dir.metadata()?;
        Ok(FileIdentity { device: m.dev(), inode: m.ino() })
    };
    let observed = [pin_dir(&carrier)?, pin_dir(&artifacts)?, pin_dir(&trust)?];
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("unusable bootstrap wall clock"))?.as_secs();
    let verified = crate::update::verify_stable_coordinator_release(
        carrier_path, Path::new("/etc/yrl/release-trust"), now, release,
    ).map_err(|_| invalid("stable coordinator release could not be verified"))?;
    let selected = inspect_pinned_coordinator_selector(selector, &verified)?;
    if check_layout {
        let parent = open_trusted_parents(root.try_clone()?, &[c"var", c"lib"], 0)?;
        inspect_existing_layout_at(&parent, selected.policy(), 0, true)?;
    }
    // Reopen the fixed canonical views once verification completes. A
    // retained read descriptor is an identity observation, not proof that
    // it still names the current trusted configuration at its canonical path.
    let current_config = reopen_trusted_view(&root, &[c"etc", c"yrl"], &config, 0, true)?;
    let current_activation = reopen_trusted_view(&root,
        &[c"usr", c"libexec", c"yrl", c"activation"], &activation, 0, true)?;
    let carrier = open_carrier()?;
    let artifacts = open_trusted_parents(carrier.try_clone()?, &[c"artifacts"], 0)?;
    if read_bootstrap_authority(&current_config)? != before
        || read_coordinator_selector_pair(&current_activation, selector, 0, true)? != pair
        || [pin_dir(&carrier)?, pin_dir(&artifacts)?, pin_dir(&open_trust()?)?] != observed
    {
        return Err(invalid("bootstrap authority or read-only trust view changed during verification"));
    }
    if check_layout {
        // Observe the canonical layout again after the selection checks.
        let parent = open_trusted_parents(root.try_clone()?, &[c"var", c"lib"], 0)?;
        inspect_existing_layout_at(&parent, selected.policy(), 0, true)?;
    }
    drop(selected);
    Ok(())
}

#[cfg(any(feature = "activation-bootstrap", test))]
fn inspect_existing_layout_at(
    parent: &File, pins: InstalledPolicyPins, owner: u32, readonly: bool,
) -> io::Result<()> {
    let directory = open_activation_at(parent, c"yrl-activation", pins.layout, owner)?;
    let admission = open_existing(&directory, pins.layout, owner)?;
    let transaction = transaction_file(&directory, pins.layout.serving_gid,
        pins.transaction_lock, owner)?;
    if readonly {
        require_read_only_mount(&directory)?;
        require_read_only_mount(&admission)?;
        require_read_only_mount(&transaction)?;
    }
    Ok(())
}

fn read_installation_pins_at(
    parent: &File,
    expected: InstallationPolicyPin,
    owner_uid: u32,
    readonly_view: bool,
) -> io::Result<InstalledPolicyPins> {
    let bytes = read_pinned_bootstrap_record(parent, c"install.pins", expected, owner_uid, readonly_view)?;
    parse_installation_pins(&bytes)
}

fn read_pinned_bootstrap_record(
    parent: &File, name: &CStr, expected: InstallationPolicyPin, owner_uid: u32, readonly_view: bool,
) -> io::Result<Vec<u8>> {
    use sha2::{Digest, Sha256};

    let fd = unsafe {
        libc::openat(parent.as_raw_fd(), name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if readonly_view {
        require_read_only_mount(&file)?;
    }
    let meta = file.metadata()?;
    const LIMIT: u64 = 1024;
    if !meta.is_file() || meta.uid() != owner_uid || meta.mode() & 0o7777 != 0o644
        || meta.nlink() != 1 || !expected.file.matches(&meta) || meta.len() > LIMIT
    {
        return Err(invalid("unexpected installation pin object"));
    }
    let mut bytes = Vec::new();
    (&file).take(LIMIT + 1).read_to_end(&mut bytes)?;
    let checked = file.metadata()?;
    if bytes.len() as u64 != meta.len() || checked.len() != meta.len() || checked.nlink() != 1
        || checked.uid() != owner_uid || checked.mode() != meta.mode()
        || (checked.mtime(), checked.mtime_nsec(), checked.ctime(), checked.ctime_nsec())
            != (meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec())
        || <[u8; 32]>::from(Sha256::digest(&bytes)) != expected.sha256
    {
        return Err(invalid("installation policy pins are stale or differ from the pin"));
    }
    Ok(bytes)
}

fn parse_installation_pins(bytes: &[u8]) -> io::Result<InstalledPolicyPins> {
    use crate::activation_codec::{decode, lower_hex, parse_envelope};
    let bad = || invalid("invalid installation policy pin record");
    let v = parse_envelope(bytes, b"YRL-INSTALL-PINS-1", |v| v.as_object().is_some_and(|o| {
        let keys = ["directory", "lock", "serving_gid", "transaction_lock", "trust_policy_sha256"];
        o.len() == keys.len() && keys.iter().all(|key| o.contains_key(*key))
    })).map_err(|_| bad())?;
    let pin = |name| -> io::Result<FileIdentity> {
        let o = v[name].as_object().ok_or_else(bad)?;
        if o.len() != 2 {
            return Err(bad());
        }
        let device = o.get("device").and_then(|n| n.as_u64()).ok_or_else(bad)?;
        let inode = o.get("inode").and_then(|n| n.as_u64()).filter(|n| *n != 0).ok_or_else(bad)?;
        Ok(FileIdentity { device, inode })
    };
    let directory = pin("directory")?;
    let lock = pin("lock")?;
    let transaction_lock = pin("transaction_lock")?;
    if directory == lock || lock == transaction_lock || transaction_lock == directory
        || directory.device != lock.device || lock.device != transaction_lock.device
    {
        return Err(bad());
    }
    let serving_gid = v["serving_gid"].as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(bad)?;
    let trust = v["trust_policy_sha256"].as_str().ok_or_else(bad)?;
    if !lower_hex(trust.as_bytes(), 64) {
        return Err(bad());
    }
    let trust_policy_sha256 = decode(&v["trust_policy_sha256"]).map_err(|_| bad())?;
    Ok(InstalledPolicyPins {
        layout: ExistingActivationLayout { directory, lock, serving_gid },
        transaction_lock,
        trust_policy_sha256,
    })
}

/// Result of installing one immutable public policy record. A matching
/// file after unconfirmed publication is not independent bootstrap authority.
#[derive(Clone, Copy, Debug)]
pub enum InstallationPinsPublication {
    Durable(InstallationPolicyPin),
    PublishedUnconfirmed,
}

/// Explicit coordinator provisioning of the public record. The coordinator
/// must authorize first installation and retain the result independently.
/// Do not invoke this as recovery for a missing or unconfirmed record.
pub fn provision_installation_pins(
    layout: ExistingActivationLayout,
    transaction_lock: FileIdentity,
    source: &VerifiedActivationSource,
) -> io::Result<InstallationPinsPublication> {
    let dir = open_canonical_activation_directory(layout)?;
    drop(transaction_file(&dir, layout.serving_gid, transaction_lock, 0)?);
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let parent = open_trusted_parents(
        directory_fd(fd)?, &[c"usr", c"libexec", c"yrl", c"activation"], 0,
    )?;
    publish_installation_pins(
        &parent,
        InstalledPolicyPins { layout, transaction_lock, trust_policy_sha256: source.trust_policy_sha256() },
        0,
        |parent| {
            parent.sync_all()?;
            let dir = open_canonical_activation_directory(layout)?;
            transaction_file(&dir, layout.serving_gid, transaction_lock, 0).map(drop)
        },
    )
}

fn publish_installation_pins(
    parent: &File,
    pins: InstalledPolicyPins,
    owner_uid: u32,
    confirm_directory: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<InstallationPinsPublication> {
    use sha2::{Digest, Sha256};
    use std::fs::Permissions;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let meta = parent.metadata()?;
    if !meta.is_dir() || meta.uid() != owner_uid || meta.mode() & 0o022 != 0
        || unsafe { libc::geteuid() } != owner_uid
    {
        return Err(invalid("installation pin publication parent is not trusted"));
    }
    let id = |id: FileIdentity| serde_json::json!({"device": id.device, "inode": id.inode});
    let body = serde_json::json!({
        "directory": id(pins.layout.directory),
        "lock": id(pins.layout.lock),
        "serving_gid": pins.layout.serving_gid,
        "transaction_lock": id(pins.transaction_lock),
        "trust_policy_sha256": hex::encode(pins.trust_policy_sha256),
    });
    let mut payload = Vec::new();
    crate::activation_codec::canonical(&body, &mut payload)
        .map_err(|_| invalid("cannot encode static installation pins"))?;
    let mut bytes = format!("YRL-INSTALL-PINS-1\n{}\n{}\n",
        payload.len(), hex::encode(Sha256::digest(&payload))).into_bytes();
    bytes.extend_from_slice(&payload);
    bytes.push(b'\n');
    parse_installation_pins(&bytes)?;

    let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    let mut staged = tempfile::Builder::new().prefix(".install-pins-").tempfile_in(base)?;
    staged.write_all(&bytes)?;
    staged.as_file().set_permissions(Permissions::from_mode(0o644))?;
    staged.as_file().sync_all()?;
    let meta = staged.as_file().metadata()?;
    let expected = InstallationPolicyPin {
        file: FileIdentity { device: meta.dev(), inode: meta.ino() },
        sha256: Sha256::digest(&bytes).into(),
    };
    let leaf = staged.path().file_name().ok_or_else(|| invalid("missing staged leaf"))?;
    let name = std::ffi::CString::new(leaf.as_bytes())?;
    if unsafe {
        libc::renameat2(
            parent.as_raw_fd(), name.as_ptr(),
            parent.as_raw_fd(), c"install.pins".as_ptr(), libc::RENAME_NOREPLACE,
        )
    } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Do not unlink the former staging name: the atomic rename consumed it.
    staged.disable_cleanup(true);
    let confirmed = confirm_directory(parent)
        .and_then(|_| read_installation_pins_at(parent, expected, owner_uid, false));
    if confirmed.is_err() {
        return Ok(InstallationPinsPublication::PublishedUnconfirmed);
    }
    Ok(InstallationPinsPublication::Durable(expected))
}

/// Result of an explicit, create-only installation operation. A visible
/// directory without confirmed parent durability must not supply trusted pins.
#[derive(Clone, Copy, Debug)]
pub enum EmptyLayoutPublication {
    Durable {
        layout: ExistingActivationLayout,
        transaction_lock: FileIdentity,
    },
    PublishedUnconfirmed,
}

/// Prepare only the two lock inodes. No state, fence, serving marker or
/// authority is created. This must not be used by a reader or to recover lost
/// state. A future installer must independently authorize first provisioning,
/// retain the returned pins and verify migration evidence before forming state.
pub fn provision_empty_activation_layout(serving_gid: u32) -> io::Result<EmptyLayoutPublication> {
    let fd = unsafe { libc::open(c"/".as_ptr(), DIRECTORY_OPEN_FLAGS) };
    let parent = open_trusted_parents(directory_fd(fd)?, &[c"var", c"lib"], 0)?;
    publish_empty_layout(&parent, serving_gid, 0, |parent| parent.sync_all())
}

fn publish_empty_layout(
    parent: &File,
    serving_gid: u32,
    owner_uid: u32,
    sync_parent: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<EmptyLayoutPublication> {
    use std::fs::{OpenOptions, Permissions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let meta = parent.metadata()?;
    if !meta.is_dir() || meta.uid() != owner_uid || meta.mode() & 0o022 != 0
        || unsafe { libc::geteuid() } != owner_uid
    {
        return Err(invalid("activation provisioning parent is not trusted"));
    }
    let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    let staging = tempfile::Builder::new().prefix(".yrl-activation-").tempdir_in(&base)?;
    let name = std::ffi::CString::new(staging.path().file_name().unwrap().as_bytes())?;
    let dir = open_dir_at(parent, &name)?;
    let set = |file: &File, mode| {
        if unsafe { libc::fchown(file.as_raw_fd(), u32::MAX, serving_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        file.set_permissions(Permissions::from_mode(mode))?;
        file.sync_all()
    };
    let make_lock = |name| -> io::Result<FileIdentity> {
        let path = staging.path().join(name);
        let lock = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        set(&lock, 0o640)?;
        let meta = lock.metadata()?;
        Ok(FileIdentity {device: meta.dev(), inode: meta.ino()})
    };
    let lock = make_lock("activation.lock")?;
    let transaction_lock = make_lock("transaction.lock")?;
    set(&dir, 0o750)?;
    let meta = dir.metadata()?;
    let layout = ExistingActivationLayout {
        directory: FileIdentity { device: meta.dev(), inode: meta.ino() },
        lock,
        serving_gid,
    };
    // Never replace an existing canonical directory (even an empty one),
    // file or symlink. No rename fallback on filesystems without support.
    let target = c"yrl-activation";
    if unsafe {
        libc::renameat2(
            parent.as_raw_fd(), name.as_ptr(),
            parent.as_raw_fd(), target.as_ptr(), libc::RENAME_NOREPLACE,
        )
    } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _old_temporary_path = staging.keep();
    let confirm = || {
        sync_parent(parent)?;
        let current = open_activation_at(parent, target, layout, owner_uid)?;
        transaction_file(&current, serving_gid, transaction_lock, owner_uid).map(drop)
    };
    if confirm().is_err() {
        return Ok(EmptyLayoutPublication::PublishedUnconfirmed);
    }
    Ok(EmptyLayoutPublication::Durable { layout, transaction_lock })
}

fn directory_fd(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn open_dir_at(parent: &File, component: &CStr) -> io::Result<File> {
    // openat with O_NOFOLLOW only protects the last component; only accept
    // a single fixed name at each hop.
    let bytes = component.to_bytes();
    if bytes.is_empty() || matches!(bytes, b"." | b"..") || bytes.contains(&b'/') {
        return Err(invalid("activation path component is invalid"));
    }
    let fd = unsafe { libc::openat(parent.as_raw_fd(), component.as_ptr(), DIRECTORY_OPEN_FLAGS) };
    directory_fd(fd)
}

fn open_trusted_parents(mut dir: File, components: &[&CStr], owner: u32) -> io::Result<File> {
    let check = |dir: &File| {
        let meta = dir.metadata()?;
        if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return Err(invalid("activation ancestor is not a trusted directory"));
        }
        Ok(())
    };
    check(&dir)?;
    for component in components {
        dir = open_dir_at(&dir, component)?;
        check(&dir)?;
    }
    Ok(dir)
}

// Preserve independent observation of a fixed trusted view through a
// verification step. This must not be used to learn new authority from a
// replacement path. It returns only a read descriptor.
#[cfg(any(feature = "activation-bootstrap", test))]
fn reopen_trusted_view(
    root: &File, components: &[&CStr], retained: &File, owner: u32, readonly: bool,
) -> io::Result<File> {
    let before = retained.metadata()?;
    if !before.is_dir() || before.uid() != owner || before.mode() & 0o022 != 0 {
        return Err(invalid("retained activation view is not a trusted directory"));
    }
    if readonly { require_read_only_mount(retained)?; }
    let current = open_trusted_parents(root.try_clone()?, components, owner)?;
    let meta = current.metadata()?;
    if (before.dev(), before.ino(), before.uid(), before.mode()) !=
        (meta.dev(), meta.ino(), meta.uid(), meta.mode()) {
        return Err(invalid("trusted activation view changed at canonical path"));
    }
    if readonly { require_read_only_mount(&current)?; }
    Ok(current)
}

fn open_activation_at(
    parent: &File,
    name: &CStr,
    expected: ExistingActivationLayout,
    owner_uid: u32,
) -> io::Result<File> {
    let dir = open_dir_at(parent, name)?;
    validate_directory(&dir, expected, owner_uid)?;
    drop(open_existing(&dir, expected, owner_uid)?);
    Ok(dir)
}

/// Owns an independent open-file description and its nonblocking flock.
/// Release is explicit at the end of the Rust scope: another descriptor
/// referring to the same description must not extend logical lock lifetime.
/// Never hand this private lease or its descriptor to a worker.
struct HeldActivationFlock(File);

impl HeldActivationFlock {
    fn acquire(file: File, mode: libc::c_int) -> io::Result<Self> {
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }

    fn file(&self) -> &File { &self.0 }
}

impl Drop for HeldActivationFlock {
    fn drop(&mut self) {
        // LOCK_UN does not wait for another owner. File::drop still closes
        // this descriptor even if unlock fails; acquisition remains fail-closed.
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Holds one independent shared lock until dropped. It is not a permit to
/// serve or to update. The caller must not let forked helpers retain it.
pub struct SharedActivationLock<'a> {
    _lock: HeldActivationFlock,
    directory: &'a File,
    expected: ExistingActivationLayout,
    owner_uid: u32,
    // The mount policy belongs to the acquired lease, not to the reader.
    readonly: bool,
}

/// Retains SH for a serving candidate, but is deliberately not a permit:
/// callers must independently verify slot continuity, trust/ledger/Audit,
/// image identity and peers before implementing any side effect.
pub struct ServingCandidateRead<'a> {
    _lock: SharedActivationLock<'a>,
    pub snapshot: RawActivationSnapshot,
}

impl<'a> ServingCandidateRead<'a> {
    /// Runtime entry: the directory must be mounted read-only in this
    /// process. In particular root-owned DAC metadata alone does not isolate
    /// a root-UID Executor from coordinator-owned files.
    pub fn read(directory: &'a File, expected: ExistingActivationLayout) -> io::Result<Self> {
        require_read_only_mount(directory)?;
        Self::read_with_view(directory, expected, 0, true, || {})
    }

    #[cfg(test)]
    fn read_owned_by(
        directory: &'a File,
        expected: ExistingActivationLayout,
        owner_uid: u32,
        after_precheck: impl FnOnce(),
    ) -> io::Result<Self> {
        Self::read_with_view(directory, expected, owner_uid, false, after_precheck)
    }

    fn read_with_view(
        directory: &'a File,
        expected: ExistingActivationLayout,
        owner_uid: u32,
        readonly: bool,
        after_precheck: impl FnOnce(),
    ) -> io::Result<Self> {
        validate_directory(directory, expected, owner_uid)?;
        let before = read_record_in_view(directory, c"fence", expected.serving_gid, owner_uid, readonly)?;
        check_open_claim(&before)?;
        after_precheck();

        let lock = SharedActivationLock::acquire_in_view(directory, expected, owner_uid, readonly)?;
        let snapshot = lock.read_snapshot()?;
        check_open_claim(&snapshot.fence)?;
        if snapshot.fence != before {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "activation fence moved before shared acquisition",
            ));
        }
        Ok(Self {
            _lock: lock,
            snapshot,
        })
    }
}

/// Independent expectations of a first managed launch. The coordinator
/// must come to this API with these already retained, not populate them
/// from the candidate's slots, release symlink, current boot or trust path.
#[derive(Clone, Copy)]
pub struct ManagedBootstrapExpectation<'a> {
    pub boot: [u8; 16],
    pub open: &'a crate::activation_codec::ClaimedServingTuple,
    pub trust_policy_sha256: [u8; 32],
}

/// Read-only qualification of a first-install bootstrap candidate. Inputs
/// must come from the independent installed coordinator, never be inferred
/// from the candidate's slots, boot ID or executable path. The source must
/// have been verified outside admission locks. Success does not invoke,
/// or hold an admission permit for, any operation.
pub fn inspect_managed_bootstrap_start(
    proc_root: &File,
    directory: &File,
    layout: ExistingActivationLayout,
    source: &VerifiedActivationSource,
    expected: ManagedBootstrapExpectation<'_>,
) -> io::Result<()> {
    if source.trust_policy_sha256() != expected.trust_policy_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed start candidate differs from the independently pinned release policy",
        ));
    }
    require_start_boot(proc_root, expected.boot)?;
    // Read the potentially large artifact and perform procfs I/O before SH.
    verify_running_source_daemon(proc_root, source)?;
    let candidate = ServingCandidateRead::read(directory, layout)?;
    compare_managed_bootstrap(&candidate.snapshot, source, expected.open)
}

/// Canonical managed-installation preflight. The policy file identity
/// comes from the independently retained installation authority. Boot and
/// OPEN come from a separate launch decision. This function never selects
/// legacy mode, starts a role, or returns a serving permit.
pub fn inspect_installed_bootstrap_start(
    proc_root: &File,
    policy_pin: InstallationPolicyPin,
    boot: [u8; 16],
    open: &crate::activation_codec::ClaimedServingTuple,
    source: &VerifiedActivationSource,
) -> io::Result<()> {
    let pins = read_installation_pins(policy_pin)?;
    if pins.trust_policy_sha256 != source.trust_policy_sha256() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "verified release uses a different installed trust policy",
        ));
    }
    let directory = open_canonical_activation_directory(pins.layout)?;
    require_read_only_mount(&directory)?;
    let writer_lock = transaction_file(&directory, pins.layout.serving_gid, pins.transaction_lock, 0)?;
    require_read_only_mount(&writer_lock)?;
    inspect_managed_bootstrap_start(
        proc_root,
        &directory,
        pins.layout,
        source,
        ManagedBootstrapExpectation { boot, open, trust_policy_sha256: pins.trust_policy_sha256 },
    )
}

fn require_start_boot(proc_root: &File, expected: [u8; 16]) -> io::Result<()> {
    if observe_boot_id(proc_root)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed start candidate is not bound to this boot",
        ));
    }
    Ok(())
}

fn compare_managed_bootstrap(
    snapshot: &RawActivationSnapshot,
    source: &VerifiedActivationSource,
    expected_open: &crate::activation_codec::ClaimedServingTuple,
) -> io::Result<()> {
    match snapshot.compare_bootstrap_source(source) {
        Ok(BootstrapSourceObservation::MatchesCurrentBootstrapSource(open))
            if &open == expected_open => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed bootstrap candidate does not match independent source and OPEN tuple",
        )),
    }
}

fn check_open_claim(bytes: &[u8]) -> io::Result<()> {
    match FenceMarker::parse(bytes) {
        Ok(FenceMarker::OpenClaim(_)) => Ok(()),
        Ok(FenceMarker::Closed(_)) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "activation fence is closed",
        )),
        Err(_) => Err(invalid("activation fence is invalid")),
    }
}

fn require_read_only_mount(directory: &File) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // fstatvfs succeeded and populated stat.
    if unsafe { stat.assume_init() }.f_flag & libc::ST_RDONLY == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "service activation view must be read-only",
        ));
    }
    Ok(())
}

/// The coordinator's transaction lock is provisioned separately from the
/// SH/EX admission lock; both names must retain independently pinned inodes.
pub struct ClosedFenceWriter<'a> {
    _transaction_lock: HeldActivationFlock,
    directory: &'a File,
    layout: ExistingActivationLayout,
    transaction_identity: FileIdentity,
    owner_uid: u32,
}

/// A scoped hold on both coordinator locks for one durable CLOSED state.
/// This serializes cooperating launchers and operations; it does not prove
/// that systemd or any other launcher actually cooperates.
#[must_use]
pub struct ClosedDrainWindow<'writer, 'layout> {
    coord: &'writer mut ClosedFenceWriter<'layout>,
    _exclusive: HeldActivationFlock,
    closed_seq: u64,
    intent: PreparedStateIntent,
    initial: RawActivationSnapshot,
}

/// Independent reference captured before external stop work. It binds
/// that boot/transaction and the exact durable plan and activation
/// bytes. This is not a stop witness or authority to publish OLD_STOPPED.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedStopPlanPin {
    boot: [u8; 16],
    transaction: [u8; 16],
    state_sha256: [[u8; 32]; 3],
    plan_file: FileIdentity,
    plan_sha256: [u8; 32],
    layout_directory: FileIdentity,
    layout_lock: FileIdentity,
    transaction_lock: FileIdentity,
}

impl ClosedDrainWindow<'_, '_> {
    pub fn closed_sequence(&self) -> u64 {
        self.closed_seq
    }

    fn check_unchanged(&self) -> io::Result<()> {
        let latest = self.coord.read_closed_window_records()?;
        if latest.fence != self.initial.fence || latest.slots != self.initial.slots {
            return Err(invalid("activation state moved during the stop window"));
        }
        Ok(())
    }

    /// Capture the independent plan pin while briefly holding EX.
    /// Drop this window before asking systemd to stop or waiting for
    /// any process, Audit or IPC. Successful readback does not stop a role.
    pub fn capture_stop_plan_pin(
        &self, proc_root: &File, plan: &StopCohortPlan,
    ) -> io::Result<RetainedStopPlanPin> {
        let first = self.observe_stop_plan_pin(proc_root, plan)?;
        self.coord.directory.sync_all()?;
        let second = self.observe_stop_plan_pin(proc_root, plan)?;
        if first != second {
            return Err(invalid("stop plan changed while confirming durability"));
        }
        Ok(first)
    }

    /// Reacquire a short CLOSED window after the independent stop work
    /// and compare with the pin retained before it. This never carries
    /// EX across external I/O and cannot infer a stop from a plan.
    pub fn reconfirm_stop_plan_pin(
        &self, proc_root: &File, plan: &StopCohortPlan, expected: RetainedStopPlanPin,
    ) -> io::Result<()> {
        if self.observe_stop_plan_pin(proc_root, plan)? != expected {
            return Err(invalid("stop plan does not match the pre-wait pin"));
        }
        Ok(())
    }

    fn observe_stop_plan_pin(
        &self, proc_root: &File, plan: &StopCohortPlan,
    ) -> io::Result<RetainedStopPlanPin> {
        use sha2::{Digest, Sha256};
        require_start_boot(proc_root, plan.boot_id)?;
        self.check_unchanged()?;
        let transaction = self.intent.fence.transaction_id;
        let name = std::ffi::CString::new(format!("stop-{}.json", hex::encode(transaction)))?;
        let open = || open_leaf(self.coord.directory, &name, self.coord.layout.serving_gid, self.coord.owner_uid);
        let file = open()?;
        let meta = file.metadata()?;
        let same_record = |other: &Metadata| {
            (meta.dev(), meta.ino(), meta.len(), meta.mode(), meta.uid(), meta.gid(), meta.nlink(),
                meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec())
            == (other.dev(), other.ino(), other.len(), other.mode(), other.uid(), other.gid(), other.nlink(),
                other.mtime(), other.mtime_nsec(), other.ctime(), other.ctime_nsec())
        };
        let mut bytes = Vec::new();
        (&file).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut bytes)?;
        if bytes != stop_plan_bytes(self.closed_seq, &self.intent, plan)?
            || !same_record(&file.metadata()?)
            || !same_record(&open()?.metadata()?)
        {
            return Err(invalid("stop plan differs from the intended cohort"));
        }
        self.check_unchanged()?;
        let exact = [&self.initial.fence, &self.initial.slots[0], &self.initial.slots[1]];
        Ok(RetainedStopPlanPin {
            boot: plan.boot_id, transaction, state_sha256: exact.map(|b| Sha256::digest(b).into()),
            plan_file: FileIdentity { device: meta.dev(), inode: meta.ino() },
            plan_sha256: Sha256::digest(&bytes).into(),
            layout_directory: self.coord.layout.directory,
            layout_lock: self.coord.layout.lock,
            transaction_lock: self.coord.transaction_identity,
        })
    }

    #[cfg(feature = "lab-local-prepare")]
    fn retain_source_audit_closure_intent_with(
        &self,
        proc_root: &File,
        plan: &StopCohortPlan,
        observed: SourceAuditClosureWindowObservation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<SourceAuditClosureRetention> {
        let pin = observed.plan_pin();
        self.reconfirm_stop_plan_pin(proc_root, plan, pin)?;
        if observed.closed_state_seq() != self.closed_sequence()
            || observed.audit_invocation().main_pid() != plan.roles[0].pid
            || observed.audit_invocation().invocation_id() != plan.roles[0].manager_invocation_id
        {
            return Err(invalid("source Audit observation no longer matches the held CLOSED plan"));
        }
        let intent = source_audit_closure_intent(observed, &self.intent, prior)?;
        let name = format!("lab-audit-source-closure-{}.json", hex::encode(pin.transaction));
        let leaf = std::ffi::CString::new(name.as_bytes())?;
        let open = || open_leaf(self.coord.directory, &leaf,
            self.coord.layout.serving_gid, self.coord.owner_uid);
        let same_bytes = |file: &File| -> io::Result<bool> {
            let mut observed = Vec::new();
            file.take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut observed)?;
            Ok(observed == intent.canonical_bytes())
        };
        let (file, new) = match open() {
            Ok(file) => {
                if !same_bytes(&file)? {
                    return Err(invalid("a different source Audit closure intent already exists"));
                }
                (file, false)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let staged = self.coord.stage_record(intent.canonical_bytes())?;
                self.reconfirm_stop_plan_pin(proc_root, plan, pin)?;
                let directory = std::path::PathBuf::from(format!("/proc/self/fd/{}",
                    self.coord.directory.as_raw_fd()));
                let file = staged.persist_noclobber(directory.join(&name)).map_err(|e| e.error)?;
                (file, true)
            }
            Err(err) => return Err(err),
        };
        let recheck = || -> io::Result<bool> {
            let current = open()?;
            let original = file.metadata()?;
            let actual = current.metadata()?;
            if (original.dev(), original.ino()) != (actual.dev(), actual.ino()) || !same_bytes(&current)? {
                return Ok(false);
            }
            self.reconfirm_stop_plan_pin(proc_root, plan, pin)?;
            Ok(true)
        };
        if sync(self.coord.directory).is_err() || !matches!(recheck(), Ok(true)) {
            return Ok(SourceAuditClosureRetention::Unconfirmed);
        }
        Ok(if new {
            SourceAuditClosureRetention::Created(intent.digest())
        } else {
            SourceAuditClosureRetention::ExistingRequiresReconciliation(intent.digest())
        })
    }

    /// Retain the exact pre-stop plan while EX and the coordinator lock
    /// cover the drained CLOSED state. Bind the input to this boot using
    /// the coordinator's independent procfs view. This cannot attest to
    /// process identity, cgroup membership or stopping the five roles.
    pub fn retain_stop_plan(
        &mut self,
        proc_root: &File,
        plan: &StopCohortPlan,
    ) -> io::Result<ClosedFencePublication> {
        self.retain_stop_plan_with(proc_root, plan, File::sync_all)
    }

    fn retain_stop_plan_with(
        &mut self,
        proc_root: &File,
        plan: &StopCohortPlan,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        if observe_boot_id(proc_root)? != plan.boot_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied, "stop plan is not from the current boot",
            ));
        }
        self.check_unchanged()?;
        let bytes = stop_plan_bytes(self.closed_seq, &self.intent, plan)?;
        let name = std::ffi::CString::new(format!(
            "stop-{}.json", hex::encode(self.intent.fence.transaction_id),
        ))?;
        let read = || read_record(
            self.coord.directory, &name, self.coord.layout.serving_gid, self.coord.owner_uid,
        );
        match read() {
            Ok(actual) if actual == bytes => {}
            Ok(_) => return Err(invalid("a different stop plan is already retained")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let staged = self.coord.stage_record(&bytes)?;
                self.check_unchanged()?;
                let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", self.coord.directory.as_raw_fd()));
                let path = base.join(name.to_str().expect("hexadecimal stop-plan name"));
                staged.persist_noclobber(path).map_err(|e| e.error)?;
            }
            Err(error) => return Err(error),
        }
        if sync_directory(self.coord.directory).is_err()
            || !matches!(read(), Ok(ref observed) if observed == &bytes)
            || self.check_unchanged().is_err()
        {
            return Ok(ClosedFencePublication::PublishedUnconfirmed);
        }
        Ok(ClosedFencePublication::Durable)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosedFencePublication {
    Durable,
    /// Rename succeeded but read-back or directory fsync did not. Never
    /// reopen or advance on this result; reconcile the observed state.
    PublishedUnconfirmed,
}

/// A coordinator-supplied pre-stop identity, not proof of process liveness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StopProcessPin {
    pub pid: std::num::NonZeroU32,
    pub start_ticks: std::num::NonZeroU64,
    pub cgroup: FileIdentity,
    /// Independently observed systemd activation of this canonical unit.
    pub manager_invocation_id: [u8; 16],
}

/// Inputs that must be independently captured while old starts are
/// inhibited. Persisting them is not proof of a stop, its completion, or
/// a continuing start inhibit. Roles are fixed: Audit, Broker, Executor,
/// Firewall, Gatekeeper, in that order.
#[derive(Clone, Copy, Debug)]
pub struct StopCohortPlan {
    pub boot_id: [u8; 16],
    pub roles: [StopProcessPin; 5],
    pub session_root: FileIdentity,
}

const STOP_ROLE_ORDER: [ManagedServiceRole; 5] = [
    ManagedServiceRole::Audit, ManagedServiceRole::Broker, ManagedServiceRole::Executor,
    ManagedServiceRole::Firewall, ManagedServiceRole::Gatekeeper,
];

#[derive(Clone, Copy)]
enum CohortDelegation {
    ManagedExecutor,
    #[cfg(test)]
    IndependentFixture,
}

/// Kernel process handles retained before external stop work, tied to the
/// known boot, canonical role invocations and the stable delegated session
/// subtree. Do not retain any activation lock around manager or cgroup I/O.
pub struct RetainedStopCohort {
    plan: StopCohortPlan,
    units: [&'static CStr; 5],
    members: [(ManagedUnitObservation, RetainedStopProcess); 5],
    session_root: File,
    delegation: CohortDelegation,
}

/// A short state/plan recheck performed after the independent retired
/// cohort sample. This cannot certify a continuing start inhibit or
/// publish OLD_STOPPED.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetiredCohortPlanObservation {
    closed_state_seq: u64,
    plan: RetainedStopPlanPin,
}

impl RetiredCohortPlanObservation {
    pub fn closed_state_seq(&self) -> u64 { self.closed_state_seq }
    pub fn plan_pin(&self) -> RetainedStopPlanPin { self.plan }
}

fn inspect_retired_between_closed_checks(
    mut check: impl FnMut() -> io::Result<u64>,
    inspect: impl FnOnce() -> io::Result<()>,
    plan: RetainedStopPlanPin,
) -> io::Result<RetiredCohortPlanObservation> {
    let before = check()?;
    inspect()?;
    let after = check()?;
    if before != after {
        return Err(invalid("CLOSED sequence changed across old cohort observation"));
    }
    Ok(RetiredCohortPlanObservation { closed_state_seq: after, plan })
}

/// A pre-closure observation: the four non-Audit roles have retired
/// and the exact retained source Audit invocation is still present.
/// This is neither an Audit receipt, write authority, nor continuous
/// start inhibition. It cannot be used as evidence of all five roles retiring.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct SourceAuditClosureWindowObservation {
    plan: RetainedStopPlanPin,
    closed_state_seq: u64,
    audit: ManagedUnitObservation,
}

impl SourceAuditClosureWindowObservation {
    pub fn plan_pin(&self) -> RetainedStopPlanPin { self.plan }
    pub fn closed_state_seq(&self) -> u64 { self.closed_state_seq }
    pub fn audit_invocation(&self) -> ManagedUnitObservation { self.audit }
}

/// Diagnostic storage result, never permission to dispatch an Audit request.
#[cfg(feature = "lab-local-prepare")]
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceAuditClosureRetention {
    Created([u8; 32]),
    ExistingRequiresReconciliation([u8; 32]),
    Unconfirmed,
}

/// Canonical diagnostic identity of a prospective source Audit closure.
/// It is not retained durably by this API, a receipt, or permission to write.
#[cfg(feature = "lab-local-prepare")]
#[must_use]
pub struct SourceAuditClosureIntent {
    canonical: Vec<u8>,
    digest: [u8; 32],
    #[cfg(test)]
    transaction: [u8; 16],
    #[cfg(test)]
    closed_sequence: u64,
    #[cfg(test)]
    prior_anchor_sha256: [u8; 32],
}

#[cfg(feature = "lab-local-prepare")]
impl SourceAuditClosureIntent {
    pub fn canonical_bytes(&self) -> &[u8] { &self.canonical }
    pub fn digest(&self) -> [u8; 32] { self.digest }

    /// This operation name exists only in a test build, not in a packaged
    /// daemon or any normal dispatcher. The session here is a public tag.
    #[cfg(test)]
    pub(crate) fn fixture_event(&self) -> crate::auditlog::Event {
        use crate::auditlog::{Event, LEVEL_NONE, RESULT_OK, SOURCE_CLOSED_FIXTURE_OP};
        let mut tag = b"YRL-AUDIT-G-CLOSE-FIXTURE-1:".to_vec();
        tag.extend_from_slice(&self.transaction);
        Event::new(SOURCE_CLOSED_FIXTURE_OP, LEVEL_NONE, RESULT_OK)
            .session(&tag).request(self.closed_sequence)
            .target(&format!("intent_sha256={}", hex::encode(self.digest)))
    }

    #[cfg(test)]
    pub(crate) fn matches_fixture_prior(
        &self, prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
    ) -> bool {
        prior.envelope_sha256() == self.prior_anchor_sha256
    }

    #[cfg(test)]
    fn observe_detached_fixture_receipt(
        &self, buf: &crate::audit::SourceClosureFixtureSnapshot,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        pin: crate::auditsegments::ActiveCheckpointPin, key: &crate::auditsign::Public,
    ) -> anyhow::Result<crate::auditsegments::AuditReceiptWindow> {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let verifier = tempfile::tempdir()?;
        for (name, bytes) in [("lock", &[][..]), ("security.active", &buf.active),
            ("security.head", &buf.head), ("security.log", &buf.log)] {
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
                .open(verifier.path().join(name))?.write_all(bytes)?;
        }
        self.observe_fixture_receipt(verifier.path(), prior, pin, key)
    }

    #[cfg(test)]
    fn observe_fixture_receipt(
        &self, base: &std::path::Path, prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        terminal: crate::auditsegments::ActiveCheckpointPin, key: &crate::auditsign::Public,
    ) -> anyhow::Result<crate::auditsegments::AuditReceiptWindow> {
        if prior.envelope_sha256() != self.prior_anchor_sha256 {
            anyhow::bail!("source closure fixture requires the exact prior Audit anchor");
        }
        crate::auditsegments::observe_security_receipt_window(
            base, prior, terminal, key, crate::auditlog::Source::Audit, &self.fixture_event())
    }
}

#[cfg(feature = "lab-local-prepare")]
fn source_audit_closure_intent(
    window: SourceAuditClosureWindowObservation,
    intent: &PreparedStateIntent,
    prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
) -> io::Result<SourceAuditClosureIntent> {
    use crate::{activation_slot::RetainedAuditFloor, auditlog::Journal};
    use sha2::{Digest, Sha256};
    let plan = window.plan_pin();
    let g = &intent.fence;
    let previous = prior.security_point();
    let previous_floor = match intent.retained_audit_floor {
        RetainedAuditFloor::Genesis => None,
        RetainedAuditFloor::Checkpoint { sequence, digest } => Some((sequence.get(), digest)),
    };
    if plan.transaction != g.transaction_id
        || g.base_seq.checked_add(2) != Some(window.closed_state_seq())
        || previous.journal != Journal::Security
        || previous.seq.map(|seq| (seq, previous.hash)) != previous_floor
        || (previous.seq.is_none() && (previous.generation != 0 || previous.hash != [0; 32]))
    {
        return Err(invalid("source Audit closure intent differs from the CLOSED window or prior floor"));
    }
    let audit = window.audit_invocation();
    let file_id = |id: FileIdentity| serde_json::json!({"dev": id.device, "ino": id.inode});
    let value = serde_json::json!({
        "kind": "YRL-AUDIT-G-CLOSE-INTENT-LAB-1",
        "event": "closed",
        "boot": hex::encode(plan.boot),
        "transaction": hex::encode(plan.transaction),
        "window": {
            "phase": "CLOSED", "sequence": window.closed_state_seq(), "epoch": g.source_epoch,
            "state_sha256": plan.state_sha256.map(hex::encode),
            "plan_sha256": hex::encode(plan.plan_sha256), "plan_file": file_id(plan.plan_file),
            "layout": file_id(plan.layout_directory), "layout_lock": file_id(plan.layout_lock),
            "transaction_lock": file_id(plan.transaction_lock),
        },
        "audit": {"pid": audit.main_pid().get(), "invocation": hex::encode(audit.invocation_id())},
        "source": {"generation": g.source_generation, "manifest_sha256": hex::encode(g.source_manifest_sha256),
            "ledger_sha256": hex::encode(intent.source_ledger_sha256)},
        "target": {"generation": intent.target_generation, "manifest_sha256": hex::encode(intent.target_manifest_sha256),
            "ledger_sha256": hex::encode(intent.ledger_sha256)},
        "trust_sha256": hex::encode(intent.trust_sha256),
        "prior_audit": {"anchor_sha256": hex::encode(prior.envelope_sha256()),
            "journal": "security", "segment": previous.generation, "sequence": previous.seq,
            "record_hash": hex::encode(previous.hash)},
    });
    let mut canonical = Vec::new();
    crate::activation_codec::canonical(&value, &mut canonical)
        .map_err(|_| invalid("cannot represent the source Audit closure intent"))?;
    let digest = Sha256::digest(&canonical).into();
    Ok(SourceAuditClosureIntent {
        canonical, digest,
        #[cfg(test)]
        transaction: g.transaction_id,
        #[cfg(test)]
        closed_sequence: window.closed_state_seq(),
        #[cfg(test)]
        prior_anchor_sha256: prior.envelope_sha256(),
    })
}

/// Live session inspection bound to two matching short CLOSED plan
/// checks. An observation does not prevent later launches or session
/// creation; it is not a stop witness or a write permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveExecutorDrainObservation {
    pub closed_state_seq: u64,
    pub empty_session_groups: usize,
}

impl RetainedStopCohort {
    /// Capture all five exact independently selected old invocations.
    /// This does not establish their signed image, stop them or decide
    /// whether launch is continuously inhibited.
    pub fn capture(
        proc_root: &File,
        cgroup_root: &File,
        session_root: File,
        plan: StopCohortPlan,
        retained_invocations: [ManagedUnitObservation; 5],
    ) -> io::Result<Self> {
        Self::capture_named(proc_root, cgroup_root, session_root, plan,
            retained_invocations, STOP_ROLE_ORDER.map(ManagedServiceRole::systemd_unit), CohortDelegation::ManagedExecutor)
    }

    fn capture_named(
        proc_root: &File,
        cgroup_root: &File,
        session_root: File,
        plan: StopCohortPlan,
        retained_invocations: [ManagedUnitObservation; 5],
        units: [&'static CStr; 5],
        delegation: CohortDelegation,
    ) -> io::Result<Self> {
        require_start_boot(proc_root, plan.boot_id)?;
        validate_stop_cohort_roles(&plan)?;
        if cgroup_root.metadata()?.dev() != session_root.metadata()?.dev() {
            return Err(invalid("delegated session subtree is on a different cgroup view"));
        }
        let managed = matches!(delegation, CohortDelegation::ManagedExecutor);
        if managed && plan.session_root != plan.roles[2].cgroup {
            return Err(invalid("session root must be the pinned Executor unit cgroup"));
        }
        observe_cgroup_population(&session_root, plan.session_root)?;
        let mut members = Vec::with_capacity(units.len());
        for (i, ((unit, pin), manager_pin)) in units.into_iter().zip(plan.roles)
            .zip(retained_invocations).enumerate()
        {
            if pin.cgroup == plan.session_root && !(managed && i == 2)
                || manager_pin.main_pid != pin.pid
                || manager_pin.invocation_id != pin.manager_invocation_id
                || manager_pin.unit != fixed_unit_tag(unit)?
            {
                return Err(invalid("stop plan roles or delegated session root are not distinct and pinned"));
            }
            let process = retain_stop_process(proc_root, plan.boot_id, pin.pid, pin.start_ticks)?;
            let main_leaf = if managed { STOP_ROLE_ORDER[i].main_leaf() } else { None };
            let current = process.verify_pinned_invocation(cgroup_root, unit, main_leaf, pin.cgroup,
                manager_pin.invocation_id, || read_local_manager_unit(unit))?;
            if current != manager_pin {
                return Err(invalid("manager snapshot does not match the retained old invocation"));
            }
            members.push((manager_pin, process));
        }
        require_start_boot(proc_root, plan.boot_id)?;
        let members = members.try_into().map_err(|_| invalid("incomplete old role collection"))?;
        Ok(Self { plan, units, members, session_root, delegation })
    }

    /// Sample the real delegated session layout while its independently
    /// retained Executor is still live. The main leaf may contain only
    /// that PID, the unit root no direct process, and every exact
    /// sibling session must be empty. Check the manager and cgroup
    /// selections again before returning. Run outside EX; this is
    /// not a continuous inhibit or evidence after the unit disappears.
    pub fn inspect_live_executor_session_drain(
        &self, proc_root: &File, cgroup_root: &File,
    ) -> io::Result<()> {
        self.sample_live_executor_session_drain(proc_root, cgroup_root).map(drop)
    }

    fn sample_live_executor_session_drain(
        &self, proc_root: &File, cgroup_root: &File,
    ) -> io::Result<ExecutorDrainSample> {
        if !matches!(self.delegation, CohortDelegation::ManagedExecutor) {
            return Err(invalid("Executor session observation requires the installed layout"));
        }
        require_start_boot(proc_root, self.plan.boot_id)?;
        let (manager, retained) = &self.members[2];
        let role = ManagedServiceRole::Executor;
        // Reobserve the exact unit retained by capture. The production
        // constructor chooses the canonical unit; only internal tests
        // create a cohort for isolated fixture names.
        let unit = self.units[2];
        let observe = || retained.verify_pinned_invocation(
            cgroup_root, unit, role.main_leaf(), self.plan.roles[2].cgroup,
            manager.invocation_id, || read_local_manager_unit(unit),
        );
        if observe()? != *manager {
            return Err(invalid("independent Executor invocation changed"));
        }
        let inspect = || read_executor_session_sample(&self.session_root, self.plan.session_root,
            self.plan.roles[2].pid);
        let before = inspect()?;
        if observe()? != *manager || inspect()? != before {
            return Err(invalid("Executor delegation changed during drain observation"));
        }
        require_start_boot(proc_root, self.plan.boot_id)?;
        Ok(before)
    }

    /// Compare the exact same durable plan around the real Executor
    /// drain. Both short EX guards are dropped; no process, manager,
    /// cgroup or Audit action runs under them.
    pub fn inspect_live_drain_against_plan(
        &self,
        writer: &mut ClosedFenceWriter<'_>,
        proc_root: &File,
        cgroup_root: &File,
        intent: &PreparedStateIntent,
        source: &VerifiedActivationSource,
        plan_pin: RetainedStopPlanPin,
    ) -> io::Result<LiveExecutorDrainObservation> {
        let mut recheck = || -> io::Result<u64> {
            let window = writer.hold_drained_closed(intent, source)?;
            window.reconfirm_stop_plan_pin(proc_root, &self.plan, plan_pin)?;
            Ok(window.closed_sequence())
        };
        let before = recheck()?;
        let sample = self.sample_live_executor_session_drain(proc_root, cgroup_root)?;
        let after = recheck()?;
        if after != before {
            return Err(invalid("CLOSED sequence changed across Executor session observation"));
        }
        Ok(LiveExecutorDrainObservation {
            closed_state_seq: after,
            empty_session_groups: sample.sessions.len(),
        })
    }

    /// Persist the exact cohort plan and retain its durable inode/bytes
    /// under a short EX window before external stop work. The caller
    /// continues to hold this cohort's kernel handles, not EX.
    pub fn hold_verified_plan(
        &self,
        writer: &mut ClosedFenceWriter<'_>,
        proc_root: &File,
        intent: &PreparedStateIntent,
        source: &VerifiedActivationSource,
    ) -> io::Result<RetainedStopPlanPin> {
        let mut window = writer.hold_drained_closed(intent, source)?;
        match window.retain_stop_plan(proc_root, &self.plan)? {
            ClosedFencePublication::Durable => window.capture_stop_plan_pin(proc_root, &self.plan),
            ClosedFencePublication::PublishedUnconfirmed => Err(io::Error::other(
                "durability of the retained stop plan is unconfirmed",
            )),
        }
    }

    /// Check the exact durable CLOSED state and independently retained
    /// stop-plan pin immediately before and after the manager/session
    /// observation. Neither short EX window covers external sampling.
    /// This still does not establish a continuous launch inhibit.
    pub fn inspect_retired_against_plan(
        &self,
        writer: &mut ClosedFenceWriter<'_>,
        proc_root: &File,
        intent: &PreparedStateIntent,
        source: &VerifiedActivationSource,
        plan_pin: RetainedStopPlanPin,
    ) -> io::Result<RetiredCohortPlanObservation> {
        inspect_retired_between_closed_checks(|| {
            let window = writer.hold_drained_closed(intent, source)?;
            window.reconfirm_stop_plan_pin(proc_root, &self.plan, plan_pin)?;
            Ok(window.closed_sequence())
        }, || self.inspect_retired(proc_root), plan_pin)
    }

    /// Observe the source Audit window defined by R2: the old Audit
    /// invocation is still present while the other four have retired.
    /// No Audit socket, file, credentials or signing key are accessed.
    /// Manager and cgroup observations are outside both short gate holds.
    pub fn inspect_before_source_audit_close(
        &self,
        writer: &mut ClosedFenceWriter<'_>,
        proc_root: &File,
        cgroup_root: &File,
        intent: &PreparedStateIntent,
        source: &VerifiedActivationSource,
        plan_pin: RetainedStopPlanPin,
    ) -> io::Result<SourceAuditClosureWindowObservation> {
        let recheck = |writer: &mut ClosedFenceWriter<'_>| -> io::Result<u64> {
            let window = writer.hold_drained_closed(intent, source)?;
            window.reconfirm_stop_plan_pin(proc_root, &self.plan, plan_pin)?;
            Ok(window.closed_sequence())
        };
        let before = recheck(writer)?;
        require_start_boot(proc_root, self.plan.boot_id)?;
        let (expected, audit_process) = &self.members[0];
        let audit_unit = self.units[0];
        let check_audit = || -> io::Result<ManagedUnitObservation> {
            let actual = audit_process.verify_pinned_invocation(
                cgroup_root, audit_unit, None, self.plan.roles[0].cgroup,
                expected.invocation_id, || read_local_manager_unit(audit_unit),
            )?;
            if actual != *expected {
                return Err(invalid("source Audit invocation changed during the closure observation"));
            }
            Ok(actual)
        };
        let audit = check_audit()?;
        self.inspect_retired_members(1)?;
        if check_audit()? != audit || recheck(writer)? != before {
            return Err(invalid("source Audit or CLOSED changed during the closure observation"));
        }
        Ok(SourceAuditClosureWindowObservation { plan: plan_pin, closed_state_seq: before, audit })
    }

    /// Compute the lab intent from independently checked signed releases,
    /// the freshly rechecked CLOSED window and a separately pinned Audit
    /// anchor. No Audit event, file write, dispatch or transition follows.
    #[cfg(feature = "lab-local-prepare")]
    pub fn observe_source_audit_closure_intent(
        &self,
        writer: &mut ClosedFenceWriter<'_>,
        proc_root: &File,
        cgroup_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        plan_pin: RetainedStopPlanPin,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
    ) -> io::Result<SourceAuditClosureIntent> {
        prepared_peer_artifact(candidate, intent)?;
        let observed = self.inspect_before_source_audit_close(
            writer, proc_root, cgroup_root, intent, candidate.source(), plan_pin)?;
        source_audit_closure_intent(observed, intent, prior)
    }

    /// Store the lab-only pre-dispatch intent without altering state or
    /// talking to Audit. Never interpret an existing intent as a new one.
    #[cfg(feature = "lab-local-prepare")]
    pub fn retain_source_audit_closure_intent(
        &self,
        writer: &mut ClosedFenceWriter<'_>,
        proc_root: &File,
        cgroup_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        plan_pin: RetainedStopPlanPin,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
    ) -> io::Result<SourceAuditClosureRetention> {
        prepared_peer_artifact(candidate, intent)?;
        let observed = self.inspect_before_source_audit_close(
            writer, proc_root, cgroup_root, intent, candidate.source(), plan_pin)?;
        let window = writer.hold_drained_closed(intent, candidate.source())?;
        window.retain_source_audit_closure_intent_with(proc_root, &self.plan, observed, prior, File::sync_all)
    }

    // The mask verifier performs the manager checks for this scope.
    // These are retained old pidfds, not numeric PID lookups or a
    // declaration of termination from the manager alone.
    fn inspect_kernel_retired_while_masked(&self, proc_root: &File) -> io::Result<()> {
        require_start_boot(proc_root, self.plan.boot_id)?;
        let sessions_empty = || -> io::Result<()> {
            if observe_cgroup_population(&self.session_root, self.plan.session_root)? != CgroupPopulation::Empty {
                return Err(io::Error::new(io::ErrorKind::WouldBlock,
                    "retained delegated session subtree is populated under maintenance masks"));
            }
            Ok(())
        };
        sessions_empty()?;
        for (_, process) in &self.members {
            if !process.exited()? {
                return Err(io::Error::new(io::ErrorKind::WouldBlock,
                    "retained old process is still alive under maintenance masks"));
            }
        }
        sessions_empty()?;
        require_start_boot(proc_root, self.plan.boot_id)
    }

    /// Demonstrate only a quiescent sample: all exact old PIDs exited,
    /// all five manager units are inactive/dead with no control/job
    /// and a separately retained session cgroup is empty both before
    /// and after. No launch inhibit or OLD_STOPPED witness is inferred.
    pub fn inspect_retired(&self, proc_root: &File) -> io::Result<()> {
        require_start_boot(proc_root, self.plan.boot_id)?;
        self.inspect_retired_members(0)?;
        require_start_boot(proc_root, self.plan.boot_id)
    }

    fn inspect_retired_members(&self, skip: usize) -> io::Result<()> {
        let sessions_empty = || -> io::Result<()> {
            if observe_cgroup_population(&self.session_root, self.plan.session_root)? != CgroupPopulation::Empty {
                return Err(io::Error::new(io::ErrorKind::WouldBlock,
                    "retained delegated session subtree is populated"));
            }
            Ok(())
        };
        sessions_empty()?;
        for (unit, (manager, process)) in self.units.into_iter().zip(&self.members).skip(skip) {
            process.verify_pinned_retired_unit(unit, *manager)?;
        }
        sessions_empty()
    }
}

fn validate_stop_cohort_roles(plan: &StopCohortPlan) -> io::Result<()> {
    if plan.boot_id == [0; 16] || plan.session_root.inode == 0 {
        return Err(invalid("invalid boot or session cgroup pin"));
    }
    for (i, pin) in plan.roles.iter().enumerate() {
        if pin.cgroup.inode == 0 || pin.manager_invocation_id == [0; 16]
            || plan.roles[..i].iter().any(|old| old.pid == pin.pid || old.cgroup == pin.cgroup
                || old.manager_invocation_id == pin.manager_invocation_id)
            || (STOP_ROLE_ORDER[i] != ManagedServiceRole::Executor && pin.cgroup == plan.session_root)
        {
            return Err(invalid("role process, cgroup and manager invocation pins must be distinct"));
        }
    }
    Ok(())
}

fn stop_plan_bytes(
    closed_seq: u64,
    intent: &PreparedStateIntent,
    plan: &StopCohortPlan,
) -> io::Result<Vec<u8>> {
    use serde_json::json;
    const NAMES: [&str; 5] = ["audit", "broker", "executor", "firewall", "gatekeeper"];
    validate_stop_cohort_roles(plan)?;
    let mut roles = serde_json::Map::new();
    for (name, pin) in NAMES.into_iter().zip(plan.roles) {
        roles.insert(name.into(), json!({
            "pid": pin.pid.get(), "start_ticks": pin.start_ticks.get(),
            "device": pin.cgroup.device, "inode": pin.cgroup.inode,
            "manager_invocation_id": hex::encode(pin.manager_invocation_id),
        }));
    }
    let floor = match intent.retained_audit_floor {
        crate::activation_slot::RetainedAuditFloor::Genesis => serde_json::Value::Null,
        crate::activation_slot::RetainedAuditFloor::Checkpoint { sequence, digest } => {
            json!({"sequence": sequence.get(), "digest": hex::encode(digest)})
        }
    };
    let record = json!({
        "kind": "YRL-STOP-PLAN-2", "boot_id": hex::encode(plan.boot_id),
        "closed_seq": closed_seq, "source_epoch": intent.fence.source_epoch,
        "source_generation": intent.fence.source_generation,
        "source_manifest_sha256": hex::encode(intent.fence.source_manifest_sha256),
        "target_generation": intent.target_generation,
        "target_manifest_sha256": hex::encode(intent.target_manifest_sha256),
        "transaction_id": hex::encode(intent.fence.transaction_id),
        "intent_ledger_sha256": hex::encode(intent.ledger_sha256),
        "source_ledger_sha256": hex::encode(intent.source_ledger_sha256),
        "trust_sha256": hex::encode(intent.trust_sha256), "audit_floor": floor, "roles": roles,
        "session_root": {"device": plan.session_root.device, "inode": plan.session_root.inode},
    });
    let mut bytes = Vec::new();
    crate::activation_codec::canonical(&record, &mut bytes)
        .map_err(|_| invalid("invalid canonical stop plan"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_ACTIVATION_RECORD {
        return Err(invalid("stop plan exceeds the read limit"));
    }
    Ok(bytes)
}

const BOOTSTRAP_MAINTENANCE_INTENT: &CStr = c"bootstrap-maintenance.intent";

/// Proof that the exact maintenance preimage was retained on disk.
/// Not a stop witness, compatibility decision or authorization to mutate
/// the selector. Existing and uncertain intents require reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedBootstrapMaintenanceIntent {
    pub file: FileIdentity,
    pub sha256: [u8; 32],
}

/// A fresh result is intentionally non-cloneable and cannot be made
/// from a reopened record. Its one close attempt must use the same boot,
/// protected writer layout, transaction, candidate and verified source.
#[derive(Debug, Eq, PartialEq)]
pub struct FreshBootstrapMaintenanceIntent {
    retained: RetainedBootstrapMaintenanceIntent,
    boot: [u8; 16],
    layout_directory: FileIdentity,
    layout_lock: FileIdentity,
    writer_lock: FileIdentity,
    serving_gid: u32,
    owner_uid: u32,
}

/// A durable close of this exact installed activation layout on one
/// boot. Not a cgroup, stop or selector-write authorization.
#[derive(Debug, Eq, PartialEq)]
pub struct ClosedBootstrapMaintenance {
    retained: RetainedBootstrapMaintenanceIntent,
    boot: [u8; 16],
    fence_sha256: [u8; 32],
    slots_sha256: [[u8; 32]; 2],
    layout_directory: FileIdentity,
    layout_lock: FileIdentity,
    writer_lock: FileIdentity,
}

#[derive(Debug, Eq, PartialEq)]
pub enum BootstrapMaintenanceClosure {
    Durable(ClosedBootstrapMaintenance),
    PublishedUnconfirmed,
}

/// Short gate EX for this maintenance snapshot. Drop before any
/// manager, compatibility probe, IPC or Audit wait.
#[must_use]
pub struct DrainedBootstrapMaintenance<'a, 'layout> {
    writer: &'a ClosedFenceWriter<'layout>,
    _exclusive: HeldActivationFlock,
    closed: &'a ClosedBootstrapMaintenance,
}

const BOOTSTRAP_STOP_PLAN: &CStr = c"bootstrap-stop.plan";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedBootstrapStopPlan {
    file: FileIdentity,
    sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapStopPlanRetention {
    Created(RetainedBootstrapStopPlan),
    ExistingRequiresReconciliation(RetainedBootstrapStopPlan),
    Unconfirmed,
}

fn bootstrap_stop_plan_bytes(closed: &ClosedBootstrapMaintenance, plan: &StopCohortPlan)
    -> io::Result<Vec<u8>>
{
    use serde_json::json;
    validate_stop_cohort_roles(plan)?;
    if plan.boot_id != closed.boot { return Err(invalid("bootstrap stop plan belongs to a different boot")); }
    let id = |v: FileIdentity| json!({"device": v.device, "inode": v.inode});
    let mut roles = serde_json::Map::new();
    for (name, pin) in ["audit", "broker", "executor", "firewall", "gatekeeper"].into_iter().zip(plan.roles) {
        roles.insert(name.into(), json!({
            "pid": pin.pid.get(), "start_ticks": pin.start_ticks.get(), "cgroup": id(pin.cgroup),
            "manager_invocation_id": hex::encode(pin.manager_invocation_id),
        }));
    }
    let v = json!({
        "kind": "YRL-BOOTSTRAP-STOP-PLAN-1", "boot": hex::encode(plan.boot_id),
        "closed_fence_sha256": hex::encode(closed.fence_sha256), "intent_sha256": hex::encode(closed.retained.sha256),
        "layout": id(closed.layout_directory), "session_root": id(plan.session_root),
        "roles": roles
    });
    let mut result = Vec::new();
    crate::activation_codec::canonical(&v, &mut result)
        .map_err(|_| invalid("cannot encode bootstrap stop plan"))?;
    result.push(b'\n');
    if result.len() > MAX_ACTIVATION_RECORD { return Err(invalid("bootstrap stop plan exceeds bounds")); }
    Ok(result)
}

impl DrainedBootstrapMaintenance<'_, '_> {
    pub fn reconfirm(&self, proc_root: &File) -> io::Result<()> {
        self.writer.verify_bootstrap_maintenance_snapshot(proc_root, self.closed)
    }

    fn observe_stop_plan(&self, proc_root: &File, plan: &StopCohortPlan)
        -> io::Result<RetainedBootstrapStopPlan>
    {
        use sha2::{Digest, Sha256};
        self.reconfirm(proc_root)?;
        let w = self.writer;
        let f = open_leaf(w.directory, BOOTSTRAP_STOP_PLAN, w.layout.serving_gid, w.owner_uid)?;
        let m = f.metadata()?;
        let mut bytes = Vec::new();
        (&f).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut bytes)?;
        if bytes != bootstrap_stop_plan_bytes(self.closed, plan)? {
            return Err(invalid("bootstrap stop plan differs from the original cohort"));
        }
        let pin = FileIdentity { device: m.dev(), inode: m.ino() };
        let latest = open_leaf(w.directory, BOOTSTRAP_STOP_PLAN, w.layout.serving_gid, w.owner_uid)?;
        let mut again = Vec::new();
        (&latest).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut again)?;
        if !pin.matches(&latest.metadata()?) || again != bytes {
            return Err(invalid("bootstrap stop plan changed during observation"));
        }
        self.reconfirm(proc_root)?;
        Ok(RetainedBootstrapStopPlan { file: pin, sha256: Sha256::digest(&bytes).into() })
    }

    fn retain_stop_plan_with(
        &self, proc_root: &File, plan: &StopCohortPlan,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<BootstrapStopPlanRetention> {
        self.reconfirm(proc_root)?;
        let w = self.writer;
        let expected = bootstrap_stop_plan_bytes(self.closed, plan)?;
        let (created, pin) = match self.observe_stop_plan(proc_root, plan) {
            Ok(pin) => (false, pin),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let staged = w.stage_record(&expected)?;
                self.reconfirm(proc_root)?;
                let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", w.directory.as_raw_fd()));
                let f = staged.persist_noclobber(base.join("bootstrap-stop.plan")).map_err(|e| e.error)?;
                let m = f.metadata()?;
                use sha2::{Digest, Sha256};
                (true, RetainedBootstrapStopPlan {
                    file: FileIdentity { device: m.dev(), inode: m.ino() }, sha256: Sha256::digest(&expected).into(),
                })
            }
            Err(err) => return Err(err),
        };
        if sync(w.directory).is_err() || !matches!(self.observe_stop_plan(proc_root, plan), Ok(obs) if obs == pin) {
            return Ok(BootstrapStopPlanRetention::Unconfirmed);
        }
        Ok(if created { BootstrapStopPlanRetention::Created(pin) }
            else { BootstrapStopPlanRetention::ExistingRequiresReconciliation(pin) })
    }

    fn reconfirm_stop_plan(&self, proc_root: &File, plan: &StopCohortPlan, expected: RetainedBootstrapStopPlan)
        -> io::Result<()>
    {
        if self.observe_stop_plan(proc_root, plan)? == expected { return Ok(()); }
        Err(invalid("bootstrap stop plan inode or digest no longer matches"))
    }
}

/// A quiescent retired-cohort sample framed by the same durable
/// bootstrap CLOSED state. This is not continuous launch inhibition
/// or authority to switch the coordinator or admit a service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapRetiredCohortObservation {
    pub boot: [u8; 16],
    pub fence_sha256: [u8; 32],
}

/// Combined bootstrap stop-plan, exited process and persistent
/// systemd-mask evidence. Even this does not exclude direct use of an
/// unguarded legacy executable, prove continuing writer authority or
/// authorize selection/serving.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapMaskedRetirementObservation {
    pub closed: BootstrapRetiredCohortObservation,
    pub inhibits: PersistentRoleInhibitObservation,
}

#[derive(Debug, Eq, PartialEq)]
pub enum BootstrapMaintenanceIntentRetention {
    Created(FreshBootstrapMaintenanceIntent),
    ExistingRequiresReconciliation(RetainedBootstrapMaintenanceIntent),
    Unconfirmed,
}

/// Only initial managed installations are handled here; historical
/// SERVING state with non-genesis Audit needs separate verified evidence.
fn bootstrap_maintenance_bytes(
    snapshot: &RawActivationSnapshot, source: &VerifiedActivationSource,
    candidate: (u64, [u8; 32]), trust: [u8; 32], boot: [u8; 16], tx: [u8; 16],
) -> io::Result<Vec<u8>> {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let BootstrapSourceObservation::MatchesCurrentBootstrapSource(open) =
        BootstrapSourceObservation::compare(&snapshot.fence, [&snapshot.slots[0], &snapshot.slots[1]], source)
        .map_err(|_| invalid("bootstrap maintenance requires exact initial open source"))?
    else { return Err(invalid("bootstrap maintenance preimage is not OPEN")); };
    if boot == [0; 16] || tx == [0; 16] || open.transaction_id == Some(tx)
        || trust != source.trust_policy_sha256() || candidate.0 == 0 || candidate.1 == [0; 32]
    {
        return Err(invalid("bootstrap maintenance candidate or intent identity not verified"));
    }
    let before_digest = |data: &[u8]| hex::encode(Sha256::digest(data));
    let closed = encode_closed(&open, tx)?;
    let v = json!({
        "kind": "YRL-BOOTSTRAP-MAINTENANCE-INTENT-1", "boot": hex::encode(boot),
        "transaction": hex::encode(tx), "source_generation": open.generation,
        "source_manifest_sha256": hex::encode(open.manifest_sha256), "source_epoch": open.epoch,
        "source_sequence": open.base_seq, "source_ledger_sha256": hex::encode(source.ledger_snapshot().0),
        "trust_policy_sha256": hex::encode(trust),
        "open_sha256": before_digest(&snapshot.fence), "closed_sha256": before_digest(&closed),
        "state_0_sha256": before_digest(&snapshot.slots[0]), "state_1_sha256": before_digest(&snapshot.slots[1]),
        "coordinator_release": candidate.0, "coordinator_manifest_sha256": hex::encode(candidate.1)
    });
    let mut bytes = Vec::new();
    crate::activation_codec::canonical(&v, &mut bytes)
        .map_err(|_| invalid("cannot encode bootstrap maintenance intent"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_ACTIVATION_RECORD { return Err(invalid("bootstrap maintenance intent exceeds bounds")); }
    Ok(bytes)
}

/// Independent retained facts for a bootstrap-maintenance readback.
/// The original OPEN envelope must be the one checked before the
/// writer retained its intent, not a reconstruction from the current
/// CLOSED claim. Retain the file pin before the process can exit.
#[derive(Clone, Copy)]
pub struct BootstrapMaintenanceRecoveryPins<'a> {
    pub original_open: &'a [u8],
    pub intent: RetainedBootstrapMaintenanceIntent,
    pub original_boot: [u8; 16],
    pub transaction: [u8; 16],
    pub directory: FileIdentity,
    pub activation_lock: FileIdentity,
    pub writer_lock: FileIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapMaintenanceReadbackPhase {
    RetainedWithoutClose,
    ExactClosedObserved,
}

/// Describes the exact retained preimage and current fence; not
/// durability of a previous rename, a fresh close, or a stop witness.
#[derive(Debug, Eq, PartialEq)]
pub struct BootstrapMaintenanceReadback {
    pub phase: BootstrapMaintenanceReadbackPhase,
    pub original_boot: [u8; 16],
    pub observed_boot: [u8; 16],
}

/// Reconstruct the maintenance window from independent pins on a protected
/// read-only installation. No repair, selector write, fsync, process start,
/// or reuse of prior-boot permissions is performed.
pub fn inspect_initial_bootstrap_maintenance_recovery(
    directory: &File, layout: ExistingActivationLayout, proc_root: &File,
    pins: BootstrapMaintenanceRecoveryPins<'_>,
    candidate: &crate::update::VerifiedStableCoordinatorRelease,
    source: &VerifiedActivationSource,
) -> io::Result<BootstrapMaintenanceReadback> {
    require_read_only_mount(directory)?;
    inspect_bootstrap_maintenance_recovery_with(directory, layout, proc_root, pins,
        candidate.identity(), candidate.trust_policy_sha256(), source, 0, true)
}

/// The same historical CLOSED state and the independently pinned manager
/// masks were observed on one new boot. This does not assert old-role
/// retirement, durability of a previous publication, ongoing inhibition,
/// selector authority, direct-executable denial or a permit.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct HistoricalClosedRoleInhibitObservation {
    maintenance: BootstrapMaintenanceReadback,
    masks: PersistentRoleInhibitObservation,
}

impl HistoricalClosedRoleInhibitObservation {
    pub fn historical_boot(&self) -> [u8; 16] { self.maintenance.original_boot }
    pub fn observed_boot(&self) -> [u8; 16] { self.masks.boot() }
}

/// Read-only historical CLOSED inspection with independent current-boot
/// observations of the five canonical persistent systemd masks. Neither
/// call keeps an activation guard across the manager requests.
pub fn inspect_historical_closed_with_role_inhibits(
    directory: &File, layout: ExistingActivationLayout, proc_root: &File,
    pins: BootstrapMaintenanceRecoveryPins<'_>,
    candidate: &crate::update::VerifiedStableCoordinatorRelease,
    source: &VerifiedActivationSource,
    inhibited: PersistentRoleInhibitPin,
) -> io::Result<HistoricalClosedRoleInhibitObservation> {
    compose_historical_closed_role_inhibits(
        || inspect_initial_bootstrap_maintenance_recovery(directory, layout, proc_root, pins, candidate, source),
        || observe_installed_persistent_role_inhibit(proc_root, inhibited),
        inhibited,
    )
}

fn compose_historical_closed_role_inhibits(
    mut maintenance: impl FnMut() -> io::Result<BootstrapMaintenanceReadback>,
    mut masks: impl FnMut() -> io::Result<PersistentRoleInhibitObservation>,
    pinned: PersistentRoleInhibitPin,
) -> io::Result<HistoricalClosedRoleInhibitObservation> {
    let closed = maintenance()?;
    if closed.phase != BootstrapMaintenanceReadbackPhase::ExactClosedObserved
        || closed.original_boot == closed.observed_boot || closed.observed_boot != pinned.boot
    {
        return Err(invalid("historical exact CLOSED and persistent masks must refer to the same observed new boot"));
    }
    let first = masks()?;
    if first.0 != pinned || maintenance()? != closed {
        return Err(invalid("historical CLOSED or planned persistent mask changed during inspection"));
    }
    let last = masks()?;
    if first != last || maintenance()? != closed {
        return Err(invalid("historical CLOSED or observed persistent role masks changed during final recheck"));
    }
    Ok(HistoricalClosedRoleInhibitObservation { maintenance: closed, masks: last })
}

#[allow(clippy::too_many_arguments)]
fn inspect_bootstrap_maintenance_recovery_with(
    directory: &File, layout: ExistingActivationLayout, proc_root: &File,
    pins: BootstrapMaintenanceRecoveryPins<'_>, candidate: (u64, [u8; 32]), trust: [u8; 32],
    source: &VerifiedActivationSource, owner_uid: u32, readonly: bool,
) -> io::Result<BootstrapMaintenanceReadback> {
    use sha2::{Digest, Sha256};
    if pins.original_open.len() > MAX_ACTIVATION_RECORD {
        return Err(invalid("retained original OPEN record exceeds bounds"));
    }
    if layout.directory != pins.directory || layout.lock != pins.activation_lock {
        return Err(invalid("maintenance readback pins belong to a different layout"));
    }
    let check_writer_lock = || -> io::Result<()> {
        let lock = transaction_file(directory, layout.serving_gid, pins.writer_lock, owner_uid)?;
        if readonly { require_read_only_mount(&lock)?; }
        Ok(())
    };
    check_writer_lock()?;
    let boot = observe_boot_id(proc_root)?;
    let guard = SharedActivationLock::acquire_in_view(directory, layout, owner_uid, readonly)?;
    let current = guard.read_snapshot()?;
    let original = RawActivationSnapshot { fence: pins.original_open.to_vec(), slots: current.slots.clone() };
    let expected = bootstrap_maintenance_bytes(&original, source, candidate, trust,
        pins.original_boot, pins.transaction)?;
    if <[u8; 32]>::from(Sha256::digest(&expected)) != pins.intent.sha256 {
        return Err(invalid("maintenance readback differs from the independently retained intent"));
    }
    let check_intent = || -> io::Result<()> {
        let f = open_leaf(directory, BOOTSTRAP_MAINTENANCE_INTENT, layout.serving_gid, owner_uid)?;
        if readonly { require_read_only_mount(&f)?; }
        if !pins.intent.file.matches(&f.metadata()?) {
            return Err(invalid("maintenance readback intent inode changed"));
        }
        let mut bytes = Vec::new();
        (&f).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut bytes)?;
        if bytes != expected || !pins.intent.file.matches(&f.metadata()?) {
            return Err(invalid("maintenance readback intent differs from retained bytes"));
        }
        Ok(())
    };
    check_intent()?;
    let Ok(SnapshotObservation::BoundOpenClaim(open)) = original.observe_structure() else {
        return Err(invalid("maintenance readback requires the intact original OPEN record"));
    };
    let closed = encode_closed(&open, pins.transaction)?;
    let phase = if current.fence == original.fence {
        BootstrapMaintenanceReadbackPhase::RetainedWithoutClose
    } else if current.fence == closed {
        BootstrapMaintenanceReadbackPhase::ExactClosedObserved
    } else {
        return Err(invalid("maintenance readback fence does not match the retained transition"));
    };
    let after = guard.read_snapshot()?;
    check_writer_lock()?;
    check_intent()?;
    if current.fence != after.fence || current.slots != after.slots || observe_boot_id(proc_root)? != boot {
        return Err(invalid("maintenance readback changed during observation"));
    }
    Ok(BootstrapMaintenanceReadback { phase, original_boot: pins.original_boot, observed_boot: boot })
}

impl<'a> ClosedFenceWriter<'a> {
    /// Retain the maintenance preimage before closing ingress. Verify
    /// both signed releases before taking activation locks. Once the
    /// transaction mutex and brief gate SH are held, acquire the ordinary
    /// updater's SH without waiting; no external processes are called.
    /// This does not close ingress or start a normal update transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn retain_initial_bootstrap_maintenance_intent(
        &mut self, proc_root: &File, boot: [u8; 16], tx: [u8; 16],
        candidate: &crate::update::VerifiedStableCoordinatorRelease,
        legacy_root: &std::path::Path, legacy_ledger: &std::path::Path, source: &VerifiedActivationSource,
    ) -> io::Result<BootstrapMaintenanceIntentRetention> {
        self.retain_bootstrap_maintenance_with(proc_root, boot, tx, candidate.identity(),
            candidate.trust_policy_sha256(), source, || {
                let ledger = crate::update::retain_bootstrap_legacy_quiescence(legacy_root, legacy_ledger, source)
                    .map_err(|_| invalid("ordinary updater not quiescent for boot maintenance"))?;
                Ok(move || ledger.reconfirm()
                    .map_err(|_| invalid("ordinary updater changed during boot maintenance")))
            }, File::sync_all)
    }

    #[allow(clippy::too_many_arguments)]
    fn retain_bootstrap_maintenance_with<G: Fn() -> io::Result<()>>(
        &mut self, proc_root: &File, boot: [u8; 16], tx: [u8; 16],
        candidate: (u64, [u8; 32]), trust: [u8; 32], source: &VerifiedActivationSource,
        acquire_ledger: impl FnOnce() -> io::Result<G>, sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<BootstrapMaintenanceIntentRetention> {
        use sha2::{Digest, Sha256};
        self.check_transaction_lock()?;
        require_start_boot(proc_root, boot)?;
        let gate = open_existing(self.directory, self.layout, self.owner_uid)?;
        let _gate = HeldActivationFlock::acquire(gate, libc::LOCK_SH)?;
        let check_ledger = acquire_ledger()?;
        check_ledger()?;
        let snapshot = self.read_closed_window_records()?;
        let bytes = bootstrap_maintenance_bytes(&snapshot, source, candidate, trust, boot, tx)?;
        let current = || -> io::Result<bool> {
            self.check_transaction_lock()?;
            check_ledger()?;
            require_start_boot(proc_root, boot)?;
            let again = self.read_closed_window_records()?;
            Ok(again.fence == snapshot.fence && again.slots == snapshot.slots)
        };
        let open = || open_leaf(self.directory, BOOTSTRAP_MAINTENANCE_INTENT,
            self.layout.serving_gid, self.owner_uid);
        let matching = |f: &File| -> io::Result<bool> {
            let mut observed = Vec::new();
            f.take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut observed)?;
            Ok(observed == bytes)
        };
        let meta = |f: &File| -> io::Result<FileIdentity> {
            let m = f.metadata()?;
            Ok(FileIdentity { device: m.dev(), inode: m.ino() })
        };
        let (created, pinned) = match open() {
            Ok(f) => {
                if !matching(&f)? { return Err(invalid("different bootstrap maintenance intent already exists")); }
                (false, meta(&f)?)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let staged = self.stage_record(&bytes)?;
                if !current()? { return Err(invalid("bootstrap source moved before maintenance intent")); }
                let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
                let f = staged.persist_noclobber(base.join("bootstrap-maintenance.intent")).map_err(|e| e.error)?;
                (true, meta(&f)?)
            }
            Err(err) => return Err(err),
        };
        let check = || -> io::Result<bool> {
            let f = open()?;
            Ok(meta(&f)? == pinned && matching(&f)? && current()?)
        };
        if sync_directory(self.directory).is_err() || !matches!(check(), Ok(true)) {
            return Ok(BootstrapMaintenanceIntentRetention::Unconfirmed);
        }
        let retained = RetainedBootstrapMaintenanceIntent { file: pinned, sha256: Sha256::digest(&bytes).into() };
        Ok(if created {
            BootstrapMaintenanceIntentRetention::Created(FreshBootstrapMaintenanceIntent {
                retained, boot, layout_directory: self.layout.directory,
                layout_lock: self.layout.lock, writer_lock: self.transaction_identity,
                serving_gid: self.layout.serving_gid, owner_uid: self.owner_uid,
            })
        } else {
            BootstrapMaintenanceIntentRetention::ExistingRequiresReconciliation(retained)
        })
    }

    /// Consume the freshly persisted bootstrap intent and close exactly
    /// its OPEN fence. This is not a stop witness or a selector write;
    /// the package entry point does not call it. If durability is
    /// uncertain, do not reopen or issue a replacement intent.
    #[allow(clippy::too_many_arguments)]
    pub fn close_for_initial_bootstrap_maintenance(
        &mut self, fresh: FreshBootstrapMaintenanceIntent, proc_root: &File,
        boot: [u8; 16], tx: [u8; 16], candidate: &crate::update::VerifiedStableCoordinatorRelease,
        legacy_root: &std::path::Path, legacy_ledger: &std::path::Path, source: &VerifiedActivationSource,
    ) -> io::Result<BootstrapMaintenanceClosure> {
        self.close_bootstrap_maintenance_with(fresh, proc_root, boot, tx, candidate.identity(),
            candidate.trust_policy_sha256(), source, || {
                let ledger = crate::update::retain_bootstrap_legacy_quiescence(legacy_root, legacy_ledger, source)
                    .map_err(|_| invalid("ordinary updater not quiescent for boot maintenance close"))?;
                Ok(move || ledger.reconfirm()
                    .map_err(|_| invalid("ordinary updater changed during boot maintenance close")))
            }, File::sync_all)
    }

    #[allow(clippy::too_many_arguments)]
    fn close_bootstrap_maintenance_with<G: Fn() -> io::Result<()>>(
        &mut self, fresh: FreshBootstrapMaintenanceIntent, proc_root: &File,
        boot: [u8; 16], tx: [u8; 16], candidate: (u64, [u8; 32]), trust: [u8; 32],
        source: &VerifiedActivationSource, acquire_ledger: impl FnOnce() -> io::Result<G>,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<BootstrapMaintenanceClosure> {
        use sha2::{Digest, Sha256};
        if fresh.boot != boot || fresh.layout_directory != self.layout.directory
            || fresh.layout_lock != self.layout.lock || fresh.writer_lock != self.transaction_identity
            || fresh.serving_gid != self.layout.serving_gid || fresh.owner_uid != self.owner_uid
        {
            return Err(invalid("bootstrap maintenance intent belongs to a different boot or writer layout"));
        }
        self.check_transaction_lock()?;
        require_start_boot(proc_root, boot)?;
        let gate = open_existing(self.directory, self.layout, self.owner_uid)?;
        let _gate = HeldActivationFlock::acquire(gate, libc::LOCK_SH)?;
        let ledger = acquire_ledger()?;
        ledger()?;
        let initial = self.read_closed_window_records()?;
        let expected = bootstrap_maintenance_bytes(&initial, source, candidate, trust, boot, tx)?;
        if <[u8; 32]>::from(Sha256::digest(&expected)) != fresh.retained.sha256 {
            return Err(invalid("fresh bootstrap close no longer matches the retained intent"));
        }
        let check_intent = || -> io::Result<()> {
            let f = open_leaf(self.directory, BOOTSTRAP_MAINTENANCE_INTENT, self.layout.serving_gid, self.owner_uid)?;
            if !fresh.retained.file.matches(&f.metadata()?) {
                return Err(invalid("retained bootstrap maintenance intent inode changed"));
            }
            let mut observed = Vec::new();
            (&f).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut observed)?;
            if observed != expected { return Err(invalid("retained bootstrap maintenance intent bytes changed")); }
            Ok(())
        };
        check_intent()?;
        let Ok(SnapshotObservation::BoundOpenClaim(open)) = initial.observe_structure() else {
            return Err(invalid("bootstrap maintenance close requires the old bound OPEN fence"));
        };
        let closed = encode_closed(&open, tx)?;
        let staged = self.stage_record(&closed)?;
        self.check_transaction_lock()?;
        require_start_boot(proc_root, boot)?;
        ledger()?;
        check_intent()?;
        let now = self.read_closed_window_records()?;
        if now.fence != initial.fence || now.slots != initial.slots {
            return Err(invalid("bootstrap maintenance state changed before close"));
        }
        match self.publish_record(staged, c"fence", &closed, sync_directory)? {
            ClosedFencePublication::PublishedUnconfirmed => Ok(BootstrapMaintenanceClosure::PublishedUnconfirmed),
            ClosedFencePublication::Durable => Ok(BootstrapMaintenanceClosure::Durable(ClosedBootstrapMaintenance {
                retained: fresh.retained, boot, fence_sha256: Sha256::digest(&closed).into(),
                slots_sha256: initial.slots.each_ref().map(|slot| Sha256::digest(slot).into()),
                layout_directory: self.layout.directory, layout_lock: self.layout.lock,
                writer_lock: self.transaction_identity,
            })),
        }
    }

    /// Take the activation gate exclusively without waiting. Existing
    /// readers are busy, not a reason to reopen. Durable fence identity
    /// is rechecked after draining; no role or child is assumed stopped.
    pub fn try_hold_drained_bootstrap_maintenance<'writer>(
        &'writer mut self, proc_root: &File, closed: &'writer ClosedBootstrapMaintenance,
    ) -> io::Result<DrainedBootstrapMaintenance<'writer, 'a>> {
        self.verify_bootstrap_maintenance_snapshot(proc_root, closed)?;
        let exclusive = open_existing(self.directory, self.layout, self.owner_uid)?;
        let exclusive = HeldActivationFlock::acquire(exclusive, libc::LOCK_EX)?;
        self.verify_bootstrap_maintenance_snapshot(proc_root, closed)?;
        Ok(DrainedBootstrapMaintenance { writer: self, _exclusive: exclusive, closed })
    }

    /// Confirm the exact previously retained roles are retired and
    /// manager units and delegated session cgroup are quiescent. No gate
    /// EX is held over manager or cgroup I/O. Both short windows must
    /// still match the same boot, durable CLOSED state and intent.
    /// Persist the exact cohort while retaining the original process
    /// observations and before performing any external stop.
    pub fn retain_bootstrap_maintenance_stop_plan(
        &mut self, proc_root: &File, closed: &ClosedBootstrapMaintenance, cohort: &RetainedStopCohort,
    ) -> io::Result<BootstrapStopPlanRetention> {
        let window = self.try_hold_drained_bootstrap_maintenance(proc_root, closed)?;
        window.retain_stop_plan_with(proc_root, &cohort.plan, File::sync_all)
    }

    pub fn inspect_retired_bootstrap_maintenance(
        &mut self, proc_root: &File, closed: &ClosedBootstrapMaintenance,
        cohort: &RetainedStopCohort, plan: RetainedBootstrapStopPlan,
    ) -> io::Result<BootstrapRetiredCohortObservation> {
        self.inspect_retired_bootstrap_with(proc_root, closed,
            |window| window.reconfirm_stop_plan(proc_root, &cohort.plan, plan),
            || cohort.inspect_retired(proc_root))
    }

    /// Observe retirement during a protected maintenance window whose
    /// start-inhibit source is persistent masks, not the ordinary
    /// loaded-unit retirement path. The masked and ordinary manager
    /// classifications are deliberately not interchangeable.
    pub fn inspect_masked_bootstrap_retirement(
        &mut self, proc_root: &File, closed: &ClosedBootstrapMaintenance,
        cohort: &RetainedStopCohort, plan: RetainedBootstrapStopPlan,
        pinned: PersistentRoleInhibitPin,
    ) -> io::Result<BootstrapMaskedRetirementObservation> {
        if pinned.boot != closed.boot || cohort.plan.boot_id != closed.boot
            || cohort.units != STOP_ROLE_ORDER.map(ManagedServiceRole::systemd_unit)
            || !matches!(cohort.delegation, CohortDelegation::ManagedExecutor)
        {
            return Err(invalid("bootstrap mask and retired cohort do not share the canonical boot and roles"));
        }
        let result = self.inspect_retired_bootstrap_with(proc_root, closed,
            |window| window.reconfirm_stop_plan(proc_root, &cohort.plan, plan),
            || {
                let first = observe_installed_persistent_role_inhibit(proc_root, pinned)?;
                cohort.inspect_kernel_retired_while_masked(proc_root)?;
                let last = observe_installed_persistent_role_inhibit(proc_root, pinned)?;
                if first != last {
                    return Err(invalid("persistent start inhibit changed across retirement observation"));
                }
                cohort.inspect_kernel_retired_while_masked(proc_root)?;
                Ok(())
            })?;
        Ok(BootstrapMaskedRetirementObservation { closed: result, inhibits: PersistentRoleInhibitObservation(pinned) })
    }

    fn inspect_retired_bootstrap_with(
        &mut self, proc_root: &File, closed: &ClosedBootstrapMaintenance,
        check_plan: impl Fn(&DrainedBootstrapMaintenance<'_, 'a>) -> io::Result<()>,
        sample: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<BootstrapRetiredCohortObservation> {
        {
            let window = self.try_hold_drained_bootstrap_maintenance(proc_root, closed)?;
            check_plan(&window)?;
        }
        sample()?;
        let window = self.try_hold_drained_bootstrap_maintenance(proc_root, closed)?;
        check_plan(&window)?;
        Ok(BootstrapRetiredCohortObservation { boot: closed.boot, fence_sha256: closed.fence_sha256 })
    }

    fn verify_bootstrap_maintenance_snapshot(
        &self, proc_root: &File, closed: &ClosedBootstrapMaintenance,
    ) -> io::Result<()> {
        use sha2::{Digest, Sha256};
        require_start_boot(proc_root, closed.boot)?;
        self.check_transaction_lock()?;
        if self.layout.directory != closed.layout_directory || self.layout.lock != closed.layout_lock
            || self.transaction_identity != closed.writer_lock
        { return Err(invalid("bootstrap maintenance drain uses a different installed layout")); }
        let snapshot = self.read_closed_window_records()?;
        if !matches!(FenceMarker::parse(&snapshot.fence), Ok(FenceMarker::Closed(_)))
            || <[u8; 32]>::from(Sha256::digest(&snapshot.fence)) != closed.fence_sha256
            || snapshot.slots.each_ref().map(|slot| <[u8; 32]>::from(Sha256::digest(slot))) != closed.slots_sha256
        { return Err(invalid("bootstrap maintenance CLOSED snapshot changed")); }
        let intent = open_leaf(self.directory, BOOTSTRAP_MAINTENANCE_INTENT, self.layout.serving_gid, self.owner_uid)?;
        if !closed.retained.file.matches(&intent.metadata()?) {
            return Err(invalid("bootstrap maintenance intent changed before drain"));
        }
        let mut bytes = Vec::new();
        (&intent).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_ACTIVATION_RECORD || <[u8; 32]>::from(Sha256::digest(&bytes)) != closed.retained.sha256 {
            return Err(invalid("bootstrap maintenance intent does not match the durable close"));
        }
        require_start_boot(proc_root, closed.boot)
    }

    pub fn acquire(
        directory: &'a File,
        layout: ExistingActivationLayout,
        transaction_identity: FileIdentity,
    ) -> io::Result<Self> {
        Self::acquire_owned_by(directory, layout, transaction_identity, 0)
    }

    fn acquire_owned_by(
        directory: &'a File,
        layout: ExistingActivationLayout,
        transaction_identity: FileIdentity,
        owner_uid: u32,
    ) -> io::Result<Self> {
        if layout.lock == transaction_identity {
            return Err(invalid(
                "activation and transaction lock must be independent",
            ));
        }
        validate_directory(directory, layout, owner_uid)?;
        let lock = transaction_file(
            directory,
            layout.serving_gid,
            transaction_identity,
            owner_uid,
        )?;
        let lock = HeldActivationFlock::acquire(lock, libc::LOCK_EX)?;
        drop(transaction_file(
            directory,
            layout.serving_gid,
            transaction_identity,
            owner_uid,
        )?);
        Ok(Self {
            _transaction_lock: lock,
            directory,
            layout,
            transaction_identity,
            owner_uid,
        })
    }

    /// The caller needs an independently verified update intent and fresh T.
    /// This method only closes an exact locally consistent OPEN tuple. It has
    /// no path to write OPEN or authorize recovery.
    /// It uses SH briefly, not EX, so active operations do not prevent close.
    pub fn publish_closed(
        &mut self,
        expected_open: &crate::activation_codec::ClaimedServingTuple,
        transaction: [u8; 16],
    ) -> io::Result<ClosedFencePublication> {
        self.publish_closed_and_sync(expected_open, transaction, |directory| directory.sync_all())
    }

    fn publish_closed_and_sync(
        &mut self,
        expected_open: &crate::activation_codec::ClaimedServingTuple,
        transaction: [u8; 16],
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        drop(transaction_file(
            self.directory,
            self.layout.serving_gid,
            self.transaction_identity,
            self.owner_uid,
        )?);
        if transaction == [0; 16] || expected_open.transaction_id == Some(transaction) {
            return Err(invalid("new transaction identity required"));
        }
        let shared =
            SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let snapshot = shared.read_snapshot()?;
        match snapshot.observe_structure() {
            Ok(SnapshotObservation::BoundOpenClaim(open)) if &open == expected_open => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "not the expected bound OPEN fence",
                ))
            }
        }
        let bytes = encode_closed(expected_open, transaction)?;
        let staging = self.stage_record(&bytes)?;
        drop(transaction_file(
            self.directory,
            self.layout.serving_gid,
            self.transaction_identity,
            self.owner_uid,
        )?);
        drop(open_existing(self.directory, self.layout, self.owner_uid)?);
        if read_record(
            self.directory,
            c"fence",
            self.layout.serving_gid,
            self.owner_uid,
        )? != snapshot.fence
        {
            return Err(invalid("activation fence moved before closing"));
        }
        self.publish_record(staging, c"fence", &bytes, sync_directory)
    }

    /// Write only the first locally valid PREPARED record while the fence
    /// stays CLOSED. Caller-provided intent must originate independently
    /// from signed release/ledger/Audit checks. A busy drain is not an error
    /// to recover by reopening: it returns WouldBlock with no slot write.
    pub fn publish_prepared(
        &mut self,
        intent: &PreparedStateIntent,
        proposed: &[u8],
    ) -> io::Result<ClosedFencePublication> {
        self.publish_prepared_and_sync(intent, proposed, |directory| directory.sync_all())
    }

    fn publish_prepared_and_sync(
        &mut self,
        intent: &PreparedStateIntent,
        proposed: &[u8],
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        if proposed.len() > MAX_ACTIVATION_RECORD {
            return Err(invalid("activation state exceeds the size limit"));
        }
        self.publish_closed_slot_with(
            |fence, slots| {
                Ok((
                    prepared_slot_index(fence, slots, proposed, intent)?,
                    proposed.to_vec(),
                ))
            },
            sync_directory,
        )
    }

    /// Advance the persisted phase from PREPARED to CLOSED, not the
    /// already-closed pre-fence. This waits for no external service and
    /// exposes no start or OPEN path. An outstanding shared guard is busy.
    pub fn publish_drained_closed(
        &mut self,
        intent: &PreparedStateIntent,
    ) -> io::Result<ClosedFencePublication> {
        self.publish_closed_slot_with(
            |fence, slots| close_prepared_slot(fence, slots, intent),
            |directory| directory.sync_all(),
        )
    }

    fn publish_closed_slot_with(
        &mut self,
        prepare: impl FnOnce(&[u8], [&[u8]; 2]) -> Result<(usize, Vec<u8>), SnapshotError>,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        self.check_transaction_lock()?;
        let exclusive = open_existing(self.directory, self.layout, self.owner_uid)?;
        let _exclusive = HeldActivationFlock::acquire(exclusive, libc::LOCK_EX)?;
        drop(open_existing(self.directory, self.layout, self.owner_uid)?);
        let read = |name| {
            read_record(
                self.directory,
                name,
                self.layout.serving_gid,
                self.owner_uid,
            )
        };
        let names = [c"state.0", c"state.1"];
        let fence = read(c"fence")?;
        let slots = [read(names[0])?, read(names[1])?];
        let (index, proposed) = prepare(&fence, [&slots[0], &slots[1]]).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid closed-phase transition: {e:?}"),
            )
        })?;
        // Persist the pre-fence before writing a slot even after a process
        // restart where a previous directory sync may have been inconclusive.
        self.directory.sync_all()?;
        let staged = self.stage_record(&proposed)?;
        self.check_transaction_lock()?;
        drop(open_existing(self.directory, self.layout, self.owner_uid)?);
        if read(c"fence")? != fence || read(names[0])? != slots[0] || read(names[1])? != slots[1] {
            return Err(invalid(
                "activation snapshot moved before writing the closed phase",
            ));
        }
        self.publish_record(staged, names[index], &proposed, sync_directory)
    }

    /// Reconcile visible state under the one coordinator mutex and SH, with
    /// an independent previously retained intent. Do not repair or admit.
    pub fn observe_first_prepared(
        &self,
        intent: &PreparedStateIntent,
    ) -> io::Result<PreparedStateObservation> {
        self.check_transaction_lock()?;
        let guard =
            SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let snap = guard.read_snapshot()?;
        observe_prepared_state(&snap.fence, [&snap.slots[0], &snap.slots[1]], intent).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid first CP2 recovery state: {e:?}"),
            )
        })
    }

    pub fn observe_drained_closed(
        &self,
        intent: &PreparedStateIntent,
        original_source: &VerifiedActivationSource,
    ) -> io::Result<u64> {
        self.check_transaction_lock()?;
        let guard =
            SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let snap = guard.read_snapshot()?;
        observe_drained_closed(
            &snap.fence,
            [&snap.slots[0], &snap.slots[1]],
            intent,
            original_source,
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid drained CP2 recovery state: {e:?}"),
            )
        })
    }

    /// Hold EX only for a short CLOSED state/plan observation. Never
    /// wait on systemd, Audit, IPC or a process while holding this guard.
    /// CLOSED is synced before returning; dropping it is not permission
    /// to reopen. No phase is written and no process is stopped.
    pub fn hold_drained_closed<'writer>(
        &'writer mut self,
        intent: &PreparedStateIntent,
        original_source: &VerifiedActivationSource,
    ) -> io::Result<ClosedDrainWindow<'writer, 'a>> {
        self.check_transaction_lock()?;
        let exclusive = open_existing(self.directory, self.layout, self.owner_uid)?;
        let exclusive = HeldActivationFlock::acquire(exclusive, libc::LOCK_EX)?;
        let before = self.read_closed_window_records()?;
        let closed_seq = observe_drained_closed(
            &before.fence, [&before.slots[0], &before.slots[1]], intent, original_source,
        ).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("invalid stop-window state: {error:?}")))?;
        self.directory.sync_all()?;
        let after = self.read_closed_window_records()?;
        if after.fence != before.fence || after.slots != before.slots {
            return Err(invalid("activation state moved before the stop window"));
        }
        Ok(ClosedDrainWindow {
            coord: self,
            _exclusive: exclusive,
            closed_seq,
            intent: intent.clone(),
            initial: before,
        })
    }

    /// Persist the canonical Audit H write intent before a caller can request
    /// any Audit mutation. Reopening an existing file is reported separately:
    /// the former caller may have already dispatched the event. No Audit,
    /// process or IPC is called while the short EX window is held.
    pub fn retain_initial_audit_h_write_intent(
        &mut self,
        proc_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        anchor: &crate::auditsegments::CheckedAuditPreparationAnchor,
    ) -> io::Result<AuditHIntentRetention> {
        prepared_peer_artifact(candidate, intent)?;
        self.retain_audit_h_intent_with(proc_root, candidate.source(), intent, expected,
            anchor, File::sync_all)
    }

    fn retain_audit_h_intent_with(
        &mut self,
        proc_root: &File,
        source: &VerifiedActivationSource,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        anchor: &crate::auditsegments::CheckedAuditPreparationAnchor,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<AuditHIntentRetention> {
        require_start_boot(proc_root, expected.boot)?;
        self.check_transaction_lock()?;
        let exclusive = open_existing(self.directory, self.layout, self.owner_uid)?;
        let _exclusive = HeldActivationFlock::acquire(exclusive, libc::LOCK_EX)?;
        let before = self.read_closed_window_records()?;
        let (state_seq, candidate_epoch) = observe_initial_audit_h_pair(
            &before.fence, [&before.slots[0], &before.slots[1]], source, intent,
            expected.closed_sha256, expected.stopped_sha256, expected.stopped_audit_floor,
        ).map_err(|error| io::Error::new(io::ErrorKind::InvalidData,
            format!("Audit H intent requires the pinned stopped pair: {error:?}")))?;
        let write_intent = crate::activation_audit_h::prepare(intent,
            InitialAuditHObservation { state_seq, candidate_epoch }, expected, anchor)?;
        let filename = format!("audit-intent-{}.json", hex::encode(intent.fence.transaction_id));
        let leaf = std::ffi::CString::new(filename.as_bytes())?;
        let open = || open_leaf(self.directory, &leaf, self.layout.serving_gid, self.owner_uid);
        let file_identity = |file: &File| -> io::Result<FileIdentity> {
            let meta = file.metadata()?;
            Ok(FileIdentity { device: meta.dev(), inode: meta.ino() })
        };
        let matching = |file: &File| -> io::Result<bool> {
            let mut observed = Vec::new();
            file.take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut observed)?;
            Ok(observed == write_intent.canonical_bytes())
        };
        let state_matches = || -> io::Result<bool> {
            let now = self.read_closed_window_records()?;
            require_start_boot(proc_root, expected.boot)?;
            Ok(now.fence == before.fence && now.slots == before.slots)
        };
        let (created, pinned) = match open() {
            Ok(file) => {
                if !matching(&file)? {
                    return Err(invalid("a different Audit H write intent already exists"));
                }
                (false, file_identity(&file)?)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.require_no_audit_h_receipt_at_dispatch(intent.fence.transaction_id)?;
                let staged = self.stage_record(write_intent.canonical_bytes())?;
                if !state_matches()? {
                    return Err(invalid("stopped state changed before retaining Audit H intent"));
                }
                let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
                let file = staged.persist_noclobber(base.join(&filename)).map_err(|e| e.error)?;
                (true, file_identity(&file)?)
            }
            Err(error) => return Err(error),
        };
        let recheck = || -> io::Result<bool> {
            let file = open()?;
            Ok(file_identity(&file)? == pinned && matching(&file)? && state_matches()?)
        };
        if sync_directory(self.directory).is_err() || !matches!(recheck(), Ok(true)) {
            return Ok(AuditHIntentRetention::Unconfirmed);
        }
        if created {
            if self.require_no_audit_h_receipt_at_dispatch(intent.fence.transaction_id).is_err() {
                return Ok(AuditHIntentRetention::Unconfirmed);
            }
            Ok(AuditHIntentRetention::Created(FreshAuditHWriteIntent {
                intent: write_intent, file: pinned, boot: expected.boot,
                directory: self.layout.directory, transaction_lock: self.transaction_identity,
            }))
        } else {
            Ok(AuditHIntentRetention::ExistingRequiresReconciliation(write_intent))
        }
    }

    fn require_no_audit_h_receipt_at_dispatch(&self, tx: [u8; 16]) -> io::Result<()> {
        let leaf = std::ffi::CString::new(format!("audit-receipt-{}.json", hex::encode(tx)))?;
        match open_leaf(self.directory, &leaf, self.layout.serving_gid, self.owner_uid) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(_) => Err(invalid("an Audit H receipt already needs reconciliation")),
            Err(err) => Err(err),
        }
    }

    /// Consume the one fresh intent and bind it to the exact signed,
    /// read-only preparation executable. It is not a PREPARE channel
    /// credential and this method does not launch a process or call Audit.
    /// A reopened intent can only be reconciled, never dispatched again.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_initial_audit_h_preparation_dispatch(
        &mut self, fresh: FreshAuditHWriteIntent, qualified: QualifiedAuditHPreparation,
        proc_root: &File, candidate: &VerifiedActivationUpgrade, intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation, anchor: &crate::auditsegments::CheckedAuditPreparationAnchor,
    ) -> io::Result<AuditHPreparationDispatch> {
        use sha2::{Digest, Sha256};
        use std::io::{Seek, SeekFrom};
        self.check_transaction_lock()?;
        require_start_boot(proc_root, expected.boot)?;
        if fresh.boot != expected.boot || fresh.directory != self.layout.directory
            || fresh.transaction_lock != self.transaction_identity
            || fresh.intent.canonical_bytes() != qualified.intent.canonical_bytes()
        {
            return Err(invalid("fresh Audit H intent does not match the prepared layout and executable"));
        }
        let (size, digest) = prepared_peer_artifact(candidate, intent)?;
        let mut executable = qualified.image.descriptor().try_clone()?;
        require_read_only_mount(&executable)?;
        executable.seek(SeekFrom::Start(0))?;
        // Never hash a candidate under the activation gate.
        verify_image_bytes(executable, 0, size, digest)?;
        require_read_only_mount(qualified.image.descriptor())?;
        let gate = open_existing(self.directory, self.layout, self.owner_uid)?;
        let _gate = HeldActivationFlock::acquire(gate, libc::LOCK_SH)?;
        self.check_transaction_lock()?;
        require_start_boot(proc_root, expected.boot)?;
        let before = self.read_closed_window_records()?;
        let (state_seq, candidate_epoch) = observe_initial_audit_h_pair(
            &before.fence, [&before.slots[0], &before.slots[1]], candidate.source(), intent,
            expected.closed_sha256, expected.stopped_sha256, expected.stopped_audit_floor,
        ).map_err(|_| invalid("Audit H dispatch stopped state does not match"))?;
        let prepared = crate::activation_audit_h::prepare(intent,
            InitialAuditHObservation { state_seq, candidate_epoch }, expected, anchor)?;
        if prepared.canonical_bytes() != fresh.intent.canonical_bytes() {
            return Err(invalid("Audit H dispatch event is no longer the retained intent"));
        }
        let leaf = std::ffi::CString::new(format!("audit-intent-{}.json", hex::encode(intent.fence.transaction_id)))?;
        let verify_retained = || -> io::Result<()> {
            let f = open_leaf(self.directory, &leaf, self.layout.serving_gid, self.owner_uid)?;
            if !fresh.file.matches(&f.metadata()?) {
                return Err(invalid("Audit H dispatch intent inode changed"));
            }
            let mut observed = Vec::new();
            (&f).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut observed)?;
            if observed != fresh.intent.canonical_bytes() {
                return Err(invalid("Audit H dispatch intent bytes changed"));
            }
            Ok(())
        };
        verify_retained()?;
        self.require_no_audit_h_receipt_at_dispatch(intent.fence.transaction_id)?;
        self.check_transaction_lock()?;
        let after = self.read_closed_window_records()?;
        if after.fence != before.fence || after.slots != before.slots {
            return Err(invalid("Audit H stopped state moved before dispatch authorization"));
        }
        verify_retained()?;
        self.require_no_audit_h_receipt_at_dispatch(intent.fence.transaction_id)?;
        require_start_boot(proc_root, expected.boot)?;
        Ok(AuditHPreparationDispatch {
            qualified,
            boot: expected.boot, tx: intent.fence.transaction_id, intent_file: fresh.file,
            directory: self.layout.directory, transaction_lock: self.transaction_identity,
            fence: Sha256::digest(&after.fence).into(),
            slots: after.slots.each_ref().map(|value| Sha256::digest(value).into()),
        })
    }

    /// Protect only the final bounded one-shot append against gate/state
    /// movement. The restricted Audit writer must already be opened and
    /// checked outside this gate; this path must not authenticate or wait
    /// for a peer, start a process, rotate, repair or perform manager I/O.
    /// No ordinary Audit owner path can construct the dispatch ticket.
    pub(crate) fn with_live_audit_h_preparation<T>(
        &self, proc_root: &File, dispatch: AuditHPreparationDispatch,
        append: impl FnOnce(&crate::activation_audit_h::AuditHWriteIntent) -> anyhow::Result<T>,
    ) -> io::Result<AuditHAppendAttempt<T>> {
        use sha2::{Digest, Sha256};
        self.check_transaction_lock()?;
        require_start_boot(proc_root, dispatch.boot)?;
        if dispatch.directory != self.layout.directory || dispatch.transaction_lock != self.transaction_identity {
            return Err(invalid("Audit H prepared append uses another installed activation layout").into());
        }
        let guard = SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let before = guard.read_snapshot()?;
        let current_fence: [u8; 32] = Sha256::digest(&before.fence).into();
        let current_slots = before.slots.each_ref().map(|value| <[u8; 32]>::from(Sha256::digest(value)));
        if current_fence != dispatch.fence || current_slots != dispatch.slots
            || !matches!(FenceMarker::parse(&before.fence), Ok(FenceMarker::Closed(c)) if c.transaction_id == dispatch.tx)
        {
            return Err(invalid("Audit H prepared append does not match the live stopped state").into());
        }
        self.require_no_audit_h_receipt_at_dispatch(dispatch.tx)?;
        let leaf = std::ffi::CString::new(format!("audit-intent-{}.json", hex::encode(dispatch.tx)))?;
        let file = open_leaf(self.directory, &leaf, self.layout.serving_gid, self.owner_uid)?;
        let mut bytes = Vec::new();
        (&file).take((MAX_ACTIVATION_RECORD + 1) as u64).read_to_end(&mut bytes)?;
        if !dispatch.intent_file.matches(&file.metadata()?) || bytes != dispatch.audit_intent().canonical_bytes() {
            return Err(invalid("Audit H append does not match the retained intent file").into());
        }
        self.check_transaction_lock()?;
        require_start_boot(proc_root, dispatch.boot)?;
        // Keep the shared gate until the bounded append returns, even
        // on error. The consumed dispatch is not reusable afterward.
        let result = append(dispatch.audit_intent());
        drop(guard);
        // From this point the request may have had a durable effect,
        // even if its completion did not reach the caller. A sequence
        // returned by the writer is also not a receipt or checkpoint.
        Ok(match result {
            Ok(value) => AuditHAppendAttempt::Returned(value),
            Err(error) => AuditHAppendAttempt::Unconfirmed(error),
        })
    }

    /// Store the exact confirmed receipt without advancing an activation
    /// slot or serving floor. Obtaining the read-only interval evidence
    /// is deliberately outside this operation. The same pinned stopped
    /// state and previously persisted write intent must still be present.
    pub fn retain_verified_audit_h_receipt(
        &mut self,
        proc_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<ClosedFencePublication> {
        prepared_peer_artifact(candidate, intent)?;
        self.retain_verified_audit_h_receipt_with(proc_root, candidate.source(), intent,
            expected, prior, verification, File::sync_all)
    }

    #[allow(clippy::too_many_arguments)]
    fn retain_verified_audit_h_receipt_with(
        &mut self,
        proc_root: &File,
        source: &VerifiedActivationSource,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        require_start_boot(proc_root, expected.boot)?;
        self.check_transaction_lock()?;
        let exclusive = open_existing(self.directory, self.layout, self.owner_uid)?;
        let _exclusive = HeldActivationFlock::acquire(exclusive, libc::LOCK_EX)?;
        let before = self.read_closed_window_records()?;
        let (state_seq, candidate_epoch) = observe_initial_audit_h_pair(
            &before.fence, [&before.slots[0], &before.slots[1]], source, intent,
            expected.closed_sha256, expected.stopped_sha256, expected.stopped_audit_floor,
        ).map_err(|error| io::Error::new(io::ErrorKind::InvalidData,
            format!("Audit H receipt requires the same stopped state: {error:?}")))?;
        let write_intent = crate::activation_audit_h::prepare(intent,
            InitialAuditHObservation { state_seq, candidate_epoch }, expected, prior)?;
        let bytes = verification.canonical_receipt(&write_intent)?;
        let id = hex::encode(intent.fence.transaction_id);
        let intent_leaf = std::ffi::CString::new(format!("audit-intent-{id}.json"))?;
        let receipt_file = format!("audit-receipt-{id}.json");
        let receipt_leaf = std::ffi::CString::new(receipt_file.as_bytes())?;
        let read = |name| read_record(self.directory, name, self.layout.serving_gid, self.owner_uid);
        let inputs_match = || -> io::Result<bool> {
            require_start_boot(proc_root, expected.boot)?;
            let snapshot = self.read_closed_window_records()?;
            Ok(snapshot.fence == before.fence && snapshot.slots == before.slots
                && read(&intent_leaf)? == write_intent.canonical_bytes())
        };
        if !inputs_match()? {
            return Err(invalid("Audit H receipt lacks the original retained write intent"));
        }
        match read(&receipt_leaf) {
            Ok(existing) if existing == bytes => (),
            Ok(_) => return Err(invalid("different Audit H receipt already exists")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let staged = self.stage_record(&bytes)?;
                if !inputs_match()? {
                    return Err(invalid("Audit H receipt inputs changed before persistence"));
                }
                let base = std::path::PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
                staged.persist_noclobber(base.join(&receipt_file)).map_err(|e| e.error)?;
            }
            Err(error) => return Err(error),
        }
        if sync_directory(self.directory).is_err() || !matches!(inputs_match(), Ok(true))
            || !matches!(read(&receipt_leaf), Ok(observed) if observed == bytes)
        {
            return Ok(ClosedFencePublication::PublishedUnconfirmed);
        }
        Ok(ClosedFencePublication::Durable)
    }

    /// Read a prospective versioned AUDIT_H state only after both files
    /// already exist and match the same verified interval and stopped
    /// slot. This neither writes a slot nor grants readiness or serving.
    pub fn observe_audit_h_state_candidate(
        &self,
        proc_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<crate::activation_audit_h::AuditHStateV4Candidate> {
        prepared_peer_artifact(candidate, intent)?;
        self.observe_audit_h_state_candidate_with(proc_root, candidate.source(), intent,
            expected, prior, verification)
    }

    fn observe_audit_h_state_candidate_with(
        &self,
        proc_root: &File,
        source: &VerifiedActivationSource,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<crate::activation_audit_h::AuditHStateV4Candidate> {
        require_start_boot(proc_root, expected.boot)?;
        self.check_transaction_lock()?;
        let guard = SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let before = guard.read_snapshot()?;
        let (state_seq, candidate_epoch) = observe_initial_audit_h_pair(
            &before.fence, [&before.slots[0], &before.slots[1]], source, intent,
            expected.closed_sha256, expected.stopped_sha256, expected.stopped_audit_floor,
        ).map_err(|error| io::Error::new(io::ErrorKind::InvalidData,
            format!("prospective AUDIT_H state does not match stopped pair: {error:?}")))?;
        let write_intent = crate::activation_audit_h::prepare(intent,
            InitialAuditHObservation { state_seq, candidate_epoch }, expected, prior)?;
        let receipt = verification.canonical_receipt(&write_intent)?;
        let id = hex::encode(intent.fence.transaction_id);
        let intent_leaf = std::ffi::CString::new(format!("audit-intent-{id}.json"))?;
        let receipt_leaf = std::ffi::CString::new(format!("audit-receipt-{id}.json"))?;
        let read = |name| read_record(self.directory, name, self.layout.serving_gid, self.owner_uid);
        let match_files = || -> io::Result<bool> {
            Ok(read(&intent_leaf)? == write_intent.canonical_bytes() && read(&receipt_leaf)? == receipt)
        };
        if !match_files()? {
            return Err(invalid("prospective AUDIT_H state lacks exact retained Audit files"));
        }
        let stopped = &before.slots[(state_seq % 2) as usize];
        let result = crate::activation_audit_h::build_audit_h_v4_candidate(
            stopped, expected.stopped_sha256, &write_intent, verification)?;
        let current = guard.read_snapshot()?;
        require_start_boot(proc_root, expected.boot)?;
        self.check_transaction_lock()?;
        if current.fence != before.fence || current.slots != before.slots || !match_files()? {
            return Err(invalid("stopped state or Audit evidence changed while building candidate"));
        }
        Ok(result)
    }

    /// Reconcile an already visible V4 publication on the same boot.
    /// This does not start another write or repair either slot. The exact
    /// frozen proof and predecessor remain mandatory; OPEN always refuses.
    pub fn observe_published_audit_h_state(
        &self,
        proc_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<crate::activation_audit_h::AuditHStateV4Candidate> {
        prepared_peer_artifact(candidate, intent)?;
        self.observe_published_audit_h_state_with(proc_root, intent, expected, prior, verification)
    }

    /// Recover only a read-only description of the already recorded Audit
    /// H result after a different kernel boot. The prior boot's evidence
    /// cannot grant role startup, advance a floor or authorize replay.
    pub fn inspect_prior_boot_audit_h_state(
        &self,
        proc_root: &File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<PriorBootAuditHObservation> {
        prepared_peer_artifact(candidate, intent)?;
        self.inspect_prior_boot_audit_h_state_with(proc_root, intent, expected, prior, verification)
    }

    fn inspect_prior_boot_audit_h_state_with(
        &self,
        proc_root: &File,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<PriorBootAuditHObservation> {
        use sha2::{Digest, Sha256};
        let now_boot = observe_boot_id(proc_root)?;
        if now_boot == expected.boot {
            return Err(invalid("prior-boot inspection requires a different boot"));
        }
        let recorded = self.read_published_audit_h_state_with_boot(
            proc_root, now_boot, intent, expected, prior, verification, None,
        )?;
        Ok(PriorBootAuditHObservation {
            historical_boot: expected.boot, observed_boot: now_boot,
            state_sequence: recorded.sequence(), state_sha256: Sha256::digest(recorded.envelope()).into(),
        })
    }

    fn observe_published_audit_h_state_with(
        &self,
        proc_root: &File,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<crate::activation_audit_h::AuditHStateV4Candidate> {
        self.read_published_audit_h_state_with_boot(
            proc_root, expected.boot, intent, expected, prior, verification, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_published_audit_h_state_with_boot(
        &self,
        proc_root: &File,
        observed_boot: [u8; 16],
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        confirm: Option<&dyn Fn(&File) -> io::Result<()>>,
    ) -> io::Result<crate::activation_audit_h::AuditHStateV4Candidate> {
        require_start_boot(proc_root, observed_boot)?;
        self.check_transaction_lock()?;
        let guard = SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let before = guard.read_snapshot()?;
        if FenceMarker::parse(&before.fence).map_err(|_| invalid("invalid AUDIT_H fence"))?
            != FenceMarker::Closed(intent.fence.clone())
        {
            return Err(invalid("AUDIT_H publication recognition needs the exact CLOSED fence"));
        }
        let state_seq = intent.fence.base_seq.checked_add(3).ok_or_else(|| invalid("invalid stopped sequence"))?;
        let candidate_epoch = intent.fence.source_epoch.checked_add(1).ok_or_else(|| invalid("invalid candidate epoch"))?;
        let stopped = &before.slots[(state_seq % 2) as usize];
        let alternate = &before.slots[1 - (state_seq % 2) as usize];
        let write_intent = crate::activation_audit_h::prepare(intent,
            InitialAuditHObservation { state_seq, candidate_epoch }, expected, prior)?;
        let receipt = verification.canonical_receipt(&write_intent)?;
        let id = hex::encode(intent.fence.transaction_id);
        let intent_leaf = std::ffi::CString::new(format!("audit-intent-{id}.json"))?;
        let receipt_leaf = std::ffi::CString::new(format!("audit-receipt-{id}.json"))?;
        let read = |name| read_record(self.directory, name, self.layout.serving_gid, self.owner_uid);
        let match_files = || -> io::Result<bool> {
            Ok(read(&intent_leaf)? == write_intent.canonical_bytes() && read(&receipt_leaf)? == receipt)
        };
        let result = crate::activation_audit_h::build_audit_h_v4_candidate(
            stopped, expected.stopped_sha256, &write_intent, verification)?;
        if alternate != result.envelope() || !match_files()? {
            return Err(invalid("the exact verified V4 publication is not present"));
        }
        if let Some(sync) = confirm {
            // A successful exact read can follow a rename whose directory
            // sync failed. Reconfirm this very snapshot, not an arbitrary
            // visible slot, while the existing shared guard is held.
            if observed_boot != expected.boot {
                return Err(invalid("historical V4 evidence cannot be confirmed for preparation"));
            }
            self.sync_exact_audit_h_files([
                (c"fence", before.fence.as_slice()),
                (c"state.0", before.slots[0].as_slice()),
                (c"state.1", before.slots[1].as_slice()),
                (&intent_leaf, write_intent.canonical_bytes()),
                (&receipt_leaf, &receipt),
            ], sync)?;
        }
        let current = guard.read_snapshot()?;
        self.check_transaction_lock()?;
        require_start_boot(proc_root, observed_boot)?;
        if current.fence != before.fence || current.slots != before.slots || !match_files()? {
            return Err(invalid("V4 publication inputs moved during the read"));
        }
        Ok(result)
    }

    /// Exercise the exact V4 atomic slot transition in the local
    /// filesystem fixture only. Do not select this writer in an installed
    /// updater before the managed stop witness and V4 successor exist.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn publish_audit_h_v4_fixture(
        &mut self,
        proc_root: &File,
        source: &VerifiedActivationSource,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        require_start_boot(proc_root, expected.boot)?;
        let directory = self.directory;
        let gid = self.layout.serving_gid;
        let owner = self.owner_uid;
        let id = hex::encode(intent.fence.transaction_id);
        let intent_leaf = std::ffi::CString::new(format!("audit-intent-{id}.json"))?;
        let receipt_leaf = std::ffi::CString::new(format!("audit-receipt-{id}.json"))?;
        let read = |name| read_record(directory, name, gid, owner);
        let pinned = |fence: &[u8], slots: [&[u8]; 2]| -> Result<(usize, Vec<u8>), SnapshotError> {
            require_start_boot(proc_root, expected.boot).map_err(|_| SnapshotError::Binding)?;
            let (state_seq, candidate_epoch) = observe_initial_audit_h_pair(
                fence, slots, source, intent,
                expected.closed_sha256, expected.stopped_sha256, expected.stopped_audit_floor,
            )?;
            let write_intent = crate::activation_audit_h::prepare(intent,
                InitialAuditHObservation { state_seq, candidate_epoch }, expected, prior)
                .map_err(|_| SnapshotError::Binding)?;
            let receipt = verification.canonical_receipt(&write_intent)
                .map_err(|_| SnapshotError::Binding)?;
            if read(&intent_leaf).map_err(|_| SnapshotError::Binding)? != write_intent.canonical_bytes()
                || read(&receipt_leaf).map_err(|_| SnapshotError::Binding)? != receipt
            {
                return Err(SnapshotError::Binding);
            }
            let stopped = slots[(state_seq % 2) as usize];
            let candidate = crate::activation_audit_h::build_audit_h_v4_candidate(
                stopped, expected.stopped_sha256, &write_intent, verification)
                .map_err(|_| SnapshotError::Binding)?;
            Ok(((candidate.sequence() % 2) as usize, candidate.envelope().to_vec()))
        };
        let before_intent = read(&intent_leaf)?;
        let before_receipt = read(&receipt_leaf)?;
        self.publish_closed_slot_with(pinned, |directory| {
            sync_directory(directory)?;
            require_start_boot(proc_root, expected.boot)?;
            if read(&intent_leaf)? != before_intent || read(&receipt_leaf)? != before_receipt {
                return Err(invalid("Audit evidence moved during V4 fixture publication"));
            }
            Ok(())
        })
    }

    /// Prepare a Broker or Firewall image only after observing the
    /// exact recorded V4 AUDIT_H handoff, before and after the descriptor
    /// check, and successfully confirming file and directory durability.
    /// A merely visible rename is not enough. This early edge cannot qualify Audit again, Executor, or
    /// Gatekeeper. No process is executed and no service is admitted.
    #[allow(clippy::too_many_arguments)]
    pub fn qualify_after_audit_h(
        &self,
        proc_root: &File,
        role: ManagedServiceRole,
        executable: File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<QualifiedAfterAuditHPreparation> {
        self.qualify_after_audit_h_with_sync(proc_root, role, executable, candidate, intent,
            expected, prior, verification, &File::sync_all)
    }

    #[allow(clippy::too_many_arguments)]
    /// Match both early H images to one durable AUDIT_H predecessor
    /// and stage the narrow V4 successor without changing any slot.
    /// Compatibility of the installed data/config, actual PREPARE
    /// startup and authorization to publish STARTING are still separate.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_starting_after_audit_h(
        &self, proc_root: &File, candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent, expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        broker: &QualifiedAfterAuditHPreparation, firewall: &QualifiedAfterAuditHPreparation,
    ) -> io::Result<crate::activation_audit_h::StartingStateV4Candidate> {
        use sha2::{Digest, Sha256};
        if broker.role() != ManagedServiceRole::Broker || firewall.role() != ManagedServiceRole::Firewall {
            return Err(invalid("STARTING requires the distinct initial Broker and Firewall preparation images"));
        }
        prepared_peer_artifact(candidate, intent)?;
        require_read_only_mount(broker.executable())?;
        require_read_only_mount(firewall.executable())?;
        let audited = self.read_published_audit_h_state_with_boot(
            proc_root, expected.boot, intent, expected, prior, verification, Some(&File::sync_all),
        )?;
        let digest: [u8; 32] = Sha256::digest(audited.envelope()).into();
        if broker.audited_state_sha256() != digest || firewall.audited_state_sha256() != digest {
            return Err(invalid("STARTING inputs do not bind the same retained AUDIT_H predecessor"));
        }
        crate::activation_audit_h::build_starting_v4_candidate(&audited)
    }

    /// Observe the exact already recorded V4 AUDIT_H / STARTING pair
    /// using the independently retained V3 predecessor and verified
    /// historical Audit interval. No write, fsync retry, launch or serving
    /// token is issued, even when the observation is from a later boot.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_starting_v4_history(
        &self, proc_root: &File, candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent, expected: InitialAuditHExpectation,
        independently_retained_stopped: &[u8],
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    ) -> io::Result<StartingV4HistoryObservation> {
        use sha2::{Digest, Sha256};
        prepared_peer_artifact(candidate, intent)?;
        let observed_boot = observe_boot_id(proc_root)?;
        self.check_transaction_lock()?;
        let guard = SharedActivationLock::acquire_owned_by(self.directory, self.layout, self.owner_uid)?;
        let before = guard.read_snapshot()?;
        // The CLOSED slot's historical digest is retained by the
        // Audit intent. It is not the digest of the separate fence.
        if FenceMarker::parse(&before.fence).map_err(|_| invalid("invalid STARTING fence"))?
            != FenceMarker::Closed(intent.fence.clone())
        {
            return Err(invalid("STARTING history requires the exact retained CLOSED fence"));
        }
        let state_seq = intent.fence.base_seq.checked_add(3).ok_or_else(|| invalid("invalid stopped sequence"))?;
        let candidate_epoch = intent.fence.source_epoch.checked_add(1).ok_or_else(|| invalid("invalid candidate epoch"))?;
        let write_intent = crate::activation_audit_h::prepare(intent,
            InitialAuditHObservation { state_seq, candidate_epoch }, expected, prior)?;
        let receipt = verification.canonical_receipt(&write_intent)?;
        let recovered = crate::activation_audit_h::build_audit_h_v4_candidate(
            independently_retained_stopped, expected.stopped_sha256, &write_intent, verification,
        )?;
        let next = crate::activation_audit_h::build_starting_v4_candidate(&recovered)?;
        let id = hex::encode(intent.fence.transaction_id);
        let intent_leaf = std::ffi::CString::new(format!("audit-intent-{id}.json"))?;
        let receipt_leaf = std::ffi::CString::new(format!("audit-receipt-{id}.json"))?;
        let read = |name| read_record(self.directory, name, self.layout.serving_gid, self.owner_uid);
        let match_files = || -> io::Result<bool> {
            Ok(read(&intent_leaf)? == write_intent.canonical_bytes() && read(&receipt_leaf)? == receipt)
        };
        if before.slots[(recovered.sequence() % 2) as usize] != recovered.envelope()
            || before.slots[(next.sequence() % 2) as usize] != next.envelope() || !match_files()?
        {
            return Err(invalid("the exact immutable V4 successor pair is not present"));
        }
        let after = guard.read_snapshot()?;
        self.check_transaction_lock()?;
        require_start_boot(proc_root, observed_boot)?;
        if before.fence != after.fence || before.slots != after.slots || !match_files()? {
            return Err(invalid("STARTING history changed during observation"));
        }
        Ok(StartingV4HistoryObservation {
            historical_boot: expected.boot, observed_boot, sequence: next.sequence(),
            state_sha256: Sha256::digest(next.envelope()).into(), receipt_sha256: Sha256::digest(receipt).into(),
        })
    }

    fn qualify_after_audit_h_with_sync(
        &self,
        proc_root: &File,
        role: ManagedServiceRole,
        executable: File,
        candidate: &VerifiedActivationUpgrade,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        sync: &dyn Fn(&File) -> io::Result<()>,
    ) -> io::Result<QualifiedAfterAuditHPreparation> {
        use sha2::{Digest, Sha256};
        if !matches!(role, ManagedServiceRole::Broker | ManagedServiceRole::Firewall) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied,
                "role is not permitted at the first post-Audit preparation edge"));
        }
        let observe = || self.observe_published_audit_h_state(
            proc_root, candidate, intent, expected, prior, verification,
        );
        prepared_peer_artifact(candidate, intent)?;
        let before = self.read_published_audit_h_state_with_boot(
            proc_root, expected.boot, intent, expected, prior, verification, Some(sync),
        )?;
        // Hashing a potentially large artifact is outside the state lock.
        let image = qualify_preparation_launch_image(executable, candidate, intent)?;
        let after = observe()?;
        if after.envelope() != before.envelope() {
            return Err(invalid("AUDIT_H moved during next-role image verification"));
        }
        Ok(QualifiedAfterAuditHPreparation {
            role, image, audited_state_sha256: Sha256::digest(after.envelope()).into(),
        })
    }

    fn sync_exact_audit_h_files(
        &self,
        records: [(&CStr, &[u8]); 5],
        sync: &dyn Fn(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        let open = |name| open_leaf(self.directory, name, self.layout.serving_gid, self.owner_uid);
        let mut pinned = Vec::with_capacity(records.len());
        for (name, expected) in records {
            let file = open(name)?;
            if read_record_bytes(&file)? != expected {
                return Err(invalid("Audit H record changed before durability confirmation"));
            }
            let meta = file.metadata()?;
            pinned.push((name, expected, file, FileIdentity { device: meta.dev(), inode: meta.ino() }));
        }
        for (_, _, file, _) in &pinned {
            sync(file)?;
        }
        sync(self.directory)?;
        for (name, expected, _, identity) in &pinned {
            let current = open(name)?;
            if !identity.matches(&current.metadata()?) || read_record_bytes(&current)? != *expected {
                return Err(invalid("Audit H record changed during durability confirmation"));
            }
        }
        Ok(())
    }

    // Private to the writer/guard: callers must retain EX while using it.
    fn read_closed_window_records(&self) -> io::Result<RawActivationSnapshot> {
        self.check_transaction_lock()?;
        drop(open_existing(self.directory, self.layout, self.owner_uid)?);
        let read = |name| read_record(self.directory, name, self.layout.serving_gid, self.owner_uid);
        Ok(RawActivationSnapshot {
            fence: read(c"fence")?,
            slots: [read(c"state.0")?, read(c"state.1")?],
        })
    }

    fn check_transaction_lock(&self) -> io::Result<()> {
        drop(transaction_file(
            self.directory,
            self.layout.serving_gid,
            self.transaction_identity,
            self.owner_uid,
        )?);
        Ok(())
    }

    fn stage_record(&self, bytes: &[u8]) -> io::Result<tempfile::NamedTempFile> {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::path::PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
        let mut staging = tempfile::Builder::new()
            .prefix(".activation-")
            .tempfile_in(base)?;
        staging.write_all(bytes)?;
        if unsafe {
            libc::fchown(
                staging.as_file().as_raw_fd(),
                u32::MAX,
                self.layout.serving_gid,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        staging
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))?;
        staging.as_file().sync_all()?;
        Ok(staging)
    }

    fn publish_record(
        &self,
        staging: tempfile::NamedTempFile,
        name: &CStr,
        bytes: &[u8],
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<ClosedFencePublication> {
        use std::os::unix::ffi::OsStrExt;
        let base =
            std::path::PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
        staging
            .persist(base.join(std::ffi::OsStr::from_bytes(name.to_bytes())))
            .map_err(|e| e.error)?;
        // Once visible, even an unsuccessful sync must not undo the change.
        if sync_directory(self.directory).is_err()
            || !matches!(
                read_record(self.directory, name, self.layout.serving_gid, self.owner_uid),
                Ok(ref observed) if observed == bytes
            )
        {
            return Ok(ClosedFencePublication::PublishedUnconfirmed);
        }
        Ok(ClosedFencePublication::Durable)
    }
}

fn transaction_file(
    directory: &File,
    serving_gid: u32,
    expected: FileIdentity,
    owner_uid: u32,
) -> io::Result<File> {
    let file = open_leaf(directory, c"transaction.lock", serving_gid, owner_uid)?;
    if !expected.matches(&file.metadata()?) {
        return Err(invalid("transaction lock does not match the pinned layout"));
    }
    Ok(file)
}

fn encode_closed(
    source: &crate::activation_codec::ClaimedServingTuple,
    transaction: [u8; 16],
) -> io::Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let mut payload = Vec::new();
    crate::activation_codec::canonical(
        &serde_json::json!({
            "base_seq": source.base_seq,
            "epoch": source.epoch,
            "generation": {
                "manifest_sha256": hex::encode(source.manifest_sha256),
                "number": source.generation,
            },
            "mode": "CLOSED",
            "transaction_id": hex::encode(transaction),
        }),
        &mut payload,
    )
    .map_err(|_| invalid("cannot encode closed fence"))?;
    let mut result = format!(
        "YRL-ADMISSION-FENCE-1\n{}\n{}\n",
        payload.len(),
        hex::encode(Sha256::digest(&payload))
    )
    .into_bytes();
    result.extend_from_slice(&payload);
    result.push(b'\n');
    Ok(result)
}

/// Bounded raw records only. Parsing, checkpoint matching and external
/// evidence are independent prerequisites for a service decision.
#[derive(Debug)]
pub struct RawActivationSnapshot {
    pub fence: Vec<u8>,
    pub slots: [Vec<u8>; 2],
}

impl RawActivationSnapshot {
    /// Parse only the fence marker. The two slots and independent evidence
    /// must still be checked even if this returns an OPEN claim.
    pub fn fence_marker(&self) -> Result<FenceMarker, SyntaxError> {
        FenceMarker::parse(&self.fence)
    }

    /// Check the fence and its relationship to the locally observed slots.
    /// A bound OPEN claim is not a service admission decision.
    pub fn observe_structure(&self) -> Result<SnapshotObservation, SnapshotError> {
        SnapshotObservation::parse(&self.fence, [&self.slots[0], &self.slots[1]])
    }

    /// Optional offline comparison against a separately observed trusted
    /// legacy source. A match does not establish CP2 trust or admission.
    pub fn compare_bootstrap_source(
        &self,
        source: &VerifiedActivationSource,
    ) -> Result<BootstrapSourceObservation, BootstrapSourceError> {
        BootstrapSourceObservation::compare(&self.fence, [&self.slots[0], &self.slots[1]], source)
    }

    /// Check each record in file order. This does not select a newer record
    /// or verify the pair, parity, fence binding or any external reference.
    pub fn individual_slot_records(&self) -> [Result<SlotRecord, SlotError>; 2] {
        self.slots.each_ref().map(|bytes| SlotRecord::parse(bytes))
    }
}

/// Independent inputs from a coordinator that already authenticated the
/// stop evidence. Computing these pins from the candidate's slots would
/// not establish the witnessed state.
#[derive(Clone, Copy)]
pub struct InitialAuditHExpectation {
    pub boot: [u8; 16],
    pub closed_sha256: [u8; 32],
    pub stopped_sha256: [u8; 32],
    pub stopped_audit_floor: crate::activation_slot::RetainedAuditFloor,
}

/// Observation for the first Audit-only preparation stage. Not a serving
/// claim, process identity, start permit, or initial stop witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialAuditHObservation {
    pub state_seq: u64,
    pub candidate_epoch: u64,
}

/// Read-only reconstruction; neither a fresh dispatch nor evidence
/// that the current boot may continue a prior phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartingV4HistoryObservation {
    pub historical_boot: [u8; 16],
    pub observed_boot: [u8; 16],
    pub sequence: u64,
    pub state_sha256: [u8; 32],
    pub receipt_sha256: [u8; 32],
}

/// Diagnostics after a different kernel boot, not a phase permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PriorBootAuditHObservation {
    pub historical_boot: [u8; 16],
    pub observed_boot: [u8; 16],
    pub state_sequence: u64,
    pub state_sha256: [u8; 32],
}

/// One fresh durably retained intent, consumed before authorizing an
/// attempt. Raw canonical bytes or a previously existing record cannot
/// mint this capability, including after a lost response or restart.
#[must_use]
#[derive(Debug)]
pub struct FreshAuditHWriteIntent {
    intent: crate::activation_audit_h::AuditHWriteIntent,
    file: FileIdentity,
    boot: [u8; 16],
    directory: FileIdentity,
    transaction_lock: FileIdentity,
}

impl FreshAuditHWriteIntent {
    pub fn canonical_bytes(&self) -> &[u8] { self.intent.canonical_bytes() }
}

/// Local prepared handoff only. The caller must still transfer the
/// exact executable and intent through the independently authenticated
/// preparation path; the ordinary Audit listener cannot use this type.
#[must_use]
pub struct AuditHPreparationDispatch {
    qualified: QualifiedAuditHPreparation,
    boot: [u8; 16],
    tx: [u8; 16],
    intent_file: FileIdentity,
    directory: FileIdentity,
    transaction_lock: FileIdentity,
    fence: [u8; 32],
    slots: [[u8; 32]; 2],
}

impl AuditHPreparationDispatch {
    pub fn executable(&self) -> &File { self.qualified.executable() }
    pub fn audit_intent(&self) -> &crate::activation_audit_h::AuditHWriteIntent {
        self.qualified.audit_intent()
    }
}

/// The outer error means a live authorization check failed before
/// invoking the append. Once invoked, even an error is uncertain and
/// must be resolved from independent signed Audit evidence, never by
/// issuing a replacement dispatch. Returned is not a trusted receipt.
#[must_use]
#[derive(Debug)]
pub enum AuditHAppendAttempt<T> {
    Returned(T),
    Unconfirmed(anyhow::Error),
}

/// Results from persisting the intent, not authorization to append. A
/// recovered prior intent is not evidence that the earlier request failed.
#[derive(Debug)]
pub enum AuditHIntentRetention {
    Created(FreshAuditHWriteIntent),
    ExistingRequiresReconciliation(crate::activation_audit_h::AuditHWriteIntent),
    Unconfirmed,
}

pub fn inspect_initial_audit_h(
    proc_root: &File,
    directory: &File,
    layout: ExistingActivationLayout,
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
    expected: InitialAuditHExpectation,
) -> io::Result<InitialAuditHObservation> {
    prepared_peer_artifact(candidate, intent)?;
    require_start_boot(proc_root, expected.boot)?;
    require_read_only_mount(directory)?;
    let lock = SharedActivationLock::acquire_in_view(directory, layout, 0, true)?;
    let snapshot = lock.read_snapshot()?;
    let (state_seq, candidate_epoch) = observe_initial_audit_h_pair(
        &snapshot.fence, [&snapshot.slots[0], &snapshot.slots[1]],
        candidate.source(), intent, expected.closed_sha256, expected.stopped_sha256,
        expected.stopped_audit_floor,
    ).map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied,
        format!("Audit H preparation does not match stopped state: {error:?}")))?;
    Ok(InitialAuditHObservation { state_seq, candidate_epoch })
}

/// Compute the pre-write intent after checking the stopped pair and a
/// previously authenticated public Audit anchor. This does not open a
/// journal, grant a permit, or persist the intent for the caller.
pub fn inspect_initial_audit_h_write_intent(
    proc_root: &File,
    directory: &File,
    layout: ExistingActivationLayout,
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
    expected: InitialAuditHExpectation,
    anchor: &crate::auditsegments::CheckedAuditPreparationAnchor,
) -> io::Result<crate::activation_audit_h::AuditHWriteIntent> {
    let stopped = inspect_initial_audit_h(proc_root, directory, layout, candidate, intent, expected)?;
    crate::activation_audit_h::prepare(intent, stopped, expected, anchor)
}

/// The exact executable descriptor and pre-write Audit intent observed
/// for the same stopped state. Neither field provides launch authority.
#[must_use]
pub struct QualifiedAuditHPreparation {
    image: QualifiedPreparationImage,
    intent: crate::activation_audit_h::AuditHWriteIntent,
}

/// Qualified read-only next-role input, not a launch permit.
#[must_use]
pub struct QualifiedAfterAuditHPreparation {
    role: ManagedServiceRole,
    image: QualifiedPreparationImage,
    audited_state_sha256: [u8; 32],
}

/// A one-shot lab observation, never admission or permission to write.
#[cfg(feature = "lab-local-prepare")]
#[must_use]
pub struct LabAuditedPrepareObservation {
    role: ManagedServiceRole,
    audited_state_sha256: [u8; 32],
}

#[cfg(feature = "lab-local-prepare")]
impl LabAuditedPrepareObservation {
    pub fn role(&self) -> ManagedServiceRole { self.role }
    pub fn audited_state_sha256(&self) -> [u8; 32] { self.audited_state_sha256 }
}

/// Match the authorized local exchange to the same current, durable
/// AUDIT_H predecessor on both sides of socket I/O. Open the independently
/// pinned writer and gate locks only inside each short state read. The
/// retained peer's signed target image is observed before and after the
/// exchange outside these locks. This still does not attest launch
/// provenance, continuous image identity, service readiness, or admission.
#[cfg(feature = "lab-local-prepare")]
#[allow(clippy::too_many_arguments)]
pub async fn observe_audited_lab_prepare(
    peer: AuthenticatedManagedIpcPeer<'_>,
    proc_root: &File,
    directory: &File,
    layout: ExistingActivationLayout,
    transaction_identity: FileIdentity,
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
    expected: InitialAuditHExpectation,
    prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
    verification: &crate::activation_audit_h::AuditHVerifiedInterval,
    qualified: &QualifiedAfterAuditHPreparation,
) -> io::Result<LabAuditedPrepareObservation> {
    prepared_peer_artifact(candidate, intent)?;
    let role = qualified.role();
    let binding = crate::lab_local_prepare::PrepareBinding::new(role, expected.boot, intent)?;
    let pinned = qualified.audited_state_sha256();
    peer.observe_lab_prepare_checked(&binding, |process| {
        process.verify_preparation_target_image(candidate, intent)
    }, || {
        let writer = ClosedFenceWriter::acquire(directory, layout, transaction_identity)?;
        writer.check_lab_audited_predecessor(proc_root, intent, expected, prior, verification, pinned)
    }).await?;
    Ok(LabAuditedPrepareObservation { role, audited_state_sha256: pinned })
}

#[cfg(feature = "lab-local-prepare")]
impl ClosedFenceWriter<'_> {
    fn check_lab_audited_predecessor(
        &self,
        proc_root: &File,
        intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        pinned: [u8; 32],
    ) -> io::Result<()> {
        use sha2::{Digest, Sha256};
        let observed = self.read_published_audit_h_state_with_boot(
            proc_root, expected.boot, intent, expected, prior, verification, Some(&File::sync_all),
        )?;
        let actual: [u8; 32] = Sha256::digest(observed.envelope()).into();
        if actual != pinned {
            return Err(invalid("local PREPARE no longer matches the durable AUDIT_H predecessor"));
        }
        Ok(())
    }
}

impl QualifiedAfterAuditHPreparation {
    pub fn role(&self) -> ManagedServiceRole { self.role }
    pub fn executable(&self) -> &File { self.image.descriptor() }
    pub fn audited_state_sha256(&self) -> [u8; 32] { self.audited_state_sha256 }
}

impl QualifiedAuditHPreparation {
    pub fn executable(&self) -> &File { self.image.descriptor() }
    pub fn audit_intent(&self) -> &crate::activation_audit_h::AuditHWriteIntent { &self.intent }
}

/// Bracket image verification with two independently pinned stopped
/// state and prior Audit anchor observations. The potentially large
/// descriptor verification runs with no activation lock held. There is
/// no implicit fallback to the current symlink or an unchecked binary.
#[allow(clippy::too_many_arguments)]
pub fn qualify_initial_audit_h_preparation(
    proc_root: &File,
    directory: &File,
    layout: ExistingActivationLayout,
    executable: File,
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
    expected: InitialAuditHExpectation,
    anchor: &crate::auditsegments::CheckedAuditPreparationAnchor,
) -> io::Result<QualifiedAuditHPreparation> {
    let observe = || inspect_initial_audit_h_write_intent(
        proc_root, directory, layout, candidate, intent, expected, anchor,
    );
    let first = observe()?;
    let image = qualify_preparation_launch_image(executable, candidate, intent)?;
    let final_intent = observe()?;
    if final_intent.canonical_bytes() != first.canonical_bytes() {
        return Err(invalid("stopped state changed during Audit H descriptor verification"));
    }
    Ok(QualifiedAuditHPreparation { image, intent: final_intent })
}

#[cfg(test)]
struct RetainedAuditPreparationInput<'a> {
    pub directory: &'a std::path::Path,
    pub anchor_bytes: &'a [u8],
    pub anchor_sha256: [u8; 32],
    pub trusted_anchor_key: &'a crate::auditsign::Public,
}

/// Combined fixture only. In deployment the activation/ledger and
/// private Audit history reads belong to separate existing principals.
/// The activation SH guard is released before any Audit I/O.
#[cfg(test)]
fn inspect_initial_audit_h_with_history(
    proc_root: &File,
    directory: &File,
    layout: ExistingActivationLayout,
    candidate: &VerifiedActivationUpgrade,
    intent: &PreparedStateIntent,
    expected: InitialAuditHExpectation,
    audit: RetainedAuditPreparationInput<'_>,
) -> anyhow::Result<InitialAuditHObservation> {
    use crate::activation_slot::RetainedAuditFloor;
    let read = || inspect_initial_audit_h(proc_root, directory, layout, candidate, intent, expected);
    let initial = read()?;
    let floor = match expected.stopped_audit_floor {
        RetainedAuditFloor::Genesis => None,
        RetainedAuditFloor::Checkpoint { sequence, digest } => Some((sequence.get(), digest)),
    };
    let checked = crate::auditsegments::verify_preparation_anchor(
        audit.anchor_bytes, audit.trusted_anchor_key, audit.anchor_sha256, floor,
    )?;
    crate::auditsegments::observe_exact_retired_preparation_history(audit.directory, &checked)?;
    if read()? != initial {
        anyhow::bail!("initial Audit H observation changed across the history check");
    }
    Ok(initial)
}

impl<'a> SharedActivationLock<'a> {
    /// Acquire SH without waiting or creating a lock. A validated inode
    /// is still not authority: the caller must check fence and slots
    /// under the guard, and keep it for the full dependent operation.
    pub fn acquire(directory: &'a File, expected: ExistingActivationLayout) -> io::Result<Self> {
        // Public observers are never permitted to use a writable mount view.
        Self::acquire_in_view(directory, expected, 0, true)
    }

    fn acquire_owned_by(
        directory: &'a File,
        expected: ExistingActivationLayout,
        owner_uid: u32,
    ) -> io::Result<Self> {
        Self::acquire_in_view(directory, expected, owner_uid, false)
    }

    fn acquire_in_view(
        directory: &'a File,
        expected: ExistingActivationLayout,
        owner_uid: u32,
        readonly: bool,
    ) -> io::Result<Self> {
        validate_directory(directory, expected, owner_uid)?;
        if readonly {
            require_read_only_mount(directory)?;
        }
        let lock = open_existing(directory, expected, owner_uid)?;
        if readonly {
            require_read_only_mount(&lock)?;
        }
        let lock = HeldActivationFlock::acquire(lock, libc::LOCK_SH)?;

        // Reopen by name under SH: do not hand back success on an inode
        // detached while it was being acquired. This never repairs it.
        let current = open_existing(directory, expected, owner_uid)?;
        if readonly {
            require_read_only_mount(&current)?;
        }
        Ok(Self {
            _lock: lock,
            directory,
            expected,
            owner_uid,
            readonly,
        })
    }

    /// Take a bounded raw snapshot from this descriptor while holding SH.
    /// The coordinator can publish CLOSED before waiting for EX. Do not
    /// return a mixture if the fence changed during the reads.
    pub fn read_snapshot(&self) -> io::Result<RawActivationSnapshot> {
        self.read_snapshot_checked(|| {})
    }

    #[cfg(test)]
    fn read_snapshot_after_slots(
        &self,
        after_slots: impl FnOnce(),
    ) -> io::Result<RawActivationSnapshot> {
        self.read_snapshot_checked(after_slots)
    }

    fn read_snapshot_checked(
        &self,
        after_slots: impl FnOnce(),
    ) -> io::Result<RawActivationSnapshot> {
        let readonly = self.readonly;
        let read = |name| read_record_in_view(
            self.directory, name, self.expected.serving_gid, self.owner_uid, readonly,
        );
        let check_lock = || {
            validate_directory(self.directory, self.expected, self.owner_uid)?;
            let file = open_existing(self.directory, self.expected, self.owner_uid)?;
            if readonly {
                require_read_only_mount(self.directory)?;
                require_read_only_mount(self._lock.file())?;
                require_read_only_mount(&file)?;
            }
            Ok::<_, io::Error>(())
        };
        check_lock()?;
        let fence = read(c"fence")?;
        let slots = [read(c"state.0")?, read(c"state.1")?];
        after_slots();
        if read(c"fence")? != fence {
            return Err(invalid("activation fence changed during the snapshot"));
        }
        check_lock()?;
        Ok(RawActivationSnapshot { fence, slots })
    }
}

fn validate_directory(
    directory: &File,
    expected: ExistingActivationLayout,
    owner_uid: u32,
) -> io::Result<()> {
    let dir = directory.metadata()?;
    if !dir.is_dir()
        || !expected.directory.matches(&dir)
        || dir.uid() != owner_uid
        || dir.gid() != expected.serving_gid
        || dir.mode() & 0o7777 != 0o750
    {
        return Err(invalid(
            "activation directory does not match the pinned layout",
        ));
    }
    Ok(())
}

fn open_existing(
    directory: &File,
    expected: ExistingActivationLayout,
    owner_uid: u32,
) -> io::Result<File> {
    let file = open_leaf(
        directory,
        c"activation.lock",
        expected.serving_gid,
        owner_uid,
    )?;
    if !expected.lock.matches(&file.metadata()?) {
        return Err(invalid("activation lock does not match the pinned layout"));
    }
    Ok(file)
}

fn open_leaf(directory: &File, name: &CStr, serving_gid: u32, owner_uid: u32) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != owner_uid
        || meta.gid() != serving_gid
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o640
    {
        return Err(invalid("unexpected activation file metadata"));
    }
    Ok(file)
}

fn read_record(
    directory: &File,
    name: &CStr,
    serving_gid: u32,
    owner_uid: u32,
) -> io::Result<Vec<u8>> {
    read_record_in_view(directory, name, serving_gid, owner_uid, false)
}

fn read_record_in_view(
    directory: &File,
    name: &CStr,
    serving_gid: u32,
    owner_uid: u32,
    readonly: bool,
) -> io::Result<Vec<u8>> {
    let file = open_leaf(directory, name, serving_gid, owner_uid)?;
    if readonly {
        require_read_only_mount(&file)?;
    }
    read_record_bytes(&file)
}

fn read_record_bytes(file: &File) -> io::Result<Vec<u8>> {
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(invalid("activation record is not a regular file"));
    }
    if before.len() > MAX_ACTIVATION_RECORD as u64 {
        return Err(invalid("activation record exceeds the read limit"));
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    file.take((MAX_ACTIVATION_RECORD + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ACTIVATION_RECORD {
        return Err(invalid("activation record exceeds the read limit"));
    }
    let after = file.metadata()?;
    if bytes.len() as u64 != before.len() || !same_record_metadata(&before, &after) {
        return Err(invalid("activation record changed or was not completely read"));
    }
    Ok(bytes)
}

// A stable observation is a prerequisite, not proof of authenticity.
// Keep access-time out of the comparison because reading may update it.
fn same_record_metadata(before: &Metadata, after: &Metadata) -> bool {
    let stamp = |m: &Metadata| (m.dev(), m.ino(), m.len(), m.nlink(), m.uid(), m.gid(), m.mode(),
        m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    stamp(before) == stamp(after)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
pub(crate) use tests::exercise_guest_bootstrap_preflight;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions, Permissions};
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn identity(m: &Metadata) -> FileIdentity {
        FileIdentity {
            device: m.dev(),
            inode: m.ino(),
        }
    }

    fn fixture() -> (tempfile::TempDir, File, File, ExistingActivationLayout) {
        fixture_directory(tempfile::tempdir().unwrap())
    }

    fn fixture_directory(dir: tempfile::TempDir) -> (tempfile::TempDir, File, File, ExistingActivationLayout) {
        fs::set_permissions(dir.path(), Permissions::from_mode(0o750)).unwrap();
        let directory = File::open(dir.path()).unwrap();
        let lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(dir.path().join("activation.lock"))
            .unwrap();
        lock.set_permissions(Permissions::from_mode(0o640)).unwrap();
        let meta = directory.metadata().unwrap();
        let expected = ExistingActivationLayout {
            directory: identity(&meta),
            lock: identity(&lock.metadata().unwrap()),
            serving_gid: meta.gid(),
        };
        (dir, directory, lock, expected)
    }

    fn exclusive(file: &File) -> io::Result<()> {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn test_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn serving_fence(open: bool, base_seq: u64) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let object = serde_json::json!({
            "base_seq": base_seq,
            "epoch": 1,
            "generation": {"manifest_sha256": "a".repeat(64), "number": 1},
            "mode": if open { "OPEN" } else { "CLOSED" },
            "transaction_id": if open { None } else { Some("b".repeat(32)) },
        });
        let mut payload = Vec::new();
        crate::activation_codec::canonical(&object, &mut payload).unwrap();
        let mut out = format!(
            "YRL-ADMISSION-FENCE-1\n{}\n{}\n",
            payload.len(),
            hex::encode(Sha256::digest(&payload))
        )
        .into_bytes();
        out.extend_from_slice(&payload);
        out.push(b'\n');
        out
    }

    fn write_fixture_file(t: &tempfile::TempDir, name: &str, data: &[u8]) {
        let path = t.path().join(name);
        fs::write(&path, data).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o640)).unwrap();
    }

    #[test]
    fn serving_read_does_not_acquire_shared_lock_on_closed_fence() {
        let (temp, dir, writer, expected) = fixture();
        write_fixture_file(&temp, "fence", &serving_fence(false, 1));
        exclusive(&writer).unwrap();
        let err = ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {
            panic!("closed must short circuit")
        })
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn serving_read_reopens_fence_after_precheck() {
        for replacement in [serving_fence(false, 1), serving_fence(true, 2)] {
            let (temp, dir, writer, expected) = fixture();
            write_fixture_file(&temp, "fence", &serving_fence(true, 1));
            write_fixture_file(&temp, "state.0", b"slot zero");
            write_fixture_file(&temp, "state.1", b"slot one");
            let err = ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {
                write_fixture_file(&temp, "fence.next", &replacement);
                fs::rename(temp.path().join("fence.next"), temp.path().join("fence")).unwrap();
            })
            .err()
            .unwrap();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            exclusive(&writer).unwrap();
        }
    }

    #[test]
    fn serving_read_keeps_lock_but_refuses_a_writable_service_view() {
        let (temp, dir, writer, expected) = fixture();
        write_fixture_file(&temp, "fence", &serving_fence(true, 1));
        write_fixture_file(&temp, "state.0", b"slot zero");
        write_fixture_file(&temp, "state.1", b"slot one");
        assert_eq!(
            ServingCandidateRead::read(&dir, expected)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let candidate =
            ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {}).unwrap();
        assert!(
            candidate.snapshot.observe_structure().is_err(),
            "raw read is not admission"
        );
        assert_eq!(
            exclusive(&writer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(candidate);
        exclusive(&writer).unwrap();
    }

    fn install_bound_open(
        dir: &tempfile::TempDir,
    ) -> (FileIdentity, crate::activation_codec::ClaimedServingTuple) {
        install_open_with_source(dir, &VerifiedActivationSource::test_evidence(
            1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1,
        ))
    }

    fn fixture_envelope(magic: &str, value: &serde_json::Value) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut payload = Vec::new();
        crate::activation_codec::canonical(value, &mut payload).unwrap();
        let mut blob = format!(
            "{magic}\n{}\n{}\n", payload.len(), hex::encode(Sha256::digest(&payload)),
        ).into_bytes();
        blob.extend_from_slice(&payload);
        blob.push(b'\n');
        blob
    }

    fn install_open_with_source(
        dir: &tempfile::TempDir,
        source: &VerifiedActivationSource,
    ) -> (FileIdentity, crate::activation_codec::ClaimedServingTuple) {
        let (release, manifest) = source.release_identity();
        let (ledger, max, time, expiry, format) = source.ledger_snapshot();
        let g = serde_json::json!({"manifest_sha256": hex::encode(manifest), "number": release});
        write_fixture_file(dir, "transaction.lock", b"");
        let tx = identity(&fs::metadata(dir.path().join("transaction.lock")).unwrap());
        for seq in [1, 2] {
            let v = serde_json::json!({
                "ack": null, "allowed_start": g, "audit_floor_seq": 0, "audit_floor_sha256": null,
                "data_format": format, "epoch": 1, "ledger_sha256": hex::encode(ledger), "max_release": max,
                "metadata_expiry": expiry, "outcome": "bootstrap", "phase": "SERVING", "resume_phase": null,
                "rollback_closed_seq": null, "rollback_sha256": null, "seq": seq,
                "serving": g, "source": null, "target": null, "time_floor": time, "transaction_id": null,
                "trust_sha256": hex::encode(source.trust_policy_sha256()),
            });
            let blob = fixture_envelope("YRL-ACTIVATION-3", &v);
            write_fixture_file(dir, if seq == 1 { "state.1" } else { "state.0" }, &blob);
        }
        let fence = fixture_envelope("YRL-ADMISSION-FENCE-1", &serde_json::json!({
            "base_seq": 2, "epoch": 1, "generation": g, "mode": "OPEN", "transaction_id": null,
        }));
        let FenceMarker::OpenClaim(open) = FenceMarker::parse(&fence).unwrap() else {
            unreachable!()
        };
        write_fixture_file(dir, "fence", &fence);
        (tx, open)
    }

    #[test]
    #[ignore = "helper invoked by the isolated guest test"]
    fn activation_peer_image_worker() {
        use std::io::{BufRead, Write};
        let _ = writeln!(std::io::stdout(), "YRL_SYNTHETIC_IMAGE_READY");
        std::io::stdout().flush().unwrap();
        let mut input = std::io::stdin().lock();
        let mut line = String::new();
        assert_eq!(input.read_line(&mut line).unwrap(), 0);
    }

    fn exercise_guest_peer_image(
        proc_root: &File,
        source: &VerifiedActivationSource,
        expected: bool,
        preparing: Option<&VerifiedActivationUpgrade>,
    ) {
        use std::{io::BufRead, num::NonZeroU32, process::{Command, Stdio}};
        let exe = std::env::current_exe().unwrap();
        let mut runner = if preparing.is_some() {
            let mut runner = Command::new("/usr/bin/setpriv");
            runner.args(["--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--"]);
            runner.arg(&exe);
            runner
        } else {
            Command::new(&exe)
        };
        let mut child = runner.args([
            "--ignored", "--exact", "activation_lock::tests::activation_peer_image_worker",
            "--nocapture",
        ]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let matched = stdout.by_ref().lines().take(6).any(|line|
            line.is_ok_and(|text| text == "YRL_SYNTHETIC_IMAGE_READY"));
        let boot = observe_boot_id(proc_root).unwrap();
        let pid = NonZeroU32::new(child.id()).unwrap();
        if preparing.is_some() {
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            let uid = status.lines().find_map(|line| line.strip_prefix("Uid:")).unwrap();
            assert!(uid.split_whitespace().eq(["65534"; 4]));
            let groups = status.lines().find_map(|line| line.strip_prefix("Groups:")).unwrap();
            assert!(groups.trim().is_empty());
        }
        let ticks = observe_process_start_ticks(proc_root, pid).unwrap();
        let retained = retain_stop_process(proc_root, boot, pid, ticks).unwrap();
        let observation = retained.verify_source_image(source);
        let prepared = preparing.map(|upgrade| {
            let (g, g_digest) = source.release_identity();
            let (h, h_digest) = upgrade.target_identity();
            let intent = PreparedStateIntent {
                fence: crate::activation_codec::ClosingFenceClaim {
                    base_seq: 2, source_epoch: 1, source_generation: g,
                    source_manifest_sha256: g_digest, transaction_id: [0xab; 16],
                },
                target_generation: h, target_manifest_sha256: h_digest,
                source_ledger_sha256: source.ledger_snapshot().0,
                retained_audit_floor: crate::activation_slot::RetainedAuditFloor::Genesis,
                ledger_sha256: [0x55; 32], trust_sha256: source.trust_policy_sha256(),
            };
            let result = retained.verify_preparation_target_image(upgrade, &intent);
            let mut other = intent.clone();
            other.target_manifest_sha256[0] ^= 1;
            let wrong = retained.verify_preparation_target_image(upgrade, &other);
            (result, wrong, intent)
        });
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        assert!(matched && status.success());
        assert_eq!(observation.is_ok(), expected, "{observation:?}");
        assert!(retained.exited().unwrap());
        assert!(retained.verify_source_image(source).is_err());
        if let Some((result, wrong, intent)) = prepared {
            assert!(!expected, "G must be different from the prepared process image");
            result.unwrap();
            assert_eq!(wrong.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            let upgrade = preparing.unwrap();
            assert!(retained.verify_preparation_target_image(upgrade, &intent).is_err());
            exercise_guest_launch_descriptor(upgrade, &intent);
        }
    }

    fn exercise_guest_launch_descriptor(upgrade: &VerifiedActivationUpgrade, intent: &PreparedStateIntent) {
        use std::{path::Path, process::Command};
        struct Mounted<'a>(&'a Path);
        impl Drop for Mounted<'_> {
            fn drop(&mut self) {
                // This private, non-propagating fixture must remove the path
                // while retaining a live open file from the original mount.
                let success = Command::new("umount").arg("-l").arg(self.0)
                    .status().is_ok_and(|s| s.success());
                if !std::thread::panicking() {
                    assert!(success);
                }
            }
        }
        let source = std::env::current_exe().unwrap();
        let backing = tempfile::NamedTempFile::new().unwrap();
        let path = backing.path();
        assert!(Command::new("mount").arg("--bind").arg(&source).arg(path)
            .status().unwrap().success());
        let _mount = Mounted(path);
        assert!(qualify_preparation_launch_image(File::open(path).unwrap(), upgrade, intent).is_err());
        assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(path)
            .status().unwrap().success());
        let before = fs::metadata(path).unwrap();
        let positive = qualify_preparation_launch_image(File::open(path).unwrap(), upgrade, intent).unwrap();
        assert_eq!(identity(&positive.descriptor().metadata().unwrap()), identity(&before));
        let mut wrong = intent.clone();
        wrong.target_manifest_sha256[0] ^= 1;
        assert!(qualify_preparation_launch_image(File::open(path).unwrap(), upgrade, &wrong).is_err());

        // Remove the qualified mount pathname. The original staging path now
        // names an empty, non-executable file rather than the checked ELF.
        drop(_mount);
        assert!(fs::metadata(path).unwrap().len() == 0);
        require_read_only_mount(positive.descriptor()).unwrap();

        // Test harness only. Drop privileges before the single descriptor
        // exec; do not broaden installed updater permissions. The parent
        // reads the kernel capability range before constructing the child.
        let cap_last: libc::c_ulong = fs::read_to_string("/proc/sys/kernel/cap_last_cap").unwrap()
            .trim().parse().unwrap();
        assert!(cap_last < 64, "kernel capability range exceeds Linux ABI v3");
        fn spawn_only_descriptor(
            fd: std::os::fd::RawFd,
            cap_last: libc::c_ulong,
        ) -> io::Result<std::process::Output> {
            use std::os::unix::process::CommandExt;
            let mut command = Command::new("/bin/false");
            command.stdin(std::process::Stdio::null()).env_clear();
            unsafe {
                command.pre_exec(move || {
                    #[repr(C)]
                    struct CapabilityHeader { version: u32, pid: i32 }
                    // Linux capability ABI v3, two words of effective,
                    // permitted and inheritable bits; all must be clear.
                    let header = CapabilityHeader { version: 0x2008_0522, pid: 0 };
                    let data = [[0u32; 3]; 2];
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    for capability in 0..=cap_last {
                        if libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if libc::syscall(libc::SYS_capset, &header, &data) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let argv = [
                        c"yrl-preparation-probe".as_ptr(), c"--ignored".as_ptr(),
                        c"--exact".as_ptr(),
                        c"activation_lock::tests::activation_capless_descriptor_worker".as_ptr(),
                        c"--nocapture".as_ptr(), std::ptr::null(),
                    ];
                    let envp = [std::ptr::null::<libc::c_char>()];
                    libc::syscall(libc::SYS_execveat, fd, c"".as_ptr(),
                        argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                    Err(io::Error::last_os_error())
                });
            }
            command.output()
        }

        let observed = spawn_only_descriptor(positive.descriptor().as_raw_fd(), cap_last).unwrap();
        assert!(observed.status.success(), "{observed:?}");
        assert!(String::from_utf8_lossy(&observed.stdout).contains("YRL_CAPLESS_DESCRIPTOR_EXEC_OK"));
        assert_eq!(spawn_only_descriptor(-1, cap_last).unwrap_err().raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    #[ignore = "helper invoked after the isolated test drops its capabilities"]
    fn activation_capless_descriptor_worker() {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        for field in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
            let value = status.lines().find_map(|line| line.strip_prefix(field)).unwrap();
            assert_eq!(u64::from_str_radix(value.trim(), 16).unwrap(), 0, "{field}");
        }
        let no_new_privs = status.lines().find_map(|line| line.strip_prefix("NoNewPrivs:")).unwrap();
        assert_eq!(no_new_privs.trim(), "1");
        assert_eq!(unsafe { libc::geteuid() }, 0, "test the updater's UID with no capabilities");
        println!("YRL_CAPLESS_DESCRIPTOR_EXEC_OK");
    }

    fn exercise_guest_audit_h_history(proc_root: &File, candidate: &VerifiedActivationUpgrade) {
        use crate::{audit::{AuditHFixtureWriter, AuditService},
            auditsegments::{RotationPolicy, TrustAnchor}, activation_slot::RetainedAuditFloor};
        use sha2::{Digest, Sha256};
        use std::{num::NonZeroU64, path::Path, process::Command};

        struct TestMount<'a>(&'a Path);
        impl Drop for TestMount<'_> {
            fn drop(&mut self) {
                let success = Command::new("umount").arg(self.0).status().is_ok_and(|s| s.success());
                if !std::thread::panicking() {
                    assert!(success);
                }
            }
        }

        let audit_dir = tempfile::tempdir().unwrap();
        let source_audit = AuditService::open_with_policy(audit_dir.path(), 100, RotationPolicy::default()).unwrap();
        let key = source_audit.verifying_key();
        let anchor = source_audit.trust_anchor().unwrap();
        let security = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
        let floor = RetainedAuditFloor::Checkpoint {
            sequence: NonZeroU64::new(security.seq.unwrap()).unwrap(), digest: security.hash,
        };
        let audit_base = audit_dir.path().join("audit");
        #[cfg(not(feature = "lab-local-prepare"))]
        drop(source_audit);

        let (temp, dir, gate_probe, layout) = fixture();
        let source = candidate.source();
        let (tx, open) = install_open_with_source(&temp, source);
        let (target_generation, target_manifest_sha256) = candidate.target_identity();
        let intent = PreparedStateIntent {
            target_generation, target_manifest_sha256,
            source_ledger_sha256: source.ledger_snapshot().0,
            trust_sha256: source.trust_policy_sha256(),
            #[cfg(feature = "lab-local-prepare")]
            retained_audit_floor: floor,
            ..prepared_intent(&open)
        };
        let decode = |bytes: &[u8]| -> serde_json::Value {
            serde_json::from_slice(bytes.splitn(4, |b| *b == b'\n').last().unwrap()).unwrap()
        };
        let mut prepared = decode(&prepared_record(&temp, [9; 16]));
        prepared["target"] = serde_json::json!({
            "number": target_generation, "manifest_sha256": hex::encode(target_manifest_sha256),
        });
        #[cfg(feature = "lab-local-prepare")]
        {
            // The input checkpoint comes from the source Audit fixture,
            // not either slot. Both bootstrap slots are synthetic.
            for slot in ["state.0", "state.1"] {
                let mut value = decode(&fs::read(temp.path().join(slot)).unwrap());
                value["audit_floor_seq"] = security.seq.unwrap().into();
                value["audit_floor_sha256"] = hex::encode(security.hash).into();
                write_fixture_file(&temp, slot, &fixture_envelope("YRL-ACTIVATION-3", &value));
            }
            prepared["audit_floor_seq"] = security.seq.unwrap().into();
            prepared["audit_floor_sha256"] = hex::encode(security.hash).into();
        }
        let mut writer = ClosedFenceWriter::acquire(&dir, layout, tx).unwrap();
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &fixture_envelope("YRL-ACTIVATION-3", &prepared)).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        #[cfg(feature = "lab-local-prepare")]
        let (anchor, security, floor) = {
            use crate::auditsegments::{self, ActiveCheckpointPin, AuditReceiptWindow};
            let prior = auditsegments::verify_preparation_anchor(&anchor, &key,
                Sha256::digest(&anchor).into(), Some((security.seq.unwrap(), security.hash))).unwrap();
            let this_pid = std::num::NonZeroU32::new(std::process::id()).unwrap();
            let plan = StopCohortPlan {
                boot_id: observe_boot_id(proc_root).unwrap(),
                roles: std::array::from_fn(|i| StopProcessPin {
                    pid: std::num::NonZeroU32::new(this_pid.get() + i as u32).unwrap(),
                    start_ticks: NonZeroU64::new(1 + i as u64).unwrap(),
                    cgroup: FileIdentity { device: 1, inode: 30 + i as u64 },
                    manager_invocation_id: [1 + i as u8; 16],
                }),
                session_root: FileIdentity { device: 1, inode: 90 },
            };
            // Synthetic observation only, not a proof of a real stopped
            // cohort. A separate guest test uses actual systemd cgroups.
            let (exact, stage) = {
                let mut window = writer.hold_drained_closed(&intent, source).unwrap();
                assert_eq!(window.retain_stop_plan(proc_root, &plan).unwrap(), ClosedFencePublication::Durable);
                let pin = window.capture_stop_plan_pin(proc_root, &plan).unwrap();
                let observation = || SourceAuditClosureWindowObservation {
                    plan: pin, closed_state_seq: window.closed_sequence(),
                    audit: ManagedUnitObservation {
                        main_pid: this_pid, unit: [0; 64],
                        invocation_id: plan.roles[0].manager_invocation_id,
                    },
                };
                let exact = source_audit_closure_intent(observation(), &intent, &prior).unwrap();
                let retained = window.retain_source_audit_closure_intent_with(proc_root,
                    &plan, observation(), &prior, File::sync_all).unwrap();
                assert_eq!(retained, SourceAuditClosureRetention::Created(exact.digest()));
                (exact, pin)
            };
            // Intentionally discard the numeric result. A direct reader
            // cannot use the live lock; verify the bounded detached copy.
            let (_, post_close_anchor) = source_audit
                .append_anchored_source_closure_fixture(&exact, &prior).unwrap();
            let pin = ActiveCheckpointPin {
                generation: 0,
                active_sha256: Sha256::digest(fs::read(audit_base.join("security.active")).unwrap()).into(),
                head_sha256: Sha256::digest(fs::read(audit_base.join("security.head")).unwrap()).into(),
            };
            assert!(exact.observe_fixture_receipt(&audit_base, &prior, pin, &key).is_err());
            let snapshot = source_audit.snapshot_source_closure_fixture().unwrap();
            let covered = exact.observe_detached_fixture_receipt(&snapshot, &prior, pin, &key).unwrap();
            let AuditReceiptWindow::Observed { generation, sequence, terminal_head, .. } = covered
            else { panic!("source closure recovery requires the exact covered event"); };
            assert_eq!(generation, 0);
            assert!(sequence > security.seq.unwrap());
            assert!(sequence < terminal_head.0);
            {
                let window = writer.hold_drained_closed(&intent, source).unwrap();
                let observation = SourceAuditClosureWindowObservation {
                    plan: stage, closed_state_seq: window.closed_sequence(),
                    audit: ManagedUnitObservation { unit: [0; 64], main_pid: this_pid,
                        invocation_id: plan.roles[0].manager_invocation_id },
                };
                assert_eq!(window.retain_source_audit_closure_intent_with(proc_root, &plan,
                    observation, &prior, File::sync_all).unwrap(),
                    SourceAuditClosureRetention::ExistingRequiresReconciliation(exact.digest()));
            }
            let durable = tempfile::tempdir().unwrap();
            assert!(retain_source_anchor_fixture(&durable, &exact, &prior, &key,
                &post_close_anchor, pin, covered, File::sync_all).unwrap());
            let saved = fs::read(durable.path().join("source-anchor.json")).unwrap();
            let saved: serde_json::Value = serde_json::from_slice(&saved).unwrap();
            let anchor = hex::decode(saved["anchor"].as_str().unwrap()).unwrap();
            assert_eq!(anchor, post_close_anchor);
            let security = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
            println!("LAB_SOURCE_CLOSED_ANCHOR_RETAINED_SAME_TRANSACTION");
            assert_eq!((security.seq.unwrap(), security.hash), terminal_head);
            let floor = RetainedAuditFloor::Checkpoint {
                sequence: NonZeroU64::new(security.seq.unwrap()).unwrap(), digest: security.hash,
            };
            let post = auditsegments::verify_preparation_anchor(&anchor, &key,
                Sha256::digest(&anchor).into(), Some(terminal_head)).unwrap();
            assert!(auditsegments::observe_exact_retired_preparation_history(audit_dir.path(), &post).is_err());
            drop(source_audit);
            assert_eq!(exact.observe_fixture_receipt(&audit_base, &prior, pin, &key).unwrap(), covered);
            assert!(auditsegments::observe_exact_retired_preparation_history(audit_dir.path(), &post).is_ok());
            println!("LAB_SOURCE_CLOSED_RECEIPT_BEFORE_H_COMBINED_SAME_TRANSACTION");
            (anchor, security, floor)
        };
        drop(writer);
        let retained_log = fs::read(audit_base.join("security.log")).unwrap();
        let closed = fs::read(temp.path().join("state.0")).unwrap();
        let mut stopped = decode(&closed);
        stopped["phase"] = "OLD_STOPPED".into();
        stopped["seq"] = 5.into();
        stopped["allowed_start"] = stopped["target"].clone();
        stopped["audit_floor_seq"] = security.seq.unwrap().into();
        stopped["audit_floor_sha256"] = hex::encode(security.hash).into();
        let stopped = fixture_envelope("YRL-ACTIVATION-3", &stopped);

        // Only this synthetic fixture fabricates a stopped claim. The pins
        // come from known fixture bytes, before publishing the stopped slot.
        let expected = InitialAuditHExpectation {
            boot: observe_boot_id(proc_root).unwrap(),
            closed_sha256: Sha256::digest(&closed).into(),
            stopped_sha256: Sha256::digest(&stopped).into(),
            stopped_audit_floor: floor,
        };
        let target_view = tempfile::tempdir().unwrap();
        let view = target_view.path();
        assert!(Command::new("mount").arg("--bind").arg(temp.path()).arg(view)
            .status().unwrap().success());
        let _mount = TestMount(view);
        assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(view)
            .status().unwrap().success());
        let view = File::open(view).unwrap();
        let inspect = |anchor_bytes: &[u8], anchor_sha256| inspect_initial_audit_h_with_history(
            proc_root, &view, layout, candidate, &intent, expected,
            RetainedAuditPreparationInput {
                directory: audit_dir.path(), anchor_bytes, anchor_sha256, trusted_anchor_key: &key,
            },
        );
        let anchor_pin = Sha256::digest(&anchor).into();
        assert!(inspect(&anchor, anchor_pin).is_err(), "drained alone is not the stopped edge");
        write_fixture_file(&temp, "state.1", &stopped);
        let observed = inspect(&anchor, anchor_pin).unwrap();
        assert_eq!(observed, InitialAuditHObservation { state_seq: 5, candidate_epoch: 2 });
        assert!(inspect(&anchor, [0; 32]).unwrap_err().to_string().contains("anchor bytes"));

        let checked = crate::auditsegments::verify_preparation_anchor(
            &anchor, &key, anchor_pin, Some((security.seq.unwrap(), security.hash)),
        ).unwrap();
        let executable_path = std::env::current_exe().unwrap();
        let backing = tempfile::NamedTempFile::new().unwrap();
        let executable_view = backing.path();
        assert!(Command::new("mount").arg("--bind").arg(&executable_path).arg(executable_view)
            .status().unwrap().success());
        let _exec_mount = TestMount(executable_view);
        let qualify = |file, state| qualify_initial_audit_h_preparation(
            proc_root, &view, layout, file, candidate, &intent, state, &checked,
        );
        assert!(qualify(File::open(executable_view).unwrap(), expected).is_err(),
            "a writable executable view cannot become a qualified preparation descriptor");
        assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(executable_view)
            .status().unwrap().success());
        let qualified = qualify(File::open(executable_view).unwrap(), expected).unwrap();
        assert_eq!(identity(&qualified.executable().metadata().unwrap()), identity(&fs::metadata(executable_view).unwrap()));
        assert_eq!(qualified.audit_intent().expected_event().event().op, "audit_ready");
        let incorrect = tempfile::NamedTempFile::new().unwrap();
        fs::write(incorrect.path(), b"independent wrong synthetic executable").unwrap();
        let other_backing = tempfile::NamedTempFile::new().unwrap();
        let wrong_view = other_backing.path();
        assert!(Command::new("mount").arg("--bind").arg(incorrect.path()).arg(wrong_view)
            .status().unwrap().success());
        let _wrong_mount = TestMount(wrong_view);
        assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(wrong_view)
            .status().unwrap().success());
        assert!(qualify(File::open(wrong_view).unwrap(), expected).is_err());
        let mut wrong = expected;
        wrong.stopped_sha256[0] ^= 1;
        assert!(qualify(File::open(executable_view).unwrap(), wrong).is_err());
        assert_eq!(fs::read(audit_base.join("security.log")).unwrap(), retained_log);
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), stopped);

        let mut coordinator = ClosedFenceWriter::acquire(&dir, layout, tx).unwrap();
        let AuditHIntentRetention::Created(durable) = coordinator.retain_initial_audit_h_write_intent(
            proc_root, candidate, &intent, expected, &checked).unwrap()
        else { panic!("first handoff fixture must retain a fresh intent"); };
        assert_eq!(durable.canonical_bytes(), qualified.audit_intent().canonical_bytes());
        let dispatch = coordinator.authorize_initial_audit_h_preparation_dispatch(
            durable, qualified, proc_root, candidate, &intent, expected, &checked).unwrap();
        let durable = dispatch.audit_intent().clone();
        let dispatch_image = identity(&dispatch.executable().metadata().unwrap());
        let audit_writer = AuditHFixtureWriter::open_existing(audit_dir.path(),
            &checked, durable.clone(), RotationPolicy::default()).unwrap();
        let mut written = None;
        let attempt: AuditHAppendAttempt<u64> = coordinator.with_live_audit_h_preparation(proc_root, dispatch, |approved| {
            assert_eq!(approved.canonical_bytes(), durable.canonical_bytes());
            assert_eq!(exclusive(&gate_probe).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            written = Some(audit_writer.publish()?);
            // The test writer really appended and checkpointed. Simulate
            // losing the result, not a second request or a weakened check.
            anyhow::bail!("synthetic Audit result lost after the append");
        }).unwrap();
        assert!(matches!(attempt, AuditHAppendAttempt::Unconfirmed(_)));
        assert_eq!(written, Some(security.seq.unwrap() + 1));
        // The valid old anchor is still retained, but is no longer the
        // exact source endpoint once the handoff event is checkpointed.
        assert!(crate::auditsegments::observe_verified_preparation_history(audit_dir.path(), &checked).is_ok());
        assert!(inspect(&anchor, anchor_pin).unwrap_err().to_string().contains("exact retired anchor"));
        println!("LAB_OLD_AUDIT_EXACT_TAIL_DISTINGUISHED_FROM_RETAINED_HISTORY");
        let pin = crate::auditsegments::ActiveCheckpointPin {
            generation: security.generation,
            active_sha256: Sha256::digest(fs::read(audit_base.join("security.active")).unwrap()).into(),
            head_sha256: Sha256::digest(fs::read(audit_base.join("security.head")).unwrap()).into(),
        };
        let crate::activation_audit_h::AuditHReceiptWindow::Observed(proof) =
            durable.observe_retained_interval(&audit_base, &checked, pin, &key).unwrap()
        else { panic!("restricted fixture Audit append must be checkpointed"); };
        assert_eq!(coordinator.retain_verified_audit_h_receipt(proc_root, candidate,
            &intent, expected, &checked, &proof).unwrap(), ClosedFencePublication::Durable);
        assert!(coordinator.qualify_after_audit_h(proc_root, ManagedServiceRole::Broker,
            File::open(executable_view).unwrap(), candidate, &intent, expected, &checked, &proof).is_err(),
            "a receipt file alone is not the published AUDIT_H state");
        assert_eq!(coordinator.publish_audit_h_v4_fixture(proc_root, source, &intent,
            expected, &checked, &proof, |_| Err(io::Error::from_raw_os_error(libc::EIO)))
            .unwrap(), ClosedFencePublication::PublishedUnconfirmed);
        let state_path = temp.path().join("state.0");
        let applied = fs::read(&state_path).unwrap();
        let state_inode = fs::metadata(&state_path).unwrap().ino();
        assert_eq!(coordinator.observe_published_audit_h_state(proc_root,
            candidate, &intent, expected, &checked, &proof).unwrap().envelope(), applied);
        let sync_calls = std::cell::Cell::new(0);
        let error = coordinator.qualify_after_audit_h_with_sync(proc_root, ManagedServiceRole::Broker,
            File::open(executable_view).unwrap(), candidate, &intent, expected, &checked, &proof,
            &|file| {
                sync_calls.set(sync_calls.get() + 1);
                if file.metadata()?.is_dir() {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                file.sync_all()
            }).err().unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(sync_calls.get(), 6, "five exact files and the activation directory");
        assert_eq!(fs::read(&state_path).unwrap(), applied);
        assert_eq!(fs::metadata(&state_path).unwrap().ino(), state_inode);
        let state_digest: [u8; 32] = Sha256::digest(&applied).into();
        let qualified_for = |role| coordinator.qualify_after_audit_h(proc_root, role,
            File::open(executable_view).unwrap(), candidate, &intent, expected, &checked, &proof).unwrap();
        let broker = qualified_for(ManagedServiceRole::Broker);
        let firewall = qualified_for(ManagedServiceRole::Firewall);
        for staged in [&broker, &firewall] {
            assert_eq!(staged.audited_state_sha256(), state_digest);
            assert_eq!(identity(&staged.executable().metadata().unwrap()),
                dispatch_image);
        }
        #[cfg(feature = "lab-local-prepare")]
        let coordinator = {
            drop(coordinator);
            exercise_coupled_lab_prepare_fixture(
                proc_root, &temp, &dir, layout, tx, candidate, &intent, expected,
                &checked, &proof, &broker, &firewall, &closed, &applied, &audit_base,
            );
            ClosedFenceWriter::acquire(&dir, layout, tx).unwrap()
        };
        let starting = |one, two| coordinator.stage_starting_after_audit_h(proc_root, candidate,
            &intent, expected, &checked, &proof, one, two);
        assert!(starting(&firewall, &broker).is_err());
        assert!(starting(&broker, &broker).is_err());
        let next = starting(&broker, &firewall).unwrap();
        assert_eq!(next.predecessor_sha256(), state_digest);
        let parse_v4 = |bytes: &[u8]| crate::activation_codec::parse_envelope(bytes, b"YRL-ACTIVATION-4",
            serde_json::Value::is_object).unwrap();
        let original = parse_v4(&applied);
        let mut proposed = parse_v4(next.envelope());
        assert_eq!(proposed["phase"], "STARTING");
        assert_eq!(next.sequence(), original["seq"].as_u64().unwrap() + 1);
        assert_eq!(proposed["seq"].as_u64(), Some(next.sequence()));
        proposed["phase"] = original["phase"].clone();
        proposed["seq"] = original["seq"].clone();
        assert_eq!(proposed, original, "STARTING cannot mutate the Audit receipt, floor or another field");
        assert_eq!(fs::read(&state_path).unwrap(), applied, "staging must not publish the successor");
        for role in [ManagedServiceRole::Audit, ManagedServiceRole::Executor, ManagedServiceRole::Gatekeeper] {
            assert!(coordinator.qualify_after_audit_h(proc_root, role,
                File::open(executable_view).unwrap(), candidate, &intent, expected, &checked, &proof).is_err());
        }
        assert_eq!(fs::read(&state_path).unwrap(), applied);
        assert_eq!(fs::metadata(&state_path).unwrap().ino(), state_inode);
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), stopped);
        let read_history = |older: &[u8]| coordinator.inspect_starting_v4_history(
            proc_root, candidate, &intent, expected, older, &checked, &proof,
        );
        assert!(read_history(&stopped).is_err(), "staging alone doesn't create a historical successor");
        // Only this fixture publishes the candidate so recovery can be
        // exercised without enabling the installed writer.
        let name = if next.sequence() % 2 == 0 { "state.0" } else { "state.1" };
        write_fixture_file(&temp, name, next.envelope());
        let historical = read_history(&stopped).unwrap();
        assert_eq!(historical.sequence, next.sequence());
        assert_eq!(historical.state_sha256, <[u8; 32]>::from(Sha256::digest(next.envelope())));
        assert!(read_history(b"wrong independently retained predecessor").is_err());
        let receipt = temp.path().join(format!("audit-receipt-{}.json", hex::encode(intent.fence.transaction_id)));
        let receipt_bytes = fs::read(&receipt).unwrap();
        assert_eq!(historical.receipt_sha256, <[u8; 32]>::from(Sha256::digest(&receipt_bytes)));
        fs::rename(&receipt, temp.path().join("receipt-held-by-fixture")).unwrap();
        assert!(read_history(&stopped).is_err());
        fs::rename(temp.path().join("receipt-held-by-fixture"), &receipt).unwrap();
        assert_eq!(read_history(&stopped).unwrap(), historical);
        assert_eq!(fs::read(&receipt).unwrap(), receipt_bytes);
        assert_eq!(fs::read(temp.path().join(name)).unwrap(), next.envelope());
    }

    // Invoked only by the isolated guest test on an artificial durable
    // AUDIT_H fixture. A retained child sends a real valid response.
    #[cfg(feature = "lab-local-prepare")]
    #[allow(clippy::too_many_arguments)]
    fn exercise_coupled_lab_prepare_fixture(
        proc_root: &File, temp: &tempfile::TempDir, directory: &File,
        layout: ExistingActivationLayout, tx_lock: FileIdentity,
        candidate: &VerifiedActivationUpgrade, intent: &PreparedStateIntent,
        expected: InitialAuditHExpectation,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        verification: &crate::activation_audit_h::AuditHVerifiedInterval,
        broker: &QualifiedAfterAuditHPreparation, firewall: &QualifiedAfterAuditHPreparation,
        closed: &[u8], applied: &[u8], audit_base: &std::path::Path,
    ) {
        use std::{num::NonZeroU32, process::Stdio, time::Duration};
        use tokio::{io::{AsyncBufReadExt, AsyncWriteExt}, net::UnixListener};
        use crate::lab_local_prepare::PrepareBinding;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let time = Duration::from_secs(8);
            let fence = fs::read(temp.path().join("fence")).unwrap();
            let stopped = fs::read(temp.path().join("state.1")).unwrap();
            let receipt = temp.path().join(format!(
                "audit-receipt-{}.json", hex::encode(intent.fence.transaction_id)));
            let receipt_bytes = fs::read(&receipt).unwrap();
            let audit = fs::read(audit_base.join("security.log")).unwrap();
            let coordinator = crate::key_types::generate();
            for (name, qualified, changed) in [
                ("broker", broker, false), ("firewall", firewall, true),
            ] {
                let role = qualified.role();
                let socket_dir = tempfile::tempdir().unwrap();
                let socket = socket_dir.path().join("prepare.sock");
                let listener = UnixListener::bind(&socket).unwrap();
                let pin = PrepareBinding::new(role, expected.boot, intent).unwrap();
                let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "lab_local_prepare::tests::lab_prepare_role_worker", "--nocapture"])
                    .env("YRL_TEST_LAB_PREPARE_SOCKET", &socket)
                    .env("YRL_TEST_LAB_PREPARE_ROLE", name)
                    .env("YRL_TEST_LAB_PREPARE_PUBLIC_FIXTURE_PIN", pin.test_fixture_pin())
                    .stdin(Stdio::piped()).stdout(Stdio::piped()).kill_on_drop(true).spawn().unwrap();
                let pid = NonZeroU32::new(child.id().unwrap()).unwrap();
                let mut input = child.stdin.take().unwrap();
                let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
                let public_key = tokio::time::timeout(time, async {
                    while let Some(line) = lines.next_line().await.unwrap() {
                        if let Some(key) = line.strip_prefix("LAB_PREPARE_PUBLIC=") {
                            return <[u8; 32]>::try_from(hex::decode(key).unwrap()).unwrap();
                        }
                    }
                    panic!("fixture child exited before public identity");
                }).await.unwrap();
                let retained = retain_stop_process(proc_root, expected.boot, pid,
                    observe_process_start_ticks(proc_root, pid).unwrap()).unwrap();
                input.write_all(format!("{}
", hex::encode(&coordinator.public)).as_bytes()).await.unwrap();
                let (stream, _) = tokio::time::timeout(time, listener.accept()).await.unwrap().unwrap();
                let peer = authenticate_retained_managed_ipc(stream, &retained,
                    ManagedIpcPeerPin { role, uid: unsafe { libc::geteuid() },
                        gid: unsafe { libc::getegid() }, public_key }, &coordinator).await.unwrap();
                let drive_peer = async {
                    assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("LAB_PREPARE_CHECKED_REQUEST"));
                    // Prove the transaction mutex is not held across the
                    // authenticated exchange, including the positive path.
                    let other = ClosedFenceWriter::acquire(directory, layout, tx_lock).unwrap();
                    if changed {
                        write_fixture_file(temp, "state.0", closed);
                    }
                    drop(other);
                    input.write_all(b"continue
").await.unwrap();
                    assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("LAB_PREPARE_REPLY_SENT"));
                };
                let exchange = observe_audited_lab_prepare(peer, proc_root, directory,
                    layout, tx_lock, candidate, intent, expected, prior, verification, qualified);
                let (observed, ()) = tokio::time::timeout(time, async { tokio::join!(exchange, drive_peer) })
                    .await.unwrap();
                if changed {
                    assert!(observed.is_err(), "a valid reply cannot cover the replaced predecessor");
                    assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), closed);
                    write_fixture_file(temp, "state.0", applied);
                } else {
                    let observed = observed.unwrap();
                    assert_eq!(observed.role(), role);
                    assert_eq!(observed.audited_state_sha256(), qualified.audited_state_sha256());
                }
                drop(input);
                assert!(tokio::time::timeout(time, child.wait()).await.unwrap().unwrap().success());
                assert_eq!(fs::read(temp.path().join("fence")).unwrap(), fence);
                assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), stopped);
                assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), applied);
                assert_eq!(fs::read(&receipt).unwrap(), receipt_bytes);
                assert_eq!(fs::read(audit_base.join("security.log")).unwrap(), audit);
            }
            println!("COUPLED_LAB_PREPARE_AUDIT_H_STABLE_AND_CHANGED_PASS");
        });
    }

    pub(crate) fn exercise_guest_bootstrap_preflight(
        proc_root: &File,
        source: &VerifiedActivationSource,
        matches_running_image: bool,
        preparing: Option<&VerifiedActivationUpgrade>,
    ) {
        use std::{path::Path, process::Command};

        struct TestMount<'a>(&'a Path);
        impl Drop for TestMount<'_> {
            fn drop(&mut self) {
                let ok = Command::new("umount").arg(self.0).status().is_ok_and(|s| s.success());
                if !std::thread::panicking() {
                    assert!(ok, "guest bind mount cleanup");
                }
            }
        }

        exercise_guest_peer_image(proc_root, source, matches_running_image, preparing);
        if let Some(candidate) = preparing {
            exercise_guest_audit_h_history(proc_root, candidate);
        }
        let (temp, writable, writer, layout) = fixture();
        let (_tx, open) = install_open_with_source(&temp, source);
        let boot = observe_boot_id(proc_root).unwrap();
        let view = tempfile::tempdir().unwrap();
        let files = ["fence", "state.0", "state.1"];
        let read = || files.map(|name| fs::read(temp.path().join(name)).unwrap());
        let before = read();
        // An otherwise valid image and tuple still cannot start from a
        // writable service view. Check this before creating the bind mount.
        let expected = ManagedBootstrapExpectation {
            boot, open: &open, trust_policy_sha256: source.trust_policy_sha256(),
        };
        assert!(inspect_managed_bootstrap_start(proc_root, &writable, layout, source, expected).is_err());
        assert!(Command::new("mount").arg("--bind").arg(temp.path()).arg(view.path())
            .status().unwrap().success());
        let mounted = TestMount(view.path());
        assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(view.path())
            .status().unwrap().success());
        let readonly = File::open(view.path()).unwrap();
        require_read_only_mount(&readonly).unwrap();
        let check = |expected| {
            inspect_managed_bootstrap_start(proc_root, &readonly, layout, source, expected)
        };
        assert_eq!(check(expected).is_ok(), matches_running_image);
        if matches_running_image {
            let mut other = boot;
            other[0] ^= 1;
            assert!(check(ManagedBootstrapExpectation { boot: other, ..expected }).is_err());
            let mut future = open.clone();
            future.epoch += 1;
            assert!(check(ManagedBootstrapExpectation { open: &future, ..expected }).is_err());
            let mut other_policy = expected.trust_policy_sha256;
            other_policy[0] ^= 1;
            assert!(check(ManagedBootstrapExpectation {
                trust_policy_sha256: other_policy, ..expected
            }).is_err());
            // Check the installed view of every opened descriptor, not
            // just the directory. Test same identities and bytes.
            for name in ["activation.lock", "fence", "state.0", "state.1"] {
                let leaf = view.path().join(name);
                assert!(Command::new("mount").arg("--bind").arg(temp.path().join(name))
                    .arg(&leaf).status().unwrap().success());
                {
                    let _fixture_mount = TestMount(&leaf);
                    require_read_only_mount(&readonly).unwrap();
                    assert_eq!(require_read_only_mount(&File::open(&leaf).unwrap())
                        .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(check(expected).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(before, read());
                }
                check(expected).unwrap();
            }
        }
        if matches_running_image {
            let tx_path = temp.path().join("transaction.lock");
            write_fixture_file(&temp, "transaction.lock", b"");
            let tx_identity = identity(&fs::metadata(&tx_path).unwrap());
            let policy = tempfile::tempdir().unwrap();
            fs::create_dir_all(policy.path().join("yrl/activation")).unwrap();
            let var = tempfile::tempdir().unwrap();
            fs::create_dir(var.path().join("yrl-activation")).unwrap();
            let bind = |from: &Path, to: &Path| {
                assert!(Command::new("mount").arg("--bind").arg(from).arg(to)
                    .status().unwrap().success());
            };
            let ro = |to: &Path| {
                assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(to)
                    .status().unwrap().success());
            };
            let libexec = Path::new("/usr/libexec");
            let varlib = Path::new("/var/lib");
            bind(policy.path(), libexec);
            let _policy_mount = TestMount(libexec);
            bind(var.path(), varlib);
            let _var_mount = TestMount(varlib);
            let activation = Path::new(CANONICAL_ACTIVATION_ROOT);
            bind(temp.path(), activation);
            let _activation_mount = TestMount(activation);
            let InstallationPinsPublication::Durable(retained) =
                provision_installation_pins(layout, tx_identity, source).unwrap()
            else { panic!("no durable public record") };
            let bytes = fs::read(CANONICAL_INSTALLATION_PINS).unwrap();
            assert_eq!(provision_installation_pins(layout, tx_identity, source)
                .unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            ro(activation);
            let check = |pin| inspect_installed_bootstrap_start(proc_root, pin, boot, &open, source);
            assert_eq!(check(retained).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            ro(libexec);
            check(retained).unwrap();
            let mut wrong_policy_file = retained;
            wrong_policy_file.sha256[0] ^= 1;
            assert_eq!(check(wrong_policy_file).unwrap_err().kind(), io::ErrorKind::InvalidData);
            {
                let current = activation.join("transaction.lock");
                bind(&tx_path, &current);
                let _tx_mount = TestMount(&current);
                assert_eq!(check(retained).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            }
            check(retained).unwrap();
            {
                // A legitimately mounted static file can still contain
                // stale layout identities; matching its own bytes is not
                // enough. Preserve the old inode until after the check.
                let old = temp.path().join("transaction.previous");
                fs::rename(&tx_path, &old).unwrap();
                write_fixture_file(&temp, "transaction.lock", b"");
                assert_eq!(check(retained).unwrap_err().kind(), io::ErrorKind::InvalidData);
                fs::rename(&old, &tx_path).unwrap();
            }
            check(retained).unwrap();
            assert_eq!(fs::read(Path::new(CANONICAL_INSTALLATION_PINS)).unwrap(), bytes);
        }
        assert_eq!(before, read());
        exclusive(&writer).unwrap();
        drop(readonly);
        drop(mounted);
    }

    #[test]
    fn activation_stable_coordinator_must_match_independent_policy_and_image_pins() {
        let d = tempfile::tempdir().unwrap();
        let parent = File::open(d.path()).unwrap();
        let f = |inode| FileIdentity { device: 2, inode };
        let policy = InstalledPolicyPins {
            layout: ExistingActivationLayout { directory: f(11), lock: f(12), serving_gid: 171 },
            transaction_lock: f(13), trust_policy_sha256: [0xaa; 32],
        };
        let InstallationPinsPublication::Durable(installation) =
            publish_installation_pins(&parent, policy, test_uid(), File::sync_all).unwrap()
        else { panic!("no durable fixture policy"); };
        let image = d.path().join("coordinator");
        let bytes = b"synthetic stable coordinator fixture";
        fs::write(&image, bytes).unwrap();
        fs::set_permissions(&image, Permissions::from_mode(0o755)).unwrap();
        let pin = StableCoordinatorPin {
            installation, executable: identity(&image.metadata().unwrap()),
            length: bytes.len() as u64, release_artifact_digest: *blake3::hash(bytes).as_bytes(),
        };
        let read = |want| inspect_stable_coordinator_at(&parent, want, test_uid(), false);
        let checked = read(pin).unwrap();
        assert_eq!(identity(&checked.descriptor().metadata().unwrap()), pin.executable);
        assert_eq!(checked.policy().trust_policy_sha256, policy.trust_policy_sha256);
        assert_eq!(checked.policy().transaction_lock, policy.transaction_lock);
        // The installed entry point always requires an actual read-only view.
        assert!(inspect_stable_coordinator_at(&parent, pin, test_uid(), true).is_err());
        assert!(read(StableCoordinatorPin { release_artifact_digest: [0; 32], ..pin }).is_err());
        assert!(read(StableCoordinatorPin { length: pin.length + 1, ..pin }).is_err());
        assert!(read(StableCoordinatorPin {
            installation: InstallationPolicyPin { sha256: [0; 32], ..installation }, ..pin
        }).is_err());
        let target = d.path().join("synthetic-alternate");
        fs::rename(&image, &target).unwrap();
        std::os::unix::fs::symlink(&target, &image).unwrap();
        assert!(read(pin).is_err());
        // The first observation retains its exact file even though the
        // directory name has changed. This does not allow later launch.
        assert_eq!(identity(&checked.descriptor().metadata().unwrap()), pin.executable);
    }

    fn coordinator_selector_test_record(sequence: u64, slot: &str, release: u64,
        manifest: [u8; 32], parent: Option<[u8; 32]>,
    ) -> Vec<u8> {
        fixture_envelope("YRL-COORDINATOR-SELECTION-1", &serde_json::json!({
            "sequence": sequence, "slot": slot, "release": release,
            "manifest_sha256": hex::encode(manifest), "trust_policy_sha256": hex::encode([0xcc; 32]),
            "previous_sha256": parent.map(hex::encode)
        }))
    }

    #[test]
    fn activation_coordinator_selector_requires_both_exact_copies_and_never_uses_current() {
        use sha2::{Digest, Sha256};
        let d = tempfile::tempdir().unwrap();
        let parent = File::open(d.path()).unwrap();
        let p = |name| d.path().join(name);
        let id = |path: &std::path::Path| identity(&fs::symlink_metadata(path).unwrap());
        let synthetic = |inode| FileIdentity { device: 2, inode };
        let policy = InstalledPolicyPins {
            layout: ExistingActivationLayout { directory: synthetic(11), lock: synthetic(12), serving_gid: 171 },
            transaction_lock: synthetic(13), trust_policy_sha256: [0xcc; 32],
        };
        let owner = test_uid();
        let InstallationPinsPublication::Durable(installation) =
            publish_installation_pins(&parent, policy, owner, File::sync_all).unwrap()
        else { panic!("no durable fixture policy"); };
        let write = |path: &std::path::Path, bytes: &[u8], mode| {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
        };
        fs::create_dir(p("slot-a")).unwrap();
        fs::create_dir(p("slot-b")).unwrap();
        let bytes = b"synthetic A coordinator";
        write(&p("slot-a/coordinator"), bytes, 0o755);
        write(&p("slot-b/coordinator"), bytes, 0o755);
        std::os::unix::fs::symlink("slot-b", p("current")).unwrap();
        let older = coordinator_selector_test_record(0, "a", 3, [0x33; 32], None);
        let before: [u8; 32] = Sha256::digest(&older).into();
        let newer = coordinator_selector_test_record(1, "a", 3, [0x33; 32], Some(before));
        write(&p("selection.0"), &older, 0o644);
        write(&p("selection.1"), &newer, 0o644);
        let pin_copy = |name: &str| {
            let path = d.path().join(name);
            InstallationPolicyPin {
                file: id(&path), sha256: Sha256::digest(fs::read(&path).unwrap()).into(),
            }
        };
        let mut pins = CoordinatorSelectorPin {
            parent: identity(&parent.metadata().unwrap()),
            copies: [pin_copy("selection.0"), pin_copy("selection.1")],
            installation, selected_directory: id(&p("slot-a")), selected_executable: id(&p("slot-a/coordinator")),
        };
        let artifact = (bytes.len() as u64, *blake3::hash(bytes).as_bytes());
        let check = |pins, signed, trust, readonly| inspect_pinned_coordinator_selector_at(
            &parent, pins, signed, trust, artifact, owner, readonly,
        );
        let a = check(pins, (3, [0x33; 32]), [0xcc; 32], false).unwrap();
        assert_eq!(identity(&a.descriptor().metadata().unwrap()), pins.selected_executable);
        assert!(check(pins, (4, [0x33; 32]), [0xcc; 32], false).is_err());
        assert!(check(pins, (3, [0x33; 32]), [0xaa; 32], false).is_err());
        assert!(check(pins, (3, [0x33; 32]), [0xcc; 32], true).is_err());
        assert!(check(CoordinatorSelectorPin { selected_executable: id(&p("slot-b/coordinator")), ..pins },
            (3, [0x33; 32]), [0xcc; 32], false).is_err());
        fs::rename(p("selection.1"), p("first-selection.1")).unwrap();
        assert!(check(pins, (3, [0x33; 32]), [0xcc; 32], false).is_err());
        std::os::unix::fs::symlink("first-selection.1", p("selection.1")).unwrap();
        assert!(check(pins, (3, [0x33; 32]), [0xcc; 32], false).is_err());
        fs::remove_file(p("selection.1")).unwrap();
        fs::rename(p("first-selection.1"), p("selection.1")).unwrap();
        let prev: [u8; 32] = Sha256::digest(&newer).into();
        let selected = coordinator_selector_test_record(2, "b", 4, [0x44; 32], Some(prev));
        write(&p("selection.0"), &selected, 0o644);
        assert!(check(pins, (3, [0x33; 32]), [0xcc; 32], false).is_err());
        pins.copies[0] = pin_copy("selection.0");
        pins.selected_directory = id(&p("slot-b"));
        pins.selected_executable = id(&p("slot-b/coordinator"));
        assert!(check(pins, (3, [0x33; 32]), [0xcc; 32], false).is_err());
        assert!(check(pins, (4, [0x44; 32]), [0xcc; 32], false).is_ok());
        assert_eq!(fs::read(p("selection.0")).unwrap(), selected);
        assert_eq!(fs::read(p("selection.1")).unwrap(), newer);
        assert_eq!(fs::read_link(p("current")).unwrap(), std::path::Path::new("slot-b"));
    }

    #[test]
    fn activation_coordinator_selector_refuses_wrong_predecessor_and_implicit_rollback() {
        use sha2::{Digest, Sha256};
        let old = coordinator_selector_test_record(1, "a", 3, [0x33; 32], Some([0x22; 32]));
        let pin: [u8; 32] = Sha256::digest(&old).into();
        let old = parse_selector(&old).unwrap();
        for (seq, slot, release, manifest, parent) in [
            (2, "b", 4, [0x44; 32], [0xaa; 32]),
            (3, "b", 4, [0x44; 32], pin),
            (4, "b", 4, [0x44; 32], pin),
            (2, "a", 4, [0x44; 32], pin),
            (2, "b", 2, [0x22; 32], pin),
            (2, "b", 4, [0x33; 32], pin),
        ] {
            let new = coordinator_selector_test_record(seq, slot, release, manifest, Some(parent));
            let digest: [u8; 32] = Sha256::digest(&new).into();
            assert!(observe_selector_pair([parse_selector(&new).unwrap(), old], [digest, pin]).is_err());
        }
    }

    #[test]
    fn activation_bootstrap_maintenance_persists_intent_without_touching_open_or_slots() {
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let candidate = (4, [0x44; 32]);
        for sync_fails in [false, true] {
            let (tmp, directory, _lock, layout) = fixture();
            let (tx_lock, open) = install_bound_open(&tmp);
            let mut writer = ClosedFenceWriter::acquire_owned_by(&directory, layout, tx_lock, test_uid()).unwrap();
            let copies = || ["fence", "state.0", "state.1"].map(|p| fs::read(tmp.path().join(p)).unwrap());
            let before = copies();
            let run = |writer: &mut ClosedFenceWriter<'_>, id, fail| {
                writer.retain_bootstrap_maintenance_with(&proc, boot, id, candidate,
                    source.trust_policy_sha256(), &source, || Ok(|| Ok(())),
                    |dir| if fail { Err(io::Error::from_raw_os_error(libc::EIO)) } else { dir.sync_all() })
            };
            assert!(run(&mut writer, [0; 16], false).is_err());
            let record = tmp.path().join("bootstrap-maintenance.intent");
            assert!(!record.exists());
            let id = [0x33; 16];
            let result = run(&mut writer, id, sync_fails).unwrap();
            assert!(matches!(result, BootstrapMaintenanceIntentRetention::Unconfirmed) == sync_fails);
            let bytes = fs::read(&record).unwrap();
            assert_eq!(copies(), before);
            let BootstrapMaintenanceIntentRetention::ExistingRequiresReconciliation(pin) =
                run(&mut writer, id, false).unwrap() else { panic!("existing intent is not a new dispatch"); };
            assert_eq!(identity(&fs::symlink_metadata(&record).unwrap()), pin.file);
            assert!(run(&mut writer, [0x55; 16], false).is_err());
            assert_eq!(fs::read(&record).unwrap(), bytes);
            writer.publish_closed(&open, id).unwrap();
            assert!(run(&mut writer, id, false).is_err());
            assert_eq!(fs::read(&record).unwrap(), bytes);
        }
    }

    #[test]
    fn activation_historical_closed_requires_current_persistent_role_masks_again() {
        let id = |inode| FileIdentity { device: 1, inode };
        let pin = PersistentRoleInhibitPin {
            boot: [2; 16], directory: id(1), masks: std::array::from_fn(|i| id(i as u64 + 2)),
        };
        let closed = || BootstrapMaintenanceReadback {
            phase: BootstrapMaintenanceReadbackPhase::ExactClosedObserved,
            original_boot: [1; 16], observed_boot: [2; 16],
        };
        let events = std::cell::RefCell::new(Vec::new());
        let observer = compose_historical_closed_role_inhibits(
            || { events.borrow_mut().push("closed"); Ok(closed()) },
            || { events.borrow_mut().push("masks"); Ok(PersistentRoleInhibitObservation(pin)) },
            pin,
        ).unwrap();
        assert_eq!(*events.borrow(), ["closed", "masks", "closed", "masks", "closed"]);
        assert_eq!(observer.historical_boot(), [1; 16]);
        assert_eq!(observer.observed_boot(), [2; 16]);
        for bad in [
            BootstrapMaintenanceReadback { phase: BootstrapMaintenanceReadbackPhase::RetainedWithoutClose, ..closed() },
            BootstrapMaintenanceReadback { original_boot: [2; 16], ..closed() },
            BootstrapMaintenanceReadback { observed_boot: [3; 16], ..closed() },
        ] {
            assert!(compose_historical_closed_role_inhibits(
                || Ok(BootstrapMaintenanceReadback { ..bad }),
                || panic!("a bad initial CLOSED state must not query the manager"), pin,
            ).is_err());
        }
        let mut count = 0;
        assert!(compose_historical_closed_role_inhibits(
            || {
                count += 1;
                Ok(if count == 3 {
                    BootstrapMaintenanceReadback { phase: BootstrapMaintenanceReadbackPhase::RetainedWithoutClose, ..closed() }
                } else { closed() })
            },
            || Ok(PersistentRoleInhibitObservation(pin)),
            pin,
        ).is_err());
        let mut count = 0;
        assert!(compose_historical_closed_role_inhibits(
            || Ok(closed()),
            || {
                count += 1;
                let mut changed = pin;
                if count == 2 { changed.masks[3] = id(20); }
                Ok(PersistentRoleInhibitObservation(changed))
            },
            pin,
        ).is_err());
    }

    #[test]
    fn activation_bootstrap_maintenance_fresh_result_cannot_close_a_different_layout() {
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let candidate = (4, [0x44; 32]);
        let id = [0x33; 16];
        let (original, original_dir, _lock, original_layout) = fixture();
        let (other, other_dir, _other_lock, other_layout) = fixture();
        let (original_tx, _) = install_bound_open(&original);
        let (other_tx, _) = install_bound_open(&other);
        let mut writer = ClosedFenceWriter::acquire_owned_by(&original_dir, original_layout, original_tx, test_uid()).unwrap();
        let mut other_writer = ClosedFenceWriter::acquire_owned_by(&other_dir, other_layout, other_tx, test_uid()).unwrap();
        let snapshot = |base: &tempfile::TempDir| {
            ["fence", "state.0", "state.1"].map(|p| fs::read(base.path().join(p)).unwrap())
        };
        let before = snapshot(&original);
        assert_eq!(snapshot(&other), before);
        let BootstrapMaintenanceIntentRetention::Created(fresh) =
            writer.retain_bootstrap_maintenance_with(&proc, boot, id, candidate,
                source.trust_policy_sha256(), &source, || Ok(|| Ok(())), File::sync_all).unwrap()
        else { panic!("no fresh intent"); };

        // Two separate fixture installations can have byte-identical
        // records. Transfer the exact fixture file, not just its bytes,
        // to show that inode equality alone does not identify a writer.
        let saved = other.path().join("bootstrap-maintenance.intent");
        fs::rename(original.path().join("bootstrap-maintenance.intent"), &saved).unwrap();
        assert_eq!(identity(&fs::symlink_metadata(&saved).unwrap()), fresh.retained.file);
        let error = other_writer.close_bootstrap_maintenance_with(fresh, &proc, boot, id,
            candidate, source.trust_policy_sha256(), &source,
            || -> io::Result<fn() -> io::Result<()>> { panic!("different layout before ledger access") },
            File::sync_all).unwrap_err();
        assert!(error.to_string().contains("different boot or writer layout"));
        assert_eq!(snapshot(&original), before);
        assert_eq!(snapshot(&other), before);
    }

    #[test]
    fn activation_bootstrap_maintenance_readback_classifies_both_retained_fence_states() {
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let candidate = (4, [0x44; 32]);
        let id = [0x33; 16];
        let (tmp, directory, _lock, layout) = fixture();
        let (tx_lock, open) = install_bound_open(&tmp);
        let mut writer = ClosedFenceWriter::acquire_owned_by(&directory, layout, tx_lock, test_uid()).unwrap();
        let fence = tmp.path().join("fence");
        let original = fs::read(&fence).unwrap();
        let slots = || ["state.0", "state.1"].map(|p| fs::read(tmp.path().join(p)).unwrap());
        let before = slots();
        let BootstrapMaintenanceIntentRetention::Created(fresh) =
            writer.retain_bootstrap_maintenance_with(&proc, boot, id, candidate,
                source.trust_policy_sha256(), &source, || Ok(|| Ok(())), File::sync_all).unwrap()
        else { panic!("no fresh intent"); };
        let pins = BootstrapMaintenanceRecoveryPins { original_open: &original, intent: fresh.retained,
            original_boot: boot, transaction: id, directory: layout.directory,
            activation_lock: layout.lock, writer_lock: tx_lock };
        let observe = |pins| inspect_bootstrap_maintenance_recovery_with(&directory, layout, &proc, pins,
            candidate, source.trust_policy_sha256(), &source, test_uid(), false);
        assert_eq!(observe(pins).unwrap().phase, BootstrapMaintenanceReadbackPhase::RetainedWithoutClose);
        let close = writer.close_bootstrap_maintenance_with(fresh, &proc, boot, id, candidate,
            source.trust_policy_sha256(), &source, || Ok(|| Ok(())), File::sync_all).unwrap();
        assert!(matches!(close, BootstrapMaintenanceClosure::Durable(_)));
        drop(writer);
        drop(close);
        let result = observe(pins).unwrap();
        assert_eq!(result.phase, BootstrapMaintenanceReadbackPhase::ExactClosedObserved);
        assert_eq!(result.observed_boot, boot);
        assert!(observe(BootstrapMaintenanceRecoveryPins { original_boot: [0x77; 16], ..pins }).is_err());
        assert!(observe(BootstrapMaintenanceRecoveryPins { transaction: [0x88; 16], ..pins }).is_err());
        let wrong_directory = FileIdentity { inode: layout.directory.inode ^ 1, ..layout.directory };
        let wrong_lock = FileIdentity { inode: tx_lock.inode ^ 1, ..tx_lock };
        assert!(observe(BootstrapMaintenanceRecoveryPins { directory: wrong_directory, ..pins }).is_err());
        assert!(observe(BootstrapMaintenanceRecoveryPins { writer_lock: wrong_lock, ..pins }).is_err());
        let leaf = tmp.path().join("bootstrap-maintenance.intent");
        let body = fs::read(&leaf).unwrap();
        fs::rename(&leaf, tmp.path().join("original.intent")).unwrap();
        write_fixture_file(&tmp, "bootstrap-maintenance.intent", &body);
        assert!(observe(pins).unwrap_err().to_string().contains("inode changed"));
        assert_eq!(fs::read(&leaf).unwrap(), body);
        assert_eq!(slots(), before);
        assert_eq!(fs::read(&fence).unwrap(), encode_closed(&open, id).unwrap());
    }

    #[test]
    #[ignore = "requires an approved offline Debian guest and private read-only mount after reboot"]
    fn activation_bootstrap_maintenance_readback_across_a_real_boot_change() {
        use serde_json::json;
        use sha2::Digest;
        use std::{io::Write, path::PathBuf};
        let base = PathBuf::from(std::env::var_os("YRL_TEST_CP2_RECOVERY_BASE").expect("fixture base"));
        assert_eq!(base.parent().unwrap(), std::path::Path::new("/var/tmp"));
        assert!(base.file_name().unwrap().to_string_lossy().starts_with("bsi-cp2-maint-recovery."));
        assert!(fs::symlink_metadata(&base).unwrap().is_dir());
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let candidate = (4, [0x44; 32]);
        let id = [0x33; 16];
        let files = ["fence", "state.0", "state.1", "bootstrap-maintenance.intent"];
        let mode = std::env::var("YRL_TEST_CP2_RECOVERY_PHASE").unwrap();
        // These are unique disposable fixture names, not any of the
        // installed role names used by the product observer.
        let masks = if std::env::var_os("YRL_TEST_CP2_PAIR_MASKS").is_some() {
            let suffix = base.file_name().unwrap().to_str().unwrap()
                .strip_prefix("bsi-cp2-maint-recovery.").unwrap();
            assert!(suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_alphanumeric()));
            let names = ["audit", "broker", "executor", "firewall", "gatekeeper"]
                .map(|role| std::ffi::CString::new(format!("bsi-exp012-pair-{suffix}-{role}.service")).unwrap());
            let path = std::path::Path::new("/etc/systemd/system");
            Some((names, path, File::open(path).unwrap()))
        } else {
            None
        };
        if mode == "before" {
            let (tmp, directory, _lock, layout) = fixture_directory(tempfile::tempdir_in(&base).unwrap());
            let (tx_lock, _) = install_bound_open(&tmp);
            let original = fs::read(tmp.path().join("fence")).unwrap();
            let mut writer = ClosedFenceWriter::acquire_owned_by(&directory, layout, tx_lock, test_uid()).unwrap();
            let BootstrapMaintenanceIntentRetention::Created(fresh) =
                writer.retain_bootstrap_maintenance_with(&proc, boot, id, candidate,
                    source.trust_policy_sha256(), &source, || Ok(|| Ok(())), File::sync_all).unwrap()
            else { panic!("no fresh intent"); };
            let saved = fresh.retained;
            let closed = writer.close_bootstrap_maintenance_with(fresh, &proc, boot, id, candidate,
                source.trust_policy_sha256(), &source, || Ok(|| Ok(())), File::sync_all).unwrap();
            assert!(matches!(closed, BootstrapMaintenanceClosure::Durable(_)));
            drop(writer);
            let path = tmp.keep();
            let persistent = base.join("layout");
            assert!(!persistent.exists());
            fs::rename(path, &persistent).unwrap();
            let id_json = |v: FileIdentity| json!({"device":v.device,"inode":v.inode});
            let digest_files = files.map(|name| hex::encode(sha2::Sha256::digest(fs::read(persistent.join(name)).unwrap())));
            let mut record = json!({"boot":hex::encode(boot),"group":layout.serving_gid,
                "directory":id_json(layout.directory),"activation":id_json(layout.lock),
                "writer":id_json(tx_lock),"intent":id_json(saved.file),"intent_digest":hex::encode(saved.sha256),
                "original":hex::encode(original),"digests":digest_files});
            if let Some((names, path, mask_dir)) = &masks {
                let mask_dir_pin = identity(&mask_dir.metadata().unwrap());
                let mask_pins = names.each_ref().map(|name|
                    identity(&fs::symlink_metadata(path.join(name.to_str().unwrap())).unwrap()));
                let pinned = PersistentRoleInhibitPin { boot, directory: mask_dir_pin, masks: mask_pins };
                observe_persistent_role_inhibit_at(&proc, mask_dir, pinned,
                    names.each_ref().map(|n| n.as_c_str()), 0, read_local_persistently_masked_unit).unwrap();
                record["mask_directory"] = id_json(mask_dir_pin);
                record["mask_inodes"] = json!(mask_pins.map(id_json));
            }
            let mut f = OpenOptions::new().create_new(true).write(true).mode(0o600)
                .open(base.join("fixture-pins.json")).unwrap();
            f.write_all(&serde_json::to_vec(&record).unwrap()).unwrap();
            f.sync_all().unwrap();
            File::open(&base).unwrap().sync_all().unwrap();
            println!("CP2_MAINTENANCE_FIXTURE_DURABLE_BEFORE_REBOOT");
            return;
        }
        assert_eq!(mode, "after");
        let v: serde_json::Value = serde_json::from_slice(&fs::read(base.join("fixture-pins.json")).unwrap()).unwrap();
        let unhex = |name| hex::decode(v[name].as_str().unwrap()).unwrap();
        let old_boot: [u8; 16] = unhex("boot").try_into().unwrap();
        assert_ne!(old_boot, boot);
        let object = |name: &str| FileIdentity { device: v[name]["device"].as_u64().unwrap(),
            inode: v[name]["inode"].as_u64().unwrap() };
        let original = unhex("original");
        let view = base.join("view");
        let directory = File::open(&view).unwrap();
        require_read_only_mount(&directory).unwrap();
        let layout = ExistingActivationLayout { directory: object("directory"), lock: object("activation"),
            serving_gid: v["group"].as_u64().unwrap().try_into().unwrap() };
        let pins = BootstrapMaintenanceRecoveryPins { original_open: &original,
            intent: RetainedBootstrapMaintenanceIntent { file: object("intent"),
                sha256: unhex("intent_digest").try_into().unwrap() },
            original_boot: old_boot, transaction: id, directory: layout.directory,
            activation_lock: layout.lock, writer_lock: object("writer") };
        let observe = |pins| inspect_bootstrap_maintenance_recovery_with(&directory, layout, &proc, pins,
            candidate, source.trust_policy_sha256(), &source, test_uid(), true);
        let current = observe(pins).unwrap();
        assert_eq!(current.phase, BootstrapMaintenanceReadbackPhase::ExactClosedObserved);
        assert_eq!((current.original_boot, current.observed_boot), (old_boot, boot));
        assert!(observe(BootstrapMaintenanceRecoveryPins { original_boot: boot, ..pins }).is_err());
        if let Some((names, _, mask_dir)) = &masks {
            let mask_pins = std::array::from_fn(|i| {
                let row = &v["mask_inodes"][i];
                FileIdentity { device: row["device"].as_u64().unwrap(), inode: row["inode"].as_u64().unwrap() }
            });
            let expected = PersistentRoleInhibitPin { boot, directory: object("mask_directory"), masks: mask_pins };
            let pair = |pinned| compose_historical_closed_role_inhibits(|| observe(pins), ||
                observe_persistent_role_inhibit_at(&proc, mask_dir, pinned,
                    names.each_ref().map(|n| n.as_c_str()), 0, read_local_persistently_masked_unit), pinned);
            let accepted = pair(expected).unwrap();
            assert_eq!(accepted.historical_boot(), old_boot);
            assert_eq!(accepted.observed_boot(), boot);
            let mut wrong = expected;
            wrong.masks.swap(0, 1);
            assert!(pair(wrong).is_err());
            assert!(pair(PersistentRoleInhibitPin { boot: old_boot, ..expected }).is_err());
            println!("CP2_HISTORICAL_CLOSED_AND_PERSISTENT_FIXTURE_MASKS");
        }

        let before: [String; 4] = serde_json::from_value(v["digests"].clone()).unwrap();
        let after = files.map(|name| hex::encode(sha2::Sha256::digest(fs::read(view.join(name)).unwrap())));
        assert_eq!(before, after);
        println!("CP2_MAINTENANCE_READBACK_AFTER_REBOOT_UNCHANGED");
    }

    #[test]
    fn activation_bootstrap_maintenance_close_is_exact_and_never_opens_on_failure() {
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let candidate = (4, [0x44; 32]);
        let id = [0x33; 16];
        for scenario in ["normal", "wrong-t", "replaced-intent", "ledger-changed", "sync-fails"] {
            let (tmp, directory, _lock, layout) = fixture();
            let (tx_lock, open) = install_bound_open(&tmp);
            let mut writer = ClosedFenceWriter::acquire_owned_by(&directory, layout, tx_lock, test_uid()).unwrap();
            let fence = tmp.path().join("fence");
            let slots = || ["state.0", "state.1"].map(|p| fs::read(tmp.path().join(p)).unwrap());
            let before = fs::read(&fence).unwrap();
            let prior_slots = slots();
            let outcome = writer.retain_bootstrap_maintenance_with(&proc, boot, id, candidate,
                source.trust_policy_sha256(), &source, || Ok(|| Ok(())), File::sync_all).unwrap();
            let BootstrapMaintenanceIntentRetention::Created(fresh) = outcome else { panic!("no fresh intent"); };
            if scenario == "replaced-intent" {
                let record = tmp.path().join("bootstrap-maintenance.intent");
                let bytes = fs::read(&record).unwrap();
                fs::rename(&record, tmp.path().join("orig.maintenance.intent")).unwrap();
                write_fixture_file(&tmp, "bootstrap-maintenance.intent", &bytes);
            }
            let chosen = if scenario == "wrong-t" { [0x55; 16] } else { id };
            let result = writer.close_bootstrap_maintenance_with(fresh, &proc, boot, chosen,
                candidate, source.trust_policy_sha256(), &source,
                || Ok(|| if scenario == "ledger-changed" { Err(invalid("fixture ledger changed")) } else { Ok(()) }),
                |dir| if scenario == "sync-fails" { Err(io::Error::from_raw_os_error(libc::EIO)) }
                    else { dir.sync_all() });
            assert_eq!(slots(), prior_slots);
            if scenario == "normal" || scenario == "sync-fails" {
                let result = result.unwrap();
                assert_eq!(fs::read(&fence).unwrap(), encode_closed(&open, id).unwrap());
                if scenario == "sync-fails" {
                    assert_eq!(result, BootstrapMaintenanceClosure::PublishedUnconfirmed);
                } else {
                    let BootstrapMaintenanceClosure::Durable(closed) = result else { panic!("no durable closure"); };
                    let operation = SharedActivationLock::acquire_owned_by(&directory, layout, test_uid()).unwrap();
                    let busy = writer.try_hold_drained_bootstrap_maintenance(&proc, &closed).err().unwrap();
                    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
                    drop(operation);
                    let window = writer.try_hold_drained_bootstrap_maintenance(&proc, &closed).unwrap();
                    window.reconfirm(&proc).unwrap();
                    let role = |i: usize| StopProcessPin {
                        pid: std::num::NonZeroU32::new(101 + i as u32).unwrap(),
                        start_ticks: std::num::NonZeroU64::new(144 + i as u64).unwrap(),
                        cgroup: FileIdentity { device: 2, inode: 70 + i as u64 },
                        manager_invocation_id: [1 + i as u8; 16],
                    };
                    let plan = StopCohortPlan { boot_id: boot, roles: std::array::from_fn(role),
                        session_root: role(2).cgroup };
                    let BootstrapStopPlanRetention::Created(pin) =
                        window.retain_stop_plan_with(&proc, &plan, File::sync_all).unwrap()
                    else { panic!("no durable plan"); };
                    window.reconfirm_stop_plan(&proc, &plan, pin).unwrap();
                    drop(window);
                    let check = |window: &DrainedBootstrapMaintenance<'_, '_>|
                        window.reconfirm_stop_plan(&proc, &plan, pin);
                    // An independent shared observer can acquire the
                    // gate during the sample only if EX was released.
                    writer.inspect_retired_bootstrap_with(&proc, &closed, check, || {
                        let observer = SharedActivationLock::acquire_owned_by(&directory, layout, test_uid())?;
                        drop(observer);
                        Ok(())
                    }).unwrap();
                    assert!(writer.inspect_retired_bootstrap_with(&proc, &closed, check, || {
                        let pin_path = tmp.path().join("bootstrap-stop.plan");
                        let bytes = fs::read(&pin_path).unwrap();
                        fs::rename(&pin_path, tmp.path().join("bootstrap-stop.replaced")).unwrap();
                        write_fixture_file(&tmp, "bootstrap-stop.plan", &bytes);
                        Ok(())
                    }).is_err());
                    fs::rename(tmp.path().join("bootstrap-stop.replaced"), tmp.path().join("bootstrap-stop.plan")).unwrap();
                    assert!(writer.inspect_retired_bootstrap_with(&proc, &closed, check, || {
                        write_fixture_file(&tmp, "state.1", b"changed artificial state");
                        Ok(())
                    }).is_err());
                    assert!(writer.try_hold_drained_bootstrap_maintenance(&proc, &closed).is_err());
                }
            } else {
                assert!(result.is_err());
                assert_eq!(fs::read(&fence).unwrap(), before);
            }
        }
    }

    fn fixture_mask_report(unit: &CStr) -> Vec<u8> {
        format!("Id={0}\nLoadState=masked\nUnitFileState=masked\nMainPID=0\nControlPID=0\nActiveState=inactive\nSubState=dead\nJob=\nFragmentPath=/etc/systemd/system/{0}\n",
            unit.to_str().unwrap()).into_bytes()
    }

    #[test]
    fn activation_persistent_mask_requires_real_distinct_persistent_inodes_and_manager_denial() {
        let d = tempfile::tempdir().unwrap();
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let directory = File::open(d.path()).unwrap();
        let units = [c"test-a.service", c"test-b.service", c"test-e.service", c"test-f.service", c"test-g.service"];
        let path = |u: &CStr| d.path().join(u.to_str().unwrap());
        for u in units { std::os::unix::fs::symlink("/dev/null", path(u)).unwrap(); }
        let pinned = PersistentRoleInhibitPin {
            boot, directory: identity(&directory.metadata().unwrap()),
            masks: units.map(|u| identity(&fs::symlink_metadata(path(u)).unwrap())),
        };
        let observe = |pins| observe_persistent_role_inhibit_at(&proc, &directory, pins, units,
            test_uid(), |u| Ok(fixture_mask_report(u)));
        assert_eq!(observe(pinned).unwrap().boot(), boot);
        assert!(observe(PersistentRoleInhibitPin { boot: [0; 16], ..pinned }).is_err());
        let mut alias = pinned;
        alias.masks[1] = alias.masks[0];
        assert!(observe(alias).is_err());
        let report = String::from_utf8(fixture_mask_report(units[0])).unwrap();
        for bad in [
            report.replace("UnitFileState=masked", "UnitFileState=masked-runtime"),
            report.replace("MainPID=0", "MainPID=100"),
            report.replace("ActiveState=inactive", "ActiveState=active"),
            report.replace("Job=\n", "Job=42\n"),
            report.replace("/etc/systemd/system/", "/run/systemd/system/"),
        ] { assert!(verify_persistently_masked_unit(units[0], bad.as_bytes()).is_err()); }
        let swap = observe_persistent_role_inhibit_at(&proc, &directory, pinned, units, test_uid(), |u| {
            if u == units[0] {
                fs::rename(path(u), d.path().join("retained-test-a")).unwrap();
                std::os::unix::fs::symlink("/dev/null", path(u)).unwrap();
            }
            Ok(fixture_mask_report(u))
        });
        assert!(swap.is_err());
        let mut wrongly_targeted = pinned;
        fs::remove_file(path(units[0])).unwrap();
        std::os::unix::fs::symlink("/dev/zero", path(units[0])).unwrap();
        wrongly_targeted.masks[0] = identity(&fs::symlink_metadata(path(units[0])).unwrap());
        assert!(observe(wrongly_targeted).is_err());
    }

    #[test]
    #[ignore = "requires the approved disconnected Debian guest and disposable persistent masks"]
    fn activation_persistent_mask_uses_the_real_manager_and_retained_inode_pins() {
        use std::path::Path;
        let base = Path::new("/var/tmp/bsi-exp012-persistent-inhibit");
        assert_eq!(test_uid(), 0);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let old = fs::read_to_string(base.join("initial-boot")).unwrap();
        let mut initial_boot = [0; 16];
        hex::decode_to_slice(old.trim().replace('-', ""), &mut initial_boot).unwrap();
        let values = fs::read_to_string(base.join("pins")).unwrap();
        let ids = values.split_whitespace().map(|n| n.parse::<u64>().unwrap()).collect::<Vec<_>>();
        assert_eq!(ids.len(), 12);
        let pointer = |index: usize| FileIdentity { device: ids[index * 2], inode: ids[index * 2 + 1] };
        let pinned = PersistentRoleInhibitPin {
            boot, directory: pointer(0), masks: std::array::from_fn(|i| pointer(i + 1)),
        };
        let units = [
            c"bsi-exp012-persistent-inhibit-audit.service", c"bsi-exp012-persistent-inhibit-broker.service",
            c"bsi-exp012-persistent-inhibit-executor.service", c"bsi-exp012-persistent-inhibit-firewall.service",
            c"bsi-exp012-persistent-inhibit-gatekeeper.service",
        ];
        let folder = File::open("/etc/systemd/system").unwrap();
        let check = |pin| observe_persistent_role_inhibit_at(&proc, &folder, pin, units, 0,
            read_local_persistently_masked_unit);
        assert_eq!(check(pinned).unwrap().boot(), boot);
        if base.join("post-reboot").exists() {
            assert_ne!(initial_boot, boot);
            assert!(check(PersistentRoleInhibitPin { boot: initial_boot, ..pinned }).is_err());
        } else {
            assert_eq!(initial_boot, boot);
        }
    }

    #[test]
    fn activation_stable_coordinator_requires_the_exact_manager_invocation() {
        let unit = STABLE_COORDINATOR_UNIT;
        let body = b"Id=yrl-activation-coordinator.service\nLoadState=loaded\nMainPID=123\nControlPID=0\nControlGroup=/system.slice/yrl-activation-coordinator.service\nInvocationID=0123456789abcdef0123456789abcdef\n";
        let live = decode_manager_unit(unit, body).unwrap();
        let process = std::num::NonZeroU32::new(123).unwrap();
        let expected = StableCoordinatorInvocationPin {
            boot: [0xcc; 16], invocation_id: live.invocation_id(),
            process_start_ticks: std::num::NonZeroU64::new(111).unwrap(),
            cgroup: FileIdentity { device: 2, inode: 3 },
        };
        require_coordinator_invocation(live, process, expected).unwrap();
        let other_pid = std::num::NonZeroU32::new(process.get() + 1).unwrap();
        assert_eq!(require_coordinator_invocation(live, other_pid, expected)
            .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let mut next = expected;
        next.invocation_id[0] ^= 1;
        assert!(require_coordinator_invocation(live, process, next).is_err());
        let mut other_unit = live;
        other_unit.unit = fixed_unit_tag(ManagedServiceRole::Audit.systemd_unit()).unwrap();
        assert!(require_coordinator_invocation(other_unit, process, expected).is_err());
    }

    #[test]
    #[ignore = "requires the approved disconnected Debian guest and disposable coordinator test unit"]
    fn activation_stable_coordinator_confirms_real_supervision() {
        use std::{path::Path, time::{Duration, Instant}};
        let base = Path::new("/run/bsi-rev009-stable-supervision");
        // The uncapped test service cannot inspect PID 1's namespaces.
        // Compare its own namespaces against independent host-side pins
        // sampled by the disposable guest harness, not a capability grant.
        for ns in ["net", "mnt"] {
            let outer = fs::read_link(base.join(format!("outer-{ns}"))).unwrap();
            assert_ne!(fs::read_link(format!("/proc/self/ns/{ns}")).unwrap(), outer);
        }
        assert_eq!(test_uid(), 0);
        let deadline = Instant::now() + Duration::from_secs(8);
        let pins = loop {
            match fs::read_to_string(base.join("retained")) {
                Ok(pins) => break pins,
                Err(err) if err.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(err) => panic!("missing disposable supervision observation: {err}"),
            }
        };
        let fields = pins.split_whitespace().collect::<Vec<_>>();
        assert_eq!(fields.len(), 7);
        let mut boot = [0; 16];
        let mut invocation = [0; 16];
        hex::decode_to_slice(fields[0], &mut boot).unwrap();
        hex::decode_to_slice(fields[1], &mut invocation).unwrap();
        let invocation_pin = StableCoordinatorInvocationPin {
            boot,
            invocation_id: invocation,
            process_start_ticks: fields[2].parse().unwrap(),
            cgroup: FileIdentity { device: fields[3].parse().unwrap(), inode: fields[4].parse().unwrap() },
        };
        let image_pin = FileIdentity { device: fields[5].parse().unwrap(), inode: fields[6].parse().unwrap() };
        let executable = File::open(base.join("view/coordinator")).unwrap();
        require_read_only_mount(&executable).unwrap();
        let length = executable.metadata().unwrap().len();
        let digest = crate::release::digest_artifact(&executable, length).unwrap();
        // This fixture isolates supervision. The independently pinned
        // installed policy/digest path is covered by the separate
        // descriptor test and is not provisioned on the guest here.
        let coordinator = QualifiedStableCoordinator {
            executable,
            policy: InstalledPolicyPins {
                layout: ExistingActivationLayout { directory: image_pin, lock: image_pin, serving_gid: 171 },
                transaction_lock: image_pin, trust_policy_sha256: [0xcc; 32],
            },
            expected: StableCoordinatorPin {
                installation: InstallationPolicyPin { file: image_pin, sha256: [0xcc; 32] },
                executable: image_pin, length, release_artifact_digest: digest,
            },
        };
        let proc = File::open("/proc").unwrap();
        let cgroup = File::open("/sys/fs/cgroup").unwrap();
        let observe = |pin| coordinator.verify_current_supervision(&proc, &cgroup, pin);
        let found = observe(invocation_pin).unwrap();
        assert_eq!(found.main_pid().get(), std::process::id());
        for wrong in [
            StableCoordinatorInvocationPin { invocation_id: [0xaa; 16], ..invocation_pin },
            StableCoordinatorInvocationPin { boot: [0xbb; 16], ..invocation_pin },
            StableCoordinatorInvocationPin {
                process_start_ticks: std::num::NonZeroU64::new(invocation_pin.process_start_ticks.get() + 1).unwrap(),
                ..invocation_pin
            },
            StableCoordinatorInvocationPin {
                cgroup: FileIdentity { inode: invocation_pin.cgroup.inode ^ 1, ..invocation_pin.cgroup },
                ..invocation_pin
            },
        ] { assert!(observe(wrong).is_err()); }
        assert_eq!(observe(invocation_pin).unwrap(), found);
        fs::write(base.join("result"), b"COORDINATOR_SUPERVISION_OK\n").unwrap();
    }

    #[test]
    fn activation_stable_coordinator_runtime_rejects_an_identical_copy_and_wrong_boot() {
        let d = tempfile::tempdir().unwrap();
        let proc = File::open("/proc").unwrap();
        // Cargo's local test binary can have mode 0700 under umask 077.
        // Execute a synthetic installation-like 0755 copy instead of
        // relaxing metadata checks or changing the shared build artifact.
        const CHILD: &str = "YRL_TEST_STABLE_COORDINATOR_SELF_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let path = d.path().join("coordinator");
            let mut out = File::create(&path).unwrap();
            std::io::copy(&mut open_self_executable(&proc).unwrap(), &mut out).unwrap();
            drop(out);
            fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
            let output = std::process::Command::new(path)
                .env(CHILD, "1")
                .args(["--exact",
                    "activation_lock::tests::activation_stable_coordinator_runtime_rejects_an_identical_copy_and_wrong_boot"])
                .output().unwrap();
            assert!(output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "synthetic coordinator test process failed: {}", String::from_utf8_lossy(&output.stdout));
            return;
        }
        let boot = observe_boot_id(&proc).unwrap();
        let mut wrong_boot = boot;
        wrong_boot[0] ^= 1;
        let running = open_self_executable(&proc).unwrap();
        let meta = running.metadata().unwrap();
        assert_eq!(meta.uid(), test_uid());
        let image_hash = crate::release::digest_artifact(&running, meta.len()).unwrap();
        let f = |inode| FileIdentity { device: 2, inode };
        let policy = InstalledPolicyPins {
            layout: ExistingActivationLayout { directory: f(11), lock: f(12), serving_gid: 171 },
            transaction_lock: f(13), trust_policy_sha256: [0xcc; 32],
        };
        let owner = meta.uid();
        let original = QualifiedStableCoordinator {
            executable: running,
            policy,
            expected: StableCoordinatorPin {
                installation: InstallationPolicyPin { file: f(14), sha256: [0xdd; 32] },
                executable: identity(&meta),
                length: meta.len(),
                release_artifact_digest: image_hash,
            },
        };
        original.verify_current_process_with_owner(&proc, boot, owner, false).unwrap();
        assert_eq!(original.verify_current_process_with_owner(&proc, wrong_boot, owner, false)
            .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(original.verify_current_process_with_owner(
            &File::open(d.path()).unwrap(), boot, owner, false).is_err());
        let name = d.path().join("coordinator");
        let mut copied = File::create(&name).unwrap();
        std::io::copy(&mut open_self_executable(&proc).unwrap(), &mut copied).unwrap();
        drop(copied);
        fs::set_permissions(&name, Permissions::from_mode(0o755)).unwrap();
        let copied = File::open(name).unwrap();
        let copy_identity = identity(&copied.metadata().unwrap());
        assert_eq!(crate::release::digest_artifact(&copied, meta.len()).unwrap(), image_hash);
        let identical_copy = QualifiedStableCoordinator {
            executable: copied,
            policy,
            expected: StableCoordinatorPin { executable: copy_identity, ..original.expected },
        };
        assert_eq!(identical_copy.verify_current_process_with_owner(&proc, boot, owner, false)
            .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    #[ignore = "requires the approved Debian guest and private read-only mount fixture"]
    fn activation_stable_coordinator_readonly_guest_view() {
        use std::process::Command;
        assert_eq!(test_uid(), 0);
        for ns in ["mnt", "net"] {
            assert_ne!(fs::read_link(format!("/proc/self/ns/{ns}")).unwrap(),
                fs::read_link(format!("/proc/1/ns/{ns}")).unwrap());
        }
        let source = tempfile::tempdir().unwrap();
        let view = tempfile::tempdir().unwrap();
        let writer = File::open(source.path()).unwrap();
        let file = |inode| FileIdentity { device: 2, inode };
        let policy = InstalledPolicyPins {
            layout: ExistingActivationLayout { directory: file(11), lock: file(12), serving_gid: 171 },
            transaction_lock: file(13), trust_policy_sha256: [0xcc; 32],
        };
        let InstallationPinsPublication::Durable(installation) =
            publish_installation_pins(&writer, policy, 0, File::sync_all).unwrap()
        else { panic!("no durable fixture policy"); };
        let named = source.path().join("coordinator");
        let bytes = b"synthetic immutable coordinator artifact; not executed";
        fs::write(&named, bytes).unwrap();
        fs::set_permissions(&named, Permissions::from_mode(0o755)).unwrap();
        let pin = StableCoordinatorPin {
            installation, executable: identity(&named.metadata().unwrap()),
            length: bytes.len() as u64, release_artifact_digest: *blake3::hash(bytes).as_bytes(),
        };
        assert!(inspect_stable_coordinator_at(&writer, pin, 0, true).is_err());
        let pinned = fs::read(source.path().join("install.pins")).unwrap();
        assert!(Command::new("mount").arg("--bind").arg(source.path()).arg(view.path())
            .status().unwrap().success());
        struct Mounted<'a>(&'a std::path::Path);
        impl Drop for Mounted<'_> {
            fn drop(&mut self) {
                let _ = Command::new("umount").arg(self.0).status();
            }
        }
        let mounted = Mounted(view.path());
        assert!(Command::new("mount").args(["-o", "remount,bind,ro"]).arg(view.path())
            .status().unwrap().success());
        let parent = File::open(view.path()).unwrap();
        let checked = inspect_stable_coordinator_at(&parent, pin, 0, true).unwrap();
        assert_eq!(identity(&checked.descriptor().metadata().unwrap()), pin.executable);
        assert_eq!(checked.policy().trust_policy_sha256, policy.trust_policy_sha256);
        assert_eq!(fs::read(&named).unwrap(), bytes);
        assert_eq!(fs::read(source.path().join("install.pins")).unwrap(), pinned);
        drop(checked);
        drop(parent);
        drop(mounted);
        assert!(require_read_only_mount(&File::open(view.path()).unwrap()).is_err());
    }

    #[test]
    fn activation_installation_pin_publication_is_create_only_and_reports_uncertainty() {
        let d = tempfile::tempdir().unwrap();
        let parent = File::open(d.path()).unwrap();
        let f = |inode| FileIdentity { device: 2, inode };
        let pins = InstalledPolicyPins {
            layout: ExistingActivationLayout { directory: f(11), lock: f(12), serving_gid: 175 },
            transaction_lock: f(13),
            trust_policy_sha256: [0xaa; 32],
        };
        let InstallationPinsPublication::Durable(pin) =
            publish_installation_pins(&parent, pins, test_uid(), File::sync_all).unwrap()
        else { panic!("no durable installation policy") };
        let p = d.path().join("install.pins");
        let before = fs::read(&p).unwrap();
        let observed = read_installation_pins_at(&parent, pin, test_uid(), false).unwrap();
        assert_eq!(observed.transaction_lock, pins.transaction_lock);
        assert_eq!(observed.trust_policy_sha256, pins.trust_policy_sha256);
        assert_eq!(publish_installation_pins(&parent, pins, test_uid(), |_| panic!("no replacement"))
            .unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&p).unwrap(), before);
        assert!(pin.file.matches(&p.metadata().unwrap()));
        assert_eq!(d.path().read_dir().unwrap().count(), 1);
        let d = tempfile::tempdir().unwrap();
        let parent = File::open(d.path()).unwrap();
        assert!(matches!(publish_installation_pins(&parent, pins, test_uid(), |_| {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }).unwrap(), InstallationPinsPublication::PublishedUnconfirmed));
        assert_eq!(fs::read(d.path().join("install.pins")).unwrap(), before);
        assert_eq!(d.path().read_dir().unwrap().count(), 1);
        assert_eq!(publish_installation_pins(&parent, pins, test_uid(), File::sync_all)
            .unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    #[ignore = "child of the isolated managed IPC origin test"]
    fn activation_managed_ipc_origin_worker() {
        use std::io::BufRead;
        use std::time::Duration;
        let socket = std::env::var_os("BSI_MANAGED_IPC_ORIGIN_FIXTURE").unwrap();
        let own = crate::keys::generate();
        println!("\nFIXTURE_PUB={}", hex::encode(&own.public));
        io::stdout().flush().unwrap();
        let mut input = io::stdin().lock();
        let mut server = String::new();
        assert_ne!(input.read_line(&mut server).unwrap(), 0);
        let server = hex::decode(server.trim()).unwrap();
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
            let result = tokio::time::timeout(Duration::from_secs(7), crate::session::client_handshake(
                &mut stream, &own, &server, crate::session::REKEY_EVERY)).await;
            if let Ok(Ok(secure)) = result {
                println!("FIXTURE_BOUND={}", hex::encode(secure.channel_binding()));
                io::stdout().flush().unwrap();
            }
            // Keep the worker alive until the exact peer has been checked.
            let mut finished = String::new();
            let _ = input.read_line(&mut finished);
        });
    }

    #[tokio::test]
    async fn activation_managed_ipc_requires_both_retained_process_and_role_key() {
        exercise_managed_ipc_origin(false).await;
    }

    #[tokio::test]
    #[ignore = "requires an approved disconnected Debian guest and separate test UID"]
    async fn activation_managed_ipc_origin_across_distinct_uids() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        exercise_managed_ipc_origin(true).await;
    }

    async fn exercise_managed_ipc_origin(distinct_uid: bool) {
        use std::num::NonZeroU32;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Stdio;
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let server = crate::keys::generate();
        // A separate UID must be able to traverse only the synthetic socket
        // directory. The guest harness places this binary in /var/tmp.
        let dir = if distinct_uid { tempfile::tempdir_in("/var/tmp") } else { tempfile::tempdir() }.unwrap();
        let socket = dir.path().join("peer.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let identity = if distinct_uid {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
            let leaf = std::ffi::CString::new(socket.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::chown(leaf.as_ptr(), 0, 65534) }, 0);
            fs::set_permissions(&socket, fs::Permissions::from_mode(0o660)).unwrap();
            (65534, 65534)
        } else {
            (unsafe { libc::geteuid() }, unsafe { libc::getegid() })
        };
        let uid_mismatch = if identity.0 == 0 { 65534 } else { 0 };
        // Same protocol with artificial keys; no application frames.
        for mode in ["match", "wrong_key", "wrong_uid"] {
            let exe = std::env::current_exe().unwrap();
            let mut child = if distinct_uid {
                let mut cmd = tokio::process::Command::new("/usr/bin/setpriv");
                cmd.args(["--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--"])
                    .arg(&exe);
                cmd
            } else {
                tokio::process::Command::new(&exe)
            };
            child.args(["--ignored", "--exact",
                "activation_lock::tests::activation_managed_ipc_origin_worker", "--nocapture"])
                .env("BSI_MANAGED_IPC_ORIGIN_FIXTURE", &socket)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).kill_on_drop(true);
            let mut child = child.spawn().unwrap();
            let pid = NonZeroU32::new(child.id().unwrap()).unwrap();
            let mut ctl = child.stdin.take().unwrap();
            let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
            // Use one bounded wait for each harness marker (not a log parser
            // for any real application or real identity).
            let public = tokio::time::timeout(Duration::from_secs(6), async {
                while let Some(line) = lines.next_line().await.unwrap() {
                    if let Some(value) = line.trim().strip_prefix("FIXTURE_PUB=") {
                        return <[u8; 32]>::try_from(hex::decode(value).unwrap()).unwrap();
                    }
                }
                panic!("worker ended before generating its test public key");
            }).await.unwrap();
            let retained = retain_stop_process(&proc, boot, pid,
                observe_process_start_ticks(&proc, pid).unwrap()).unwrap();
            ctl.write_all(format!("{}\n", hex::encode(&server.public)).as_bytes()).await.unwrap();
            let (stream, _) = tokio::time::timeout(Duration::from_secs(6), listener.accept()).await.unwrap().unwrap();
            let pin = ManagedIpcPeerPin {
                role: ManagedServiceRole::Audit,
                uid: if mode == "wrong_uid" { uid_mismatch } else { identity.0 },
                gid: identity.1,
                public_key: if mode == "wrong_key" {
                    crate::keys::generate().public.try_into().unwrap()
                } else { public },
            };
            let result = authenticate_retained_managed_ipc(stream, &retained, pin, &server).await;
            if mode != "match" {
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
            } else {
                let authenticated = result.unwrap();
                assert_eq!(authenticated.role(), ManagedServiceRole::Audit);
                authenticated.reconfirm_connected_process().unwrap();
                let worker_binding = tokio::time::timeout(Duration::from_secs(6), async {
                    while let Some(line) = lines.next_line().await.unwrap() {
                        if let Some(value) = line.trim().strip_prefix("FIXTURE_BOUND=") {
                            return hex::decode(value).unwrap();
                        }
                    }
                    panic!("worker ended without matching channel");
                }).await.unwrap();
                assert_eq!(authenticated.channel_binding().as_slice(), worker_binding);
                drop(ctl);
                assert!(tokio::time::timeout(Duration::from_secs(6), child.wait())
                    .await.unwrap().unwrap().success());
                assert!(authenticated.reconfirm_connected_process().is_err());
                continue;
            }
            drop(ctl);
            assert!(tokio::time::timeout(Duration::from_secs(6), child.wait())
                .await.unwrap().unwrap().success());
        }
    }

    #[test]
    #[ignore = "requires an isolated Debian guest and separate test UID"]
    fn activation_connected_peer_credentials_match_retained_process() {
        use std::{num::NonZeroU32, os::unix::{ffi::OsStrExt, net::{UnixListener, UnixStream}},
            process::{Command, Stdio}, time::{Duration, Instant}};
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("peer.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let socket = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(socket.as_ptr(), 0, 65534) }, 0);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut child = Command::new("/usr/bin/setpriv").args([
            "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--",
            "/usr/bin/python3", "-c",
            "import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); sys.stdin.buffer.read(1)",
        ]).arg(&path).stdin(Stdio::piped()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let accepted = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("test peer connection could not be accepted: {err}"),
            }
        };
        let proc = File::open("/proc").unwrap();
        let pid = NonZeroU32::new(child.id()).unwrap();
        let retained = retain_stop_process(&proc, observe_boot_id(&proc).unwrap(),
            pid, observe_process_start_ticks(&proc, pid).unwrap()).unwrap();
        retained.verify_connected_peer_credentials(&accepted, 65534, 65534).unwrap();
        assert_eq!(retained.verify_connected_peer_credentials(&accepted, 0, 65534)
            .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(retained.verify_connected_peer_credentials(&accepted, 65534, 0)
            .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let other = UnixStream::connect(&path).unwrap();
        let (other_accepted, _) = listener.accept().unwrap();
        assert_eq!(retained.verify_connected_peer_credentials(&other_accepted, 0, 0)
            .unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        drop(other);
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(retained.verify_connected_peer_credentials(&accepted, 65534, 65534).is_err());
    }

    #[test]
    #[ignore = "requires an approved Debian guest fixture using the Executor main child"]
    fn activation_executor_manager_verification_uses_only_exact_nested_main() {
        let proc = File::open("/proc").unwrap();
        assert_ne!(fs::read_link("/proc/self/ns/net").unwrap(), fs::read_link("/proc/1/ns/net").unwrap());
        let root = File::open("/sys/fs/cgroup").unwrap();
        let unit = c"bsi-rev009-delegated-executor.service";
        let manager = decode_manager_unit(unit, &read_local_manager_unit(unit).unwrap()).unwrap();
        let pid = manager.main_pid;
        let held = retain_stop_process(&proc, observe_boot_id(&proc).unwrap(), pid,
            observe_process_start_ticks(&proc, pid).unwrap()).unwrap();
        let dir = open_dir_at(&open_dir_at(&root, c"system.slice").unwrap(), unit).unwrap();
        let pin = identity(&dir.metadata().unwrap());
        assert!(held.verify_pinned_unit(&root, unit, None, pin).is_err());
        assert!(held.verify_pinned_unit(&root, unit, Some(c"a-session"), pin).is_err());
        let main = ManagedServiceRole::Executor.main_leaf();
        assert_eq!(held.verify_pinned_invocation(&root, unit, main, pin, manager.invocation_id,
            || read_local_manager_unit(unit)).unwrap(), manager);
        let sample = || read_executor_session_sample(&dir, pin, pid);
        assert!(sample().unwrap().sessions.is_empty());
        let path = std::path::PathBuf::from("/sys/fs/cgroup/system.slice/bsi-rev009-delegated-executor.service");
        let unexpected = path.join("unexpected-cgroup");
        fs::create_dir(&unexpected).unwrap();
        assert!(sample().is_err());
        fs::remove_dir(unexpected).unwrap();
        let session = path.join(format!("yrl-session-{pid}-12"));
        fs::create_dir(&session).unwrap();
        assert_eq!(sample().unwrap().sessions.len(), 1);
        let mut child = std::process::Command::new("/usr/bin/sleep").arg("2").spawn().unwrap();
        fs::write(session.join("cgroup.procs"), child.id().to_string()).unwrap();
        assert_eq!(sample().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(child.wait().unwrap().success());
        assert_eq!(sample().unwrap().sessions.len(), 1);
        fs::remove_dir(session).unwrap();
    }

    #[test]
    #[ignore = "requires approved offline Debian guest and five synthetic managed-layout units"]
    fn activation_managed_cohort_matches_live_executor_drain_to_durable_plan() {
        use std::{os::unix::ffi::OsStrExt, process::Command};
        let proc = File::open("/proc").unwrap();
        assert_ne!(fs::read_link("/proc/self/ns/net").unwrap(), fs::read_link("/proc/1/ns/net").unwrap());
        let units = [
            c"bsi-rev009-managed-cohort-audit.service", c"bsi-rev009-managed-cohort-broker.service",
            c"bsi-rev009-managed-cohort-executor.service", c"bsi-rev009-managed-cohort-firewall.service",
            c"bsi-rev009-managed-cohort-gatekeeper.service",
        ];
        let cgroups = File::open("/sys/fs/cgroup").unwrap();
        let initial: [_; 5] = units.map(|u| decode_manager_unit(u, &read_local_manager_unit(u).unwrap()).unwrap());
        let slice = open_dir_at(&cgroups, c"system.slice").unwrap();
        let delegated = open_dir_at(&slice, units[2]).unwrap();
        let plan = StopCohortPlan {
            boot_id: observe_boot_id(&proc).unwrap(),
            roles: std::array::from_fn(|i| {
                let pid = initial[i].main_pid;
                let group = open_dir_at(&slice, units[i]).unwrap();
                StopProcessPin { pid, start_ticks: observe_process_start_ticks(&proc, pid).unwrap(),
                    cgroup: identity(&group.metadata().unwrap()),
                    manager_invocation_id: initial[i].invocation_id() }
            }),
            session_root: identity(&delegated.metadata().unwrap()),
        };
        let unrelated = open_dir_at(&slice, units[1]).unwrap();
        let mut other = plan;
        other.session_root = identity(&unrelated.metadata().unwrap());
        assert!(RetainedStopCohort::capture_named(&proc, &cgroups, unrelated,
            other, initial, units, CohortDelegation::ManagedExecutor).is_err());
        let mut wrong_invocation = plan;
        wrong_invocation.roles[2].manager_invocation_id[0] ^= 0x80;
        assert!(RetainedStopCohort::capture_named(&proc, &cgroups, delegated.try_clone().unwrap(),
            wrong_invocation, initial, units, CohortDelegation::ManagedExecutor).is_err());
        let observed = RetainedStopCohort::capture_named(&proc, &cgroups, delegated,
            plan, initial, units, CohortDelegation::ManagedExecutor).unwrap();

        let (temp, directory, _lock, layout) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer = ClosedFenceWriter::acquire(&directory, layout, tx).unwrap();
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &prepared_record(&temp, [9; 16])).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        let pin = observed.hold_verified_plan(&mut writer, &proc, &intent, &source).unwrap();
        let read = |writer: &mut ClosedFenceWriter<'_>| observed.inspect_live_drain_against_plan(
            writer, &proc, &cgroups, &intent, &source, pin);
        let root = std::path::PathBuf::from("/sys/fs/cgroup/system.slice/bsi-rev009-managed-cohort-executor.service");
        let session = root.join(format!("yrl-session-{}-19", plan.roles[2].pid));
        fs::create_dir(&session).unwrap();
        assert_eq!(read(&mut writer).unwrap(), LiveExecutorDrainObservation {
            closed_state_seq: 4, empty_session_groups: 1,
        });
        let mut child = Command::new("/usr/bin/sleep").arg("3").spawn().unwrap();
        fs::write(session.join("cgroup.procs"), child.id().to_string()).unwrap();
        assert!(read(&mut writer).is_err());
        assert!(child.wait().unwrap().success());
        assert_eq!(read(&mut writer).unwrap().empty_session_groups, 1);
        fs::remove_dir(&session).unwrap();
        assert!(Command::new("/usr/bin/timeout").args([
            "8s", "/usr/bin/systemctl", "--system", "--no-ask-password", "stop", "--",
        ]).args(units.iter().map(|u| std::ffi::OsStr::from_bytes(u.to_bytes())))
            .env_clear().status().unwrap().success());
        // The actual retired unit cgroup no longer supplies an empty
        // population reading through its retained directory, not a witness.
        assert!(!root.exists());
        assert!(read(&mut writer).is_err());
        assert!(observed.inspect_retired_against_plan(&mut writer, &proc, &intent,
            &source, pin).is_err());
        let window = writer.hold_drained_closed(&intent, &source).unwrap();
        window.reconfirm_stop_plan_pin(&proc, &plan, pin).unwrap();
    }

    // Only a private tempdir fixture; neither a recovery decision nor a
    // CP2 state writer. Reconstruct the expected bytes after each retry
    // from independently verified inputs, not from the retained file.
    #[cfg(feature = "lab-local-prepare")]
    fn retain_source_anchor_fixture(
        dir: &tempfile::TempDir, intent: &SourceAuditClosureIntent,
        prior: &crate::auditsegments::CheckedAuditPreparationAnchor,
        key: &crate::auditsign::Public, anchor: &[u8],
        pin: crate::auditsegments::ActiveCheckpointPin,
        observed: crate::auditsegments::AuditReceiptWindow,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> anyhow::Result<bool> {
        use sha2::{Digest, Sha256};
        use crate::auditsegments::{AuditReceiptWindow, TrustAnchor};
        let AuditReceiptWindow::Observed { generation, sequence, hash, terminal_head, .. } = observed
            else { anyhow::bail!("fixture requires independently observed receipt"); };
        if !intent.matches_fixture_prior(prior) || generation != pin.generation
            || sequence >= terminal_head.0 {
            anyhow::bail!("closure fixture input disagreement");
        }
        let digest: [u8; 32] = Sha256::digest(anchor).into();
        crate::auditsegments::verify_preparation_anchor(anchor, key, digest, Some(terminal_head))?;
        let decoded = TrustAnchor::decode(anchor, Some(key))?;
        if decoded.points[1].generation != generation {
            anyhow::bail!("anchor segment differs from closure segment");
        }
        let bytes = serde_json::to_vec(&serde_json::json!({
            "kind": "YRL-LAB-SOURCE-ANCHOR-1", "intent": hex::encode(intent.digest()),
            "prior": hex::encode(prior.envelope_sha256()),
            "segment": generation, "event_seq": sequence, "event_hash": hex::encode(hash),
            "head_seq": terminal_head.0, "head_hash": hex::encode(terminal_head.1),
            "active_digest": hex::encode(pin.active_sha256), "head_digest": hex::encode(pin.head_sha256),
            "anchor_digest": hex::encode(digest), "anchor": hex::encode(anchor),
        }))?;
        let leaf = dir.path().join("source-anchor.json");
        let read_exact = || -> anyhow::Result<()> {
            let file = std::fs::OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&leaf)?;
            let info = file.metadata()?;
            if !info.is_file() || info.nlink() != 1 || info.len() != bytes.len() as u64 {
                anyhow::bail!("fixture receipt file identity or length differs");
            }
            let mut retained = Vec::new();
            file.take(bytes.len() as u64 + 1).read_to_end(&mut retained)?;
            if retained != bytes { anyhow::bail!("fixture receipt differs"); }
            Ok(())
        };
        match std::fs::symlink_metadata(&leaf) {
            Ok(_) => read_exact()?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut staged = tempfile::NamedTempFile::new_in(dir.path())?;
                staged.write_all(&bytes)?;
                staged.as_file().sync_all()?;
                staged.persist_noclobber(&leaf)?;
            }
            Err(err) => return Err(err.into()),
        }
        if sync(&File::open(dir.path())?).is_err() { return Ok(false); }
        read_exact()?;
        Ok(true)
    }

    #[test]
    #[cfg(feature = "lab-local-prepare")]
    fn source_audit_closure_intent_binds_predecessors_without_writing_audit() {
        use crate::{activation_slot::RetainedAuditFloor, audit::AuditService,
            auditsegments::{verify_preparation_anchor, RotationPolicy, TrustAnchor}};
        use sha2::{Digest, Sha256};
        let (temp, _, _, _) = fixture();
        let (_, open) = install_bound_open(&temp);
        let mut intent = prepared_intent(&open);
        let audit_dir = tempfile::tempdir().unwrap();
        let service = AuditService::open_with_policy(audit_dir.path(), 100, RotationPolicy::default()).unwrap();
        let key = service.verifying_key();
        let anchor = service.trust_anchor().unwrap();
        let floor = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
        let seq = std::num::NonZeroU64::new(floor.seq.unwrap()).unwrap();
        intent.retained_audit_floor = RetainedAuditFloor::Checkpoint { sequence: seq, digest: floor.hash };
        let anchor_digest = Sha256::digest(&anchor).into();
        let checked = verify_preparation_anchor(&anchor, &key, anchor_digest, Some((seq.get(), floor.hash))).unwrap();
        let base = audit_dir.path().join("audit");
        let snapshot = || ["security.log", "security.head", "ordinary.log", "ordinary.head"]
            .map(|name| match fs::read(base.join(name)) {
                Ok(bytes) => Some(bytes),
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => panic!("read fixture {name}: {err}"),
            });
        let before = snapshot();
        assert!(before[0].is_some() && before[1].is_some());
        assert!(before[3].is_none(), "an empty ordinary journal has no signed head");

        let id = FileIdentity { device: 1, inode: 20 };
        let pin = RetainedStopPlanPin { boot: [17; 16], transaction: intent.fence.transaction_id,
            state_sha256: [[1; 32], [2; 32], [3; 32]], plan_file: id, plan_sha256: [4; 32],
            layout_directory: id, layout_lock: id, transaction_lock: id };
        let manager = ManagedUnitObservation {
            unit: [0; 64], main_pid: std::num::NonZeroU32::new(142).unwrap(), invocation_id: [19; 16],
        };
        let seq = intent.fence.base_seq + 2;
        let window = |plan, closed_state_seq, audit| SourceAuditClosureWindowObservation {
            plan, closed_state_seq, audit,
        };
        let observe = |p, n, a, i: &PreparedStateIntent| source_audit_closure_intent(window(p, n, a), i, &checked);
        let exact = observe(pin, seq, manager, &intent).unwrap();
        let value: serde_json::Value = serde_json::from_slice(exact.canonical_bytes()).unwrap();
        assert_eq!(value["kind"], "YRL-AUDIT-G-CLOSE-INTENT-LAB-1");
        assert_eq!(value["prior_audit"]["anchor_sha256"], hex::encode(anchor_digest));
        assert_eq!(value["window"]["phase"], "CLOSED");
        assert_eq!(observe(pin, seq, manager, &intent).unwrap().digest(), exact.digest());

        let mut altered = pin;
        altered.state_sha256[2][0] ^= 1;
        assert_ne!(observe(altered, seq, manager, &intent).unwrap().digest(), exact.digest());
        altered = pin;
        altered.plan_file.inode += 1;
        assert_ne!(observe(altered, seq, manager, &intent).unwrap().digest(), exact.digest());
        altered = pin;
        altered.transaction[0] ^= 1;
        assert!(observe(altered, seq, manager, &intent).is_err());
        assert!(observe(pin, seq - 1, manager, &intent).is_err());
        let mut changed_invocation = manager;
        changed_invocation.invocation_id[0] ^= 1;
        assert_ne!(observe(pin, seq, changed_invocation, &intent).unwrap().digest(), exact.digest());
        let mut changed_intent = intent.clone();
        changed_intent.retained_audit_floor = RetainedAuditFloor::Genesis;
        assert!(observe(pin, seq, manager, &changed_intent).is_err());
        assert_eq!(before, snapshot());

        use crate::{auditlog::Source, auditsegments::{ActiveCheckpointPin, AuditReceiptWindow}};
        let endpoint = |generation| ActiveCheckpointPin {
            generation,
            active_sha256: Sha256::digest(fs::read(base.join("security.active")).unwrap()).into(),
            head_sha256: Sha256::digest(fs::read(base.join("security.head")).unwrap()).into(),
        };
        let observed = |end| exact.observe_fixture_receipt(&base, &checked, end, &key);
        let event = exact.fixture_event();
        for src in [Source::Owner, Source::Audit] {
            assert!(service.append(src, event.clone()).is_err());
        }
        assert_eq!(before, snapshot());
        assert!(observed(endpoint(0)).is_err(), "exclusive Audit writer still owns the journal");
        let open = || AuditService::open_with_policy(audit_dir.path(), 100, RotationPolicy::default()).unwrap();
        let verify_detached = |buf: &crate::audit::SourceClosureFixtureSnapshot, pin| exact.observe_detached_fixture_receipt(buf, &checked, pin, &key);
        let original = service.snapshot_source_closure_fixture().unwrap();
        assert_eq!(verify_detached(&original, endpoint(0)).unwrap(), AuditReceiptWindow::Unproven);
        let (appended, post_close_anchor) = service.append_anchored_source_closure_fixture(&exact, &checked).unwrap();
        let pre_capture = snapshot();
        assert!(service.append_anchored_source_closure_fixture(&exact, &checked).is_err(),
            "a stale predecessor must refuse even with the same exact intent");
        assert_eq!(pre_capture, snapshot(), "stale predecessor must not change either journal");
        let sealed = service.snapshot_source_closure_fixture().unwrap();
        assert_eq!(pre_capture, snapshot(), "capture is read-only");
        let sealed_pin = endpoint(0);
        assert!(observed(sealed_pin).is_err(), "direct live read must still refuse");
        let confirmed = verify_detached(&sealed, sealed_pin).unwrap();
        let AuditReceiptWindow::Observed { generation, sequence, hash, terminal_head, .. } = confirmed
        else { panic!("exact sealed response is independently verifiable with the writer alive"); };
        let detached_coordinate = (generation, sequence, hash);
        assert!(verify_detached(&original, sealed_pin).is_err(), "old head is not the expected endpoint");
        let post = verify_preparation_anchor(&post_close_anchor, &key,
            Sha256::digest(&post_close_anchor).into(), Some(terminal_head)).unwrap();
        let receipt_dir = tempfile::tempdir().unwrap();
        let persist = |anchor: &[u8], observed, sync: fn(&File) -> io::Result<()>| {
            retain_source_anchor_fixture(&receipt_dir, &exact, &checked, &key,
                anchor, sealed_pin, observed, sync)
        };
        assert!(persist(&post_close_anchor, AuditReceiptWindow::Unproven, File::sync_all).is_err());
        assert!(!receipt_dir.path().join("source-anchor.json").exists());
        assert!(persist(&anchor, confirmed, File::sync_all).is_err());
        assert!(!receipt_dir.path().join("source-anchor.json").exists());
        assert!(!persist(&post_close_anchor, confirmed, |_| Err(io::Error::other("fixture sync failure"))).unwrap());
        let leaf = receipt_dir.path().join("source-anchor.json");
        let first = fs::read(&leaf).unwrap();
        let identity_before = identity(&fs::metadata(&leaf).unwrap());
        assert!(persist(&post_close_anchor, confirmed, File::sync_all).unwrap());
        assert_eq!(identity_before, identity(&fs::metadata(&leaf).unwrap()));
        assert_eq!(first, fs::read(&leaf).unwrap());
        assert_eq!(pre_capture, snapshot());
        // A later read must still agree with the independently confirmed
        // input; a divergent safe fixture file cannot be replaced.
        let mut changed = first.clone();
        changed[0] ^= 1;
        fs::write(&leaf, &changed).unwrap();
        assert!(persist(&post_close_anchor, confirmed, File::sync_all).is_err());
        assert_eq!(changed, fs::read(&leaf).unwrap());
        assert!(crate::auditsegments::observe_exact_retired_preparation_history(audit_dir.path(), &post).is_err());
        let mut tampered = sealed;
        tampered.log[0] ^= 1;
        assert!(verify_detached(&tampered, sealed_pin).is_err(), "altered journal bytes cannot confirm");
        drop(service);
        assert!(crate::auditsegments::observe_exact_retired_preparation_history(audit_dir.path(), &post).is_ok());
        let exact_record = |end| match observed(end).unwrap() {
            AuditReceiptWindow::Observed { generation, sequence, hash, .. } => (generation, sequence, hash),
            other => panic!("missing exact fixture receipt: {other:?}"),
        };
        let record = exact_record(endpoint(0));
        assert_eq!(record, detached_coordinate);
        assert_eq!((record.0, record.1), (0, appended));
        let other = observe(pin, seq, changed_invocation, &intent).unwrap();
        assert_eq!(other.observe_fixture_receipt(&base, &checked, endpoint(0), &key).unwrap(),
            AuditReceiptWindow::Ambiguous);
        let service = open();
        service.rotate_all().unwrap();
        drop(service);
        let service = open();
        service.seal().unwrap();
        drop(service);
        assert_eq!(exact_record(endpoint(1)), record);
        let after = snapshot();
        assert!(observed(ActiveCheckpointPin { head_sha256: [1; 32], ..endpoint(1) }).is_err());
        assert_eq!(after, snapshot());
        let service = open();
        service.append_source_closure_fixture(&exact).unwrap();
        service.seal().unwrap();
        drop(service);
        assert_eq!(observed(endpoint(1)).unwrap(), AuditReceiptWindow::Ambiguous);
    }

    #[test]
    #[ignore = "requires approved offline Debian guest and five synthetic units"]
    fn activation_retained_five_role_cohort_rejects_restarted_manager_role() {
        use std::{os::unix::ffi::OsStrExt, process::Command};
        let proc = File::open("/proc").unwrap();
        assert_ne!(fs::read_link("/proc/self/ns/net").unwrap(), fs::read_link("/proc/1/ns/net").unwrap());
        let units = [
            c"bsi-rev009-cohort-audit.service", c"bsi-rev009-cohort-broker.service",
            c"bsi-rev009-cohort-executor.service", c"bsi-rev009-cohort-firewall.service",
            c"bsi-rev009-cohort-gatekeeper.service",
        ];
        let cgroups = File::open("/sys/fs/cgroup").unwrap();
        let initial: [_; 5] = units.map(|u| decode_manager_unit(u, &read_local_manager_unit(u).unwrap()).unwrap());
        let slice = open_dir_at(&cgroups, c"system.slice").unwrap();
        let delegated = open_dir_at(&cgroups, c"bsi-rev009-cohort-session-root").unwrap();
        let plan = StopCohortPlan {
            boot_id: observe_boot_id(&proc).unwrap(),
            roles: std::array::from_fn(|i| {
                let pid = initial[i].main_pid;
                let group = open_dir_at(&slice, units[i]).unwrap();
                StopProcessPin { pid, start_ticks: observe_process_start_ticks(&proc, pid).unwrap(),
                    cgroup: identity(&group.metadata().unwrap()),
                    manager_invocation_id: initial[i].invocation_id() }
            }),
            session_root: identity(&delegated.metadata().unwrap()),
        };
        let mut bad = initial;
        bad.swap(0, 1);
        assert!(RetainedStopCohort::capture_named(&proc, &cgroups, delegated.try_clone().unwrap(),
            plan, bad, units, CohortDelegation::IndependentFixture).is_err());
        let observed = RetainedStopCohort::capture_named(&proc, &cgroups, delegated,
            plan, initial, units, CohortDelegation::IndependentFixture).unwrap();
        assert!(observed.inspect_retired(&proc).is_err());
        let manage = |verb: &str, list: &[&CStr]| {
            assert!(Command::new("/usr/bin/timeout").args([
                "8s", "/usr/bin/systemctl", "--system", "--no-ask-password", verb, "--",
            ]).args(list.iter().map(|u| std::ffi::OsStr::from_bytes(u.to_bytes())))
                .env_clear().status().unwrap().success());
        };
        let (temp, directory, _lock, layout) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer = ClosedFenceWriter::acquire(&directory, layout, tx).unwrap();
        assert!(observed.hold_verified_plan(&mut writer, &proc, &intent, &source).is_err());
        let next = prepared_record(&temp, [9; 16]);
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &next).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        let exact_pin = observed.hold_verified_plan(&mut writer, &proc, &intent, &source).unwrap();
        let closure = |writer: &mut ClosedFenceWriter<'_>| observed.inspect_before_source_audit_close(
            writer, &proc, &cgroups, &intent, &source, exact_pin);
        assert!(closure(&mut writer).is_err(), "four old roles are still live");
        manage("stop", &units[1..]);
        let before = closure(&mut writer).unwrap();
        assert_eq!(before.closed_state_seq(), 4);
        assert_eq!(before.plan_pin(), exact_pin);
        assert_eq!(before.audit_invocation(), initial[0]);
        assert!(observed.inspect_retired(&proc).is_err(), "Audit G still runs");
        manage("stop", &units[..1]);
        assert!(closure(&mut writer).is_err(), "the original Audit already exited");
        observed.inspect_retired(&proc).unwrap();
        let complete = observed.inspect_retired_against_plan(&mut writer, &proc, &intent,
            &source, exact_pin).unwrap();
        assert_eq!(complete.closed_state_seq(), 4);
        assert_eq!(complete.plan_pin(), exact_pin);

        // Only this fixture's short-lived child enters its delegated
        // synthetic cgroup. Let it exit normally.
        let mut worker = Command::new("/usr/bin/sleep").arg("2").spawn().unwrap();
        fs::write("/sys/fs/cgroup/bsi-rev009-cohort-session-root/cgroup.procs",
            worker.id().to_string()).unwrap();
        assert!(observed.inspect_retired_against_plan(&mut writer, &proc, &intent,
            &source, exact_pin).is_err());
        assert!(worker.wait().unwrap().success());
        let drained = observed.inspect_retired_against_plan(&mut writer, &proc, &intent,
            &source, exact_pin).unwrap();
        assert_eq!(drained, complete);

        // Replace the synthetic plan with identical bytes at a new inode.
        let plan = temp.path().join(format!("stop-{}.json", hex::encode([9; 16])));
        let bytes = fs::read(&plan).unwrap();
        fs::rename(&plan, temp.path().join("old-plan")).unwrap();
        write_fixture_file(&temp, plan.file_name().unwrap().to_str().unwrap(), &bytes);
        assert!(observed.inspect_retired_against_plan(&mut writer, &proc, &intent,
            &source, exact_pin).is_err());
        manage("start", &units[..1]);
        assert!(observed.inspect_retired(&proc).is_err(), "a restarted role is not the retired cohort");
        manage("stop", &units[..1]);
    }

    #[test]
    fn activation_stopped_manager_does_not_infer_completion_from_zero_main_pid() {
        let unit = c"yrl-audit.service";
        let good = "Id=yrl-audit.service\nLoadState=loaded\nMainPID=0\nControlPID=0\nControlGroup=\nInvocationID=\nActiveState=inactive\nSubState=dead\nJob=\n";
        require_manager_inactive_dead(unit, good.as_bytes()).unwrap();
        for bad in [
            good.replace("ControlPID=0", "ControlPID=12"),
            good.replace("ActiveState=inactive", "ActiveState=deactivating"),
            good.replace("SubState=dead", "SubState=stop-post"),
            good.replace("LoadState=loaded", "LoadState=not-found"),
            good.replace("Job=\n", "Job=17\n"),
            good.replace("Job=\n", ""),
            good.replace("ControlGroup=\n", "ControlGroup=/system.slice/yrl-audit.service\n"),
            good.replace("InvocationID=\n", "InvocationID=0123456789abcdef0123456789abcdef\n"),
            format!("{good}MainPID=0\n"),
        ] {
            assert!(require_manager_inactive_dead(unit, bad.as_bytes()).is_err());
        }
    }

    #[test]
    #[ignore = "requires a disposable offline Debian guest and one explicit artificial unit"]
    fn activation_retired_manager_unit_requires_finished_stop_job() {
        use std::{process::Command, time::{Duration, Instant}};
        let unit = c"bsi-rev009-stopped-manager-fixture.service";
        let proc = File::open("/proc").unwrap();
        assert_ne!(fs::read_link("/proc/self/ns/net").unwrap(), fs::read_link("/proc/1/ns/net").unwrap());
        let manager = decode_manager_unit(unit, &read_local_manager_unit(unit).unwrap()).unwrap();
        let process = retain_stop_process(&proc, observe_boot_id(&proc).unwrap(),
            manager.main_pid, observe_process_start_ticks(&proc, manager.main_pid).unwrap()).unwrap();
        assert!(process.verify_pinned_retired_unit(unit, manager).is_err());
        let stop = |no_block: bool| {
            let mut command = Command::new("/usr/bin/timeout");
            command.args(["8s", "/usr/bin/systemctl", "--system", "--no-ask-password"]);
            if no_block { command.arg("--no-block"); }
            assert!(command.args(["stop", "--", "bsi-rev009-stopped-manager-fixture.service"])
                .env_clear().status().unwrap().success());
        };
        stop(true);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_stop_post = false;
        while Instant::now() < deadline {
            let bytes = read_local_stopped_unit(unit).unwrap();
            let fields = decode_manager_fields(&bytes).unwrap();
            if fields.get(b"SubState".as_slice()).copied() == Some(b"stop-post") {
                assert_eq!(fields.get(b"MainPID".as_slice()).copied(), Some(b"0".as_slice()));
                assert_ne!(fields.get(b"ControlPID".as_slice()).copied(), Some(b"0".as_slice()));
                assert!(process.verify_pinned_retired_unit(unit, manager).is_err());
                saw_stop_post = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(saw_stop_post, "the synthetic stop-post control process was not observed");
        stop(false);
        process.verify_pinned_retired_unit(unit, manager).unwrap();
        assert!(process.verify_pinned_retired_unit(c"bsi-rev009-unloaded-fixture.service", manager).is_err());
    }

    #[test]
    fn activation_manager_unit_parser_requires_exact_identity() {
        let unit = c"yrl-audit.service";
        let good = "Id=yrl-audit.service\nLoadState=loaded\nMainPID=23\nControlPID=0\nControlGroup=/system.slice/yrl-audit.service\nInvocationID=0123456789abcdef0123456789abcdef\n";
        let parsed = decode_manager_unit(unit, good.as_bytes()).unwrap();
        assert_eq!(parsed.main_pid.get(), 23);
        for bad in [
            good.replace("MainPID=23", "MainPID=023"),
            good.replace("MainPID=23", "MainPID=0"),
            good.replace("MainPID=23", "MainPID=4294967295"),
            good.replace("ControlPID=0", "ControlPID=25"),
            good.replace("loaded", "not-found"),
            good.replace("system.slice", "user.slice"),
            good.replace("0123456789abcdef", "0000000000000000"),
            good.replace("abcdef", "ABCDEF"),
            good.replace("MainPID=23\n", ""),
            format!("{good}Id=yrl-audit.service\n"),
            format!("{good}ActiveState=active\n"),
        ] {
            assert!(decode_manager_unit(unit, bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(decode_manager_unit(c"yrl-executor.service", good.as_bytes()).is_err());
    }

    #[test]
    #[ignore = "requires a disposable Debian systemd guest"]
    fn activation_retained_process_matches_exact_systemd_unit_cgroup() {
        let root = File::open("/sys/fs/cgroup").unwrap();
        let proc = File::open("/proc").unwrap();
        let unit = c"bsi-rev009-cp3-cgroup-fixture.service";
        let d = open_dir_at(&open_dir_at(&root, c"system.slice").unwrap(), unit).unwrap();
        let pin = identity(&d.metadata().unwrap());
        let pid = std::num::NonZeroU32::new(std::process::id()).unwrap();
        let retained = retain_stop_process(&proc, observe_boot_id(&proc).unwrap(),
            pid, observe_process_start_ticks(&proc, pid).unwrap()).unwrap();
        retained.verify_pinned_unit(&root, unit, None, pin).unwrap();
        let observe = || read_local_manager_unit(unit);
        let observed = decode_manager_unit(unit, &observe().unwrap()).unwrap();
        let invocation = observed.invocation_id;
        assert_eq!(retained.verify_pinned_invocation(&root, unit, None, pin, invocation, observe).unwrap(), observed);
        let mut stale = invocation;
        stale[0] ^= 1;
        assert!(retained.verify_pinned_invocation(&root, unit, None, pin, stale, observe).is_err());
        let mut reads = 0;
        assert!(retained.verify_pinned_invocation(&root, unit, None, pin, invocation, || {
            reads += 1;
            let bytes = observe()?;
            if reads == 1 { return Ok(bytes); }
            let text = String::from_utf8(bytes).unwrap();
            Ok(text.replace(&format!("InvocationID={}", hex::encode(invocation)),
                &format!("InvocationID={}", hex::encode(stale))).into_bytes())
        }).is_err());
        assert_eq!(reads, 2);

        let other_pin = FileIdentity { inode: pin.inode ^ 1, ..pin };
        assert!(retained.verify_pinned_unit(&root, unit, None, other_pin).is_err());
        assert!(retained.verify_unit_membership(&root, ManagedServiceRole::Audit, pin).is_err());
        let fake = tempfile::tempdir().unwrap();
        assert!(retained.verify_pinned_unit(&File::open(fake.path()).unwrap(), unit, None, pin).is_err());
        // A descendant path is not equal to the exact observed unit path.
        assert!(read_exact_process_cgroup(&retained.process, unit, Some(c"child"))
            .is_err());
    }

    #[test]
    fn activation_retained_process_exit_is_tied_to_kernel_handle() {
        use std::{num::NonZeroU32, process::{Command, Stdio}};
        let mut child = Command::new("/bin/cat").stdin(Stdio::piped())
            .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let proc_root = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc_root).unwrap();
        let pid = NonZeroU32::new(child.id()).unwrap();
        let ticks = observe_process_start_ticks(&proc_root, pid).unwrap();
        let observed = retain_stop_process(&proc_root, boot, pid, ticks).unwrap();
        assert!(!observed.exited().unwrap());
        let mut other = boot;
        other[0] ^= 1;
        assert!(retain_stop_process(&proc_root, other, pid, ticks).is_err());
        assert!(retain_stop_process(&proc_root, boot, pid, ticks.checked_add(1).unwrap()).is_err());
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(observed.exited().unwrap());
        assert!(retain_stop_process(&proc_root, boot, pid, ticks).is_err());
    }

    #[test]
    fn activation_installation_pin_reader_requires_independent_file_and_content() {
        use sha2::{Digest, Sha256};
        let d = tempfile::tempdir().unwrap();
        let parent = File::open(d.path()).unwrap();
        let p = d.path().join("install.pins");
        let body = serde_json::json!({
            "directory": {"device":2, "inode":11},
            "lock": {"device":2, "inode":12},
            "transaction_lock": {"device":2, "inode":13},
            "serving_gid": 175,
            "trust_policy_sha256": "a".repeat(64),
        });
        let blob = fixture_envelope("YRL-INSTALL-PINS-1", &body);
        let write = |path: &std::path::Path, data: &[u8]| {
            fs::write(path, data).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o644)).unwrap();
        };
        write(&p, &blob);
        let expected = InstallationPolicyPin {
            file: identity(&fs::metadata(&p).unwrap()), sha256: Sha256::digest(&blob).into(),
        };
        let observed = read_installation_pins_at(&parent, expected, test_uid(), false).unwrap();
        assert_eq!(observed.layout.directory.inode, 11);
        assert_eq!(observed.layout.lock.inode, 12);
        assert_eq!(observed.transaction_lock.inode, 13);
        assert_eq!(observed.layout.serving_gid, 175);
        assert_eq!(observed.trust_policy_sha256, [0xaa; 32]);
        let mut substituted = body;
        substituted["serving_gid"] = serde_json::json!(176);
        let changed = fixture_envelope("YRL-INSTALL-PINS-1", &substituted);
        write(&p, &changed);
        assert!(read_installation_pins_at(&parent, expected, test_uid(), false).is_err());
        write(&p, &blob);
        let new = d.path().join("other");
        write(&new, &blob);
        fs::rename(&new, &p).unwrap();
        assert!(read_installation_pins_at(&parent, expected, test_uid(), false).is_err());
        let current = InstallationPolicyPin { file: identity(&fs::metadata(&p).unwrap()), ..expected };
        fs::set_permissions(&p, Permissions::from_mode(0o664)).unwrap();
        assert!(read_installation_pins_at(&parent, current, test_uid(), false).is_err());
        fs::remove_file(&p).unwrap();
        assert!(read_installation_pins_at(&parent, current, test_uid(), false).is_err());
        let other = d.path().join("other");
        write(&other, &blob);
        std::os::unix::fs::symlink(other, &p).unwrap();
        assert!(read_installation_pins_at(&parent, current, test_uid(), false).is_err());
        substituted["transaction_lock"] = substituted["lock"].clone();
        assert!(parse_installation_pins(&fixture_envelope("YRL-INSTALL-PINS-1", &substituted)).is_err());
    }

    #[test]
    fn activation_managed_bootstrap_matches_independent_tuple_under_shared_read() {
        let (temp, dir, lock, expected) = fixture();
        let (_tx, open) = install_bound_open(&temp);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let compare = |expected_open: &crate::activation_codec::ClaimedServingTuple| {
            let candidate =
                ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {}).unwrap();
            assert_eq!(exclusive(&lock).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            compare_managed_bootstrap(&candidate.snapshot, &source, expected_open)
        };
        compare(&open).unwrap();
        let mut other_epoch = open.clone();
        other_epoch.epoch += 1;
        let mut other_seq = open.clone();
        other_seq.base_seq -= 1;
        let mut other_tx = open.clone();
        other_tx.transaction_id = Some([7; 16]);
        for wrong in [other_epoch, other_seq, other_tx] {
            assert_eq!(compare(&wrong).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        let candidate =
            ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {}).unwrap();
        let wrong_release = VerifiedActivationSource::test_evidence(2, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let wrong_ledger = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0; 32], 1, 0, 0, 1);
        for wrong in [wrong_release, wrong_ledger] {
            assert!(compare_managed_bootstrap(&candidate.snapshot, &wrong, &open).is_err());
        }
        drop(candidate);
        assert!(exclusive(&lock).is_ok());
        let before = fs::read(temp.path().join("fence")).unwrap();
        assert_eq!(before, serving_fence(true, 2));
        let proc_root = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc_root).unwrap();
        require_start_boot(&proc_root, boot).unwrap();
        let mut other_boot = boot;
        other_boot[0] ^= 1;
        let pins = ManagedBootstrapExpectation {
            boot: other_boot, open: &open, trust_policy_sha256: source.trust_policy_sha256(),
        };
        let result = inspect_managed_bootstrap_start(&proc_root, &dir, expected, &source, pins);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let mut wrong_policy = source.trust_policy_sha256();
        wrong_policy[0] ^= 1;
        let err = inspect_managed_bootstrap_start(&proc_root, &dir, expected, &source,
            ManagedBootstrapExpectation { boot, trust_policy_sha256: wrong_policy, ..pins })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("independently pinned release policy"));
        write_fixture_file(&temp, "fence", &serving_fence(false, 2));
        assert!(ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {}).is_err());
    }

    #[test]
    fn closing_is_serialized_and_does_not_wait_for_old_shared_guards() {
        let (temp, dir, lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let old_guard = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        assert_eq!(
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid())
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            exclusive(&lock).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            writer.publish_closed(&open, [9; 16]).unwrap(),
            ClosedFencePublication::Durable
        );
        let view = old_guard.read_snapshot().unwrap();
        assert_eq!(
            view.fence_marker().unwrap(),
            FenceMarker::Closed(crate::activation_codec::ClosingFenceClaim::from_open_claim(
                &open, [9; 16]
            ))
        );
        assert_eq!(
            view.observe_structure().unwrap(),
            SnapshotObservation::Closed
        );
        assert_eq!(
            exclusive(&lock).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || panic!(
                "SH must not be acquired"
            ))
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(old_guard);
        exclusive(&lock).unwrap();
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 5);
    }

    #[test]
    fn closing_never_reopens_a_visible_fence_after_sync_failure() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        let original = fs::read(temp.path().join("fence")).unwrap();
        assert!(writer.publish_closed(&open, [0; 16]).is_err());
        let mut mismatch = open.clone();
        mismatch.epoch += 1;
        assert!(writer.publish_closed(&mismatch, [9; 16]).is_err());
        assert_eq!(fs::read(temp.path().join("fence")).unwrap(), original);
        assert_eq!(
            writer
                .publish_closed_and_sync(&open, [9; 16], |_| Err(io::Error::other(
                    "simulated directory fsync failure"
                )))
                .unwrap(),
            ClosedFencePublication::PublishedUnconfirmed
        );
        assert_eq!(
            FenceMarker::parse(&fs::read(temp.path().join("fence")).unwrap()).unwrap(),
            FenceMarker::Closed(crate::activation_codec::ClosingFenceClaim::from_open_claim(
                &open, [9; 16]
            ))
        );
        assert!(writer.publish_closed(&open, [10; 16]).is_err());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 5);
    }

    #[test]
    fn writer_refuses_unpinned_or_aliased_transaction_lock() {
        let (temp, dir, _lock, expected) = fixture();
        assert!(
            ClosedFenceWriter::acquire_owned_by(&dir, expected, expected.lock, test_uid()).is_err()
        );
        let (tx, _open) = install_bound_open(&temp);
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        write_fixture_file(&temp, "transaction.next", b"");
        fs::rename(
            temp.path().join("transaction.next"),
            temp.path().join("transaction.lock"),
        )
        .unwrap();
        assert!(ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).is_err());
        let before = fs::read(temp.path().join("fence")).unwrap();
        let FenceMarker::OpenClaim(open) = FenceMarker::parse(&before).unwrap() else {
            unreachable!()
        };
        assert!(writer.publish_closed(&open, [9; 16]).is_err());
        assert_eq!(fs::read(temp.path().join("fence")).unwrap(), before);
    }

    fn prepared_record(temp: &tempfile::TempDir, tx: [u8; 16]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let prev = fs::read(temp.path().join("state.0")).unwrap();
        let data = prev.splitn(4, |x| *x == b'\n').last().unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(data).unwrap();
        v["source"] = v["serving"].take();
        v["allowed_start"] = serde_json::Value::Null;
        v["target"] = serde_json::json!({"manifest_sha256": "d".repeat(64), "number": 2});
        v["outcome"] = "pending".into();
        v["phase"] = "PREPARED".into();
        v["seq"] = 3.into();
        v["transaction_id"] = hex::encode(tx).into();
        v["ledger_sha256"] = "e".repeat(64).into();
        let mut data = Vec::new();
        crate::activation_codec::canonical(&v, &mut data).unwrap();
        let mut out = format!(
            "YRL-ACTIVATION-3\n{}\n{}\n",
            data.len(),
            hex::encode(Sha256::digest(&data))
        )
        .into_bytes();
        out.extend_from_slice(&data);
        out.push(b'\n');
        out
    }

    fn prepared_intent(open: &crate::activation_codec::ClaimedServingTuple) -> PreparedStateIntent {
        PreparedStateIntent {
            fence: crate::activation_codec::ClosingFenceClaim::from_open_claim(open, [9; 16]),
            target_generation: 2,
            target_manifest_sha256: [0xdd; 32],
            source_ledger_sha256: [0xbb; 32],
            retained_audit_floor: crate::activation_slot::RetainedAuditFloor::Genesis,
            ledger_sha256: [0xee; 32],
            trust_sha256: [0xcc; 32],
        }
    }

    #[test]
    fn prepared_waits_for_drain_and_replaces_only_the_older_slot() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let before = fs::read(temp.path().join("state.0")).unwrap();
        let old = fs::read(temp.path().join("state.1")).unwrap();
        let reader = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        assert_eq!(
            writer.publish_closed(&open, [9; 16]).unwrap(),
            ClosedFencePublication::Durable
        );
        let fence_before = fs::read(temp.path().join("fence")).unwrap();
        assert_eq!(
            writer
                .publish_prepared(&intent, &proposed)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), old);
        drop(reader);
        assert_eq!(
            writer.publish_prepared(&intent, &proposed).unwrap(),
            ClosedFencePublication::Durable
        );
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), proposed);
        assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), before);
        assert_eq!(fs::read(temp.path().join("fence")).unwrap(), fence_before);
        assert!(writer.publish_prepared(&intent, &proposed).is_err());
    }

    #[test]
    fn prepared_rejects_mismatched_independent_evidence_and_never_opens() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let before = fs::read(temp.path().join("state.1")).unwrap();
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        assert!(writer.publish_prepared(&intent, &proposed).is_err());
        assert_eq!(
            writer.publish_closed(&open, [9; 16]).unwrap(),
            ClosedFencePublication::Durable
        );
        for bad in [
            PreparedStateIntent {
                trust_sha256: [0; 32],
                ..intent.clone()
            },
            PreparedStateIntent {
                source_ledger_sha256: [0; 32],
                ..intent.clone()
            },
            PreparedStateIntent {
                ledger_sha256: [0; 32],
                ..intent.clone()
            },
            PreparedStateIntent {
                target_generation: 3,
                ..intent.clone()
            },
            PreparedStateIntent {
                target_manifest_sha256: [0; 32],
                ..intent.clone()
            },
        ] {
            assert!(writer.publish_prepared(&bad, &proposed).is_err());
        }
        assert!(writer
            .publish_prepared(&intent, &prepared_record(&temp, [8; 16]))
            .is_err());
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), before);
        assert_eq!(
            writer
                .publish_prepared_and_sync(&intent, &proposed, |_| Err(io::Error::other(
                    "fault at directory sync"
                )))
                .unwrap(),
            ClosedFencePublication::PublishedUnconfirmed
        );
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), proposed);
        assert!(matches!(
            FenceMarker::parse(&fs::read(temp.path().join("fence")).unwrap()).unwrap(),
            FenceMarker::Closed(_)
        ));
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 5);
    }

    #[test]
    fn new_writer_reconciles_both_sides_of_the_prepared_rename() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let acquire =
            || ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        let mut writer = acquire();
        writer.publish_closed(&open, [9; 16]).unwrap();
        drop(writer);
        let mut restarted = acquire();
        let wrong_sources = [
            PreparedStateIntent {
                source_ledger_sha256: [0; 32],
                ..intent.clone()
            },
            PreparedStateIntent {
                trust_sha256: [0; 32],
                ..intent.clone()
            },
        ];
        for wrong in &wrong_sources {
            assert!(restarted.observe_first_prepared(wrong).is_err());
        }
        assert_eq!(
            restarted.observe_first_prepared(&intent).unwrap(),
            PreparedStateObservation::ClosedBeforePrepared
        );
        assert_eq!(
            restarted
                .publish_prepared_and_sync(&intent, &proposed, |_| Err(io::Error::other(
                    "interrupted sync"
                )))
                .unwrap(),
            ClosedFencePublication::PublishedUnconfirmed
        );
        drop(restarted);
        let restarted = acquire();
        assert_eq!(
            restarted.observe_first_prepared(&intent).unwrap(),
            PreparedStateObservation::MatchingPrepared { seq: 3 }
        );
        for wrong in &wrong_sources {
            assert!(restarted.observe_first_prepared(wrong).is_err());
        }
        let mut wrong = intent.clone();
        wrong.ledger_sha256 = [0; 32];
        assert!(restarted.observe_first_prepared(&wrong).is_err());
        write_fixture_file(&temp, "state.0", b"unreadable canonical slot");
        assert!(restarted.observe_first_prepared(&intent).is_err());
        assert!(matches!(
            FenceMarker::parse(&fs::read(temp.path().join("fence")).unwrap()).unwrap(),
            FenceMarker::Closed(_)
        ));
    }

    #[test]
    fn activation_cgroup_events_distinguishes_empty_populated_and_ambiguous() {
        assert_eq!(parse_cgroup_population(b"populated 0\nfrozen 0\n").unwrap(),
            CgroupPopulation::Empty);
        assert_eq!(parse_cgroup_population(b"populated 1\nfrozen 1\n").unwrap(),
            CgroupPopulation::Populated);
        for bad in [
            b"".as_slice(), b"frozen 0\n", b"populated 0", b"populated 2\n",
            b"populated 0\npopulated 1\n", b"populated 0\npopulated 0\n",
            b"populated 0\nfrozen 0\nfrozen 1\n", b"populated 0\nunknown 0\n",
            b"populated 0\n\n",
        ] {
            assert!(parse_cgroup_population(bad).is_err());
        }
        let long = [b'x'; CGROUP_EVENTS_LIMIT as usize + 1];
        assert!(parse_cgroup_population(&long).is_err());
    }

    #[test]
    fn activation_cgroup_events_refuses_a_regular_filesystem_or_wrong_pin() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("cgroup.events"), b"populated 0\nfrozen 0\n").unwrap();
        let dir = File::open(temp.path()).unwrap();
        let pinned = identity(&dir.metadata().unwrap());
        assert_eq!(observe_cgroup_population(&dir, pinned).unwrap_err().to_string(),
            "retained object is not on cgroup v2");
        let wrong = FileIdentity { inode: pinned.inode ^ 1, ..pinned };
        assert_eq!(observe_cgroup_population(&dir, wrong).unwrap_err().to_string(),
            "cgroup directory does not match the retained identity");
    }

    #[test]
    fn provisioning_publishes_only_pinned_locks_and_never_admits() {
        let parent = tempfile::tempdir().unwrap();
        let file = File::open(parent.path()).unwrap();
        let gid = file.metadata().unwrap().gid();
        let EmptyLayoutPublication::Durable { layout, transaction_lock } =
            publish_empty_layout(&file, gid, test_uid(), File::sync_all).unwrap()
        else { panic!("expected durable layout"); };
        assert_ne!(layout.lock, transaction_lock);
        let dir = open_activation_at(&file, c"yrl-activation", layout, test_uid()).unwrap();
        transaction_file(&dir, gid, transaction_lock, test_uid()).unwrap();
        let roles = SharedActivationLock::acquire_owned_by(&dir, layout, test_uid()).unwrap();
        assert_eq!(roles.read_snapshot().unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(ServingCandidateRead::read_owned_by(&dir, layout, test_uid(), || {}).is_err());
        let target = parent.path().join("yrl-activation");
        assert_eq!(fs::read_dir(&target).unwrap().count(), 2);
        let old_lock = identity(&fs::metadata(target.join("activation.lock")).unwrap());
        assert_eq!(publish_empty_layout(&file, gid, test_uid(), File::sync_all).
            unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(identity(&fs::metadata(target.join("activation.lock")).unwrap()), old_lock);
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 1);
    }

    #[test]
    fn provisioning_does_not_replace_links_or_return_pins_after_sync_failure() {
        let parent = tempfile::tempdir().unwrap();
        let file = File::open(parent.path()).unwrap();
        let gid = file.metadata().unwrap().gid();
        let target = parent.path().join("yrl-activation");
        std::os::unix::fs::symlink("missing", &target).unwrap();
        assert_eq!(publish_empty_layout(&file, gid, test_uid(), File::sync_all)
            .unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_link(&target).unwrap(), std::path::Path::new("missing"));
        fs::remove_file(&target).unwrap();
        let result = publish_empty_layout(&file, gid, test_uid(), |_| {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }).unwrap();
        assert!(matches!(result, EmptyLayoutPublication::PublishedUnconfirmed));
        assert_eq!(fs::read_dir(&target).unwrap().count(), 2);
        assert!(!target.join("fence").exists());
        assert_eq!(publish_empty_layout(&file, gid, test_uid(), File::sync_all)
            .unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 1);
    }

    #[test]
    fn activation_layout_inspection_observes_only_existing_pinned_objects() {
        let d = tempfile::tempdir().unwrap();
        let parent = File::open(d.path()).unwrap();
        let gid = parent.metadata().unwrap().gid();
        let EmptyLayoutPublication::Durable { layout, transaction_lock } =
            publish_empty_layout(&parent, gid, test_uid(), File::sync_all).unwrap()
        else { panic!("fixture publication not confirmed") };
        let pins = InstalledPolicyPins { layout, transaction_lock, trust_policy_sha256: [0x55; 32] };
        inspect_existing_layout_at(&parent, pins, test_uid(), false).unwrap();
        let path = d.path().join("yrl-activation");
        assert_eq!(fs::read_dir(&path).unwrap().count(), 2);
        assert!(inspect_existing_layout_at(&parent, pins, test_uid(), true).is_err());
        assert!(!path.join("fence").exists());
        assert_eq!(fs::read(path.join("activation.lock")).unwrap(), Vec::<u8>::new());
        assert_eq!(fs::read(path.join("transaction.lock")).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn canonical_view_recheck_requires_same_trusted_directory() {
        let d = tempfile::tempdir().unwrap();
        let root = File::open(d.path()).unwrap();
        let path = d.path().join("configured");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        let retained = open_trusted_parents(root.try_clone().unwrap(), &[c"configured"], test_uid()).unwrap();
        assert_eq!(identity(&reopen_trusted_view(&root, &[c"configured"], &retained, test_uid(), false)
            .unwrap().metadata().unwrap()), identity(&retained.metadata().unwrap()));
        assert!(reopen_trusted_view(&root, &[c"configured"], &retained, test_uid(), true).is_err());
        fs::rename(&path, d.path().join("retained")).unwrap();
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        let observed = reopen_trusted_view(&root, &[c"configured"], &retained, test_uid(), false);
        assert_eq!(observed.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(d.path().join("retained").exists());
        assert!(path.exists());
    }

    #[test]
    fn canonical_walk_rejects_symlink_ancestors_and_writable_parents() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("var")).unwrap();
        fs::create_dir(temp.path().join("var/lib")).unwrap();
        fs::set_permissions(temp.path().join("var"), Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(temp.path().join("var/lib"), Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("var", temp.path().join("linked")).unwrap();
        let root = || File::open(temp.path()).unwrap();
        assert!(open_trusted_parents(root(), &[c"var", c"lib"], test_uid()).is_ok());
        assert!(open_trusted_parents(root(), &[c"linked", c"lib"], test_uid()).is_err());
        assert!(open_trusted_parents(root(), &[c"var/lib"], test_uid()).is_err());
        assert!(open_trusted_parents(root(), &[c".."], test_uid()).is_err());
        fs::set_permissions(temp.path().join("var/lib"), Permissions::from_mode(0o775)).unwrap();
        assert!(open_trusted_parents(root(), &[c"var", c"lib"], test_uid()).is_err());
    }

    #[test]
    fn canonical_leaf_checks_both_pins_and_never_recreates_missing_state() {
        let parent = tempfile::tempdir().unwrap();
        let (_, _, _, bogus) = fixture();
        let root = File::open(parent.path()).unwrap();
        assert!(open_activation_at(&root, c"yrl-activation", bogus, test_uid()).is_err());
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
        let path = parent.path().join("yrl-activation");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o750)).unwrap();
        let lock = path.join("activation.lock");
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, Permissions::from_mode(0o640)).unwrap();
        let metadata = fs::metadata(&path).unwrap();
        let expected = ExistingActivationLayout {
            directory: identity(&metadata),
            lock: identity(&fs::metadata(&lock).unwrap()),
            serving_gid: metadata.gid(),
        };
        let opened = open_activation_at(&root, c"yrl-activation", expected, test_uid()).unwrap();
        let flags = unsafe { libc::fcntl(opened.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        fs::rename(&lock, path.join("old-lock")).unwrap();
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, Permissions::from_mode(0o640)).unwrap();
        assert!(open_activation_at(&root, c"yrl-activation", expected, test_uid()).is_err());
        fs::rename(&path, parent.path().join("old-dir")).unwrap();
        std::os::unix::fs::symlink("old-dir", &path).unwrap();
        assert!(open_activation_at(&root, c"yrl-activation", expected, test_uid()).is_err());
    }

    #[test]
    fn drained_closed_preserves_prepared_and_changes_only_phase_and_sequence() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        writer.publish_closed(&open, [9; 16]).unwrap();
        let fence = fs::read(temp.path().join("fence")).unwrap();
        assert!(writer.publish_drained_closed(&intent).is_err());
        assert_eq!(
            writer.publish_prepared(&intent, &proposed).unwrap(),
            ClosedFencePublication::Durable
        );
        let older = fs::read(temp.path().join("state.0")).unwrap();
        let reader = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        assert_eq!(
            writer.publish_drained_closed(&intent).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(reader);
        let wrong = PreparedStateIntent {
            target_generation: 3,
            ..intent.clone()
        };
        assert!(writer.publish_drained_closed(&wrong).is_err());
        assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), older);
        assert_eq!(
            writer.publish_drained_closed(&intent).unwrap(),
            ClosedFencePublication::Durable
        );
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), proposed);
        assert_eq!(fs::read(temp.path().join("fence")).unwrap(), fence);
        let actual = fs::read(temp.path().join("state.0")).unwrap();
        let decode = |bytes: &[u8]| -> serde_json::Value {
            serde_json::from_slice(bytes.splitn(4, |b| *b == b'\n').last().unwrap()).unwrap()
        };
        let mut only = decode(&proposed);
        only["seq"] = 4.into();
        only["phase"] = "CLOSED".into();
        assert_eq!(decode(&actual), only);
        assert!(writer.publish_drained_closed(&intent).is_err());
        assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), actual);
    }

    #[test]
    fn activation_first_audit_h_observation_requires_independent_stopped_record() {
        use sha2::{Digest, Sha256};
        let (temp, dir, _lock, layout) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, layout, tx, test_uid()).unwrap();
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &proposed).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        let fence = fs::read(temp.path().join("fence")).unwrap();
        let closed = fs::read(temp.path().join("state.0")).unwrap();
        let mut shape: serde_json::Value = serde_json::from_slice(closed.splitn(4,
            |b| *b == b'\n').last().unwrap()).unwrap();
        shape["seq"] = 5.into();
        shape["phase"] = "OLD_STOPPED".into();
        shape["allowed_start"] = shape["target"].clone();
        let stopped = fixture_envelope("YRL-ACTIVATION-3", &shape);
        let pin: [u8; 32] = Sha256::digest(&stopped).into();
        let closed_pin = Sha256::digest(&closed).into();
        let inspect = |state: &[u8], expected, floor| observe_initial_audit_h_pair(
            &fence, [&closed, state], &source, &intent, closed_pin, expected, floor,
        );
        let floor = intent.retained_audit_floor;
        assert_eq!(inspect(&stopped, pin, floor).unwrap(), (5, intent.fence.source_epoch + 1));
        assert!(inspect(&proposed, pin, floor).is_err());
        let mut stale = pin;
        stale[0] ^= 1;
        assert!(inspect(&stopped, stale, floor).is_err());
        let mut other = shape.clone();
        other["audit_floor_seq"] = 17.into();
        other["audit_floor_sha256"] = hex::encode([0xab; 32]).into();
        let moved = fixture_envelope("YRL-ACTIVATION-3", &other);
        assert!(inspect(&moved, Sha256::digest(&moved).into(), floor).is_err());
        assert_eq!(fs::read(temp.path().join("fence")).unwrap(), fence);
        assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), closed);
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), proposed);
    }

    #[test]
    fn drained_recovery_requires_original_external_source_after_rotation() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let acquire =
            || ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        let mut writer = acquire();
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &proposed).unwrap();
        assert!(writer.observe_drained_closed(&intent, &source).is_err());
        writer.publish_drained_closed(&intent).unwrap();
        drop(writer);
        let restarted = acquire();
        assert_eq!(
            restarted.observe_drained_closed(&intent, &source).unwrap(),
            4
        );
        for wrong in [
            VerifiedActivationSource::test_evidence(2, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1),
            VerifiedActivationSource::test_evidence(1, [0xff; 32], [0xbb; 32], 1, 0, 0, 1),
            VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xff; 32], 1, 0, 0, 1),
            VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 2, 0, 0, 1),
            VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 1, 0, 1),
            VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 1, 1),
            VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 2),
        ] {
            assert!(restarted.observe_drained_closed(&intent, &wrong).is_err());
        }
        let mut wrong = intent.clone();
        wrong.fence.base_seq = 4;
        assert!(restarted.observe_drained_closed(&wrong, &source).is_err());
        assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), proposed);
    }

    #[test]
    fn activation_recovery_refuses_a_stale_independent_audit_floor() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let mut intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &proposed).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        assert_eq!(writer.observe_drained_closed(&intent, &source).unwrap(), 4);
        let artifacts = [c"fence", c"state.0", c"state.1"];
        let snapshot = || artifacts.map(|name| read_record(&dir, name, expected.serving_gid, test_uid()).unwrap());
        let before = snapshot();
        intent.retained_audit_floor = crate::activation_slot::RetainedAuditFloor::Checkpoint {
            sequence: 7_u64.try_into().unwrap(),
            digest: [0xaa; 32],
        };
        assert!(writer.observe_drained_closed(&intent, &source).is_err(),
                "CP2 recovery accepted local slots with an older Audit floor");
        assert_eq!(snapshot(), before);
    }

    #[test]
    fn activation_recovery_binds_both_the_sequence_and_digest_of_a_retained_floor() {
        use crate::activation_slot::RetainedAuditFloor;
        use sha2::{Digest, Sha256};
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let mut intent = prepared_intent(&open);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        for name in ["state.0", "state.1"] {
            let bytes = fs::read(temp.path().join(name)).unwrap();
            let mut slot: serde_json::Value =
                serde_json::from_slice(bytes.splitn(4, |b| *b == b'\n').last().unwrap()).unwrap();
            slot["audit_floor_seq"] = 7.into();
            slot["audit_floor_sha256"] = hex::encode([0xaa; 32]).into();
            let mut body = Vec::new();
            crate::activation_codec::canonical(&slot, &mut body).unwrap();
            let mut bytes = format!(
                "YRL-ACTIVATION-3\n{}\n{}\n",
                body.len(), hex::encode(Sha256::digest(&body)),
            ).into_bytes();
            bytes.extend_from_slice(&body);
            bytes.push(b'\n');
            write_fixture_file(&temp, name, &bytes);
        }
        let proposed = prepared_record(&temp, [9; 16]);
        let mut writer =
            ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        writer.publish_closed(&open, [9; 16]).unwrap();
        assert!(writer.publish_prepared(&intent, &proposed).is_err());
        intent.retained_audit_floor = RetainedAuditFloor::Checkpoint {
            sequence: 7_u64.try_into().unwrap(),
            digest: [0xaa; 32],
        };
        writer.publish_prepared(&intent, &proposed).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        assert_eq!(writer.observe_drained_closed(&intent, &source).unwrap(), 4);
        for (sequence, digest) in [(7_u64, [0xbb; 32]), (6, [0xaa; 32]), (8, [0xaa; 32])] {
            intent.retained_audit_floor = RetainedAuditFloor::Checkpoint {
                sequence: sequence.try_into().unwrap(),
                digest,
            };
            assert!(writer.observe_drained_closed(&intent, &source).is_err());
        }
    }

    #[test]
    fn activation_running_image_uses_executed_descriptor_and_exact_digest() {
        let proc_root = File::open("/proc").unwrap();
        let image = open_self_executable(&proc_root).unwrap();
        let metadata = image.metadata().unwrap();
        let separately_read = fs::read("/proc/self/exe").unwrap();
        assert_eq!(separately_read.len() as u64, metadata.len());
        let hash = *blake3::hash(&separately_read).as_bytes();
        let actual = verify_image_bytes(image, metadata.uid(), metadata.len(), hash);
        // Cargo launched with a private umask may build a 0700 test file.
        // Production still requires the installed daemon's 0755-type mode.
        assert_eq!(actual.is_ok(), metadata.mode() & 0o111 == 0o111);
        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path().join("package-image");
        let body = b"managed synthetic image";
        fs::write(&fixture, body).unwrap();
        let hash = *blake3::hash(body).as_bytes();
        let length = body.len() as u64;
        let mode = |value| fs::set_permissions(&fixture, std::os::unix::fs::PermissionsExt::from_mode(value)).unwrap();
        let candidate = || File::open(&fixture).unwrap();
        let uid = fs::metadata(&fixture).unwrap().uid();
        mode(0o700);
        assert!(verify_image_bytes(candidate(), uid, length, hash).is_err());
        mode(0o755);
        assert!(verify_image_bytes(candidate(), uid, length, hash).is_ok());
        let mut wrong = hash;
        wrong[0] ^= 1;
        assert!(verify_image_bytes(candidate(), uid, length, wrong).is_err());
        assert!(verify_image_bytes(candidate(), uid, length - 1, hash).is_err());
        assert!(verify_image_bytes(candidate(), uid ^ 1, length, hash).is_err());
        assert!(open_self_executable(&File::open(temp.path()).unwrap()).is_err());
    }

    #[test]
    fn activation_boot_observer_rejects_malformed_and_non_proc_objects() {
        let good = b"11223344-5566-7788-99aa-bbccddeeff00\n";
        let expected = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00];
        assert_eq!(parse_boot_id(good).unwrap(), expected);
        for bad in [
            b"00000000-0000-0000-0000-000000000000\n".as_slice(),
            b"11223344-5566-7788-99AA-bbccddeeff00\n",
            b"11223344-5566-7788-99aa-bbccddeeff00\n\n",
            b"11223344-5566-7788-99aa-bbccddeeff00",
        ] {
            assert!(parse_boot_id(bad).is_err());
        }
        let temp = tempfile::tempdir().unwrap();
        assert!(observe_boot_id(&File::open(temp.path()).unwrap()).is_err());
        let proc_root = File::open("/proc").unwrap();
        let actual = observe_boot_id(&proc_root).unwrap();
        assert_eq!(observe_boot_id(&proc_root).unwrap(), actual);
    }

    #[test]
    fn activation_process_stat_uses_exact_field_after_unescaped_comm() {
        let pid = std::num::NonZeroU32::new(72).unwrap();
        let middle = (4..=21).map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
        let record = |ticks: &str| format!("72 (work) name\n) R {middle} {ticks} 23\n");
        assert_eq!(parse_process_start_ticks(record("765").as_bytes(), pid).unwrap().get(), 765);
        for ticks in ["0", "-1", "+1", "18446744073709551616", ""] {
            assert!(parse_process_start_ticks(record(ticks).as_bytes(), pid).is_err());
        }
        let wrong_pid = std::num::NonZeroU32::new(73).unwrap();
        assert!(parse_process_start_ticks(record("765").as_bytes(), wrong_pid).is_err());
        assert!(parse_process_start_ticks(b"72 (worker) R 1 2\n", pid).is_err());
        let oversized = format!("72 ({} ) R {middle} 765 23\n", "a".repeat(4096));
        assert!(parse_process_start_ticks(oversized.as_bytes(), pid).is_err());
    }

    #[test]
    fn activation_process_observer_reads_real_procfs_and_rejects_regular_directory() {
        let proc_root = File::open("/proc").unwrap();
        let pid = std::num::NonZeroU32::new(std::process::id()).unwrap();
        let first = observe_process_start_ticks(&proc_root, pid).unwrap();
        assert_eq!(observe_process_start_ticks(&proc_root, pid).unwrap(), first);
        let temp = tempfile::tempdir().unwrap();
        assert!(observe_process_start_ticks(&File::open(temp.path()).unwrap(), pid).is_err());
    }

    #[test]
    fn activation_stop_window_retains_ex_and_does_not_reopen() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer = ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        assert!(writer.hold_drained_closed(&intent, &source).is_err());
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &prepared_record(&temp, [9; 16])).unwrap();
        assert!(writer.hold_drained_closed(&intent, &source).is_err());
        writer.publish_drained_closed(&intent).unwrap();
        let read = || ["fence", "state.0", "state.1"].map(|p| fs::read(temp.path().join(p)).unwrap());
        let before = read();
        let outstanding = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        assert_eq!(writer.hold_drained_closed(&intent, &source).err().unwrap().kind(), io::ErrorKind::WouldBlock);
        drop(outstanding);
        let wrong = PreparedStateIntent { ledger_sha256: [0; 32], ..intent.clone() };
        assert!(writer.hold_drained_closed(&wrong, &source).is_err());
        let window = writer.hold_drained_closed(&intent, &source).unwrap();
        assert_eq!(window.closed_sequence(), 4);
        assert!(matches!(SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert!(matches!(ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert_eq!(read(), before);
        drop(window);
        assert!(SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).is_ok());
        assert!(matches!(ServingCandidateRead::read_owned_by(&dir, expected, test_uid(), || {}),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
        assert_eq!(read(), before);
    }

    #[test]
    #[cfg(feature = "lab-local-prepare")]
    fn source_audit_closure_retention_never_reclassifies_existing_intent() {
        use crate::{auditlog::Journal, auditsegments::{verify_preparation_anchor, AnchorPoint, TrustAnchor}, auditsign::Sign};
        use sha2::{Digest, Sha256};
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5c; 32]);
        let public = key.public_key();
        let anchor = |created| {
            let bytes = TrustAnchor {
                created, key: public.to_bytes(),
                points: [Journal::Ordinary, Journal::Security].map(|journal| AnchorPoint {
                    journal, generation: 0, seq: None, hash: [0; 32],
                }),
            }.encode(&key).unwrap();
            verify_preparation_anchor(&bytes, &public, Sha256::digest(&bytes).into(), None).unwrap()
        };
        let prior = anchor(1);
        let other_prior = anchor(2);
        let proc_root = File::open("/proc").unwrap();
        for failure in ["none", "fsync", "replaced"] {
            let (temp, dir, _lock, layout) = fixture();
            let (tx, open) = install_bound_open(&temp);
            let intent = prepared_intent(&open);
            let proposed = prepared_record(&temp, [9; 16]);
            let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
            let mut writer = ClosedFenceWriter::acquire_owned_by(&dir, layout, tx, test_uid()).unwrap();
            writer.publish_closed(&open, [9; 16]).unwrap();
            writer.publish_prepared(&intent, &proposed).unwrap();
            writer.publish_drained_closed(&intent).unwrap();
            let mut window = writer.hold_drained_closed(&intent, &source).unwrap();
            let plan = StopCohortPlan {
                boot_id: observe_boot_id(&proc_root).unwrap(),
                roles: std::array::from_fn(|i| StopProcessPin {
                    pid: (10 + i as u32).try_into().unwrap(),
                    start_ticks: (20 + i as u64).try_into().unwrap(),
                    cgroup: FileIdentity { device: 1, inode: 30 + i as u64 },
                    manager_invocation_id: [1 + i as u8; 16],
                }),
                session_root: FileIdentity { device: 1, inode: 50 },
            };
            assert_eq!(window.retain_stop_plan(&proc_root, &plan).unwrap(), ClosedFencePublication::Durable);
            let pin = window.capture_stop_plan_pin(&proc_root, &plan).unwrap();
            let audit = ManagedUnitObservation {
                unit: [0; 64], main_pid: plan.roles[0].pid, invocation_id: plan.roles[0].manager_invocation_id,
            };
            let observed = |audit| SourceAuditClosureWindowObservation {
                plan: pin, closed_state_seq: window.closed_sequence(), audit,
            };
            let name = format!("lab-audit-source-closure-{}.json", hex::encode([9; 16]));
            let path = temp.path().join(&name);
            let state = || ["state.0", "state.1", "fence"].map(|file| fs::read(temp.path().join(file)).unwrap());
            let before = state();
            let mut wrong = audit;
            wrong.invocation_id[0] ^= 1;
            assert!(window.retain_source_audit_closure_intent_with(
                &proc_root, &plan, observed(wrong), &prior, |_| panic!("mismatched invocation must not publish")
            ).is_err());
            assert!(!path.exists());
            let exact = source_audit_closure_intent(observed(audit), &intent, &prior).unwrap();
            let published = window.retain_source_audit_closure_intent_with(
                &proc_root, &plan, observed(audit), &prior, |dir| {
                    match failure {
                        "fsync" => return Err(io::Error::other("fixture directory fsync failure")),
                        "replaced" => {
                            fs::rename(&path, temp.path().join("old-intent"))?;
                            write_fixture_file(&temp, &name, exact.canonical_bytes());
                        }
                        "none" => {}
                        _ => unreachable!(),
                    }
                    dir.sync_all()
                },
            ).unwrap();
            use SourceAuditClosureRetention::*;
            assert_eq!(published, if failure == "none" { Created(exact.digest()) } else { Unconfirmed });
            assert_eq!(fs::read(&path).unwrap(), exact.canonical_bytes());
            drop(window);
            let window = writer.hold_drained_closed(&intent, &source).unwrap();
            let observed = || SourceAuditClosureWindowObservation {
                plan: pin, closed_state_seq: window.closed_sequence(), audit,
            };
            assert_eq!(window.retain_source_audit_closure_intent_with(
                &proc_root, &plan, observed(), &prior, File::sync_all
            ).unwrap(), ExistingRequiresReconciliation(exact.digest()));
            assert!(window.retain_source_audit_closure_intent_with(
                &proc_root, &plan, observed(), &other_prior, |_| panic!("pre-existing intent must not be overwritten")
            ).is_err());
            assert_eq!(fs::read(path).unwrap(), exact.canonical_bytes());
            assert_eq!(state(), before);
        }
    }

    #[test]
    fn activation_stop_plan_pin_requires_same_inode_after_reacquiring_closed() {
        let (temp, dir, lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer = ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        let proc_root = File::open("/proc").unwrap();
        let plan = StopCohortPlan {
            boot_id: observe_boot_id(&proc_root).unwrap(),
            roles: std::array::from_fn(|i| StopProcessPin {
                pid: (10 + i as u32).try_into().unwrap(),
                start_ticks: (20 + i as u64).try_into().unwrap(),
                cgroup: FileIdentity { device: 1, inode: 30 + i as u64 },
                manager_invocation_id: [1 + i as u8; 16],
            }),
            session_root: FileIdentity { device: 1, inode: 32 },
        };
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &proposed).unwrap();
        writer.publish_drained_closed(&intent).unwrap();
        let first = {
            let mut window = writer.hold_drained_closed(&intent, &source).unwrap();
            assert!(window.capture_stop_plan_pin(&proc_root, &plan).is_err());
            assert_eq!(window.retain_stop_plan(&proc_root, &plan).unwrap(), ClosedFencePublication::Durable);
            window.capture_stop_plan_pin(&proc_root, &plan).unwrap()
        };
        // A separate observer can take EX while no short window is held.
        exclusive(&lock).unwrap();
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
        {
            let window = writer.hold_drained_closed(&intent, &source).unwrap();
            window.reconfirm_stop_plan_pin(&proc_root, &plan, first).unwrap();
            let mut changed_invocation = plan;
            changed_invocation.roles[2].manager_invocation_id = [0x99; 16];
            assert!(window.reconfirm_stop_plan_pin(&proc_root, &changed_invocation, first).is_err());
        }
        let name = format!("stop-{}.json", hex::encode([9; 16]));
        let path = temp.path().join(&name);
        let exact = fs::read(&path).unwrap();
        let record: serde_json::Value = serde_json::from_slice(&exact).unwrap();
        assert_eq!(record["kind"], "YRL-STOP-PLAN-2");
        assert_eq!(record["roles"]["executor"]["manager_invocation_id"], hex::encode(plan.roles[2].manager_invocation_id));
        let mut check = || {
            let window = writer.hold_drained_closed(&intent, &source)?;
            window.reconfirm_stop_plan_pin(&proc_root, &plan, first)?;
            Ok(window.closed_sequence())
        };
        let observed = inspect_retired_between_closed_checks(&mut check, || {
            // The outside sampler must not retain an activation EX lock.
            exclusive(&lock)?;
            assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
            Ok(())
        }, first).unwrap();
        assert_eq!(observed.closed_state_seq(), 4);
        assert_eq!(observed.plan_pin(), first);
        assert!(inspect_retired_between_closed_checks(&mut check, || {
            // Replace the same bytes at a different inode in the fixture.
            fs::rename(&path, temp.path().join("old-plan"))?;
            write_fixture_file(&temp, &name, &exact);
            Ok(())
        }, first).is_err());
        assert!(inspect_retired_between_closed_checks(check, || {
            panic!("external sampling must not run when the first plan check fails")
        }, first).is_err());
        assert_eq!(fs::read(path).unwrap(), exact);
    }

    #[test]
    fn activation_stop_plan_is_create_only_and_never_claims_old_stopped() {
        let (temp, dir, _lock, expected) = fixture();
        let (tx, open) = install_bound_open(&temp);
        let intent = prepared_intent(&open);
        let proposed = prepared_record(&temp, [9; 16]);
        let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
        let mut writer = ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        let proc_root = File::open("/proc").unwrap();
        let plan = StopCohortPlan {
            boot_id: observe_boot_id(&proc_root).unwrap(),
            roles: std::array::from_fn(|i| StopProcessPin {
                pid: (10 + i as u32).try_into().unwrap(),
                start_ticks: (20 + i as u64).try_into().unwrap(),
                cgroup: FileIdentity { device: 1, inode: 30 + i as u64 },
                manager_invocation_id: [1 + i as u8; 16],
            }),
            session_root: FileIdentity { device: 1, inode: 32 },
        };
        let path = temp.path().join(format!("stop-{}.json", hex::encode([9; 16])));
        writer.publish_closed(&open, [9; 16]).unwrap();
        writer.publish_prepared(&intent, &proposed).unwrap();
        assert!(writer.hold_drained_closed(&intent, &source).is_err());
        assert!(!path.exists());
        writer.publish_drained_closed(&intent).unwrap();
        let before = fs::read(temp.path().join("state.0")).unwrap();
        let mut window = writer.hold_drained_closed(&intent, &source).unwrap();
        // Model storage drift in the fixture, independent of any writer.
        write_fixture_file(&temp, "state.0", b"unreadable state");
        assert!(window.retain_stop_plan(&proc_root, &plan).is_err());
        assert!(!path.exists());
        drop(window);
        write_fixture_file(&temp, "state.0", &before);
        let mut window = writer.hold_drained_closed(&intent, &source).unwrap();
        let mut wrong_boot = plan;
        wrong_boot.boot_id[0] ^= 1;
        assert!(matches!(window.retain_stop_plan(&proc_root, &wrong_boot),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
        assert!(window.retain_stop_plan(&dir, &plan).is_err());
        assert!(!path.exists());
        let mut duplicate = plan;
        duplicate.roles[4] = plan.roles[0];
        assert!(window.retain_stop_plan(&proc_root, &duplicate).is_err());
        assert!(!path.exists());
        for invocation in [[0; 16], plan.roles[0].manager_invocation_id] {
            let mut invalid = plan;
            invalid.roles[4].manager_invocation_id = invocation;
            assert!(window.retain_stop_plan(&proc_root, &invalid).is_err());
            assert!(!path.exists());
        }
        // An older durable plan has no manager identity. Refuse it as
        // evidence rather than rewriting the only existing record.
        let mut v1: serde_json::Value = serde_json::from_slice(&stop_plan_bytes(
            window.closed_sequence(), &intent, &plan).unwrap()).unwrap();
        v1["kind"] = serde_json::json!("YRL-STOP-PLAN-1");
        for role in v1["roles"].as_object_mut().unwrap().values_mut() {
            role.as_object_mut().unwrap().remove("manager_invocation_id");
        }
        let mut v1_bytes = Vec::new();
        crate::activation_codec::canonical(&v1, &mut v1_bytes).unwrap();
        v1_bytes.push(b'\n');
        write_fixture_file(&temp, path.file_name().unwrap().to_str().unwrap(), &v1_bytes);
        assert!(window.retain_stop_plan(&proc_root, &plan).is_err());
        assert_eq!(fs::read(&path).unwrap(), v1_bytes);
        fs::remove_file(&path).unwrap(); // clear only this test fixture

        let interrupted = window.retain_stop_plan_with(&proc_root, &plan, |_| {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }).unwrap();
        assert_eq!(interrupted, ClosedFencePublication::PublishedUnconfirmed);
        let raw = fs::read(&path).unwrap();
        drop(window);
        drop(writer);
        let mut writer = ClosedFenceWriter::acquire_owned_by(&dir, expected, tx, test_uid()).unwrap();
        let old_inode = fs::metadata(&path).unwrap().ino();
        let mut window = writer.hold_drained_closed(&intent, &source).unwrap();
        assert_eq!(window.retain_stop_plan(&proc_root, &plan).unwrap(), ClosedFencePublication::Durable);
        let mut different_boot = plan;
        different_boot.boot_id[0] ^= 2;
        assert!(window.retain_stop_plan(&proc_root, &different_boot).is_err());
        assert_eq!(fs::metadata(&path).unwrap().ino(), old_inode);
        assert_eq!(fs::read(path).unwrap(), raw);
        assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), before);
        drop(window);
        assert_eq!(writer.observe_drained_closed(&intent, &source).unwrap(), 4);
    }

    #[test]
    fn independent_shared_guards_release_only_on_last_drop() {
        let (_temp, dir, writer, expected) = fixture();
        let a = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        let b = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        let flags = unsafe { libc::fcntl(a._lock.file().as_raw_fd(), libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(a._lock.file().as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && fd_flags >= 0);
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);
        assert_eq!(
            exclusive(&writer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(a);
        assert_eq!(
            exclusive(&writer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(b);
        exclusive(&writer).unwrap();
    }

    #[test]
    fn existing_writer_conflicts_without_waiting() {
        let (_temp, dir, writer, expected) = fixture();
        exclusive(&writer).unwrap();
        let err = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid())
            .err()
            .expect("an exclusive lock must block SH");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(writer);
        assert!(SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).is_ok());
    }

    #[test]
    fn absent_existing_lock_is_not_recreated() {
        let (temp, dir, _writer, expected) = fixture();
        let name = temp.path().join("activation.lock");
        fs::remove_file(&name).unwrap();
        let err = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid())
            .err()
            .expect("missing lock must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!name.exists());
    }

    fn record(temp: &tempfile::TempDir, name: &str, data: &[u8]) {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(temp.path().join(name))
            .unwrap();
        f.set_permissions(Permissions::from_mode(0o640)).unwrap();
        f.write_all(data).unwrap();
    }

    #[test]
    fn activation_flock_scope_release_with_duplicate_description() {
        let (temp, dir, observer, expected) = fixture();
        let independent = OpenOptions::new().create_new(true).write(true)
            .open(temp.path().join("independent.lock")).unwrap();
        for mode in [libc::LOCK_SH, libc::LOCK_EX] {
            let file = open_existing(&dir, expected, test_uid()).unwrap();
            // A dup has the same kernel open file description, as a descriptor
            // briefly retained by a forked process would. It grants no permit.
            let duplicate = file.try_clone().unwrap();
            let lease = HeldActivationFlock::acquire(file, mode).unwrap();
            assert_eq!(exclusive(&observer).unwrap_err().kind(), io::ErrorKind::WouldBlock);
            assert!(exclusive(&independent).is_ok());
            assert_eq!(unsafe { libc::flock(independent.as_raw_fd(), libc::LOCK_UN) }, 0);
            drop(lease);
            assert!(exclusive(&observer).is_ok(), "scope release must not depend on the last duplicate close");
            assert_eq!(unsafe { libc::flock(observer.as_raw_fd(), libc::LOCK_UN) }, 0);
            drop(duplicate);
        }
    }

    #[test]
    fn service_view_policy_is_required_at_acquisition_and_snapshot() {
        let (temp, dir, lock, expected) = fixture();
        let (_, _) = install_bound_open(&temp);
        assert_eq!(require_read_only_mount(&dir).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let before = ["fence", "state.0", "state.1"].map(|n| fs::read(temp.path().join(n)).unwrap());
        assert_eq!(SharedActivationLock::acquire_in_view(&dir, expected, test_uid(), true)
            .err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        assert!(exclusive(&lock).is_ok(), "refusal must not retain an SH lock");
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) }, 0);
        // The coordinator-private view still reads its pinned state. A
        // service lease must not lose its mount policy at the public reader.
        let mut guard = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        assert_eq!(guard.read_snapshot().unwrap().slots, [before[1].clone(), before[2].clone()]);
        guard.readonly = true; // synthetic policy check; no mount or service mutation
        assert_eq!(guard.read_snapshot().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        drop(guard);
        assert_eq!(["fence", "state.0", "state.1"].map(|n| fs::read(temp.path().join(n)).unwrap()), before);
        assert!(exclusive(&lock).is_ok());
    }

    #[test]
    fn record_reader_requires_complete_stable_observation() {
        use std::io::{Seek, SeekFrom};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("record");
        fs::write(&path, b"synthetic state").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        let mut file = File::open(&path).unwrap();
        let before = file.metadata().unwrap();
        assert_eq!(read_record_bytes(&file).unwrap(), b"synthetic state");
        file.seek(SeekFrom::Start(1)).unwrap();
        assert_eq!(read_record_bytes(&file).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(same_record_metadata(&before, &file.metadata().unwrap()));
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let changed = file.metadata().unwrap();
        // Metadata comparison must distinguish a changed observation.
        assert_ne!(before.mode(), changed.mode());
        assert!(!same_record_metadata(&before, &changed));
        fs::write(&path, b"different-length synthetic state").unwrap();
        assert!(!same_record_metadata(&before, &file.metadata().unwrap()));
        assert_eq!(read_record_bytes(&File::open(&path).unwrap()).unwrap(), b"different-length synthetic state");
    }

    #[test]
    fn snapshot_requires_all_bounded_records_and_never_creates_a_slot() {
        let (temp, dir, _writer, expected) = fixture();
        let guard = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        record(&temp, "fence", b"fixture fence");
        record(&temp, "state.0", b"fixture zero");
        assert_eq!(
            guard.read_snapshot().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!temp.path().join("state.1").exists());
        record(&temp, "state.1", &vec![b'x'; MAX_ACTIVATION_RECORD + 1]);
        assert!(guard
            .read_snapshot()
            .unwrap_err()
            .to_string()
            .contains("read limit"));
        fs::remove_file(temp.path().join("state.1")).unwrap();
        record(&temp, "state.1", &vec![b'x'; MAX_ACTIVATION_RECORD]);
        let result = guard.read_snapshot().unwrap();
        assert_eq!(result.fence, b"fixture fence");
        assert_eq!(result.slots[0], b"fixture zero");
        assert_eq!(result.slots[1].len(), MAX_ACTIVATION_RECORD);
    }

    #[test]
    fn snapshot_keeps_the_other_slot_error_in_file_order() {
        let (temp, dir, _writer, expected) = fixture();
        let guard = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        record(&temp, "fence", b"fixture marker");
        record(&temp, "state.0", b"not a CP0.3 record");
        record(
            &temp,
            "state.1",
            include_bytes!("../tests/fixtures/rev009_cp03_bootstrap.txt"),
        );
        let [even, odd] = guard.read_snapshot().unwrap().individual_slot_records();
        assert_eq!(even, Err(SlotError::Syntax(SyntaxError::Envelope)));
        assert_eq!(odd.unwrap().seq, 1);
    }

    #[test]
    fn normal_fence_publication_during_snapshot_refuses_mixed_view() {
        let (temp, dir, _writer, expected) = fixture();
        let guard = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        record(&temp, "fence", b"fixture open");
        record(&temp, "state.0", b"fixture zero");
        record(&temp, "state.1", b"fixture one");
        record(&temp, "closing", b"fixture closed");
        let fault = guard
            .read_snapshot_after_slots(|| {
                // The coordinator may publish CLOSED before acquiring EX.
                // Here the bytes are illustrative only; no action is admitted.
                fs::rename(temp.path().join("closing"), temp.path().join("fence")).unwrap();
            })
            .unwrap_err();
        assert!(fault.to_string().contains("fence changed"));
        assert_eq!(guard.read_snapshot().unwrap().fence, b"fixture closed");
    }

    #[test]
    fn incorrect_expected_identity_or_permissions_are_refused() {
        let (_temp, dir, lock, expected) = fixture();
        let wrong = ExistingActivationLayout {
            lock: FileIdentity {
                inode: expected.lock.inode ^ 1,
                ..expected.lock
            },
            ..expected
        };
        assert!(SharedActivationLock::acquire_owned_by(&dir, wrong, test_uid()).is_err());
        let wrong_dir = ExistingActivationLayout {
            directory: FileIdentity {
                inode: expected.directory.inode ^ 1,
                ..expected.directory
            },
            ..expected
        };
        assert!(SharedActivationLock::acquire_owned_by(&dir, wrong_dir, test_uid()).is_err());
        lock.set_permissions(Permissions::from_mode(0o660)).unwrap();
        assert!(SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).is_err());
        assert_eq!(lock.metadata().unwrap().mode() & 0o777, 0o660);
    }

    #[test]
    fn activation_manager_ready_requires_success_and_no_job_beyond_the_exact_pid() {
        let name = ManagedServiceRole::Audit.systemd_unit();
        let identity = "Id=yrl-audit.service\nLoadState=loaded\nMainPID=123\nControlPID=0\nControlGroup=/system.slice/yrl-audit.service\nInvocationID=0123456789abcdef0123456789abcdef\n";
        let ready = "ActiveState=active\nSubState=running\nResult=success\nJob=\n";
        let sample = format!("{identity}{ready}");
        let verified = decode_manager_ready_unit(name, sample.as_bytes()).unwrap();
        assert_eq!(verified, decode_manager_unit(name, identity.as_bytes()).unwrap());
        for (old, new) in [
            ("ActiveState=active", "ActiveState=activating"),
            ("SubState=running", "SubState=start"),
            ("Result=success", "Result=timeout"),
            ("Job=\n", "Job=12\n"),
            ("ControlPID=0", "ControlPID=789"),
            ("MainPID=123", "MainPID=0"),
            ("/system.slice/yrl-audit.service", "/system.slice/yrl-executor.service"),
        ] {
            let mismatch = sample.replace(old, new);
            assert!(decode_manager_ready_unit(name, mismatch.as_bytes()).is_err());
        }
        assert!(decode_manager_ready_unit(name, identity.as_bytes()).is_err());
        assert!(decode_manager_ready_unit(name, format!("{sample}Job=\n").as_bytes()).is_err());
    }


    #[test]
    #[ignore = "requires an offline Debian guest and the disposable Type=notify test unit"]
    fn activation_manager_ready_follows_the_real_notify_transition() {
        use std::{io::Write, path::Path, time::{Duration, Instant}};
        let base = Path::new("/run/bsi-rev009-managed-ready");
        let outer = fs::read_link(base.join("outer-net")).unwrap();
        assert_ne!(fs::read_link("/proc/self/ns/net").unwrap(), outer);
        let unit = c"bsi-rev009-managed-ready.service";
        let proc = File::open("/proc").unwrap();
        let cgroups = File::open("/sys/fs/cgroup").unwrap();
        let observation = decode_manager_unit(unit, &read_local_manager_unit(unit).unwrap()).unwrap();
        let cgroup = open_dir_at(&open_dir_at(&cgroups, c"system.slice").unwrap(), unit).unwrap();
        let group = identity(&cgroup.metadata().unwrap());
        let pid = observation.main_pid();
        let retained = retain_stop_process(&proc, observe_boot_id(&proc).unwrap(),
            pid, observe_process_start_ticks(&proc, pid).unwrap()).unwrap();
        let observe_ready = || retained.verify_pinned_ready_invocation(
            &cgroups, unit, None, group, observation.invocation_id(),
        );
        assert_eq!(retained.verify_pinned_invocation(&cgroups, unit, None, group,
            observation.invocation_id(), || read_local_manager_unit(unit)).unwrap(), observation);
        assert!(observe_ready().is_err(), "MainPID before READY is not sufficient");
        fs::OpenOptions::new().write(true).create_new(true).open(base.join("notify")).unwrap()
            .write_all(b"fixture-ready").unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match observe_ready() {
                Ok(live) => {
                    assert_eq!(live.main_pid(), observation.main_pid());
                    assert_eq!(live.invocation_id(), observation.invocation_id());
                    break;
                }
                Err(err) if Instant::now() < deadline => { drop(err); std::thread::sleep(Duration::from_millis(50)); }
                Err(err) => panic!("test unit did not become ready: {err}"),
            }
        }
        assert!(!retained.exited().unwrap());
    }


    #[test]
    fn activation_audit_h_no_dispatch_from_an_existing_or_unconfirmed_intent() {
        use crate::{activation_slot::RetainedAuditFloor, audit::AuditService,
            auditsegments::{TrustAnchor, verify_preparation_anchor}};
        use sha2::{Digest, Sha256};
        let audit_dir = tempfile::tempdir().unwrap();
        let audit = AuditService::open(audit_dir.path(), 100).unwrap();
        let key = audit.verifying_key();
        let anchor = audit.trust_anchor().unwrap();
        let old = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
        let prior = RetainedAuditFloor::Checkpoint {
            sequence: std::num::NonZeroU64::new(old.seq.unwrap()).unwrap(), digest: old.hash,
        };
        let checked = verify_preparation_anchor(&anchor, &key, Sha256::digest(&anchor).into(),
            Some((old.seq.unwrap(), old.hash))).unwrap();
        drop(audit);

        for fail_sync in [false, true] {
            let (temp, dir, _lock, layout) = fixture();
            let (tx, open) = install_bound_open(&temp);
            let source = VerifiedActivationSource::test_evidence(1, [0xaa; 32], [0xbb; 32], 1, 0, 0, 1);
            let intent = prepared_intent(&open);
            let acquire = || ClosedFenceWriter::acquire_owned_by(&dir, layout, tx, test_uid()).unwrap();
            let mut writer = acquire();
            writer.publish_closed(&open, [9; 16]).unwrap();
            writer.publish_prepared(&intent, &prepared_record(&temp, [9; 16])).unwrap();
            writer.publish_drained_closed(&intent).unwrap();
            let closed = fs::read(temp.path().join("state.0")).unwrap();
            let mut shape: serde_json::Value = serde_json::from_slice(closed.splitn(4,
                |b| *b == b'\n').last().unwrap()).unwrap();
            shape["seq"] = 5.into();
            shape["phase"] = "OLD_STOPPED".into();
            shape["allowed_start"] = shape["target"].clone();
            shape["audit_floor_seq"] = old.seq.unwrap().into();
            shape["audit_floor_sha256"] = hex::encode(old.hash).into();
            let stopped = fixture_envelope("YRL-ACTIVATION-3", &shape);
            let proc = File::open("/proc").unwrap();
            let expected = InitialAuditHExpectation {
                boot: observe_boot_id(&proc).unwrap(),
                closed_sha256: Sha256::digest(&closed).into(),
                stopped_sha256: Sha256::digest(&stopped).into(),
                stopped_audit_floor: prior,
            };
            let name = format!("audit-intent-{}.json", hex::encode(intent.fence.transaction_id));
            let path = temp.path().join(&name);
            assert!(writer.retain_audit_h_intent_with(&proc, &source, &intent, expected,
                &checked, File::sync_all).is_err());
            assert!(!path.exists());
            // Only the fixture can install a synthetic OLD_STOPPED slot.
            write_fixture_file(&temp, "state.1", &stopped);
            let prior_receipt = format!("audit-receipt-{}.json", hex::encode([9; 16]));
            write_fixture_file(&temp, &prior_receipt, b"synthetic object requiring explicit reconciliation");
            assert!(writer.retain_audit_h_intent_with(&proc, &source, &intent, expected,
                &checked, File::sync_all).is_err());
            assert!(!path.exists());
            fs::remove_file(temp.path().join(prior_receipt)).unwrap();
            let retained = writer.retain_audit_h_intent_with(&proc, &source, &intent, expected,
                &checked, |directory| if fail_sync {
                    Err(io::Error::from_raw_os_error(libc::EIO))
                } else { directory.sync_all() }).unwrap();
            let bytes = fs::read(&path).unwrap();
            match retained {
                AuditHIntentRetention::Created(intent) if !fail_sync => assert_eq!(intent.canonical_bytes(), bytes),
                AuditHIntentRetention::Unconfirmed if fail_sync => (),
                unexpected => panic!("unexpected initial intent result: {unexpected:?}"),
            }
            let original_inode = fs::metadata(&path).unwrap().ino();
            drop(writer);
            let mut writer = acquire();
            let resumed = match writer.retain_audit_h_intent_with(&proc, &source, &intent, expected,
                &checked, File::sync_all).unwrap() {
                AuditHIntentRetention::ExistingRequiresReconciliation(intent) => {
                    assert_eq!(intent.canonical_bytes(), bytes);
                    intent
                }
                unexpected => panic!("restart cannot treat existing intent as fresh: {unexpected:?}"),
            };
            if !fail_sync {
                // Real synthetic append/checkpoint, outside the activation
                // EX scope. Capture the fixture's independent endpoint.
                let audit_writer = crate::audit::AuditHFixtureWriter::open_existing(
                    audit_dir.path(), &checked, resumed.clone(), crate::auditsegments::RotationPolicy::default(),
                ).unwrap();
                assert_eq!(audit_writer.publish().unwrap(), old.seq.unwrap() + 1);
                let base = audit_dir.path().join("audit");
                let pin = crate::auditsegments::ActiveCheckpointPin {
                    generation: old.generation,
                    active_sha256: Sha256::digest(fs::read(base.join("security.active")).unwrap()).into(),
                    head_sha256: Sha256::digest(fs::read(base.join("security.head")).unwrap()).into(),
                };
                let crate::activation_audit_h::AuditHReceiptWindow::Observed(proof) =
                    resumed.observe_retained_interval(&base, &checked, pin, &key).unwrap()
                else { panic!("checkpointed fixture event must be proven"); };
                let receipt = temp.path().join(format!("audit-receipt-{}.json", hex::encode([9; 16])));
                assert!(writer.observe_audit_h_state_candidate_with(&proc, &source, &intent,
                    expected, &checked, &proof).is_err());
                assert_eq!(writer.retain_verified_audit_h_receipt_with(&proc, &source, &intent,
                    expected, &checked, &proof, |_| Err(io::Error::from_raw_os_error(libc::EIO))).unwrap(),
                    ClosedFencePublication::PublishedUnconfirmed);
                let published = fs::read(&receipt).unwrap();
                let inode = fs::metadata(&receipt).unwrap().ino();
                drop(writer);
                writer = acquire();
                assert_eq!(writer.retain_verified_audit_h_receipt_with(&proc, &source, &intent,
                    expected, &checked, &proof, File::sync_all).unwrap(), ClosedFencePublication::Durable);
                assert_eq!(fs::read(&receipt).unwrap(), published);
                assert_eq!(fs::metadata(&receipt).unwrap().ino(), inode);
                let next = writer.observe_audit_h_state_candidate_with(&proc, &source, &intent,
                    expected, &checked, &proof).unwrap();
                assert_eq!(next.sequence(), 6);
                assert!(next.envelope().starts_with(b"YRL-ACTIVATION-4\n"));
                assert!(crate::activation_slot::SlotRecord::parse(next.envelope()).is_err());
                let payload: serde_json::Value = serde_json::from_slice(
                    next.envelope().splitn(4, |b| *b == b'\n').last().unwrap()).unwrap();
                assert_eq!(payload["phase"], "AUDIT_H");
                assert!(payload.get("ack").is_none());
                assert!(payload.get("audit_floor_seq").is_none());
                assert_eq!(payload["audit_floor"]["sequence"], proof.terminal_coverage().0);
                assert_eq!(payload["audit_receipt"]["sequence"], proof.event().sequence);
                assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), closed);
                assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), stopped);
                assert!(writer.observe_published_audit_h_state_with(&proc, &intent, expected,
                    &checked, &proof).is_err());
                // Actual fsync/temp/rename path on synthetic state. The
                // directory sync is injected as inconclusive after rename.
                assert_eq!(writer.publish_audit_h_v4_fixture(&proc, &source, &intent,
                    expected, &checked, &proof, |_| Err(io::Error::from_raw_os_error(libc::EIO))).unwrap(),
                    ClosedFencePublication::PublishedUnconfirmed);
                assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), next.envelope());
                let applied_inode = fs::metadata(temp.path().join("state.0")).unwrap().ino();
                drop(writer);
                writer = acquire();
                let actual = writer.observe_published_audit_h_state_with(&proc, &intent, expected,
                    &checked, &proof).unwrap();
                assert_eq!(actual.envelope(), next.envelope());
                #[cfg(feature = "lab-local-prepare")]
                {
                    let pinned: [u8; 32] = Sha256::digest(actual.envelope()).into();
                    writer.check_lab_audited_predecessor(
                        &proc, &intent, expected, &checked, &proof, pinned).unwrap();
                    assert!(writer.check_lab_audited_predecessor(
                        &proc, &intent, expected, &checked, &proof, [0; 32]).is_err());
                    assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), next.envelope());
                    assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), stopped);
                    assert_eq!(fs::read(&receipt).unwrap(), published);
                    assert_eq!(fs::metadata(temp.path().join("state.0")).unwrap().ino(), applied_inode);

                    // Model an authoritative phase mismatch using the fixture's
                    // already-valid prior CLOSED slot, not malformed IPC data.
                    write_fixture_file(&temp, "state.0", &closed);
                    assert!(writer.check_lab_audited_predecessor(
                        &proc, &intent, expected, &checked, &proof, pinned).is_err());
                    assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), closed);
                    assert_eq!(fs::read(&receipt).unwrap(), published);
                    write_fixture_file(&temp, "state.0", next.envelope());
                }
                assert!(writer.inspect_prior_boot_audit_h_state_with(&proc, &intent, expected,
                    &checked, &proof).is_err(), "same-boot observation cannot be labeled historical");
                if let Some(reboot) = prior_boot_fixture_root() {
                    persist_prior_boot_fixture(&reboot, temp.path(), &base, &anchor,
                        expected, pin, next.envelope());
                }
                assert!(writer.publish_audit_h_v4_fixture(&proc, &source, &intent,
                    expected, &checked, &proof, File::sync_all).is_err());
                assert_eq!(fs::metadata(temp.path().join("state.0")).unwrap().ino(), applied_inode);
                assert!(writer.observe_audit_h_state_candidate_with(&proc, &source, &intent,
                    expected, &checked, &proof).is_err());
                let mut damaged = next.envelope().to_vec();
                *damaged.last_mut().unwrap() = b' ';
                write_fixture_file(&temp, "state.0", &damaged);
                assert!(writer.observe_published_audit_h_state_with(&proc, &intent, expected,
                    &checked, &proof).is_err());
                assert_eq!(fs::read(temp.path().join("state.0")).unwrap(), damaged);
                write_fixture_file(&temp, "state.0", &closed);
                write_fixture_file(&temp, receipt.file_name().unwrap().to_str().unwrap(), b"different fixture receipt");
                assert!(writer.retain_verified_audit_h_receipt_with(&proc, &source, &intent,
                    expected, &checked, &proof, File::sync_all).is_err());
                assert_eq!(fs::read(&receipt).unwrap(), b"different fixture receipt");
                assert!(writer.observe_audit_h_state_candidate_with(&proc, &source, &intent,
                    expected, &checked, &proof).is_err());
            }
            assert_eq!(fs::metadata(&path).unwrap().ino(), original_inode);
            assert_eq!(fs::read(temp.path().join("state.1")).unwrap(), stopped);
            write_fixture_file(&temp, &name, b"wrong retained intent");
            assert!(writer.retain_audit_h_intent_with(&proc, &source, &intent, expected,
                &checked, File::sync_all).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"wrong retained intent");
        }
    }


    fn prior_boot_fixture_root() -> Option<std::path::PathBuf> {
        let path = std::path::PathBuf::from(std::env::var_os("BSI_AUDIT_H_REBOOT_ROOT")?);
        assert_eq!(path.parent(), Some(std::path::Path::new("/var/tmp")));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("bsi-audit-v4-reboot-")
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_dir() && meta.uid() == test_uid() && meta.mode() & 0o7777 == 0o700);
        Some(path)
    }

    fn persist_prior_boot_fixture(root: &std::path::Path, state: &std::path::Path,
        base: &std::path::Path, anchor: &[u8], expected: InitialAuditHExpectation,
        pin: crate::auditsegments::ActiveCheckpointPin, envelope: &[u8],
    ) {
        use sha2::{Digest, Sha256};
        let target = root.join("activation");
        let audit = root.join("audit");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o750)).unwrap();
        fs::create_dir(&audit).unwrap();
        fs::set_permissions(&audit, Permissions::from_mode(0o700)).unwrap();
        let copy = |source: &std::path::Path, destination: &std::path::Path, name: &str| {
            let from = source.join(name);
            let meta = fs::symlink_metadata(&from).unwrap();
            assert!(meta.is_file() && meta.nlink() == 1);
            let into = destination.join(name);
            assert!(!into.exists());
            fs::copy(&from, &into).unwrap();
            File::open(into).unwrap().sync_all().unwrap();
        };
        let tx = hex::encode([9; 16]);
        for name in ["activation.lock", "transaction.lock", "state.0", "state.1", "fence"] {
            copy(state, &target, name);
        }
        for name in [format!("audit-intent-{tx}.json"), format!("audit-receipt-{tx}.json")] {
            copy(state, &target, &name);
        }
        // Public material and test records only. Never copy sign.key.
        for name in ["lock", "root.pub", "sign.pub", "ordinary.active", "security.active",
            "ordinary.log", "ordinary.head", "security.log", "security.head", "key-transitions.log"]
        {
            if fs::symlink_metadata(base.join(name)).is_ok() { copy(base, &audit, name); }
        }
        let prior = match expected.stopped_audit_floor {
            crate::activation_slot::RetainedAuditFloor::Checkpoint { sequence, digest } =>
                serde_json::json!({"sequence":sequence.get(), "hash":hex::encode(digest)}),
            _ => panic!("reboot fixture requires an existing checkpoint"),
        };
        let data = serde_json::json!({
            "boot":hex::encode(expected.boot), "closed":hex::encode(expected.closed_sha256),
            "stopped":hex::encode(expected.stopped_sha256), "prior":prior,
            "anchor":hex::encode(anchor), "anchor_sha":hex::encode(Sha256::digest(anchor)),
            "terminal": {"generation":pin.generation, "active":hex::encode(pin.active_sha256),
                "head":hex::encode(pin.head_sha256)},
            "published":hex::encode(Sha256::digest(envelope)),
        });
        let file = root.join("fixture.json");
        assert!(!file.exists());
        fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
        for path in [&file, &target, &audit, root] {
            File::open(path).unwrap().sync_all().unwrap();
        }
        println!("AUDIT_V4_REBOOT_FIXTURE_DURABLE");
    }

    #[test]
    #[ignore = "read back an explicitly staged synthetic V4 publication after a real offline guest reboot"]
    fn activation_audit_h_prior_boot_readback_cannot_qualify_the_new_boot() {
        use crate::{activation_codec::ClaimedServingTuple,
            activation_slot::RetainedAuditFloor,
            auditsegments::{ActiveCheckpointPin, verify_preparation_anchor}};
        let root = prior_boot_fixture_root().expect("explicit disposable fixture root");
        let path = root.join("activation");
        let audit = root.join("audit");
        assert!(!audit.join("sign.key").exists(), "private key is not part of readback");
        let data: serde_json::Value = serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
        let hex32 = |key: &serde_json::Value| -> [u8; 32] {
            hex::decode(key.as_str().unwrap()).unwrap().try_into().unwrap()
        };
        let boot: [u8; 16] = hex::decode(data["boot"].as_str().unwrap()).unwrap().try_into().unwrap();
        let proc = File::open("/proc").unwrap();
        let current = observe_boot_id(&proc).unwrap();
        assert_ne!(boot, current, "the offline guest must really reboot");
        let prior_seq = std::num::NonZeroU64::new(data["prior"]["sequence"].as_u64().unwrap()).unwrap();
        let prior_hash = hex32(&data["prior"]["hash"]);
        let expected = InitialAuditHExpectation {
            boot, closed_sha256: hex32(&data["closed"]), stopped_sha256: hex32(&data["stopped"]),
            stopped_audit_floor: RetainedAuditFloor::Checkpoint { sequence: prior_seq, digest: prior_hash },
        };
        let anchor = hex::decode(data["anchor"].as_str().unwrap()).unwrap();
        let key = crate::auditlog::load_verifying_key(&root).unwrap();
        let checked = verify_preparation_anchor(&anchor, &key, hex32(&data["anchor_sha"]),
            Some((prior_seq.get(), prior_hash))).unwrap();
        let pin = ActiveCheckpointPin { generation: data["terminal"]["generation"].as_u64().unwrap(),
            active_sha256: hex32(&data["terminal"]["active"]), head_sha256: hex32(&data["terminal"]["head"]) };
        let fence_bytes = fs::read(path.join("fence")).unwrap();
        let FenceMarker::Closed(fence) = FenceMarker::parse(&fence_bytes).unwrap() else { panic!("must remain closed"); };
        let intent = prepared_intent(&ClaimedServingTuple { base_seq: fence.base_seq, epoch: fence.source_epoch,
            generation: fence.source_generation, manifest_sha256: fence.source_manifest_sha256,
            transaction_id: None });
        let write_intent = crate::activation_audit_h::prepare(&intent,
            InitialAuditHObservation { state_seq: 5, candidate_epoch: 2 }, expected, &checked).unwrap();
        let crate::activation_audit_h::AuditHReceiptWindow::Observed(proof) =
            write_intent.observe_retained_interval(&audit, &checked, pin, &key).unwrap()
        else { panic!("old exact proof must remain readable"); };
        let dir = File::open(&path).unwrap();
        let dmeta = dir.metadata().unwrap();
        let pin_layout = ExistingActivationLayout { directory: identity(&dmeta),
            lock: identity(&fs::metadata(path.join("activation.lock")).unwrap()), serving_gid: dmeta.gid() };
        let tx = identity(&fs::metadata(path.join("transaction.lock")).unwrap());
        let coordinator = ClosedFenceWriter::acquire_owned_by(&dir, pin_layout, tx, test_uid()).unwrap();
        let original_slots = ["state.0", "state.1"].map(|name| fs::read(path.join(name)).unwrap());
        assert!(coordinator.observe_published_audit_h_state_with(&proc, &intent, expected, &checked, &proof).is_err());
        let readback = coordinator.inspect_prior_boot_audit_h_state_with(&proc, &intent, expected, &checked, &proof).unwrap();
        assert_eq!(readback, PriorBootAuditHObservation {
            historical_boot: boot, observed_boot: current, state_sequence: 6,
            state_sha256: hex32(&data["published"]),
        });
        assert_eq!(["state.0", "state.1"].map(|name| fs::read(path.join(name)).unwrap()), original_slots);
        assert_eq!(fs::read(path.join("fence")).unwrap(), fence_bytes);
        println!("AUDIT_V4_READBACK_PRESERVED_CLOSED_AFTER_REAL_REBOOT");
    }

}
