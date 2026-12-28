//! Test-only execution of two already-built inspection programs. No
//! production launcher, protocol, selector or service action is added.
use super::*;
use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(super) struct Images {
    pub old: std::path::PathBuf,
    pub next: std::path::PathBuf,
}
impl Images {
    pub fn from_fixture() -> Option<Self> {
        match (std::env::var_os("CP2_REVIEW_OLD"), std::env::var_os("CP2_REVIEW_NEXT")) {
            (None, None) => None,
            (Some(old), Some(next)) => Some(Self { old: old.into(), next: next.into() }),
            _ => panic!("both independently built fixture inputs are required"),
        }
    }
}

struct ReadonlyBind(std::path::PathBuf);
impl ReadonlyBind {
    fn new(source: &Path, target: &Path) -> Self {
        assert!(Command::new("/usr/bin/mount").arg("--bind").arg(source).arg(target)
            .status().unwrap().success());
        let this = Self(target.into());
        assert!(Command::new("/usr/bin/mount").args(["-o", "remount,bind,ro"]).arg(target)
            .status().unwrap().success());
        this
    }
}
impl Drop for ReadonlyBind {
    fn drop(&mut self) {
        let cleaned = Command::new("/usr/bin/umount").arg(&self.0)
            .status().is_ok_and(|s| s.success());
        if !std::thread::panicking() { assert!(cleaned); }
    }
}

pub(super) fn observe(
    fixture: &Path, selected: &str, artifact: &yrl::update::VerifiedStableCoordinatorRelease,
    expected: Option<&str>, changed_boot: bool,
) -> ([u8; 32], Vec<u8>) {
    assert!(matches!(selected, "incumbent" | "coordinator"));
    let root = tempfile::tempdir_in("/var/tmp").unwrap();
    let input = root.path().join("input");
    let proc = root.path().join("proc");
    std::fs::create_dir(&input).unwrap();
    std::fs::create_dir(&proc).unwrap();
    for lib in [
        "/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libm.so.6", "/lib/x86_64-linux-gnu/libgcc_s.so.1",
    ] {
        let dest = root.path().join(lib.trim_start_matches('/'));
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::copy(lib, dest).unwrap();
    }
    let _root_readonly = ReadonlyBind::new(root.path(), root.path());
    let _inputs = ReadonlyBind::new(fixture, &input);
    let _proc = ReadonlyBind::new(Path::new("/proc"), &proc);
    assert!(!root.path().join("run").exists());
    let path = input.join(selected).join("artifacts/yrl-activation-coordinator");
    let f = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path).unwrap();
    let mode = (f.metadata().unwrap().mode()) & 0o7777;
    assert_eq!(mode, 0o755);
    let (length, expected_digest) = artifact.artifact();
    assert!(length > 0 && length <= 32 * 1024 * 1024);
    let fingerprint = || {
        use std::os::unix::fs::FileExt;
        let meta = f.metadata().unwrap();
        assert!(meta.is_file() && meta.nlink() == 1 && meta.len() == length);
        let mut buf = [0; 65536];
        let mut hasher = blake3::Hasher::new();
        let mut offset = 0;
        while offset < length {
            let count = usize::try_from((length-offset).min(buf.len() as u64)).unwrap();
            f.read_exact_at(&mut buf[..count], offset).unwrap();
            hasher.update(&buf[..count]);
            offset += count as u64;
        }
        let digest = *hasher.finalize().as_bytes();
        assert_eq!(digest, expected_digest);
        (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec(), digest)
    };
    let before = fingerprint();
    let c_root = CString::new(root.path().as_os_str().as_bytes()).unwrap();
    let fd = f.as_raw_fd();
    let cap_last: libc::c_ulong = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap").unwrap()
        .trim().parse().unwrap();
    assert!(cap_last < 64);
    let mut command = Command::new("/bin/false");
    command.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // Isolated fixture only. CAP_SYS_CHROOT and CAP_SETPCAP are dropped,
    // with every other capability, before the exact ELF is dispatched.
    unsafe {
        command.pre_exec(move || {
            #[repr(C)]
            struct CapHeader { version: u32, pid: i32 }
            let header = CapHeader { version: 0x2008_0522, pid: 0 };
            let data = [[0u32; 3]; 2];
            if libc::chroot(c_root.as_ptr()) != 0 || libc::chdir(c"/".as_ptr()) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0
            { return Err(io::Error::last_os_error()); }
            for cap in 0..=cap_last {
                if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::syscall(libc::SYS_capset, &header, &data) != 0 {
                return Err(io::Error::last_os_error());
            }
            let argv = [
                c"yrl-update-fixture".as_ptr(), c"inspect-bootstrap-maintenance".as_ptr(),
                c"/input/trust".as_ptr(), c"/input/install".as_ptr(), c"/input/ledger".as_ptr(),
                c"/input/coordinator".as_ptr(), c"/input/layout".as_ptr(),
                c"/input/original-open".as_ptr(), c"/input/retained-pins".as_ptr(),
                std::ptr::null(),
            ];
            let envp = [std::ptr::null::<libc::c_char>()];
            libc::syscall(libc::SYS_execveat, fd, c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
            Err(io::Error::last_os_error())
        });
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("signed inspection fixture exceeded its deadline");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.stdout.len() <= 512 && out.stderr.len() <= 512);
    assert_eq!(before, fingerprint(), "opened artifact changed across observation");
    if let Some(line) = expected {
        assert!(out.status.success(), "{selected}: {out:?}");
        assert!(out.stderr.is_empty());
        let boot_line = if changed_boot { "current boot differs from the original maintenance boot\n" } else { "" };
        assert_eq!(out.stdout, format!("{line}\n{boot_line}read-only inspection; no launch, durability confirmation or selector write\n").as_bytes());
    } else {
        assert_eq!(out.status.code(), Some(1), "{selected}: {out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"error: original OPEN fence differs from its independent pin\n");
    }
    (before.6, out.stdout)
}
