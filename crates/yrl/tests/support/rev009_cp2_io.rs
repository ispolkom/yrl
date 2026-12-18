//! Linux-only test fixture for pinned-directory I/O. Not a product API.
use super::{fence, *};
use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

const FENCE: &CStr = c"fence";
const EVEN: &CStr = c"state.0";
const ODD: &CStr = c"state.1";
const GATE: &CStr = c"activation.lock";
const STAGING: &CStr = c".stage";

struct FixtureDir(File);

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl FixtureDir {
    // The test supplies an already-trusted directory location. This does
    // not validate ancestors or define cross-UID production ownership.
    fn open(path: &Path) -> io::Result<Self> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let m = dir.metadata()?;
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err(invalid("expected private fixture directory"));
        }
        Ok(Self(dir))
    }

    fn file(&self, name: &CStr, flags: i32) -> io::Result<File> {
        // name is always one of the fixed leaf names above.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o600 as libc::mode_t,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let f = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let m = f.metadata()?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o777 != 0o600
        {
            return Err(invalid("expected private fixture file"));
        }
        Ok(f)
    }

    fn read(&self, name: &CStr) -> io::Result<Vec<u8>> {
        let f = self.file(name, libc::O_RDONLY)?;
        let mut bytes = Vec::new();
        f.take((MAX_RECORD + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RECORD {
            return Err(invalid("record exceeds the read limit"));
        }
        Ok(bytes)
    }

    // Test writer: one writer, controlled temporary directory, no
    // concurrency contract for publication and no automatic recovery.
    fn publish(&self, name: &CStr, bytes: &[u8]) -> io::Result<()> {
        if ![FENCE, EVEN, ODD].contains(&name) || bytes.len() > MAX_RECORD {
            return Err(invalid("invalid fixture publication"));
        }
        let mut staging = self.file(STAGING, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let dir = self.0.as_raw_fd();
        let before_rename = (|| {
            staging.write_all(bytes)?;
            staging.sync_all()?;
            if self.read(STAGING)? != bytes {
                return Err(invalid("staging readback differs"));
            }
            if unsafe { libc::renameat(dir, STAGING.as_ptr(), dir, name.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if before_rename.is_err() {
            unsafe { libc::unlinkat(dir, STAGING.as_ptr(), 0) };
            return before_rename;
        }
        // Once rename succeeded, an error is not proof of rollback.
        self.0.sync_all()?;
        if self.read(name)? != bytes {
            return Err(invalid("published bytes differ on readback"));
        }
        Ok(())
    }

    fn snapshot(&self, after_preflight: impl FnOnce()) -> io::Result<fence::FenceObservation> {
        self.snapshot_with(after_preflight, |f, slots| {
            fence::observe(Some(f), slots).map_err(|_| invalid("inconsistent fence and slots"))
        })
    }

    fn snapshot_with<T>(
        &self,
        after_preflight: impl FnOnce(),
        examine: impl FnOnce(&[u8], [Option<&[u8]>; 2]) -> io::Result<T>,
    ) -> io::Result<T> {
        let closed = |f| -> io::Result<bool> {
            Ok(parse_envelope(f, fence::FENCE_MAGIC, fence::fence_shape)
                .map_err(|_| invalid("invalid fixture fence"))?["mode"]
                == "CLOSED")
        };
        let pre = self.read(FENCE)?;
        if closed(&pre)? {
            return examine(&pre, [None, None]);
        }
        after_preflight();
        let lock = self.file(GATE, libc::O_RDONLY)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Reopen by name under SH: do not compare preflight bytes or reopen
        // slots after releasing the lock. The callback remains fixture-only.
        let current = self.read(FENCE)?;
        let result = if closed(&current)? {
            examine(&current, [None, None])
        } else {
            let even = self.read(EVEN)?;
            let odd = self.read(ODD)?;
            examine(&current, [Some(&even), Some(&odd)])
        };
        drop(lock);
        result
    }
}

fn fixture() -> (tempfile::TempDir, FixtureDir) {
    let path = tempfile::tempdir().unwrap();
    std::fs::set_permissions(path.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = FixtureDir::open(path.path()).unwrap();
    (path, dir)
}

fn prepared() -> (tempfile::TempDir, FixtureDir, Vec<u8>, Vec<u8>) {
    let (path, dir) = fixture();
    dir.file(GATE, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
        .unwrap();
    let old = bootstrap();
    let mut new = old.clone();
    new["seq"] = Value::from(2);
    dir.publish(ODD, &envelope(&bytes(&old))).unwrap();
    dir.publish(EVEN, &envelope(&bytes(&new))).unwrap();
    let f = serde_json::json!({"base_seq":2, "epoch":1, "generation":new["serving"],
        "transaction_id":null, "mode":"OPEN"});
    let open = encode_envelope(fence::FENCE_MAGIC, &bytes(&f));
    let mut f = f;
    f["mode"] = Value::from("CLOSED");
    f["transaction_id"] = Value::from("c".repeat(32));
    let closed = encode_envelope(fence::FENCE_MAGIC, &bytes(&f));
    dir.publish(FENCE, &open).unwrap();
    (path, dir, open, closed)
}

#[test]
fn reads_a_complete_synthetic_snapshot_and_requires_evidence() {
    let (_path, dir, open, _) = prepared();
    assert_eq!(dir.read(FENCE).unwrap(), open);
    assert_eq!(
        dir.snapshot(|| {}).unwrap(),
        fence::FenceObservation::OpenTupleNeedsExternalEvidence
    );
}

#[test]
fn reopened_name_observes_closed_between_preflight_and_lock() {
    let (_path, dir, _, closed) = prepared();
    let result = dir
        .snapshot(|| dir.publish(FENCE, &closed).unwrap())
        .unwrap();
    assert_eq!(result, fence::FenceObservation::ClosedMarker);
    assert_eq!(
        dir.snapshot(|| panic!("CLOSED stops before lock")).unwrap(),
        fence::FenceObservation::ClosedMarker
    );
}

#[test]
fn exclusive_lock_prevents_structural_read_until_released() {
    let (_path, dir, _, _) = prepared();
    let exclusive = dir.file(GATE, libc::O_RDWR).unwrap();
    assert_eq!(
        unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        dir.snapshot(|| {}).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(exclusive);
    assert_eq!(
        dir.snapshot(|| {}).unwrap(),
        fence::FenceObservation::OpenTupleNeedsExternalEvidence
    );
}

#[test]
fn missing_inconsistent_and_oversized_fixture_records_stop() {
    let (_path, dir) = fixture();
    assert_eq!(
        dir.snapshot(|| {}).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let (_path, dir, _, _) = prepared();
    let before = dir.read(EVEN).unwrap();
    let oversize = vec![b'x'; MAX_RECORD + 1];
    assert!(dir.publish(EVEN, &oversize).is_err());
    assert_eq!(dir.read(EVEN).unwrap(), before);
    let mut f = dir.file(EVEN, libc::O_WRONLY | libc::O_TRUNC).unwrap();
    f.write_all(&oversize).unwrap();
    assert_eq!(
        dir.snapshot(|| {}).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn evidence_fixture_is_examined_under_sh_and_cannot_override_reopened_closed() {
    use super::external_evidence::{compare, external_bootstrap, Finding};
    let (_path, dir, _, closed) = prepared();
    let proof = external_bootstrap();
    let evaluate = |f: &[u8], slots: [Option<&[u8]>; 2]| {
        let competing = dir.file(GATE, libc::O_RDWR).unwrap();
        assert_ne!(
            unsafe { libc::flock(competing.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        compare(Some(f), slots, 42, &proof).map_err(|_| invalid("incoherent external fixture"))
    };
    assert_eq!(
        dir.snapshot_with(|| {}, evaluate).unwrap(),
        Finding::CoherentFixtureNotAdmission
    );
    assert_eq!(
        dir.snapshot_with(|| dir.publish(FENCE, &closed).unwrap(), evaluate)
            .unwrap(),
        Finding::Closed
    );
}

#[test]
#[ignore = "subprocess fixture: invoked explicitly by activation_lock_stays_with_parent_after_exec"]
fn exec_observer_child() {
    use std::env;
    let path = env::var_os("YRL_TEST_CP2_EXEC_PATH").expect("fixture path must be supplied");
    // Sample the inherited descriptor table before opening anything
    // ourselves: an upcoming open of the same fixture can reuse a slot.
    let inherited = ["DIR", "LOCK"].map(|name| {
        let n: i32 = env::var(format!("YRL_TEST_CP2_EXEC_{name}_FD"))
            .unwrap()
            .parse()
            .unwrap();
        match std::fs::metadata(format!("/proc/self/fd/{n}")) {
            Ok(m) => Some((m.dev(), m.ino())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => panic!("descriptor inspection failed: {e}"),
        }
    });
    let dir = FixtureDir::open(Path::new(&path)).unwrap();
    let lock = dir.file(GATE, libc::O_RDONLY).unwrap();
    for (observed, reference) in inherited.into_iter().zip([&dir.0, &lock]) {
        let wanted = reference.metadata().unwrap();
        assert_ne!(observed, Some((wanted.dev(), wanted.ino())));
    }
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1,
        "an independent child open must not acquire EX under the parent's SH"
    );
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    println!("CP2_EXEC_OBSERVER_CONFIRMED");
}

#[test]
fn activation_lock_stays_with_parent_after_exec() {
    use std::{env, process::Command};
    let (path, dir, _, _) = prepared();
    let reader = dir.file(GATE, libc::O_RDONLY).unwrap();
    assert_eq!(unsafe { libc::flock(reader.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) }, 0);
    for fd in [&dir.0, &reader] {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }
    let output = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "linux_io::exec_observer_child", "--nocapture"])
        .env_clear()
        .env("YRL_TEST_CP2_EXEC_PATH", path.path())
        .env("YRL_TEST_CP2_EXEC_DIR_FD", dir.0.as_raw_fd().to_string())
        .env("YRL_TEST_CP2_EXEC_LOCK_FD", reader.as_raw_fd().to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line == "CP2_EXEC_OBSERVER_CONFIRMED"
                    || line.ends_with(" ... CP2_EXEC_OBSERVER_CONFIRMED")),
        "child did not finish its descriptor and lock checks: {:?}",
        output
    );
    let writer = dir.file(GATE, libc::O_RDWR).unwrap();
    assert_eq!(
        unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    drop(reader);
    assert_eq!(
        unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
}

#[test]
fn remaining_independent_holder_prevents_writer_after_first_reader_leaves() {
    let (_path, dir, _, _) = prepared();
    let first = dir.file(GATE, libc::O_RDONLY).unwrap();
    let second = dir.file(GATE, libc::O_RDONLY).unwrap();
    for reader in [&first, &second] {
        assert_eq!(
            unsafe { libc::flock(reader.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) },
            0
        );
    }
    let writer = dir.file(GATE, libc::O_RDWR).unwrap();
    drop(first);
    assert_eq!(
        unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        -1
    );
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    drop(second);
    assert_eq!(
        unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
}
