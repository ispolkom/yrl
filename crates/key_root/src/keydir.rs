//! The key directory (`~/.yandi_keys`) and the files in it: opened only if they are really ours and private.
use crate::error::{KeyRootError, Result};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

pub struct KeyDir {
    path: PathBuf,
}

impl KeyDir {
    /// Create the directory 0700, or accept an existing one that is a real directory of this user. A directory that is only too
    /// open (0755 is what earlier versions left) is tightened to 0700; anything else strange — a link, another owner, not a
    /// directory — is refused and left alone.
    pub fn open(path: impl Into<PathBuf>) -> Result<KeyDir> {
        let path = path.into();
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid() {
                    return Err(KeyRootError::PermissionDenied);
                }
                if meta.mode() & 0o077 != 0 {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                DirBuilder::new().mode(0o700).create(&path)?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(KeyDir { path })
    }

    /// Exclusive guard for a complete key-store operation.
    /// The stable lock file is never removed by the library.
    pub(crate) fn transaction_lock(&self) -> Result<fs::File> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let path = self.file(".key-root.lock");

        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(
                libc::O_NOFOLLOW |
                libc::O_CLOEXEC |
                libc::O_NONBLOCK
            )
            .open(&path)?;

        let meta = file.metadata()?;

        if !meta.is_file()
            || meta.uid() != euid()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
        {
            return Err(KeyRootError::PermissionDenied);
        }

        #[cfg(test)]
        let test_deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(100);
        loop {
            let rc = unsafe {
                libc::flock(
                    file.as_raw_fd(),
                    libc::LOCK_EX | libc::LOCK_NB
                )
            };

            if rc == 0 {
                break;
            }

            let error = std::io::Error::last_os_error();

            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }

            if error.kind() == std::io::ErrorKind::WouldBlock {
                #[cfg(test)]
                if std::time::Instant::now() < test_deadline {
                    // A sibling test may have forked while this test held a
                    // lock. The child briefly retains that open description.
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                return Err(KeyRootError::Refused(
                    "another key-store operation is running"
                ));
            }

            return Err(error.into());
        }

        // Confirm that the name still refers to the locked inode.
        let current = fs::symlink_metadata(&path)?;

        if current.dev() != meta.dev()
            || current.ino() != meta.ino()
            || !current.is_file()
            || current.nlink() != 1
            || current.uid() != euid()
            || current.mode() & 0o077 != 0
        {
            return Err(KeyRootError::PermissionDenied);
        }

        Ok(file)
    }

    // A persistent transaction marker contains no secrets.
    #[cfg(test)]
    fn pending_path(&self) -> PathBuf {
        self.file(".key-root.pending")
    }

    pub(crate) fn ensure_clean(&self) -> Result<()> {
        crate::transaction::verify_clean(self)
    }

    // These methods must be called while holding the
    // exclusive transaction guard.
    #[cfg(test)]
    pub(crate) fn begin_pending(&self) -> Result<()> {
        self.ensure_clean()?;

        crate::atomic::create_new_file(
            &self.pending_path(),
            b"YRL KEY ROOT PENDING 1\n",
        )
    }

    #[cfg(test)]
    pub(crate) fn finish_pending(&self) -> Result<()> {
        fs::remove_file(self.pending_path())?;

        if crate::atomic::sync_parent(
            &self.pending_path()
        ).is_err() {
            // Best effort to restore the refusal marker.
            let _ = self.begin_pending();

            return Err(KeyRootError::Refused(
                "transaction completion uncertain; local recovery required"
            ));
        }

        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    pub fn auth_file(&self) -> PathBuf {
        self.file("auth.json")
    }

    pub fn identity_file(&self, port: u16) -> PathBuf {
        self.file(&format!("node_identity_{port}.json"))
    }

    /// Names of any identity-like files here (for any port, including backups), so that "nothing found" can be told from "something
    /// I cannot open".
    pub fn identity_artifacts(&self) -> Vec<String> {
        let mut found = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("node_identity_") {
                    found.push(name);
                }
            }
        }
        found.sort();
        found
    }
}

/// Read a private key file through a no-follow descriptor and verify the
/// opened inode still has the same safe directory entry.
pub(crate) fn read_private_file(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != euid()
        || meta.mode() & 0o077 != 0 || meta.len() > 1 << 20
        || current.dev() != meta.dev() || current.ino() != meta.ino()
    {
        return Err(KeyRootError::PermissionDenied);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() { return Err(KeyRootError::Corrupt); }
    Ok(bytes)
}

#[cfg(test)]
mod rev006_lock_tests {
    use super::*;

    #[test]
    fn independent_instances_cannot_overlap() {
        let d = tempfile::tempdir().unwrap();

        let first = KeyDir::open(d.path()).unwrap();
        let second = KeyDir::open(d.path()).unwrap();

        let guard = first.transaction_lock().unwrap();

        assert!(matches!(
            second.transaction_lock(),
            Err(KeyRootError::Refused(_))
        ));

        drop(guard);

        assert!(second.transaction_lock().is_ok());
    }

    #[test]
    fn lock_inode_remains_stable() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let path = dir.file(".key-root.lock");

        let guard = dir.transaction_lock().unwrap();

        let inode = fs::metadata(&path).unwrap().ino();

        drop(guard);

        let _next = dir.transaction_lock().unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().ino(),
            inode
        );
    }

    #[test]
    fn public_lock_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let path = dir.file(".key-root.lock");

        fs::write(&path, b"").unwrap();

        fs::set_permissions(
            &path,
            fs::Permissions::from_mode(0o666)
        ).unwrap();

        assert!(matches!(
            dir.transaction_lock(),
            Err(KeyRootError::PermissionDenied)
        ));
    }

    #[test]
    fn symbolic_lock_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let target = dir.file("unrelated");

        fs::write(&target, b"unchanged").unwrap();

        std::os::unix::fs::symlink(
            &target,
            dir.file(".key-root.lock")
        ).unwrap();

        assert!(dir.transaction_lock().is_err());

        assert_eq!(
            fs::read(&target).unwrap(),
            b"unchanged"
        );
    }

    #[test]
    fn multiply_linked_lock_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let guard = dir.transaction_lock().unwrap();
        drop(guard);

        fs::hard_link(
            dir.file(".key-root.lock"),
            dir.file("extra-link")
        ).unwrap();

        assert!(matches!(
            dir.transaction_lock(),
            Err(KeyRootError::PermissionDenied)
        ));
    }

    #[test]
    fn separate_directories_are_independent() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();

        let first = KeyDir::open(a.path()).unwrap();
        let second = KeyDir::open(b.path()).unwrap();

        let _one = first.transaction_lock().unwrap();
        let _two = second.transaction_lock().unwrap();
    }
}

#[cfg(test)]
mod rev008_lock_inheritance_tests {
    use super::*;

    #[test]
    fn a_forked_child_retains_flock_until_it_exits() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();
        let guard = dir.transaction_lock().unwrap();
        let mut pipe = [0; 2];
        assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                libc::close(pipe[0]);
                libc::write(pipe[1], b"x".as_ptr().cast(), 1);
                libc::pause();
                libc::_exit(0);
            }
        }
        unsafe { libc::close(pipe[1]); }
        let mut ready = [0u8; 1];
        assert_eq!(unsafe { libc::read(pipe[0], ready.as_mut_ptr().cast(), 1) }, 1);
        unsafe { libc::close(pipe[0]); }
        drop(guard);
        let inherited = matches!(dir.transaction_lock(), Err(KeyRootError::Refused(_)));
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        assert!(inherited, "the inherited open file description holds flock");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match dir.transaction_lock() {
                Ok(_) => break,
                Err(KeyRootError::Refused(_)) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("SIGKILL did not release the inherited flock: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod rev008_partial_read_tests {
    use super::*;

    #[test]
    fn hardlinked_key_file_is_not_a_recovery_source() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();
        crate::atomic::create_new_file(&dir.auth_file(), b"private").unwrap();
        fs::hard_link(dir.auth_file(), dir.file("another-link")).unwrap();
        assert!(read_private_file(&dir.auth_file()).is_err());
        assert!(crate::atomic::backup_copy(&dir.auth_file(), "unsafe").is_err());
    }

    #[test]
    fn status_refuses_a_pending_transaction() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();
        let guard = dir.transaction_lock().unwrap();
        dir.begin_pending().unwrap();
        drop(guard);

        let result = crate::unlock::status(&dir, 1234);
        assert!(result.auth.is_err());
        assert!(result.identity.is_err());
    }

    #[test]
    fn direct_identity_load_refuses_a_pending_transaction() {
        use crate::identity_store::{load_identity, seal_identity_v3, IdentityMaterial, OpenContext};
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();
        let root = [7u8; 32];
        let identity = IdentityMaterial {
            address: [1; 32],
            public_key: [2; 32],
            signing_public_key: [3; 32],
            created_at: "test".into(),
            private_key: zeroize::Zeroizing::new([4; 32]),
            signing_private_key: zeroize::Zeroizing::new([5; 32]),
        };
        crate::atomic::create_new_file(&dir.identity_file(1234), &seal_identity_v3(&root, &identity)).unwrap();
        crate::transaction::adopt_fixture(&dir);
        let machine = crate::FixedMachine("test".into());
        let ctx = OpenContext { machine: &machine, env_password: None, root: Some(&root) };
        assert!(load_identity(&dir, 1234, &ctx).is_ok());
        let guard = dir.transaction_lock().unwrap();
        dir.begin_pending().unwrap();
        drop(guard);
        assert!(load_identity(&dir, 1234, &ctx).is_err());
    }

    #[test]
    fn login_verification_refuses_a_pending_transaction() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();
        let machine = crate::FixedMachine("test-machine".into());
        let device = crate::FileDeviceKey::new(dir.file("device.key"));
        crate::login::create_keys(&dir, &machine, &device, "test-password", "test-recovery-phrase",
            crate::KdfParams { memory_kib: 32, iterations: 1, parallelism: 1 }, &crate::KdfPolicy::for_tests()).unwrap();
        assert_eq!(crate::login::verify_login_in(&dir, "test-password"), Ok(true));
        let guard = dir.transaction_lock().unwrap();
        dir.begin_pending().unwrap();
        drop(guard);
        assert!(crate::login::verify_login_in(&dir, "test-password").is_err());
    }
}

#[cfg(test)]
mod rev006_pending_tests {
    use super::*;

    #[test]
    fn unfinished_transaction_survives_reopen() {
        let d = tempfile::tempdir().unwrap();

        {
            let dir = KeyDir::open(d.path()).unwrap();
            let _guard = dir.transaction_lock().unwrap();

            dir.begin_pending().unwrap();

            assert!(dir.ensure_clean().is_err());
        }

        let reopened = KeyDir::open(d.path()).unwrap();
        // Another test can fork while this test holds the guard. That child
        // briefly retains the inherited flock until exec closes the fd.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let _guard = loop {
            match reopened.transaction_lock() {
                Ok(guard) => break guard,
                Err(KeyRootError::Refused(_)) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("cannot reacquire completed test transaction: {e}"),
            }
        };

        assert!(matches!(
            reopened.ensure_clean(),
            Err(KeyRootError::Refused(_))
        ));
    }

    #[test]
    fn completed_transaction_allows_next_operation() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let _guard = dir.transaction_lock().unwrap();

        dir.begin_pending().unwrap();
        dir.finish_pending().unwrap();

        assert!(dir.ensure_clean().is_ok());

        dir.begin_pending().unwrap();
        dir.finish_pending().unwrap();
    }

    #[test]
    fn pending_marker_cannot_be_overwritten() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let _guard = dir.transaction_lock().unwrap();

        dir.begin_pending().unwrap();

        let original = fs::read(dir.pending_path())
            .unwrap();

        assert!(dir.begin_pending().is_err());

        assert_eq!(
            fs::read(dir.pending_path()).unwrap(),
            original
        );
    }

    #[test]
    fn malformed_marker_requires_recovery() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let _guard = dir.transaction_lock().unwrap();

        fs::write(dir.pending_path(), b"").unwrap();

        assert!(dir.ensure_clean().is_err());
    }

    #[test]
    fn marker_has_private_permissions() {
        let d = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(d.path()).unwrap();

        let _guard = dir.transaction_lock().unwrap();

        dir.begin_pending().unwrap();

        let meta = fs::metadata(dir.pending_path())
            .unwrap();

        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
        assert_eq!(meta.uid(), euid());
    }
}

#[cfg(test)]
mod rev006_process_tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    #[ignore]
    fn process_worker() {
        let path = std::env::var_os(
            "REV006_TEST_DIRECTORY"
        ).expect("test directory");

        let stage = std::env::var(
            "REV006_TEST_STAGE"
        ).unwrap();

        let dir = KeyDir::open(
            PathBuf::from(path)
        ).unwrap();

        let _guard = dir.transaction_lock().unwrap();

        dir.begin_pending().unwrap();

        if stage == "published" || stage == "completed" {
            crate::atomic::create_new_file(
                &dir.file("synthetic-data"),
                b"synthetic payload",
            ).unwrap();
        }

        if stage == "completed" {
            dir.finish_pending().unwrap();
        }

        fs::write(
            dir.file("worker-ready"),
            b"ready",
        ).unwrap();

        loop {
            std::thread::sleep(
                Duration::from_millis(100)
            );
        }
    }

    fn check_interruption(stage: &str) {
        let d = tempfile::tempdir().unwrap();

        let dir = KeyDir::open(d.path()).unwrap();

        let mut child = Command::new(
            std::env::current_exe().unwrap()
        )
        .args([
            "--exact",
            "keydir::rev006_process_tests::process_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("REV006_TEST_DIRECTORY", d.path())
        .env("REV006_TEST_STAGE", stage)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

        let deadline =
            Instant::now() + Duration::from_secs(10);

        while !dir.file("worker-ready").exists() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("worker exited early: {status}");
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("worker readiness timeout");
            }

            std::thread::sleep(
                Duration::from_millis(10)
            );
        }

        let competing = dir.transaction_lock();
        let refused = matches!(
            competing,
            Err(KeyRootError::Refused(_))
        );

        child.kill().unwrap();

        let status = child.wait().unwrap();

        use std::os::unix::process::ExitStatusExt;

        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(refused);

        let reopened = KeyDir::open(d.path()).unwrap();

        let _guard = reopened.transaction_lock().unwrap();

        assert_eq!(
            reopened.ensure_clean().is_ok(),
            stage == "completed"
        );

        if stage == "marker" {
            assert!(!reopened.file("synthetic-data").exists());
        } else {
            assert_eq!(
                fs::read(
                    reopened.file("synthetic-data")
                ).unwrap(),
                b"synthetic payload"
            );
        }
    }

    #[test]
    fn interruption_after_marker_publication() {
        check_interruption("marker");
    }

    #[test]
    fn interruption_after_data_publication() {
        check_interruption("published");
    }

    #[test]
    fn interruption_after_transaction_completion() {
        check_interruption("completed");
    }
}
