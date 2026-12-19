//! CP2 read-only access to the already provisioned activation lock.
//!
//! The caller supplies an independently pinned layout and a directory
//! descriptor from the trusted bootstrap. This module does not select
//! that authority, create state, parse either slot, or admit any action.
use std::fs::{File, Metadata};
use std::io;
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

/// Values obtained from an independent trusted bootstrap, not learned by
/// reading the same files at the moment of acquisition.
#[derive(Clone, Copy, Debug)]
pub struct ExistingActivationLayout {
    pub directory: FileIdentity,
    pub lock: FileIdentity,
    pub serving_gid: u32,
}

/// Holds one independent shared lock until dropped. It is not a permit to
/// serve or to update. The caller must not let forked helpers retain it.
pub struct SharedActivationLock<'a> {
    _lock: File,
    _directory: &'a File,
}

impl<'a> SharedActivationLock<'a> {
    /// Acquire SH without waiting or creating a lock. A validated inode
    /// is still not authority: the caller must check fence and slots
    /// under the guard, and keep it for the full dependent operation.
    pub fn acquire(directory: &'a File, expected: ExistingActivationLayout) -> io::Result<Self> {
        Self::acquire_owned_by(directory, expected, 0)
    }

    fn acquire_owned_by(
        directory: &'a File,
        expected: ExistingActivationLayout,
        owner_uid: u32,
    ) -> io::Result<Self> {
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
        let lock = open_existing(directory, expected, owner_uid)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }

        // Reopen by name under SH: do not hand back success on an inode
        // detached while it was being acquired. This never repairs it.
        drop(open_existing(directory, expected, owner_uid)?);
        Ok(Self {
            _lock: lock,
            _directory: directory,
        })
    }
}

fn open_existing(
    directory: &File,
    expected: ExistingActivationLayout,
    owner_uid: u32,
) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"activation.lock".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    if !meta.is_file()
        || !expected.lock.matches(&meta)
        || meta.uid() != owner_uid
        || meta.gid() != expected.serving_gid
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o640
    {
        return Err(invalid("activation lock does not match the pinned layout"));
    }
    Ok(file)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    fn identity(m: &Metadata) -> FileIdentity {
        FileIdentity {
            device: m.dev(),
            inode: m.ino(),
        }
    }

    fn fixture() -> (tempfile::TempDir, File, File, ExistingActivationLayout) {
        let dir = tempfile::tempdir().unwrap();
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

    #[test]
    fn independent_shared_guards_release_only_on_last_drop() {
        let (_temp, dir, writer, expected) = fixture();
        let a = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        let b = SharedActivationLock::acquire_owned_by(&dir, expected, test_uid()).unwrap();
        let flags = unsafe { libc::fcntl(a._lock.as_raw_fd(), libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(a._lock.as_raw_fd(), libc::F_GETFD) };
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
}
