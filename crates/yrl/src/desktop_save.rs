//! Linux desktop downloads: stage private data and publish it without replacing a name.
use std::ffi::CString;
use std::fs::{File, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const DIRECTORY_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Directory publication succeeded. A later directory sync failure is reported
/// separately: the caller must not pretend that nothing was written or retry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    Durable,
    DirectorySyncUnconfirmed,
}

/// Only hand the staging path to the authenticated, integrity-checking
/// downloader. Keep this guard alive until that downloader has stopped.
pub struct DesktopSave {
    // Drop the private staging directory before releasing its anchored parent.
    _temp: tempfile::TempDir,
    stage: File,
    parent: File,
    destination: CString,
    payload: PathBuf,
}

fn path_component(bytes: &[u8]) -> io::Result<CString> {
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.len() > 255 {
        return Err(ErrorKind::InvalidInput.into());
    }
    CString::new(bytes).map_err(|_| ErrorKind::InvalidInput.into())
}

fn file_from_fd(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // A successful open/openat returns an owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

impl DesktopSave {
    /// Accept an explicit absolute target, following no directory symlinks.
    pub fn new(target: &Path) -> io::Result<Self> {
        let path = target.as_os_str().as_bytes();
        if path.len() > 4096 || path.first() != Some(&b'/') {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut parts = path[1..].split(|byte| *byte == b'/').map(path_component);
        let destination = parts.next_back().ok_or(ErrorKind::InvalidInput)??;
        let mut parent = file_from_fd(unsafe { libc::open(c"/".as_ptr(), DIRECTORY_FLAGS) })?;
        for part in parts {
            let part = part?;
            let fd = unsafe { libc::openat(parent.as_raw_fd(), part.as_ptr(), DIRECTORY_FLAGS) };
            parent = file_from_fd(fd)?;
        }

        // /proc/self anchors the pathname consumed by the existing downloader
        // to an already-open directory, not to paths the user can rename.
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
        let mut builder = tempfile::Builder::new();
        let temp = builder
            .prefix(".yrl-download-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(&anchored)?;
        let name = path_component(
            temp.path()
                .file_name()
                .ok_or(ErrorKind::InvalidInput)?
                .as_bytes(),
        )?;
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), DIRECTORY_FLAGS) };
        let stage = file_from_fd(fd)?;
        let payload = PathBuf::from(format!("/proc/self/fd/{}/payload", stage.as_raw_fd()));
        Ok(Self {
            _temp: temp,
            stage,
            parent,
            destination,
            payload,
        })
    }

    /// The caller must pass this private path to the existing downloader,
    /// never the requested final path. The path is scoped to the current process.
    pub fn payload(&self) -> &Path {
        &self.payload
    }

    /// Call only after size and integrity verification succeed. An occupied
    /// target (including a dangling link) is refused by the atomic rename.
    pub fn publish_verified(self, cancelled: impl FnOnce() -> bool) -> io::Result<Publication> {
        let fd = unsafe {
            libc::openat(
                self.stage.as_raw_fd(),
                c"payload".as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let payload = file_from_fd(fd)?;
        if !payload.metadata()?.is_file() {
            return Err(ErrorKind::InvalidData.into());
        }
        payload.set_permissions(Permissions::from_mode(0o600))?;
        payload.sync_all()?;
        if cancelled() {
            return Err(ErrorKind::Interrupted.into());
        }
        // No non-atomic fallback on filesystems without RENAME_NOREPLACE.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.stage.as_raw_fd(),
                c"payload".as_ptr(),
                self.parent.as_raw_fd(),
                self.destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if self.parent.sync_all().is_ok() {
            Ok(Publication::Durable)
        } else {
            Ok(Publication::DirectorySyncUnconfirmed)
        }
    }

    /// Exposed only to the fixture to inspect private permissions.
    #[cfg(test)]
    fn stage_path(&self) -> &Path {
        self._temp.path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn publishes_exact_bytes_privately_and_removes_stage() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("Отчёт за декабрь.pdf");
        let save = DesktopSave::new(&target).unwrap();
        assert_eq!(
            fs::metadata(save.stage_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(!target.exists());
        fs::write(save.payload(), b"verified fixture").unwrap();
        assert_eq!(
            save.publish_verified(|| false).unwrap(),
            Publication::Durable
        );
        assert_eq!(fs::read(&target).unwrap(), b"verified fixture");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn refuses_target_that_appears_after_staging() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("output");
        let save = DesktopSave::new(&target).unwrap();
        fs::write(save.payload(), b"new").unwrap();
        fs::write(&target, b"existing").unwrap();
        assert_eq!(
            save.publish_verified(|| false).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&target).unwrap(), b"existing");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn refuses_final_symlink_and_symlinked_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("destination");
        symlink("missing", &destination).unwrap();
        let save = DesktopSave::new(&destination).unwrap();
        fs::write(save.payload(), b"new").unwrap();
        assert_eq!(
            save.publish_verified(|| false).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_link(destination).unwrap(), Path::new("missing"));
        assert!(!dir.path().join("missing").exists());
        fs::create_dir(dir.path().join("real")).unwrap();
        symlink("real", dir.path().join("alias")).unwrap();
        assert!(DesktopSave::new(&dir.path().join("alias/inside/output")).is_err());
    }

    #[test]
    fn cancellation_and_abandoned_partial_keep_no_destination() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out");
        let save = DesktopSave::new(&target).unwrap();
        fs::write(save.payload().with_extension("yrl-part"), b"partial").unwrap();
        drop(save);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let save = DesktopSave::new(&target).unwrap();
        fs::write(save.payload(), b"new").unwrap();
        assert_eq!(
            save.publish_verified(|| true).unwrap_err().kind(),
            ErrorKind::Interrupted
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn renamed_parent_does_not_redirect_publication() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("chosen");
        let moved = root.path().join("moved");
        fs::create_dir(&dir).unwrap();
        let save = DesktopSave::new(&dir.join("output")).unwrap();
        fs::rename(&dir, &moved).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(save.payload(), b"new").unwrap();
        save.publish_verified(|| false).unwrap();
        assert!(!dir.join("output").exists());
        assert_eq!(fs::read(moved.join("output")).unwrap(), b"new");
        assert_eq!(fs::read_dir(moved).unwrap().count(), 1);
    }

    #[test]
    fn invalid_targets_and_missing_verified_payload_refuse() {
        let dir = tempfile::tempdir().unwrap();
        for path in ["relative", "/", "/tmp/../foo", "/tmp//foo", "/tmp/foo/"] {
            assert!(DesktopSave::new(Path::new(path)).is_err());
        }
        let save = DesktopSave::new(&dir.path().join("out")).unwrap();
        assert_eq!(
            save.publish_verified(|| false).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
