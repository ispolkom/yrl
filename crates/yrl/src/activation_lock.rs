//! CP2 read-only access to the already provisioned activation lock.
//!
//! The caller supplies an independently pinned layout and a directory
//! descriptor from the trusted bootstrap. This module does not select
//! that authority, create state, parse either slot, or admit any action.
use crate::activation_codec::{FenceMarker, MAX_RECORD as MAX_ACTIVATION_RECORD, SyntaxError};
use crate::activation_slot::{
    BootstrapSourceError, BootstrapSourceObservation, SlotError, SlotRecord, SnapshotError,
    SnapshotObservation,
};
use crate::update::VerifiedActivationSource;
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
    directory: &'a File,
    expected: ExistingActivationLayout,
    owner_uid: u32,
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
            directory,
            expected,
            owner_uid,
        })
    }

    /// Take a bounded raw snapshot from this descriptor while holding SH.
    /// The coordinator can publish CLOSED before waiting for EX. Do not
    /// return a mixture if the fence changed during the reads.
    pub fn read_snapshot(&self) -> io::Result<RawActivationSnapshot> {
        self.read_snapshot_after_slots(|| {})
    }

    fn read_snapshot_after_slots(
        &self,
        after_slots: impl FnOnce(),
    ) -> io::Result<RawActivationSnapshot> {
        let read = |name| {
            read_record(
                self.directory,
                name,
                self.expected.serving_gid,
                self.owner_uid,
            )
        };
        drop(open_existing(
            self.directory,
            self.expected,
            self.owner_uid,
        )?);
        let fence = read(c"fence")?;
        let slots = [read(c"state.0")?, read(c"state.1")?];
        after_slots();
        if read(c"fence")? != fence {
            return Err(invalid("activation fence changed during the snapshot"));
        }
        drop(open_existing(
            self.directory,
            self.expected,
            self.owner_uid,
        )?);
        Ok(RawActivationSnapshot { fence, slots })
    }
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
    let file = open_leaf(directory, name, serving_gid, owner_uid)?;
    if file.metadata()?.len() > MAX_ACTIVATION_RECORD as u64 {
        return Err(invalid("activation record exceeds the read limit"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_ACTIVATION_RECORD + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ACTIVATION_RECORD {
        return Err(invalid("activation record exceeds the read limit"));
    }
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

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
        assert!(
            guard
                .read_snapshot()
                .unwrap_err()
                .to_string()
                .contains("read limit")
        );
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
}
