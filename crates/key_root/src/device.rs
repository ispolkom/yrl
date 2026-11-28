//! The device key: a random 32-byte secret that opens the root on THIS device without asking the user for anything.
//!
//! What protects it depends on the backend, and the backend says so (`DeviceProtection`). The only backend today is a private file:
//! it keeps the key from other users and from a copy of the encrypted files taken without it, but not from anyone who can read
//! the owner's whole home directory. An operating-system key store or a hardware module can be added behind the same trait
//! (none is available offline in this build; nothing else changes when it is).
use crate::error::{KeyRootError, Result};
use crate::keydir::read_private_file;
use std::path::PathBuf;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceProtection {
    /// A file readable only by the owner, next to the data it protects.
    FileOwnerOnly,
    OsKeyStore,
    Hardware,
}

impl DeviceProtection {
    pub fn describe(&self) -> &'static str {
        match self {
            DeviceProtection::FileOwnerOnly => "a private file: keeps the key from other users and from copies of the encrypted files, not from whoever can read the owner's home directory",
            DeviceProtection::OsKeyStore => "the operating system's key store",
            DeviceProtection::Hardware => "a hardware-backed key",
        }
    }
}

pub trait DeviceKeyProvider {
    fn name(&self) -> &'static str;
    fn protection(&self) -> DeviceProtection;
    /// The device key, or `None` if this device has none (a new machine, a lost key). Never creates one.
    fn load(&self) -> Result<Option<Zeroizing<[u8; 32]>>>;
    /// Call only while the caller holds the KeyDir transaction guard.
    fn load_locked(&self) -> Result<Option<Zeroizing<[u8; 32]>>> { self.load() }
    /// Legacy direct-creation hook. The file backend refuses it; use the
    /// journaled Key Root setup operation instead.
    fn create(&self) -> Result<Zeroizing<[u8; 32]>>;
    /// Legacy direct-replacement hook. The file backend refuses it; use the
    /// journaled Key Root recovery operation instead.
    fn replace(&self) -> Result<Zeroizing<[u8; 32]>>;
    /// Only file-backed keys in the managed key directory can join a durable
    /// multi-file transaction. Other providers fail closed until they offer
    /// equivalent prepare/commit guarantees.
    fn transaction_file(&self) -> Option<&Path> { None }
}

pub struct FileDeviceKey {
    path: PathBuf,
}

impl FileDeviceKey {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileDeviceKey { path: path.into() }
    }
}

impl DeviceKeyProvider for FileDeviceKey {
    fn transaction_file(&self) -> Option<&Path> { Some(&self.path) }
    fn name(&self) -> &'static str {
        "file-v1"
    }

    fn protection(&self) -> DeviceProtection {
        DeviceProtection::FileOwnerOnly
    }

    fn load(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let parent = self.path.parent().ok_or(KeyRootError::Corrupt)?;
        let dir = crate::KeyDir::open(parent)?;
        let _guard = dir.transaction_lock()?;
        dir.ensure_clean()?;
        self.load_locked()
    }

    fn load_locked(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        match read_private_file(&self.path) {
            Ok(bytes) => {
                let key =
                    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| KeyRootError::Corrupt)?;
                Ok(Some(Zeroizing::new(key)))
            }
            Err(KeyRootError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn create(&self) -> Result<Zeroizing<[u8; 32]>> {
        Err(KeyRootError::Refused("device key creation requires a key-root transaction"))
    }

    fn replace(&self) -> Result<Zeroizing<[u8; 32]>> {
        Err(KeyRootError::Refused("device key replacement requires a key-root transaction"))
    }
}

#[cfg(test)]
mod rev008_protocol_tests {
    use super::*;
    use crate::atomic::create_new_file;

    #[test]
    fn direct_device_reader_refuses_pending_and_raw_writers_refuse() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = crate::KeyDir::open(tmp.path()).unwrap();
        let device = FileDeviceKey::new(dir.file("device.key"));
        create_new_file(&dir.file("device.key"), &[7; 32]).unwrap();
        crate::transaction::adopt_fixture(&dir);
        assert!(device.load().unwrap().is_some());
        {
            let _guard = dir.transaction_lock().unwrap();
            dir.begin_pending().unwrap();
        }
        assert!(device.load().is_err());
        assert!(device.create().is_err());
        assert!(device.replace().is_err());
        assert_eq!(read_private_file(&dir.file("device.key")).unwrap(), [7; 32]);
    }
}
