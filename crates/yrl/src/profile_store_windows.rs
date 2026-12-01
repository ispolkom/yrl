//! User-scoped, DPAPI-protected profile high-water marks for the Windows client.
//! An invalid existing file is fatal: corruption must never reset a peer's floor.
use crate::crypto_profile::{suite, Context, ProfileId};
use anyhow::{bail, Context as _, Result};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};
use zeroize::Zeroizing;

const MAX_FILE: u64 = 1 << 20;
const HEADER: &[u8] = b"YRL-WINDOWS-PROFILES-V1\n";

pub struct ProfileStore {
    file: File, // exclusively locked until this store is dropped
    entries: BTreeMap<String, ProfileId>,
}

impl ProfileStore {
    pub fn open(path: &Path) -> Result<Self> {
        let parent = path.parent().context("profile store needs parent")?;
        fs::create_dir_all(parent)?;
        reject_reparse_ancestors(parent)?;
        let (file, created) = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => (file, true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)?,
                false,
            ),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.len() > MAX_FILE {
            bail!("unsafe crypto profile store")
        }
        file.try_lock().context("crypto profile store is already in use")?;
        let mut store = ProfileStore { file, entries: BTreeMap::new() };
        if created {
            store.persist()?;
        } else {
            let mut ciphertext = Vec::new();
            store.file.seek(SeekFrom::Start(0))?;
            store.file.read_to_end(&mut ciphertext)?;
            if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_FILE {
                bail!("damaged crypto profile store")
            }
            let plaintext = unprotect(&ciphertext)?;
            store.entries = parse(&plaintext)?;
        }
        Ok(store)
    }

    fn peer(context: Context, key: &[u8]) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"yrl-profile-peer-v1");
        h.update(context.label());
        h.update(key);
        hex::encode(h.finalize().as_bytes())
    }

    pub fn minimum(&self, context: Context, key: &[u8], configured: ProfileId) -> ProfileId {
        configured.max(*self.entries.get(&Self::peer(context, key)).unwrap_or(&0))
    }

    pub fn remember(&mut self, context: Context, key: &[u8], selected: ProfileId) -> Result<()> {
        if suite(selected).is_none() {
            bail!("unknown profile")
        }
        let peer = Self::peer(context, key);
        let old = *self.entries.get(&peer).unwrap_or(&0);
        if selected < old {
            bail!("cryptographic profile rollback")
        }
        if selected == old {
            self.file.sync_all()?;
            return Ok(())
        }
        self.entries.insert(peer, selected);
        self.persist()
    }

    fn persist(&mut self) -> Result<()> {
        let mut plaintext = Zeroizing::new(HEADER.to_vec());
        for (peer, id) in &self.entries {
            plaintext.extend_from_slice(format!("{peer} {id:#010x}\n").as_bytes());
        }
        let ciphertext = protect(&plaintext)?;
        if ciphertext.len() as u64 > MAX_FILE {
            bail!("crypto profile store exceeds bound")
        }
        // A torn in-place write makes the next open fail closed. It cannot
        // silently recover an older floor after a crash or power loss.
        self.file.seek(SeekFrom::Start(0))?;
        self.file.set_len(0)?;
        self.file.write_all(&ciphertext)?;
        self.file.sync_all()?;
        Ok(())
    }
}

fn reject_reparse_ancestors(path: &Path) -> Result<()> {
    for part in path.ancestors() {
        let meta = fs::symlink_metadata(part)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("crypto profile path contains reparse point")
        }
    }
    Ok(())
}

fn parse(plaintext: &[u8]) -> Result<BTreeMap<String, ProfileId>> {
    let text = std::str::from_utf8(plaintext)?;
    let body = text.strip_prefix(std::str::from_utf8(HEADER)?)
        .context("damaged crypto profile store header")?;
    let mut entries = BTreeMap::new();
    for line in body.lines() {
        let mut fields = line.split_whitespace();
        let peer = fields.next().context("damaged crypto profile store")?;
        let id = fields.next().context("damaged crypto profile store")?;
        if fields.next().is_some() || peer.len() != 64 || !peer.bytes().all(|c| c.is_ascii_hexdigit()) {
            bail!("damaged crypto profile store")
        }
        let id = u32::from_str_radix(id.strip_prefix("0x").unwrap_or(id), 16)?;
        if suite(id).is_none() || entries.insert(peer.to_string(), id).is_some() {
            bail!("damaged crypto profile store")
        }
    }
    Ok(entries)
}

fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_FILE as usize { bail!("crypto profile store exceeds bound") }
    let input = CRYPT_INTEGER_BLOB { cbData: plaintext.len() as u32, pbData: plaintext.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // No CRYPTPROTECT_LOCAL_MACHINE: another local account must not unwrap it.
    let ok = unsafe { CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output) };
    if ok == 0 { return Err(std::io::Error::last_os_error().into()) }
    let result = if output.pbData.is_null() || output.cbData as u64 > MAX_FILE {
        Err(anyhow::anyhow!("invalid protected profile store"))
    } else {
        Ok(unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec())
    };
    unsafe { LocalFree(output.pbData.cast()); }
    result
}

fn unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB { cbData: ciphertext.len() as u32, pbData: ciphertext.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe { CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output) };
    if ok == 0 { return Err(std::io::Error::last_os_error().into()) }
    let result = if output.pbData.is_null() || output.cbData as u64 > MAX_FILE {
        Err(anyhow::anyhow!("invalid unprotected profile store"))
    } else {
        Ok(Zeroizing::new(unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec()))
    };
    if !output.pbData.is_null() {
        unsafe { std::ptr::write_bytes(output.pbData, 0, output.cbData as usize); LocalFree(output.pbData.cast()); }
    }
    result
}

#[cfg(test)]
mod windows_profile_store {
    use super::*;
    use crate::crypto_profile::CLASSICAL_V1;

    #[test]
    fn dpapi_profile_floor_survives_reopen_and_corruption_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.bin");
        let peer = [7u8; 32];

        {
            let mut store = ProfileStore::open(&path).unwrap();
            assert_eq!(store.minimum(Context::Executor, &peer, 0), 0);
            store.remember(Context::Executor, &peer, CLASSICAL_V1).unwrap();
            assert!(store.remember(Context::Executor, &peer, 0).is_err());
            assert!(ProfileStore::open(&path).is_err(), "one writer owns the store");
        }

        let stored = std::fs::read(&path).unwrap();
        assert!(!stored.windows(b"YRL-WINDOWS-PROFILES-V1".len()).any(|x| x == b"YRL-WINDOWS-PROFILES-V1"));
        let reopened = ProfileStore::open(&path).unwrap();
        assert_eq!(reopened.minimum(Context::Executor, &peer, 0), CLASSICAL_V1);
        drop(reopened);

        std::fs::write(&path, b"corrupt").unwrap();
        assert!(ProfileStore::open(&path).is_err(), "tampering cannot reset the floor");
    }
}
