//! Durable, forward-only key-store publication. The pending journal contains
//! hashes and names, never key bytes; target bytes live in private staged files.
use crate::atomic::{create_new_file, sync_parent, write_atomic};
use crate::error::{KeyRootError, Result};
use crate::keydir::{read_private_file, KeyDir};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const STATE: &str = ".key-root-state";
const PENDING: &str = ".key-root.pending";
const VERSION: u32 = 1;

#[cfg(test)]
fn crash_point(stage: &str) {
    if std::env::var("REV008_KILL_AT").as_deref() == Ok(stage) {
        unsafe {
            libc::raise(libc::SIGKILL);
        }
    }
    if std::env::var("REV008_PAUSE_AT").as_deref() == Ok(stage) {
        let marker = std::env::var("REV008_PAUSE_MARKER").expect("pause marker path");
        std::fs::write(marker, stage.as_bytes()).expect("write pause marker");
        std::thread::sleep(std::time::Duration::from_secs(120));
    }
}
#[cfg(not(test))]
fn crash_point(_: &str) {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Setup,
    Migration,
    DeviceRecovery,
    LoginReset,
    RecoveryCode,
    Identity,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    Applying,
    FilesPublished,
    Activated,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    generation: u64,
    transaction: String,
    files: BTreeMap<String, String>,
    minimum_auth_version: u32,
    revoked_device_hashes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    name: String,
    before: Option<String>,
    old_staged: Option<String>,
    after: String,
    staged: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u32,
    transaction: String,
    kind: Kind,
    phase: Phase,
    base: State,
    target: State,
    changes: Vec<Change>,
    machine_id: Option<String>,
    identity_port: Option<u16>,
    identity_digest: Option<String>,
}

pub(crate) struct Prepared {
    journal: Journal,
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn valid_name(name: &str) -> bool {
    name == "auth.json"
        || name == "device.key"
        || name.starts_with("node_identity_")
            && name.ends_with(".json")
            && name[14..name.len() - 5].parse::<u16>().is_ok()
}

fn possible_key_backup(name: &str) -> bool {
    name.starts_with("auth.json.")
        || name.starts_with("device.key.")
        || name.starts_with("node_identity_")
}

fn current_hash(path: &Path) -> Result<Option<String>> {
    match read_private_file(path) {
        Ok(bytes) => Ok(Some(hash(&bytes))),
        Err(KeyRootError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

fn state_path(dir: &KeyDir) -> PathBuf {
    dir.file(STATE)
}
fn pending_path(dir: &KeyDir) -> PathBuf {
    dir.file(PENDING)
}
fn tx_dir(dir: &KeyDir, transaction: &str) -> PathBuf {
    dir.file(&format!(".key-root-tx-{transaction}"))
}

fn temp_base(name: &str) -> Option<&str> {
    let (base, tag) = name.strip_prefix('.')?.rsplit_once(".tmp-")?;
    (tag.len() == 12 && hex::decode(tag).is_ok()).then_some(base)
}

fn root_temps(dir: &KeyDir) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(dir.path())? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(KeyRootError::Corrupt)?;
        if let Some(base) = temp_base(name) {
            if valid_name(base) || matches!(base, STATE | PENDING) || possible_key_backup(base) {
                result.push(entry.path());
            }
        }
    }
    Ok(result)
}

fn cleanup_root_temps(dir: &KeyDir) -> Result<()> {
    for path in root_temps(dir)? {
        read_private_file(&path)?;
        fs::remove_file(&path)?;
        sync_parent(&path)?;
    }
    Ok(())
}

fn orphan_dirs(dir: &KeyDir) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(dir.path())? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(KeyRootError::Corrupt)?;
        if let Some(id) = name.strip_prefix(".key-root-tx-") {
            if id.len() != 32 || hex::decode(id).is_err() {
                return Err(KeyRootError::Corrupt);
            }
            result.push(entry.path());
        }
    }
    Ok(result)
}

fn verify_staging_directory(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.permissions().mode() & 0o777 != 0o700
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(KeyRootError::Corrupt);
    }
    Ok(())
}

// Called only under the exclusive transaction lock, after the active state has
// been verified. The pending journal must already be durably absent.
fn cleanup_orphans(dir: &KeyDir) -> Result<()> {
    verify_state(dir, &read_state(dir)?.ok_or(KeyRootError::Corrupt)?)?;
    for path in orphan_dirs(dir)? {
        verify_staging_directory(&path)?;
        for (index, entry) in fs::read_dir(&path)?.enumerate() {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(KeyRootError::Corrupt)?;
            let base = temp_base(name).unwrap_or(name);
            let staged_index = base
                .strip_prefix("old-")
                .or_else(|| base.strip_prefix("target-"));
            if !staged_index.is_some_and(|value| value.parse::<usize>().is_ok()) {
                return Err(KeyRootError::Corrupt);
            }
            read_private_file(&entry.path())?;
            fs::remove_file(entry.path())?;
            crash_point(&format!("cleanup-{index}"));
        }
        fs::File::open(&path)?.sync_all()?;
        fs::remove_dir(&path)?;
        crash_point("cleanup-dir");
        sync_parent(&path)?;
    }
    Ok(())
}

fn read_state(dir: &KeyDir) -> Result<Option<State>> {
    let bytes = match read_private_file(&state_path(dir)) {
        Ok(bytes) => bytes,
        Err(KeyRootError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let state: State = serde_json::from_slice(&bytes).map_err(|_| KeyRootError::Corrupt)?;
    if state.version != VERSION
        || state.transaction.len() > 64
        || state.files.len() > 32
        || state.files.keys().any(|name| !valid_name(name))
        || state
            .files
            .values()
            .any(|digest| digest.len() != 64 || hex::decode(digest).is_err())
        || state.revoked_device_hashes.len() > 128
    {
        return Err(KeyRootError::Corrupt);
    }
    Ok(Some(state))
}

fn verify_state(dir: &KeyDir, state: &State) -> Result<()> {
    let mut observed = BTreeMap::new();
    for entry in fs::read_dir(dir.path())? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .ok_or(KeyRootError::Corrupt)?
            .to_owned();
        if !valid_name(&name) {
            continue;
        }
        observed.insert(
            name,
            current_hash(&entry.path())?.ok_or(KeyRootError::Corrupt)?,
        );
    }
    if observed != state.files {
        return Err(KeyRootError::Corrupt);
    }
    for (name, expected) in &state.files {
        if current_hash(&dir.file(name))?.as_deref() != Some(expected.as_str()) {
            return Err(KeyRootError::Corrupt);
        }
    }
    if let Some(device) = state.files.get("device.key") {
        if state.revoked_device_hashes.contains(device) {
            return Err(KeyRootError::Refused("revoked device key is active"));
        }
    }
    if let Some(auth) = state.files.get("auth.json") {
        let bytes = read_private_file(&dir.auth_file())?;
        if hash(&bytes) != *auth {
            return Err(KeyRootError::Corrupt);
        }
        let format = crate::legacy::auth_format(&bytes)?;
        let number = match format {
            crate::legacy::AuthFormat::LegacyV1 => 1,
            crate::legacy::AuthFormat::RootV2 => 2,
        };
        if number < state.minimum_auth_version {
            return Err(KeyRootError::Refused("key-root format regression"));
        }
    }
    Ok(())
}

pub(crate) fn verify_clean(dir: &KeyDir) -> Result<()> {
    match fs::symlink_metadata(pending_path(dir)) {
        Ok(_) => {
            return Err(KeyRootError::Refused(
                "unfinished key-store transaction; local recovery required",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if let Some(state) = read_state(dir)? {
        verify_state(dir, &state)?;
    } else {
        for entry in fs::read_dir(dir.path())? {
            let name = entry?.file_name();
            let name = name.to_str().ok_or(KeyRootError::Corrupt)?;
            if valid_name(name) || possible_key_backup(name) {
                return Err(KeyRootError::Refused(
                    "unanchored key material; explicit baseline adoption required",
                ));
            }
        }
    }
    if !orphan_dirs(dir)?.is_empty() {
        return Err(KeyRootError::Refused(
            "unfinished key-store staging; local recovery required",
        ));
    }
    if !root_temps(dir)?.is_empty() {
        return Err(KeyRootError::Refused(
            "unfinished key-store temporary file; local recovery required",
        ));
    }
    Ok(())
}

/// Enroll an existing pre-REV-008 key directory only after its canonical file
/// inventory digest has been checked against an independently trusted value.
/// This cannot authenticate a digest derived from the same live directory.
pub fn adopt_existing(dir: &KeyDir, trusted_inventory_sha256: &str) -> Result<()> {
    let _guard = dir.transaction_lock()?;
    if fs::symlink_metadata(pending_path(dir)).is_ok()
        || !orphan_dirs(dir)?.is_empty()
        || !root_temps(dir)?.is_empty()
        || read_state(dir)?.is_some()
    {
        return Err(KeyRootError::Refused("key directory cannot be adopted"));
    }
    let state = scan_baseline(dir)?;
    if state.files.is_empty() {
        return Err(KeyRootError::Refused("no key material to adopt"));
    }
    let canonical = serde_json::to_vec(&state.files).map_err(|_| KeyRootError::Corrupt)?;
    if hash(&canonical) != trusted_inventory_sha256 {
        return Err(KeyRootError::Refused("trusted inventory digest mismatch"));
    }
    create_new_file(
        &state_path(dir),
        &serde_json::to_vec(&state).map_err(|_| KeyRootError::Corrupt)?,
    )?;
    verify_state(dir, &state)
}

#[cfg(test)]
pub(crate) fn adopt_fixture(dir: &KeyDir) {
    let state = scan_baseline(dir).unwrap();
    let digest = hash(&serde_json::to_vec(&state.files).unwrap());
    retry_lock_for_test(|| adopt_existing(dir, &digest)).unwrap();
}

fn scan_baseline(dir: &KeyDir) -> Result<State> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir.path())? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .ok_or(KeyRootError::Corrupt)?
            .to_owned();
        if !valid_name(&name) {
            continue;
        }
        let digest = current_hash(&entry.path())?.ok_or(KeyRootError::Corrupt)?;
        if files.insert(name, digest).is_some() || files.len() > 32 {
            return Err(KeyRootError::Corrupt);
        }
    }
    let minimum_auth_version = if let Some(auth) = files.get("auth.json") {
        let bytes = read_private_file(&dir.auth_file())?;
        if hash(&bytes) != *auth {
            return Err(KeyRootError::Corrupt);
        }
        match crate::legacy::auth_format(&bytes)? {
            crate::legacy::AuthFormat::LegacyV1 => 1,
            crate::legacy::AuthFormat::RootV2 => 2,
        }
    } else {
        0
    };
    Ok(State {
        version: VERSION,
        generation: 0,
        transaction: "baseline".into(),
        files,
        minimum_auth_version,
        revoked_device_hashes: vec![],
    })
}

fn read_journal(dir: &KeyDir) -> Result<Journal> {
    let bytes = read_private_file(&pending_path(dir))?;
    let journal: Journal = serde_json::from_slice(&bytes).map_err(|_| KeyRootError::Corrupt)?;
    if journal.version != VERSION
        || journal.transaction.len() != 32
        || hex::decode(&journal.transaction).is_err()
        || journal.changes.is_empty()
        || journal.changes.len() > 32
        || journal.target.generation
            != journal
                .base
                .generation
                .checked_add(1)
                .ok_or(KeyRootError::Corrupt)?
        || journal.target.transaction != journal.transaction
        || journal
            .machine_id
            .as_ref()
            .is_some_and(|id| id.is_empty() || id.len() > 256)
        || journal
            .identity_digest
            .as_ref()
            .is_some_and(|hash| hash.len() != 64 || hex::decode(hash).is_err())
        || journal.changes.iter().any(|change| {
            !valid_name(&change.name)
                || change.after.len() != 64
                || hex::decode(&change.after).is_err()
                || change
                    .before
                    .as_ref()
                    .is_some_and(|digest| digest.len() != 64 || hex::decode(digest).is_err())
                || change.old_staged.as_ref().is_some_and(|name| {
                    !name
                        .strip_prefix("old-")
                        .is_some_and(|n| n.parse::<usize>().is_ok())
                })
                || change.before.is_some() != change.old_staged.is_some()
                || !change
                    .staged
                    .strip_prefix("target-")
                    .is_some_and(|n| n.parse::<usize>().is_ok())
        })
    {
        return Err(KeyRootError::Corrupt);
    }
    let mut names = BTreeSet::new();
    let mut staged = BTreeSet::new();
    let mut expected = journal.base.files.clone();
    for (index, change) in journal.changes.iter().enumerate() {
        if !names.insert(&change.name)
            || !staged.insert(&change.staged)
            || change.staged != format!("target-{index}")
            || change.old_staged.as_deref()
                != change
                    .before
                    .as_ref()
                    .map(|_| format!("old-{index}"))
                    .as_deref()
            || expected.get(&change.name) != change.before.as_ref()
        {
            return Err(KeyRootError::Corrupt);
        }
        expected.insert(change.name.clone(), change.after.clone());
    }
    if expected != journal.target.files
        || journal.base.version != VERSION
        || journal.target.version != VERSION
        || journal.base.files.len() > 32
        || journal.target.files.len() > 32
        || journal.base.minimum_auth_version > journal.target.minimum_auth_version
        || journal.target.revoked_device_hashes.len() > 128
        || journal
            .target
            .revoked_device_hashes
            .iter()
            .any(|hash| hash.len() != 64 || hex::decode(hash).is_err())
        || !journal
            .target
            .revoked_device_hashes
            .starts_with(&journal.base.revoked_device_hashes)
        || journal.target.revoked_device_hashes.len()
            != journal.base.revoked_device_hashes.len()
                + usize::from(
                    journal.kind == Kind::DeviceRecovery
                        && journal.base.files.contains_key("device.key"),
                )
    {
        return Err(KeyRootError::Corrupt);
    }
    if journal.kind == Kind::DeviceRecovery
        && journal
            .base
            .files
            .get("device.key")
            .is_some_and(|old| journal.target.revoked_device_hashes.last() != Some(old))
    {
        return Err(KeyRootError::Corrupt);
    }
    let identity_name = journal
        .identity_port
        .map(|port| format!("node_identity_{port}.json"));
    let allowed = match journal.kind {
        Kind::Setup | Kind::DeviceRecovery => {
            names.len() == 2
                && names.contains(&"auth.json".to_owned())
                && names.contains(&"device.key".to_owned())
        }
        Kind::Migration => {
            names.contains(&"auth.json".to_owned())
                && names.iter().all(|name| {
                    name.as_str() == "auth.json"
                        || name.as_str() == "device.key"
                        || Some(name.as_str()) == identity_name.as_deref()
                })
        }
        Kind::LoginReset | Kind::RecoveryCode => {
            names.len() == 1 && names.contains(&"auth.json".to_owned())
        }
        Kind::Identity => {
            names.len() == 1
                && names
                    .iter()
                    .all(|name| Some(name.as_str()) == identity_name.as_deref())
        }
    };
    if !allowed {
        return Err(KeyRootError::Corrupt);
    }
    Ok(journal)
}

fn write_phase(dir: &KeyDir, journal: &mut Journal, phase: Phase) -> Result<()> {
    if journal.phase >= phase {
        return Ok(());
    }
    journal.phase = phase;
    let bytes = serde_json::to_vec(journal).map_err(|_| KeyRootError::Corrupt)?;
    write_atomic(&pending_path(dir), &bytes, |written| written == bytes)
}

pub(crate) fn identity_digest(identity: &crate::identity_store::IdentityMaterial) -> String {
    let mut digest = Sha256::new();
    digest.update(identity.address);
    digest.update(identity.public_key);
    digest.update(identity.signing_public_key);
    hex::encode(digest.finalize())
}

fn public_identity_digest(bytes: &[u8]) -> Result<String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| KeyRootError::Corrupt)?;
    let field = |name: &str| -> Result<[u8; 32]> {
        let value = value.get(name).ok_or(KeyRootError::Corrupt)?;
        if let Some(text) = value.as_str() {
            let decoded = hex::decode(text).map_err(|_| KeyRootError::Corrupt)?;
            decoded.try_into().map_err(|_| KeyRootError::Corrupt)
        } else {
            serde_json::from_value(value.clone()).map_err(|_| KeyRootError::Corrupt)
        }
    };
    let mut digest = Sha256::new();
    digest.update(field("address")?);
    digest.update(field("public_key")?);
    digest.update(field("signing_public_key")?);
    Ok(hex::encode(digest.finalize()))
}

fn same_except(old: &[u8], new: &[u8], field: &str) -> Result<bool> {
    let mut old: serde_json::Value =
        serde_json::from_slice(old).map_err(|_| KeyRootError::Corrupt)?;
    let mut new: serde_json::Value =
        serde_json::from_slice(new).map_err(|_| KeyRootError::Corrupt)?;
    old.as_object_mut()
        .ok_or(KeyRootError::Corrupt)?
        .remove(field);
    new.as_object_mut()
        .ok_or(KeyRootError::Corrupt)?
        .remove(field);
    Ok(old == new)
}

fn previous_bytes(dir: &KeyDir, journal: &Journal, name: &str) -> Result<Option<Vec<u8>>> {
    let change = journal.changes.iter().find(|change| change.name == name);
    match change {
        Some(change) => match &change.old_staged {
            Some(staged) => Ok(Some(read_private_file(
                &tx_dir(dir, &journal.transaction).join(staged),
            )?)),
            None => Ok(None),
        },
        None => match read_private_file(&dir.file(name)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(KeyRootError::NotFound) => Ok(None),
            Err(e) => Err(e),
        },
    }
}

fn verify_target_semantics(dir: &KeyDir, journal: &Journal) -> Result<()> {
    use crate::legacy::{auth_format, legacy_master_key, AuthFormat};
    use crate::root::RootDocument;
    let old_auth = previous_bytes(dir, journal, "auth.json")?;
    let new_auth = match read_private_file(&dir.auth_file()) {
        Ok(bytes) => Some(bytes),
        Err(KeyRootError::NotFound) => None,
        Err(e) => return Err(e),
    };
    match journal.kind {
        Kind::LoginReset | Kind::RecoveryCode => {
            let old = old_auth.as_ref().ok_or(KeyRootError::Corrupt)?;
            let new = new_auth.as_ref().ok_or(KeyRootError::Corrupt)?;
            let old_doc = RootDocument::parse(old)?;
            let new_doc = RootDocument::parse(new)?;
            let changed_field = if journal.kind == Kind::LoginReset {
                "login_hash"
            } else {
                "recovery"
            };
            if !same_except(old, new, changed_field)? {
                return Err(KeyRootError::Corrupt);
            }
            if journal.kind == Kind::RecoveryCode
                && (new_doc.recovery.memory_kib < old_doc.recovery.memory_kib
                    || new_doc.recovery.iterations < old_doc.recovery.iterations
                    || new_doc.recovery.parallelism < old_doc.recovery.parallelism)
            {
                return Err(KeyRootError::WeakParameters);
            }
        }
        Kind::Setup | Kind::Migration | Kind::DeviceRecovery => {
            let machine =
                crate::FixedMachine(journal.machine_id.clone().ok_or(KeyRootError::Corrupt)?);
            let new = new_auth.as_ref().ok_or(KeyRootError::Corrupt)?;
            let doc = RootDocument::parse(new)?;
            let device = read_private_file(&dir.file("device.key"))?;
            let device: [u8; 32] = device.try_into().map_err(|_| KeyRootError::Corrupt)?;
            let root = doc.unlock_with_device(&device, &machine)?;
            match journal.kind {
                Kind::Setup => {
                    if !journal.base.files.is_empty() || old_auth.is_some() {
                        return Err(KeyRootError::Corrupt);
                    }
                }
                Kind::Migration => {
                    let old = old_auth.as_ref().ok_or(KeyRootError::Corrupt)?;
                    if auth_format(old)? != AuthFormat::LegacyV1
                        || *legacy_master_key(old, &machine)? != *root
                    {
                        return Err(KeyRootError::Corrupt);
                    }
                }
                Kind::DeviceRecovery => {
                    let old = old_auth.as_ref().ok_or(KeyRootError::Corrupt)?;
                    let old = RootDocument::parse(old)?;
                    if old.root_id != doc.root_id
                        || !same_except(old_auth.as_ref().unwrap(), new, "device")?
                    {
                        return Err(KeyRootError::Corrupt);
                    }
                }
                _ => unreachable!(),
            }
            if let Some(port) = journal.identity_port {
                let bytes = read_private_file(&dir.identity_file(port))?;
                let ctx = crate::identity_store::OpenContext {
                    machine: &machine,
                    env_password: None,
                    root: Some(&root),
                };
                let identity = crate::identity_store::open_identity(&bytes, &ctx)?;
                if Some(identity_digest(&identity)) != journal.identity_digest {
                    return Err(KeyRootError::Corrupt);
                }
            }
        }
        Kind::Identity => {
            let port = journal.identity_port.ok_or(KeyRootError::Corrupt)?;
            let expected = journal
                .identity_digest
                .as_ref()
                .ok_or(KeyRootError::Corrupt)?;
            let name = format!("node_identity_{port}.json");
            let target = read_private_file(&dir.identity_file(port))?;
            if public_identity_digest(&target)? != *expected {
                return Err(KeyRootError::Corrupt);
            }
            let rank = |format| match format {
                crate::identity_store::IdentityFormat::PlaintextV1 => 1,
                crate::identity_store::IdentityFormat::LegacyV2 => 2,
                crate::identity_store::IdentityFormat::RootV3 => 3,
            };
            if let Some(old) = previous_bytes(dir, journal, &name)? {
                if rank(crate::identity_store::identity_format(&target)?)
                    < rank(crate::identity_store::identity_format(&old)?)
                    || public_identity_digest(&old)? != *expected
                {
                    return Err(KeyRootError::Corrupt);
                }
            }
            if crate::identity_store::identity_format(&target)?
                == crate::identity_store::IdentityFormat::RootV3
            {
                let machine =
                    crate::FixedMachine(journal.machine_id.clone().ok_or(KeyRootError::Corrupt)?);
                let doc = RootDocument::parse(new_auth.as_ref().ok_or(KeyRootError::Corrupt)?)?;
                let device = read_private_file(&dir.file("device.key"))?;
                let key: [u8; 32] = device.try_into().map_err(|_| KeyRootError::Corrupt)?;
                let root = doc.unlock_with_device(&key, &machine)?;
                let ctx = crate::identity_store::OpenContext {
                    machine: &machine,
                    env_password: None,
                    root: Some(&root),
                };
                if identity_digest(&crate::identity_store::open_identity(&target, &ctx)?)
                    != *expected
                {
                    return Err(KeyRootError::Corrupt);
                }
            }
        }
    }
    Ok(())
}

/// The caller holds the exclusive transaction lock and has checked the
/// semantic validity of both old and proposed new key material.
pub(crate) fn prepare(
    dir: &KeyDir,
    kind: Kind,
    changes: Vec<(String, Vec<u8>)>,
) -> Result<Prepared> {
    prepare_with_context(dir, kind, changes, None, None, None)
}

pub(crate) fn prepare_with_context(
    dir: &KeyDir,
    kind: Kind,
    changes: Vec<(String, Vec<u8>)>,
    machine_id: Option<String>,
    identity_port: Option<u16>,
    identity_digest: Option<String>,
) -> Result<Prepared> {
    verify_clean(dir)?;
    if changes.is_empty() || changes.len() > 32 {
        return Err(KeyRootError::Corrupt);
    }
    let base = match read_state(dir)? {
        Some(state) => state,
        None => {
            let state = scan_baseline(dir)?;
            create_new_file(
                &state_path(dir),
                &serde_json::to_vec(&state).map_err(|_| KeyRootError::Corrupt)?,
            )?;
            crash_point("baseline");
            state
        }
    };
    verify_state(dir, &base)?;
    if kind == Kind::Setup && !base.files.is_empty() {
        return Err(KeyRootError::Refused(
            "setup requires an empty key generation",
        ));
    }
    let mut id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id);
    let transaction = hex::encode(id);
    let staged_dir = tx_dir(dir, &transaction);
    DirBuilder::new().mode(0o700).create(&staged_dir)?;
    sync_parent(&staged_dir)?;
    let mut target = base.clone();
    target.generation = base
        .generation
        .checked_add(1)
        .ok_or(KeyRootError::Corrupt)?;
    target.transaction = transaction.clone();
    let mut records = Vec::new();
    for (index, (name, bytes)) in changes.into_iter().enumerate() {
        if !valid_name(&name)
            || bytes.len() > 1 << 20
            || records.iter().any(|c: &Change| c.name == name)
        {
            return Err(KeyRootError::Corrupt);
        }
        let before = current_hash(&dir.file(&name))?;
        if before.as_ref() != base.files.get(&name) {
            return Err(KeyRootError::Corrupt);
        }
        let after = hash(&bytes);
        let staged = format!("target-{index}");
        let old_staged = if before.is_some() {
            let old_name = format!("old-{index}");
            let old_bytes = read_private_file(&dir.file(&name))?;
            if Some(hash(&old_bytes)) != before {
                return Err(KeyRootError::Corrupt);
            }
            create_new_file(&staged_dir.join(&old_name), &old_bytes)?;
            Some(old_name)
        } else {
            None
        };
        create_new_file(&staged_dir.join(&staged), &bytes)?;
        target.files.insert(name.clone(), after.clone());
        records.push(Change {
            name,
            before,
            old_staged,
            after,
            staged,
        });
    }
    if records.iter().any(|c| c.name == "auth.json") {
        let auth = records.iter().find(|c| c.name == "auth.json").unwrap();
        let bytes = read_private_file(&staged_dir.join(&auth.staged))?;
        let version = match crate::legacy::auth_format(&bytes)? {
            crate::legacy::AuthFormat::LegacyV1 => 1,
            crate::legacy::AuthFormat::RootV2 => 2,
        };
        if version < base.minimum_auth_version {
            return Err(KeyRootError::Refused("key-root format regression"));
        }
        target.minimum_auth_version = version;
    }
    if kind == Kind::DeviceRecovery {
        if let Some(old) = base.files.get("device.key") {
            target.revoked_device_hashes.push(old.clone());
        }
        if target.revoked_device_hashes.len() > 128 {
            return Err(KeyRootError::Corrupt);
        }
    }
    let journal = Journal {
        version: VERSION,
        transaction,
        kind,
        phase: Phase::Prepared,
        base,
        target,
        changes: records,
        machine_id,
        identity_port,
        identity_digest,
    };
    crash_point("staged");
    create_new_file(
        &pending_path(dir),
        &serde_json::to_vec(&journal).map_err(|_| KeyRootError::Corrupt)?,
    )?;
    crash_point("pending");
    Ok(Prepared { journal })
}

fn apply(dir: &KeyDir, journal: &mut Journal) -> Result<()> {
    let staged_dir = tx_dir(dir, &journal.transaction);
    verify_staging_directory(&staged_dir)?;
    let current_state = read_state(dir)?.ok_or(KeyRootError::Corrupt)?;
    if current_state != journal.base && current_state != journal.target {
        return Err(KeyRootError::Corrupt);
    }
    for change in &journal.changes {
        if let Some(old_name) = &change.old_staged {
            let old = read_private_file(&staged_dir.join(old_name))?;
            if Some(hash(&old)) != change.before {
                return Err(KeyRootError::Corrupt);
            }
        }
        let stage = read_private_file(&staged_dir.join(&change.staged))?;
        if hash(&stage) != change.after {
            return Err(KeyRootError::Corrupt);
        }
        let current = current_hash(&dir.file(&change.name))?;
        if current != change.before && current.as_deref() != Some(&change.after) {
            return Err(KeyRootError::Corrupt);
        }
    }
    write_phase(dir, journal, Phase::Applying)?;
    crash_point("applying");
    for (index, change) in journal.changes.iter().enumerate() {
        let destination = dir.file(&change.name);
        if current_hash(&destination)?.as_deref() == Some(&change.after) {
            continue;
        }
        let stage = read_private_file(&staged_dir.join(&change.staged))?;
        if change.before.is_some() {
            write_atomic(&destination, &stage, |bytes| hash(bytes) == change.after)?;
        } else {
            create_new_file(&destination, &stage)?;
        }
        crash_point(&format!("file-{index}"));
    }
    write_phase(dir, journal, Phase::FilesPublished)?;
    crash_point("files-published");
    verify_state(dir, &journal.target)?;
    verify_target_semantics(dir, journal)?;
    write_atomic(
        &state_path(dir),
        &serde_json::to_vec(&journal.target).map_err(|_| KeyRootError::Corrupt)?,
        |_| true,
    )?;
    crash_point("active");
    write_phase(dir, journal, Phase::Activated)?;
    crash_point("activated");
    verify_state(dir, &journal.target)?;
    fs::remove_file(pending_path(dir))?;
    crash_point("pending-removed");
    sync_parent(&pending_path(dir))?;
    cleanup_orphans(dir)?;
    cleanup_root_temps(dir)?;
    crash_point("complete");
    Ok(())
}

impl Prepared {
    pub(crate) fn apply(mut self, dir: &KeyDir) -> Result<()> {
        apply(dir, &mut self.journal)
    }
}

/// Complete only a fully verified forward transition. An old REV-006 marker,
/// a missing staged file, or ambiguous active bytes remain fail-closed.
pub fn recover_pending(dir: &KeyDir) -> Result<bool> {
    let _guard = dir.transaction_lock()?;
    match fs::symlink_metadata(pending_path(dir)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(state) = read_state(dir)? {
                verify_state(dir, &state)?;
            }
            if !orphan_dirs(dir)?.is_empty() {
                cleanup_orphans(dir)?;
            }
            cleanup_root_temps(dir)?;
            verify_clean(dir)?;
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let mut journal = read_journal(dir)?;
    apply(dir, &mut journal)?;
    Ok(true)
}

#[cfg(test)]
pub(crate) fn retry_lock_for_test<T>(mut operation: impl FnMut() -> Result<T>) -> Result<T> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match operation() {
            Err(KeyRootError::Refused("another key-store operation is running"))
                if std::time::Instant::now() < deadline =>
            {
                // Other tests can fork while this test holds flock. The
                // child briefly retains the inherited open description.
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
fn recover_for_test(dir: &KeyDir) -> Result<bool> {
    retry_lock_for_test(|| recover_pending(dir))
}

#[cfg(test)]
pub(crate) fn retry_string_lock_for_test<T>(
    mut operation: impl FnMut() -> std::result::Result<T, String>,
) -> std::result::Result<T, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match operation() {
            Err(message)
                if message.contains("another key-store operation is running")
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic::{FaultPoint, REV008_FAULT};
    use crate::machine::FixedMachine;
    use crate::{FileDeviceKey, KdfParams, KdfPolicy};

    fn setup() -> (tempfile::TempDir, KeyDir, Vec<u8>) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        let machine = FixedMachine("test-machine".into());
        let policy = crate::wrap::KdfPolicy::for_tests();
        let params = crate::wrap::KdfParams {
            memory_kib: 32,
            iterations: 1,
            parallelism: 1,
        };
        let old = crate::root::RootDocument::create(
            &[3u8; 32],
            "old-login-hash",
            &[4u8; 32],
            "file-v1",
            &machine,
            "test-recovery-phrase",
            params,
            &policy,
        )
        .unwrap();
        create_new_file(&dir.auth_file(), &old.to_json()).unwrap();
        adopt_fixture(&dir);
        let next = old.with_login_hash("new-login-hash").to_json();
        (tmp, dir, next)
    }

    #[test]
    fn prepared_transition_recovers_forward_and_is_idempotent() {
        let (_tmp, dir, next) = setup();
        let guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(
            &dir,
            Kind::LoginReset,
            vec![("auth.json".into(), next.clone())],
        )
        .unwrap();
        let journal_bytes = read_private_file(&pending_path(&dir)).unwrap();
        assert!(!journal_bytes
            .windows(b"new-login-hash".len())
            .any(|w| w == b"new-login-hash"));
        assert!(!journal_bytes
            .windows(b"test-recovery-phrase".len())
            .any(|w| w == b"test-recovery-phrase"));
        assert_eq!(
            fs::symlink_metadata(pending_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(dir.ensure_clean().is_err());
        drop(prepared);
        drop(guard);

        assert_eq!(recover_for_test(&dir), Ok(true));
        assert!(read_private_file(&dir.auth_file()).unwrap() == next);
        assert_eq!(recover_for_test(&dir), Ok(false));
        assert!(dir.ensure_clean().is_ok());
        assert_eq!(read_state(&dir).unwrap().unwrap().generation, 1);
    }

    #[test]
    fn damaged_stage_keeps_recovery_closed() {
        let (_tmp, dir, next) = setup();
        let guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(&dir, Kind::LoginReset, vec![("auth.json".into(), next)]).unwrap();
        let stage = tx_dir(&dir, &prepared.journal.transaction).join("target-0");
        fs::write(stage, b"damaged").unwrap();
        drop(prepared);
        drop(guard);
        assert!(recover_for_test(&dir).is_err());
        assert!(dir.ensure_clean().is_err());
    }

    #[test]
    fn absent_journal_cannot_hide_partial_publication() {
        let (_tmp, dir, next) = setup();
        let guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(
            &dir,
            Kind::LoginReset,
            vec![("auth.json".into(), next.clone())],
        )
        .unwrap();
        write_atomic(&dir.auth_file(), &next, |_| true).unwrap();
        fs::remove_file(pending_path(&dir)).unwrap();
        sync_parent(&pending_path(&dir)).unwrap();
        drop(prepared);
        drop(guard);
        assert!(dir.ensure_clean().is_err());
        assert!(recover_for_test(&dir).is_err());
    }

    #[test]
    fn legacy_marker_without_journal_remains_closed() {
        let (_tmp, dir, _) = setup();
        create_new_file(&pending_path(&dir), b"YRL KEY ROOT PENDING 1\n").unwrap();
        assert!(recover_for_test(&dir).is_err());
        assert!(dir.ensure_clean().is_err());
    }

    #[test]
    fn inconsistent_journal_mapping_refuses_recovery() {
        let (_tmp, dir, next) = setup();
        let _guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(&dir, Kind::LoginReset, vec![("auth.json".into(), next)]).unwrap();
        let mut forged = prepared.journal.clone();
        forged
            .target
            .files
            .insert("auth.json".into(), hash(b"wrong"));
        write_atomic(
            &pending_path(&dir),
            &serde_json::to_vec(&forged).unwrap(),
            |_| true,
        )
        .unwrap();
        assert_eq!(read_journal(&dir).err(), Some(KeyRootError::Corrupt));
        drop(_guard);
        assert!(recover_for_test(&dir).is_err());
        assert!(dir.ensure_clean().is_err());
    }

    #[test]
    fn linked_or_symbolic_staging_refuses_recovery() {
        use std::os::unix::fs::symlink;
        for linked in [false, true] {
            let (_tmp, dir, next) = setup();
            let _guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
            let prepared =
                prepare(&dir, Kind::LoginReset, vec![("auth.json".into(), next)]).unwrap();
            let stage = tx_dir(&dir, &prepared.journal.transaction).join("target-0");
            if linked {
                fs::hard_link(&stage, dir.file("other-link")).unwrap();
            } else {
                fs::remove_file(&stage).unwrap();
                symlink(dir.auth_file(), &stage).unwrap();
            }
            drop(_guard);
            assert!(recover_for_test(&dir).is_err());
            assert!(dir.ensure_clean().is_err());
        }
    }

    #[test]
    fn unsafe_staging_permissions_refuse_recovery() {
        let (_tmp, dir, next) = setup();
        let _guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(&dir, Kind::LoginReset, vec![("auth.json".into(), next)]).unwrap();
        let path = tx_dir(&dir, &prepared.journal.transaction);
        fs::set_permissions(path, fs::Permissions::from_mode(0o777)).unwrap();
        drop(_guard);
        assert!(recover_for_test(&dir).is_err());
        assert!(dir.ensure_clean().is_err());
    }

    #[test]
    fn symbolic_staging_directory_must_be_rejected_before_publication() {
        use std::os::unix::fs::symlink;
        let (_tmp, dir, next) = setup();
        let old = read_private_file(&dir.auth_file()).unwrap();
        let _guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(&dir, Kind::LoginReset, vec![("auth.json".into(), next)]).unwrap();
        let path = tx_dir(&dir, &prepared.journal.transaction);
        let moved = dir.file("detached-stage");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        drop(_guard);
        assert!(recover_for_test(&dir).is_err());
        assert!(
            read_private_file(&dir.auth_file()).unwrap() == old,
            "unsafe stage must be rejected before any active file is replaced"
        );
    }

    #[test]
    fn inconsistent_generation_refuses_recovery() {
        let (_tmp, dir, next) = setup();
        let _guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
        let prepared = prepare(&dir, Kind::LoginReset, vec![("auth.json".into(), next)]).unwrap();
        let mut forged = prepared.journal.clone();
        forged.target.generation += 1;
        write_atomic(
            &pending_path(&dir),
            &serde_json::to_vec(&forged).unwrap(),
            |_| true,
        )
        .unwrap();
        drop(_guard);
        assert!(recover_for_test(&dir).is_err());
        assert!(dir.ensure_clean().is_err());
    }

    #[test]
    fn active_revoked_device_hash_refuses_readers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        let machine = FixedMachine("rev008-revoked".into());
        let device = FileDeviceKey::new(dir.file("device.key"));
        retry_string_lock_for_test(|| {
            crate::login::create_keys(
                &dir,
                &machine,
                &device,
                "test-login",
                "test-recovery-phrase",
                KdfParams {
                    memory_kib: 32,
                    iterations: 1,
                    parallelism: 1,
                },
                &KdfPolicy::for_tests(),
            )
        })
        .unwrap();
        let mut state = read_state(&dir).unwrap().unwrap();
        state
            .revoked_device_hashes
            .push(state.files["device.key"].clone());
        write_atomic(
            &state_path(&dir),
            &serde_json::to_vec(&state).unwrap(),
            |_| true,
        )
        .unwrap();
        assert!(dir.ensure_clean().is_err());
        assert!(crate::unlock_root(&dir, &machine, &device).is_err());
    }

    #[test]
    fn real_setup_recovers_from_injected_write_sync_and_rename_errors() {
        for (point, errno) in [
            (FaultPoint::Write, libc::ENOSPC),
            (FaultPoint::Write, libc::EDQUOT),
            (FaultPoint::FileSync, libc::EIO),
            (FaultPoint::Rename, libc::EIO),
            (FaultPoint::DirSync, libc::EIO),
        ] {
            let mut reached = 0;
            for index in 1..=24 {
                let tmp = tempfile::tempdir().unwrap();
                let dir = KeyDir::open(tmp.path()).unwrap();
                let machine = FixedMachine("rev008-fault-machine".into());
                let device = FileDeviceKey::new(dir.file("device.key"));
                let policy = KdfPolicy::for_tests();
                REV008_FAULT.with(|fault| fault.set(Some((point, index, errno))));
                let result = retry_string_lock_for_test(|| {
                    crate::login::create_keys(
                        &dir,
                        &machine,
                        &device,
                        "test-login",
                        "test-recovery",
                        KdfParams {
                            memory_kib: 32,
                            iterations: 1,
                            parallelism: 1,
                        },
                        &policy,
                    )
                });
                let hit = REV008_FAULT.with(|fault| fault.replace(None).is_none());
                if !hit {
                    assert!(
                        result.is_ok(),
                        "unexpected operation failure at {point:?} {index}"
                    );
                    break;
                }
                reached += 1;
                assert!(
                    result.is_err(),
                    "fault was not reported at {point:?} {index}"
                );
                recover_for_test(&dir).unwrap();
                assert!(dir.ensure_clean().is_ok(), "{point:?} {index}");
                assert_eq!(dir.auth_file().exists(), dir.file("device.key").exists());
                if dir.auth_file().exists() {
                    retry_lock_for_test(|| crate::unlock_root(&dir, &machine, &device)).unwrap();
                }
            }
            assert!(reached > 0, "{point:?} was not exercised");
            assert!(reached < 24, "{point:?} fault space was not exhausted");
        }
    }

    #[test]
    fn missing_active_manifest_with_key_material_must_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        let machine = FixedMachine("rev008-manifest-machine".into());
        let device = FileDeviceKey::new(dir.file("device.key"));
        retry_string_lock_for_test(|| {
            crate::login::create_keys(
                &dir,
                &machine,
                &device,
                "test-login",
                "test-recovery-phrase",
                KdfParams {
                    memory_kib: 32,
                    iterations: 1,
                    parallelism: 1,
                },
                &KdfPolicy::for_tests(),
            )
        })
        .unwrap();
        fs::remove_file(state_path(&dir)).unwrap();
        assert!(dir.ensure_clean().is_err());
        assert!(crate::unlock_root(&dir, &machine, &device).is_err());
        assert!(recover_for_test(&dir).is_err());
    }

    #[test]
    fn legacy_inventory_requires_out_of_band_digest_before_adoption() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        create_new_file(&dir.file("device.key"), &[9; 32]).unwrap();
        assert!(dir.ensure_clean().is_err());
        assert!(adopt_existing(&dir, &"0".repeat(64)).is_err());
        assert!(!state_path(&dir).exists());
        let state = scan_baseline(&dir).unwrap();
        let digest = hash(&serde_json::to_vec(&state.files).unwrap());
        adopt_existing(&dir, &digest).unwrap();
        assert!(dir.ensure_clean().is_ok());
        assert!(adopt_existing(&dir, &digest).is_err());
    }

    #[test]
    fn interrupted_login_reset_backup_temp_must_be_detected_and_cleaned() {
        let (_tmp, dir, _) = setup();
        let original = read_private_file(&dir.auth_file()).unwrap();
        let temp = dir.file(".auth.json.before-login-reset-000.tmp-abcdef123456");
        create_new_file(&temp, &original[..original.len() / 2]).unwrap();
        assert!(dir.ensure_clean().is_err());
        assert_eq!(recover_for_test(&dir), Ok(false));
        assert!(!temp.exists());
        assert!(read_private_file(&dir.auth_file()).unwrap() == original);
        assert!(dir.ensure_clean().is_ok());
    }
}

#[cfg(test)]
mod process_tests {
    use super::*;
    use crate::identity_store::{legacy_passphrase, seal_identity_legacy, IdentityMaterial};
    use crate::{FileDeviceKey, FixedMachine, KdfParams, KdfPolicy};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const LOGIN: &str = "rev008-test-login";
    const PASSWORD: &str = "rev008-test-recovery-phrase";
    const PARAMS: KdfParams = KdfParams {
        memory_kib: 32,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    #[ignore]
    fn setup_worker() {
        let dir = KeyDir::open(std::env::var_os("REV008_DIRECTORY").unwrap()).unwrap();
        if std::env::var_os("REV008_RECOVER").is_some() {
            recover_for_test(&dir).unwrap();
        } else {
            let operation = std::env::var("REV008_OPERATION").unwrap_or_else(|_| "setup".into());
            let machine = FixedMachine(
                if operation == "device-recovery" {
                    "rev008-destination"
                } else {
                    "rev008-machine"
                }
                .into(),
            );
            let device = FileDeviceKey::new(dir.file("device.key"));
            let policy = KdfPolicy::for_tests();
            match operation.as_str() {
                "hold" => {
                    let _guard = retry_lock_for_test(|| dir.transaction_lock()).unwrap();
                    fs::write(dir.file("rev008-ready"), b"ready").unwrap();
                    std::thread::sleep(Duration::from_secs(20));
                }
                "setup" => {
                    retry_string_lock_for_test(|| {
                        crate::login::create_keys(
                            &dir, &machine, &device, LOGIN, PASSWORD, PARAMS, &policy,
                        )
                    })
                    .unwrap();
                }
                "verify-setup" => {
                    assert_eq!(recover_for_test(&dir), Ok(false));
                    dir.ensure_clean().unwrap();
                    let (root, _) =
                        retry_lock_for_test(|| crate::unlock_root(&dir, &machine, &device))
                            .unwrap();
                    let doc =
                        crate::RootDocument::parse(&read_private_file(&dir.auth_file()).unwrap())
                            .unwrap();
                    assert_eq!(*doc.unlock_with_password(PASSWORD, &policy).unwrap(), *root);
                }
                "migration" => {
                    retry_lock_for_test(|| {
                        crate::Migration {
                            dir: &dir,
                            port: 1234,
                            machine: &machine,
                            env_password: None,
                            device: &device,
                            recovery_password: PASSWORD,
                            params: PARAMS,
                            policy: &policy,
                        }
                        .run()
                    })
                    .unwrap();
                }
                "device-recovery" | "device-recovery-same" => {
                    retry_lock_for_test(|| {
                        crate::Recovery {
                            dir: &dir,
                            port: 1234,
                            machine: &machine,
                            device: &device,
                            password: PASSWORD,
                            policy: &policy,
                        }
                        .run()
                    })
                    .unwrap();
                }
                _ => panic!("unknown worker operation"),
            }
        }
    }

    fn worker(dir: &KeyDir, stage: &str, recover: bool, operation: &str) {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "transaction::process_tests::setup_worker",
            "--ignored",
        ])
        .env("REV008_DIRECTORY", dir.path())
        .env("REV008_OPERATION", operation)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        if let Some(index) = stage.strip_prefix("write-") {
            cmd.env("REV008_KILL_ON_WRITE_N", index);
        } else {
            cmd.env("REV008_KILL_AT", stage);
        }
        if recover {
            cmd.env("REV008_RECOVER", "1");
        }
        let mut child = cmd.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("worker timeout at {stage}");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "expected SIGKILL at {stage}: {status}"
        );
    }

    fn invoke(dir: &KeyDir, operation: &str) -> std::process::ExitStatus {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transaction::process_tests::setup_worker",
                "--ignored",
            ])
            .env("REV008_DIRECTORY", dir.path())
            .env("REV008_OPERATION", operation)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
    }

    fn lock_holder(dir: &KeyDir) -> std::process::Child {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "transaction::process_tests::setup_worker",
                "--ignored",
            ])
            .env("REV008_DIRECTORY", dir.path())
            .env("REV008_OPERATION", "hold")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !dir.file("rev008-ready").exists() {
            assert!(
                Instant::now() < deadline,
                "lock holder did not become ready"
            );
            assert!(
                child.try_wait().unwrap().is_none(),
                "lock holder exited early"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        child
    }

    fn legacy_fixture(dir: &KeyDir) {
        let machine = FixedMachine("rev008-machine".into());
        let identity = IdentityMaterial {
            address: [1; 32],
            public_key: [2; 32],
            signing_public_key: [3; 32],
            created_at: "rev008".into(),
            private_key: Zeroizing::new([4; 32]),
            signing_private_key: Zeroizing::new([5; 32]),
        };
        let auth = crate::legacy::seal_legacy_auth(&[42; 32], "login-hash", &machine).unwrap();
        let passphrase = legacy_passphrase(None, &machine, &identity.address);
        let id = seal_identity_legacy(&identity, &passphrase).unwrap();
        create_new_file(&dir.auth_file(), &auth).unwrap();
        create_new_file(&dir.identity_file(1234), &id).unwrap();
        adopt_fixture(dir);
    }

    #[test]
    fn real_setup_process_recovers_at_each_publication_phase() {
        for stage in [
            "baseline",
            "staged",
            "pending",
            "applying",
            "file-0",
            "file-1",
            "files-published",
            "active",
            "activated",
            "pending-removed",
            "cleanup-0",
            "cleanup-dir",
            "complete",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = KeyDir::open(tmp.path()).unwrap();
            worker(&dir, stage, false, "setup");
            recover_for_test(&dir).unwrap();
            assert!(dir.ensure_clean().is_ok(), "{stage}");
            assert!(orphan_dirs(&dir).unwrap().is_empty(), "{stage}");
            let auth = dir.auth_file().exists();
            let device = dir.file("device.key").exists();
            assert_eq!(auth, device, "{stage}: no partial state may be active");
            if auth {
                let machine = FixedMachine("rev008-machine".into());
                let device = FileDeviceKey::new(dir.file("device.key"));
                let (root, _) =
                    retry_lock_for_test(|| crate::unlock_root(&dir, &machine, &device)).unwrap();
                let doc =
                    crate::root::RootDocument::parse(&read_private_file(&dir.auth_file()).unwrap())
                        .unwrap();
                assert_eq!(
                    *doc.unlock_with_password(PASSWORD, &KdfPolicy::for_tests())
                        .unwrap(),
                    *root
                );
            }
        }
    }

    #[test]
    fn recovery_can_be_killed_and_repeated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        worker(&dir, "pending", false, "setup");
        worker(&dir, "file-0", true, "setup");
        assert!(dir.ensure_clean().is_err());
        assert_eq!(recover_for_test(&dir), Ok(true));
        assert_eq!(recover_for_test(&dir), Ok(false));
        assert!(dir.ensure_clean().is_ok());
    }

    #[test]
    fn recovery_can_be_killed_during_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        worker(&dir, "pending", false, "setup");
        worker(&dir, "cleanup-0", true, "setup");
        assert!(dir.ensure_clean().is_err());
        assert_eq!(recover_for_test(&dir), Ok(false));
        assert!(orphan_dirs(&dir).unwrap().is_empty());
        assert!(dir.ensure_clean().is_ok());
    }

    #[test]
    fn setup_recovers_after_sigkill_inside_each_write() {
        for index in 1..=10 {
            let tmp = tempfile::tempdir().unwrap();
            let dir = KeyDir::open(tmp.path()).unwrap();
            worker(&dir, &format!("write-{index}"), false, "setup");
            recover_for_test(&dir).unwrap();
            assert!(dir.ensure_clean().is_ok(), "write-{index}");
            assert!(
                root_temps(&dir).unwrap().is_empty(),
                "write-{index}: no secret-bearing temporary files may remain"
            );
            assert_eq!(dir.auth_file().exists(), dir.file("device.key").exists());
        }
    }

    #[test]
    fn real_migration_process_recovers_without_identity_change() {
        for stage in [
            "staged",
            "pending",
            "applying",
            "file-0",
            "file-1",
            "file-2",
            "files-published",
            "active",
            "activated",
            "pending-removed",
            "complete",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = KeyDir::open(tmp.path()).unwrap();
            legacy_fixture(&dir);
            worker(&dir, stage, false, "migration");
            recover_for_test(&dir).unwrap();
            assert!(dir.ensure_clean().is_ok(), "{stage}");
            let machine = FixedMachine("rev008-machine".into());
            let device = FileDeviceKey::new(dir.file("device.key"));
            let (root, _) =
                retry_lock_for_test(|| crate::unlock_root(&dir, &machine, &device)).unwrap();
            assert_eq!(*root, [42; 32]);
            let auth = read_private_file(&dir.auth_file()).unwrap();
            let identity = read_private_file(&dir.identity_file(1234)).unwrap();
            match crate::legacy::auth_format(&auth).unwrap() {
                crate::legacy::AuthFormat::LegacyV1 => {
                    assert_eq!(
                        crate::identity_store::identity_format(&identity).unwrap(),
                        crate::IdentityFormat::LegacyV2
                    );
                }
                crate::legacy::AuthFormat::RootV2 => {
                    assert_eq!(
                        crate::identity_store::identity_format(&identity).unwrap(),
                        crate::IdentityFormat::RootV3
                    );
                    let ctx = crate::identity_store::OpenContext {
                        machine: &machine,
                        env_password: None,
                        root: Some(&root),
                    };
                    let material = crate::identity_store::open_identity(&identity, &ctx).unwrap();
                    assert_eq!(material.public_key, [2; 32]);
                }
            }
        }
    }

    #[test]
    fn real_device_recovery_process_recovers_on_new_machine() {
        for stage in [
            "staged",
            "pending",
            "applying",
            "file-0",
            "file-1",
            "files-published",
            "active",
            "activated",
            "pending-removed",
            "complete",
        ] {
            let source = tempfile::tempdir().unwrap();
            let source_dir = KeyDir::open(source.path()).unwrap();
            legacy_fixture(&source_dir);
            let source_machine = FixedMachine("rev008-machine".into());
            let source_device = FileDeviceKey::new(source_dir.file("device.key"));
            retry_lock_for_test(|| {
                crate::Migration {
                    dir: &source_dir,
                    port: 1234,
                    machine: &source_machine,
                    env_password: None,
                    device: &source_device,
                    recovery_password: PASSWORD,
                    params: PARAMS,
                    policy: &KdfPolicy::for_tests(),
                }
                .run()
            })
            .unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let dir = KeyDir::open(tmp.path()).unwrap();
            create_new_file(
                &dir.auth_file(),
                &read_private_file(&source_dir.auth_file()).unwrap(),
            )
            .unwrap();
            create_new_file(
                &dir.identity_file(1234),
                &read_private_file(&source_dir.identity_file(1234)).unwrap(),
            )
            .unwrap();
            adopt_fixture(&dir);
            worker(&dir, stage, false, "device-recovery");
            recover_for_test(&dir).unwrap();
            assert!(dir.ensure_clean().is_ok(), "{stage}");
            let machine = FixedMachine("rev008-destination".into());
            let device = FileDeviceKey::new(dir.file("device.key"));
            if dir.file("device.key").exists() {
                let (root, _) =
                    retry_lock_for_test(|| crate::unlock_root(&dir, &machine, &device)).unwrap();
                assert_eq!(*root, [42; 32]);
                let ctx = crate::identity_store::OpenContext {
                    machine: &machine,
                    env_password: None,
                    root: Some(&root),
                };
                assert_eq!(
                    retry_lock_for_test(|| crate::identity_store::load_identity(&dir, 1234, &ctx))
                        .unwrap()
                        .public_key,
                    [2; 32]
                );
                let state = read_state(&dir).unwrap().unwrap();
                assert_eq!(
                    state.revoked_device_hashes.len(),
                    0,
                    "new-machine recovery has no prior local device key to revoke"
                );
            } else {
                assert!(crate::unlock_root(&dir, &machine, &device).is_err());
            }
            assert!(orphan_dirs(&dir).unwrap().is_empty());
        }
    }

    #[test]
    fn real_device_replacement_never_reactivates_revoked_key() {
        for stage in [
            "pending",
            "file-0",
            "file-1",
            "active",
            "pending-removed",
            "cleanup-0",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = KeyDir::open(tmp.path()).unwrap();
            legacy_fixture(&dir);
            let machine = FixedMachine("rev008-machine".into());
            let device = FileDeviceKey::new(dir.file("device.key"));
            retry_lock_for_test(|| {
                crate::Migration {
                    dir: &dir,
                    port: 1234,
                    machine: &machine,
                    env_password: None,
                    device: &device,
                    recovery_password: PASSWORD,
                    params: PARAMS,
                    policy: &KdfPolicy::for_tests(),
                }
                .run()
            })
            .unwrap();
            let previous = read_private_file(&dir.file("device.key")).unwrap();
            let previous_hash = hash(&previous);
            worker(&dir, stage, false, "device-recovery-same");
            assert!(dir.ensure_clean().is_err(), "{stage}");
            recover_for_test(&dir).unwrap();
            assert!(dir.ensure_clean().is_ok(), "{stage}");
            let state = read_state(&dir).unwrap().unwrap();
            assert!(
                state.revoked_device_hashes.contains(&previous_hash),
                "{stage}"
            );
            assert!(read_private_file(&dir.file("device.key")).unwrap() != previous);
            assert!(orphan_dirs(&dir).unwrap().is_empty());
            let (root, _) =
                retry_lock_for_test(|| crate::unlock_root(&dir, &machine, &device)).unwrap();
            assert_eq!(*root, [42; 32]);
        }
    }

    #[test]
    fn independent_processes_cannot_migrate_or_recover_while_key_root_is_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyDir::open(tmp.path()).unwrap();
        legacy_fixture(&dir);
        let machine = FixedMachine("rev008-machine".into());
        let device = FileDeviceKey::new(dir.file("device.key"));
        let original_auth = read_private_file(&dir.auth_file()).unwrap();
        let mut holder = lock_holder(&dir);
        assert!(!invoke(&dir, "migration").success());
        assert!(crate::unlock_root(&dir, &machine, &device).is_err());
        assert!(read_private_file(&dir.auth_file()).unwrap() == original_auth);
        holder.kill().unwrap();
        holder.wait().unwrap();
        retry_lock_for_test(|| {
            crate::Migration {
                dir: &dir,
                port: 1234,
                machine: &machine,
                env_password: None,
                device: &device,
                recovery_password: PASSWORD,
                params: PARAMS,
                policy: &KdfPolicy::for_tests(),
            }
            .run()
        })
        .unwrap();
        fs::remove_file(dir.file("rev008-ready")).unwrap();
        let auth = read_private_file(&dir.auth_file()).unwrap();
        let mut holder = lock_holder(&dir);
        assert!(!invoke(&dir, "device-recovery-same").success());
        assert!(crate::unlock_root(&dir, &machine, &device).is_err());
        assert!(read_private_file(&dir.auth_file()).unwrap() == auth);
        holder.kill().unwrap();
        holder.wait().unwrap();
        retry_lock_for_test(|| {
            crate::Recovery {
                dir: &dir,
                port: 1234,
                machine: &machine,
                device: &device,
                password: PASSWORD,
                policy: &KdfPolicy::for_tests(),
            }
            .run()
        })
        .unwrap();
        assert!(dir.ensure_clean().is_ok());
    }
}
