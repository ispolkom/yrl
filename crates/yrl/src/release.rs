//! Offline-rooted signed release metadata.  This module never downloads or executes artifacts.
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};
use zeroize::Zeroizing;

pub const MANIFEST_MAGIC: &str = "YRL-RELEASE-MANIFEST-1";

fn atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if path.exists() {
        bail!("destination already exists: {}", path.display());
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    let parent = path.parent().context("path has no parent")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn generate_key(private: &Path, public: &Path) -> Result<()> {
    let key = SigningKey::generate(&mut argon2::password_hash::rand_core::OsRng);
    let secret = Zeroizing::new(format!("{}\n", hex::encode(key.to_bytes())));
    atomic(private, secret.as_bytes(), 0o600)?;
    atomic(
        public,
        format!("{}\n", hex::encode(key.verifying_key().to_bytes())).as_bytes(),
        0o644,
    )
}

#[derive(Clone)]
pub enum ReleasePublic {
    Classical(VerifyingKey),
    #[cfg(feature = "hybrid-signatures")]
    Hybrid(Box<crate::hybrid_signature::PublicKey>),
}
impl std::fmt::Debug for ReleasePublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "release public key {}", blake3::hash(&self.to_bytes()))
    }
}
impl PartialEq for ReleasePublic {
    fn eq(&self, other: &Self) -> bool { self.to_bytes() == other.to_bytes() }
}
impl ReleasePublic {
    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Classical(key) => key.to_bytes().to_vec(),
            #[cfg(feature = "hybrid-signatures")]
            Self::Hybrid(key) => key.encode(),
        }
    }

    fn decode(bytes: &[u8], root: bool, generation: Option<u64>) -> Result<Self> {
        if bytes.len() == 32 {
            return Ok(Self::Classical(VerifyingKey::from_bytes(bytes.try_into()?)?));
        }
        #[cfg(feature = "hybrid-signatures")]
        {
            use crate::hybrid_signature::{PublicKey, Purpose};
            let key = PublicKey::decode(bytes)?;
            let purpose = if root { Purpose::ReleaseRoot } else { Purpose::ReleaseDelegated };
            if key.purpose != purpose || generation.is_some_and(|g| key.generation != g) {
                bail!("wrong hybrid release key purpose or generation");
            }
            return Ok(Self::Hybrid(Box::new(key)));
        }
        #[cfg(not(feature = "hybrid-signatures"))]
        {
            let _ = (root, generation);
            bail!("unsupported release public key format");
        }
    }

    fn same_profile(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }

    fn verify(&self, body: &[u8], signature: &[u8]) -> Result<()> {
        match self {
            Self::Classical(key) => Ok(key.verify(body, &Signature::from_slice(signature)?)?),
            #[cfg(feature = "hybrid-signatures")]
            Self::Hybrid(key) => key.verify(body, &crate::hybrid_signature::SignatureEnvelope::decode(signature)?),
        }
    }
}

enum ReleaseSecret {
    Classical(SigningKey),
    #[cfg(feature = "hybrid-signatures")]
    Hybrid(Box<crate::hybrid_signature::SigningKey>),
}
impl ReleaseSecret {
    fn load(path: &Path, public: &ReleasePublic) -> Result<Self> {
        match public {
            ReleasePublic::Classical(key) => {
                let seed = crate::keys::read_secret_hex(path, 32)?;
                let secret = SigningKey::from_bytes(seed.as_slice().try_into()?);
                if secret.verifying_key() != *key { bail!("release private key mismatch"); }
                Ok(Self::Classical(secret))
            }
            #[cfg(feature = "hybrid-signatures")]
            ReleasePublic::Hybrid(key) => Ok(Self::Hybrid(Box::new(crate::hybrid_signature::SigningKey::load_pinned(path, key)?))),
        }
    }

    fn sign(&self, body: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Classical(key) => Ok(key.sign(body).to_bytes().to_vec()),
            #[cfg(feature = "hybrid-signatures")]
            Self::Hybrid(key) => Ok(key.sign(body)?.encode()),
        }
    }
}

fn verifying(path: &Path, root: bool, generation: u64) -> Result<ReleasePublic> {
    let bytes = fs::read(path)?;
    if bytes.starts_with(b"YHP1") {
        ReleasePublic::decode(&bytes, root, Some(generation))
    } else {
        ReleasePublic::decode(&hex::decode(std::str::from_utf8(&bytes)?.trim())?, root, Some(generation))
    }
}

#[derive(Clone)]
pub struct TrustStore {
    pub generation: u64,
    pub current: ReleasePublic,
    pub roots: BTreeMap<u64, ReleasePublic>,
    pub minimum_root: u64,
    pub revoked_delegates: BTreeSet<(u64, String)>,
}

impl TrustStore {
    /// Identity of the effective public policy actually used to verify a
    /// release. This is not a new root, a signature, nor a whole-disk floor.
    pub(crate) fn activation_policy_sha256(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"YRL-CP2-RELEASE-POLICY-1\n");
        h.update(self.generation.to_be_bytes());
        h.update(self.minimum_root.to_be_bytes());
        h.update((self.roots.len() as u64).to_be_bytes());
        for (generation, key) in &self.roots {
            let bytes = key.to_bytes();
            h.update(generation.to_be_bytes());
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        h.update((self.revoked_delegates.len() as u64).to_be_bytes());
        for (generation, fingerprint) in &self.revoked_delegates {
            h.update(generation.to_be_bytes());
            h.update((fingerprint.len() as u64).to_be_bytes());
            h.update(fingerprint.as_bytes());
        }
        h.finalize().into()
    }
}

fn optional_log(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(log) => Ok(log),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(feature = "hybrid-signatures")]
fn release_recovery_key(path: &Path) -> Result<crate::hybrid_signature::PublicKey> {
    crate::hybrid_signature::PublicKey::load_file(path, crate::hybrid_signature::Purpose::Recovery)
}

#[cfg(feature = "hybrid-signatures")]
pub fn register_root_recovery(trust: &Path, public: &Path) -> Result<()> {
    if !matches!(load_trust(trust)?.current, ReleasePublic::Hybrid(_)) {
        bail!("recovery requires a hybrid release trust store");
    }
    atomic(&trust.join("recovery.pub"), &release_recovery_key(public)?.encode(), 0o644)
}

#[cfg(feature = "hybrid-signatures")]
pub fn recover_root(trust: &Path, recovery_private: &Path, new_private: &Path, new_public: &Path) -> Result<()> {
    use crate::hybrid_signature::{Purpose, SigningKey};
    let store = load_trust(trust)?;
    let ReleasePublic::Hybrid(old) = store.current else { bail!("recovery requires hybrid release trust"); };
    let recovery = release_recovery_key(&trust.join("recovery.pub"))?;
    let recovery = SigningKey::load_pinned(recovery_private, &recovery)?;
    let generation = store.generation.checked_add(1).context("release root generation overflow")?;
    let new = SigningKey::generate_files(new_private, new_public, Purpose::ReleaseRoot, generation)?;
    let private = SigningKey::load_pinned(new_private, &new)?;
    let body = format!(
        "YRL-RELEASE-ROOT-RECOVERY-1 {} {} {generation} {}",
        store.generation, hex::encode(old.encode()), hex::encode(new.encode())
    );
    publish_root(trust, generation, &new.encode(), &format!(
        "{body} {} {}\n", hex::encode(recovery.sign(body.as_bytes())?.encode()),
        hex::encode(private.sign(body.as_bytes())?.encode()),
    ))
}

/// Initialize public trust metadata only. Never replace an existing store.
#[cfg(target_os = "linux")]
pub fn init_trust(root_public: &Path, trust_dir: &Path) -> Result<()> {
    init_trust_with(root_public, trust_dir, |_| Ok(()))
}

#[cfg(not(target_os = "linux"))]
pub fn init_trust(_root_public: &Path, _trust_dir: &Path) -> Result<()> {
    bail!("atomic release trust initialization unavailable on this platform")
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TrustInitStep { RootWritten, RecordsSynced, Published }

#[cfg(target_os = "linux")]
fn init_trust_with(
    root_public: &Path,
    trust_dir: &Path,
    mut observe: impl FnMut(TrustInitStep) -> Result<()>,
) -> Result<()> {
    // Reject existing entries (including a dangling symlink) and distinguish
    // lookup errors from absence. Existing, even partial, stores are not repaired
    // or replaced automatically; their independent trust must be established.
    match fs::symlink_metadata(trust_dir) {
        Ok(_) => bail!("release trust directory already exists"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let key = verifying(root_public, true, 0)?;
    let parent = trust_dir.parent().context("trust directory has no parent")?;
    let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    // Both records are assembled off to the side, in a uniquely owned private
    // directory on the same filesystem. Ordinary errors clean up this stage;
    // an abrupt exit can leave an orphan, never an initialized destination.
    let stage = tempfile::Builder::new().prefix(".yrl-trust-init-").tempdir_in(parent)?;
    let bytes = hex::encode(key.to_bytes());
    atomic(&stage.path().join("root.pub"), format!("{bytes}\n").as_bytes(), 0o644)?;
    observe(TrustInitStep::RootWritten)?;
    atomic(&stage.path().join("current.pub"), format!("0 {bytes}\n").as_bytes(), 0o644)?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o755))?;
    File::open(stage.path())?.sync_all()?;
    observe(TrustInitStep::RecordsSynced)?;
    // Publish the complete directory with atomic no-replace semantics. There is
    // deliberately no check-then-rename fallback on unsupported filesystems.
    let from = std::ffi::CString::new(stage.path().as_os_str().as_encoded_bytes())?;
    let to = std::ffi::CString::new(trust_dir.as_os_str().as_encoded_bytes())?;
    let parent_file = File::open(parent)?;
    if unsafe { libc::renameat2(libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD,
                                to.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
        return Err(io::Error::last_os_error()).context("publishing initial release trust without replacement");
    }
    // Publication is irreversible here. Disarm stage cleanup and, if the final
    // parent sync fails, report uncertainty without removing the current store.
    let _ = stage.keep();
    observe(TrustInitStep::Published).context("initial trust published; verify state, do not replace")?;
    parent_file.sync_all().context("initial trust published; parent sync failed; verify state, do not replace")?;
    Ok(())
}

pub fn rotate_root(
    trust_dir: &Path,
    old_private: &Path,
    new_private: &Path,
    new_public: &Path,
) -> Result<()> {
    let store = load_trust(trust_dir)?;
    let old = ReleaseSecret::load(old_private, &store.current)?;
    let generation = store.generation.checked_add(1).context("release root generation overflow")?;
    match &store.current {
        ReleasePublic::Classical(_) => generate_key(new_private, new_public)?,
        #[cfg(feature = "hybrid-signatures")]
        ReleasePublic::Hybrid(_) => {
            crate::hybrid_signature::SigningKey::generate_files(new_private, new_public, crate::hybrid_signature::Purpose::ReleaseRoot, generation)?;
        }
    }
    let public = verifying(new_public, true, generation)?;
    let new = ReleaseSecret::load(new_private, &public)?;
    let body = format!(
        "YRL-RELEASE-ROOT-TRANSITION-1 {} {} {} {}",
        store.generation,
        hex::encode(store.current.to_bytes()),
        generation,
        hex::encode(public.to_bytes())
    );
    let line = format!(
        "{body} {} {}\n",
        hex::encode(old.sign(body.as_bytes())?),
        hex::encode(new.sign(body.as_bytes())?)
    );
    publish_root(trust_dir, generation, &public.to_bytes(), &line)
}

fn publish_root(trust_dir: &Path, generation: u64, public: &[u8], line: &str) -> Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(trust_dir.join("root-transitions.log"))?;
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    let current = trust_dir.join("current.pub");
    let tmp = current.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(
        &tmp,
        format!(
            "{generation} {}\n",
            hex::encode(public)
        ),
    )?;
    File::open(&tmp)?.sync_all()?;
    fs::rename(tmp, current)?;
    File::open(trust_dir)?.sync_all()?;
    Ok(())
}

pub fn load_trust(dir: &Path) -> Result<TrustStore> {
    let root = verifying(&dir.join("root.pub"), true, 0)?;
    let mut roots = BTreeMap::new();
    roots.insert(0, root);
    let mut minimum_root = 0;
    for line in optional_log(&dir.join("root-transitions.log"))?.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() != 7 || !matches!(f[0], "YRL-RELEASE-ROOT-TRANSITION-1" | "YRL-RELEASE-ROOT-RECOVERY-1") {
            bail!("invalid release root transition");
        }
        let og: u64 = f[1].parse()?;
        let ng: u64 = f[3].parse()?;
        if og.checked_add(1) != Some(ng) || roots.contains_key(&ng) {
            bail!("non-monotonic release root generation");
        }
        let old = ReleasePublic::decode(&hex::decode(f[2])?, true, Some(og))?;
        let new = ReleasePublic::decode(&hex::decode(f[4])?, true, Some(ng))?;
        if roots.get(&og) != Some(&old) || !old.same_profile(&new) {
            bail!("detached release root transition or profile change");
        }
        let body = format!("{} {og} {} {ng} {}", f[0], f[2], f[4]);
        if f[0] == "YRL-RELEASE-ROOT-RECOVERY-1" {
            #[cfg(feature = "hybrid-signatures")]
            {
                if !matches!(old, ReleasePublic::Hybrid(_)) {
                    bail!("recovery requires hybrid release trust");
                }
                let recovery = release_recovery_key(&dir.join("recovery.pub"))?;
                recovery.verify(body.as_bytes(), &crate::hybrid_signature::SignatureEnvelope::decode(&hex::decode(f[5])?)?)?;
                minimum_root = ng;
            }
            #[cfg(not(feature = "hybrid-signatures"))]
            bail!("unsupported release root recovery");
        } else {
            old.verify(body.as_bytes(), &hex::decode(f[5])?)?;
        }
        new.verify(
            body.as_bytes(),
            &hex::decode(f[6])?,
        )?;
        roots.insert(ng, new);
    }
    let current_fields: Vec<_> = fs::read_to_string(dir.join("current.pub"))?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if current_fields.len() != 2 {
        bail!("invalid current release root");
    }
    let generation: u64 = current_fields[0].parse()?;
    let current = ReleasePublic::decode(&hex::decode(&current_fields[1])?, true, Some(generation))?;
    if roots.get(&generation) != Some(&current) {
        bail!("release trust store was rolled back or detached");
    }
    // The signed history is authoritative if publication was interrupted
    // after syncing it and before replacing current.pub.
    let (generation, current) = roots.last_key_value().context("release trust has no root")?;
    let (generation, current) = (*generation, current.clone());
    let mut revoked_delegates = BTreeSet::new();
    for line in optional_log(&dir.join("revocations.log"))?.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() != 6 || f[0] != "YRL-RELEASE-REVOKE-1" {
            bail!("invalid release revocation");
        }
        let rg: u64 = f[1].parse()?;
        let dg: u64 = f[2].parse()?;
        let signer = roots.get(&rg).context("unknown revocation root")?;
        let body = format!("YRL-RELEASE-REVOKE-1 {rg} {dg} {} {}", f[3], f[4]);
        signer.verify(
            body.as_bytes(),
            &hex::decode(f[5])?,
        )?;
        revoked_delegates.insert((dg, f[3].to_owned()));
    }
    Ok(TrustStore {
        generation,
        current,
        roots,
        minimum_root,
        revoked_delegates,
    })
}

#[derive(Clone, Debug)]
pub struct Delegation {
    pub root_generation: u64,
    pub generation: u64,
    pub public: ReleasePublic,
    pub valid_from: u64,
    pub valid_until: u64,
    pub min_release: u64,
    pub max_release: u64,
}
impl Delegation {
    fn body(&self) -> String {
        format!(
            "YRL-RELEASE-DELEGATION-1 {} {} {} {} {} {} {}",
            self.root_generation,
            self.generation,
            hex::encode(self.public.to_bytes()),
            self.valid_from,
            self.valid_until,
            self.min_release,
            self.max_release
        )
    }
}

pub fn delegate(
    trust_dir: &Path,
    root_private: &Path,
    delegate_public: &Path,
    generation: u64,
    valid_from: u64,
    valid_until: u64,
    min_release: u64,
    max_release: u64,
    output: &Path,
) -> Result<()> {
    if valid_until <= valid_from || max_release < min_release {
        bail!("invalid delegation bounds");
    }
    let store = load_trust(trust_dir)?;
    let root = ReleaseSecret::load(root_private, &store.current)?;
    let d = Delegation {
        root_generation: store.generation,
        generation,
        public: verifying(delegate_public, false, generation)?,
        valid_from,
        valid_until,
        min_release,
        max_release,
    };
    if !store.current.same_profile(&d.public) { bail!("release delegation changes signature profile"); }
    let body = d.body();
    atomic(
        output,
        format!(
            "{body} {}\n",
            hex::encode(root.sign(body.as_bytes())?)
        )
        .as_bytes(),
        0o644,
    )
}

pub fn parse_delegation(path: &Path, store: &TrustStore) -> Result<Delegation> {
    let text = fs::read_to_string(path)?;
    let f: Vec<_> = text.split_whitespace().collect();
    if f.len() != 9 || f[0] != "YRL-RELEASE-DELEGATION-1" {
        bail!("invalid release delegation");
    }
    let d = Delegation {
        root_generation: f[1].parse()?,
        generation: f[2].parse()?,
        public: ReleasePublic::decode(&hex::decode(f[3])?, false, Some(f[2].parse()?))?,
        valid_from: f[4].parse()?,
        valid_until: f[5].parse()?,
        min_release: f[6].parse()?,
        max_release: f[7].parse()?,
    };
    let root = store
        .roots
        .get(&d.root_generation)
        .context("delegation uses unknown root")?;
    if d.root_generation < store.minimum_root {
        bail!("delegation uses a root retired by emergency recovery");
    }
    if !root.same_profile(&d.public) { bail!("release delegation changes signature profile"); }
    root.verify(
        d.body().as_bytes(),
        &hex::decode(f[8])?,
    )?;
    if store
        .revoked_delegates
        .contains(&(d.generation, hex::encode(d.public.to_bytes())))
    {
        bail!("release delegation was revoked");
    }
    Ok(d)
}

pub fn revoke_delegate(
    trust_dir: &Path,
    root_private: &Path,
    generation: u64,
    delegate_public: &Path,
    at: u64,
) -> Result<()> {
    let store = load_trust(trust_dir)?;
    let root = ReleaseSecret::load(root_private, &store.current)?;
    let public = verifying(delegate_public, false, generation)?;
    let body = format!(
        "YRL-RELEASE-REVOKE-1 {} {generation} {} {at}",
        store.generation,
        hex::encode(public.to_bytes())
    );
    let line = format!(
        "{body} {}\n",
        hex::encode(root.sign(body.as_bytes())?)
    );
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o644)
        .open(trust_dir.join("revocations.log"))?;
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub number: u64,
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub data_min: u32,
    pub data_max: u32,
    pub data_target: u32,
    pub created: u64,
    pub expires: u64,
    pub delegation: u64,
    pub files: Vec<(String, u64, [u8; 32])>,
}
impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut s = format!(
            "{MANIFEST_MAGIC} {} {} {} {} {} {} {} {} {} {} {}\n",
            self.number,
            self.version,
            self.platform,
            self.arch,
            self.data_min,
            self.data_max,
            self.data_target,
            self.created,
            self.expires,
            self.delegation,
            self.files.len()
        );
        for (p, n, h) in &self.files {
            s.push_str(&format!("F {n} {} {p}\n", hex::encode(h)));
        }
        s.into_bytes()
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let mut lines = text.lines();
        let h: Vec<_> = lines
            .next()
            .context("empty release manifest")?
            .split_whitespace()
            .collect();
        if h.len() != 12 || h[0] != MANIFEST_MAGIC {
            bail!("invalid release manifest header");
        }
        let count: usize = h[11].parse()?;
        let mut files = Vec::new();
        for line in lines {
            let f: Vec<_> = line.split_whitespace().collect();
            if f.len() != 4 || f[0] != "F" {
                bail!("invalid release file entry");
            }
            let path = f[3].to_owned();
            validate_rel(&path)?;
            files.push((
                path,
                f[1].parse()?,
                hex::decode(f[2])?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid artifact hash"))?,
            ));
        }
        if files.len() != count || !files.windows(2).all(|w| w[0].0 < w[1].0) {
            bail!("release file set is incomplete, duplicated or unsorted");
        }
        Ok(Self {
            number: h[1].parse()?,
            version: h[2].into(),
            platform: h[3].into(),
            arch: h[4].into(),
            data_min: h[5].parse()?,
            data_max: h[6].parse()?,
            data_target: h[7].parse()?,
            created: h[8].parse()?,
            expires: h[9].parse()?,
            delegation: h[10].parse()?,
            files,
        })
    }
}

fn validate_rel(s: &str) -> Result<()> {
    let p = Path::new(s);
    if s.is_empty()
        || s.bytes().any(|b| b.is_ascii_whitespace())
        || p.is_absolute()
        || p.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        bail!("unsafe release artifact path");
    }
    Ok(())
}

fn open_artifact(path: &Path) -> Result<(File, fs::Metadata)> {
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        bail!("unsafe release artifact {}", path.display());
    }
    Ok((file, meta))
}

/// Hash exactly the promised extent and reject a short or longer stream.
/// Probe at most one byte past the promised extent even if it is growing.
pub(crate) fn digest_artifact(input: impl Read, size: u64) -> Result<[u8; 32]> {
    let mut digest = blake3::Hasher::new();
    let mut limited = input.take(size);
    if io::copy(&mut limited, &mut digest)? != size
        || io::copy(&mut limited.into_inner().take(1), &mut io::sink())? != 0
    {
        bail!("artifact size changed while reading");
    }
    Ok(*digest.finalize().as_bytes())
}

pub fn create_manifest(
    artifacts: &Path,
    number: u64,
    version: &str,
    platform: &str,
    arch: &str,
    data_min: u32,
    data_max: u32,
    data_target: u32,
    created: u64,
    expires: u64,
    delegation: u64,
    output: &Path,
) -> Result<()> {
    if number == 0
        || expires <= created
        || data_max < data_min
        || data_target < data_min
        || data_target > data_max
    {
        bail!("invalid release metadata bounds");
    }
    for v in [version, platform, arch] {
        if v.is_empty()
            || v.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            bail!("unsafe release metadata text");
        }
    }
    let mut files = Vec::new();
    for e in fs::read_dir(artifacts)? {
        let e = e?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF8 artifact"))?;
        validate_rel(&name)?;
        let (file, meta) = open_artifact(&e.path())?;
        let size = meta.len();
        let digest = digest_artifact(file, size).with_context(|| format!("hashing release artifact: {name}"))?;
        files.push((name, size, digest));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.is_empty() {
        bail!("release has no artifacts");
    }
    atomic(
        output,
        &Manifest {
            number,
            version: version.into(),
            platform: platform.into(),
            arch: arch.into(),
            data_min,
            data_max,
            data_target,
            created,
            expires,
            delegation,
            files,
        }
        .encode(),
        0o644,
    )
}

pub fn sign_manifest(
    manifest: &Path,
    delegation: &Path,
    delegate_private: &Path,
    signature: &Path,
    trust: &Path,
) -> Result<()> {
    let store = load_trust(trust)?;
    let d = parse_delegation(delegation, &store)?;
    let key = ReleaseSecret::load(delegate_private, &d.public)?;
    let bytes = fs::read(manifest)?;
    let m = Manifest::parse(&bytes)?;
    if m.delegation != d.generation || m.number < d.min_release || m.number > d.max_release {
        bail!("manifest is outside delegation scope");
    }
    atomic(
        signature,
        format!("{}\n", hex::encode(key.sign(&bytes)?)).as_bytes(),
        0o644,
    )
}

pub fn verify_release(
    artifacts: &Path,
    manifest: &Path,
    signature: &Path,
    delegation: &Path,
    trust: &Path,
    now: u64,
) -> Result<Manifest> {
    verify_release_with_manifest_bytes(artifacts, manifest, signature, delegation, trust, now)
        .map(|(manifest, _, _)| manifest)
}

/// Retains the exact signed manifest bytes and effective trust store used
/// during verification. Do not reopen either source to create a binding.
pub(crate) fn verify_release_with_manifest_bytes(
    artifacts: &Path,
    manifest: &Path,
    signature: &Path,
    delegation: &Path,
    trust: &Path,
    now: u64,
) -> Result<(Manifest, Vec<u8>, TrustStore)> {
    let store = load_trust(trust)?;
    let d = parse_delegation(delegation, &store)?;
    if now < d.valid_from || now > d.valid_until {
        bail!("release delegation is not currently valid");
    }
    let bytes = fs::read(manifest)?;
    let m = Manifest::parse(&bytes)?;
    if now < m.created || now > m.expires {
        bail!("release metadata is not currently valid");
    }
    if m.delegation != d.generation || m.number < d.min_release || m.number > d.max_release {
        bail!("release is outside delegated scope");
    }
    let sig = hex::decode(fs::read_to_string(signature)?.trim())?;
    d.public.verify(&bytes, &sig)?;
    let mut actual = BTreeSet::new();
    for e in fs::read_dir(artifacts)? {
        let e = e?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF8 artifact"))?;
        let mta = fs::symlink_metadata(e.path())?;
        if !mta.is_file() || mta.nlink() != 1 {
            bail!("unsafe release artifact");
        }
        actual.insert(name);
    }
    let expected: BTreeSet<_> = m.files.iter().map(|x| x.0.clone()).collect();
    if actual != expected {
        bail!("release component set does not match manifest");
    }
    for (path, size, hash) in &m.files {
        let p = artifacts.join(path);
        let (file, meta) = open_artifact(&p)?;
        if meta.len() != *size
            || digest_artifact(file, *size).with_context(|| format!("hashing release artifact: {path}"))? != *hash
        {
            bail!("release artifact mismatch: {path}");
        }
    }
    Ok((m, bytes, store))
}

#[cfg(test)]
mod artifact_digest_tests {
    use super::*;

    #[test]
    fn exact_artifact_digest_matches_batch_hash_and_refuses_short_input() {
        let bytes = vec![87u8; 235_137];
        assert_eq!(digest_artifact(&bytes[..], bytes.len() as u64).unwrap(), *blake3::hash(&bytes).as_bytes());
        assert_eq!(digest_artifact(&[][..], 0).unwrap(), *blake3::hash(b"").as_bytes());
        assert!(digest_artifact(&bytes[..], bytes.len() as u64 + 1).is_err());
    }

    #[test]
    fn oversized_artifact_stops_at_first_extra_byte() {
        struct Growing { got: usize, promised: usize }
        impl Read for Growing {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                assert!(out.len() <= 128 * 1024, "unbounded read buffer");
                self.got += out.len();
                assert!(self.got <= self.promised + 1, "read more than the detection byte");
                out.fill(87);
                Ok(out.len())
            }
        }
        let mut reader = Growing { got: 0, promised: 235_137 };
        let expected = reader.promised as u64;
        assert!(digest_artifact(&mut reader, expected).is_err());
        assert_eq!(reader.got as u64, expected + 1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod initial_trust_tests {
    use super::*;

    fn synthetic_public(path: &Path, tag: u8) {
        let key = SigningKey::from_bytes(&[tag; 32]).verifying_key();
        fs::write(path, format!("{}\n", hex::encode(key.to_bytes()))).unwrap();
    }

    #[test]
    fn invalid_public_input_must_not_leave_trust_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("artificial.pub");
        let trust = tmp.path().join("trust");
        fs::write(&root, b"invalid artificial public key\n").unwrap();
        assert!(init_trust(&root, &trust).is_err());
        assert!(!trust.exists(), "invalid input left an incomplete trust directory");
        synthetic_public(&root, 7);
        init_trust(&root, &trust).unwrap();
        let loaded = load_trust(&trust).unwrap();
        assert_eq!(loaded.generation, 0);
        assert_eq!(loaded.current, verifying(&root, true, 0).unwrap());
    }

    #[test]
    fn interrupted_before_publication_can_be_retried() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("artificial.pub");
        let trust = tmp.path().join("trust");
        synthetic_public(&root, 7);
        for (boundary, errno) in [(TrustInitStep::RootWritten, libc::EACCES),
                                  (TrustInitStep::RecordsSynced, libc::ENOSPC)] {
            let result = init_trust_with(&root, &trust, |step| {
                if step == boundary { return Err(io::Error::from_raw_os_error(errno).into()); }
                Ok(())
            });
            assert!(result.is_err());
            assert!(!trust.exists());
            assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1, "owned stage not cleaned up");
        }
        init_trust(&root, &trust).unwrap();
        assert_eq!(load_trust(&trust).unwrap().generation, 0);
    }

    #[test]
    fn abrupt_interruption_leaves_only_unpublished_stage() {
        const CHILD: &str = "YRL_TEST_INITIAL_TRUST_CHILD_TEMP";
        if let Some(dir) = std::env::var_os(CHILD) {
            let dir = std::path::PathBuf::from(dir);
            let _ = init_trust_with(&dir.join("artificial.pub"), &dir.join("trust"), |step| {
                if step == TrustInitStep::RootWritten { std::process::exit(73); }
                Ok(())
            });
            panic!("interruption boundary not reached");
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("artificial.pub");
        let trust = tmp.path().join("trust");
        synthetic_public(&root, 7);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "release::initial_trust_tests::abrupt_interruption_leaves_only_unpublished_stage"])
            .env(CHILD, tmp.path()).output().unwrap();
        assert_eq!(child.status.code(), Some(73));
        assert!(!trust.exists());
        let stages: Vec<_> = fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".yrl-trust-init-")).collect();
        assert_eq!(stages.len(), 1);
        assert!(stages[0].path().join("root.pub").is_file());
        assert!(!stages[0].path().join("current.pub").exists());
        init_trust(&root, &trust).unwrap();
        assert_eq!(load_trust(&trust).unwrap().generation, 0);
        assert!(stages[0].path().is_dir(), "retry must not promote or remove old stage");
    }

    #[test]
    fn write_refused_and_partial_existing_store_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("artificial.pub");
        synthetic_public(&root, 7);
        let not_dir = tmp.path().join("not-a-directory");
        fs::write(&not_dir, b"fixture").unwrap();
        assert!(init_trust(&root, &not_dir.join("trust")).is_err());
        assert_eq!(fs::read(&not_dir).unwrap(), b"fixture");
        let partial = tmp.path().join("partial");
        fs::create_dir(&partial).unwrap();
        fs::write(partial.join("root.pub"), b"unverified legacy record").unwrap();
        assert!(init_trust(&root, &partial).is_err());
        assert_eq!(fs::read(partial.join("root.pub")).unwrap(), b"unverified legacy record");
        assert!(!partial.join("current.pub").exists());
    }

    #[test]
    fn post_publication_error_is_not_a_rollback_or_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("artificial.pub");
        let trust = tmp.path().join("trust");
        synthetic_public(&root, 7);
        let result = init_trust_with(&root, &trust, |step| {
            if step == TrustInitStep::Published { return Err(io::Error::from_raw_os_error(libc::EIO).into()); }
            Ok(())
        });
        assert!(result.is_err());
        let old_root = fs::read(trust.join("root.pub")).unwrap();
        let old_current = fs::read(trust.join("current.pub")).unwrap();
        assert_eq!(load_trust(&trust).unwrap().generation, 0);
        assert!(init_trust(&root, &trust).is_err());
        assert_eq!(fs::read(trust.join("root.pub")).unwrap(), old_root);
        assert_eq!(fs::read(trust.join("current.pub")).unwrap(), old_current);
    }

    #[test]
    fn simultaneous_initializers_cannot_replace_the_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("artificial-a.pub");
        let second = tmp.path().join("artificial-b.pub");
        let trust = tmp.path().join("trust");
        synthetic_public(&first, 7);
        synthetic_public(&second, 8);
        let (a_tx, a_rx) = std::sync::mpsc::channel::<()>();
        let (b_tx, b_rx) = std::sync::mpsc::channel::<()>();
        let results = std::thread::scope(|scope| {
            let first = &first;
            let second = &second;
            let start = |root: &Path, tx: std::sync::mpsc::Sender<()>, rx: std::sync::mpsc::Receiver<()>| {
                init_trust_with(root, &trust, |step| {
                    if step == TrustInitStep::RecordsSynced {
                        tx.send(())?;
                        rx.recv_timeout(std::time::Duration::from_secs(3))?;
                    }
                    Ok(())
                })
            };
            let a = scope.spawn(move || start(first, a_tx, b_rx));
            let b = scope.spawn(move || start(second, b_tx, a_rx));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(results.0.is_ok(), results.1.is_ok(), "exactly one initial publication required");
        let winner = if results.0.is_ok() { &first } else { &second };
        let loaded = load_trust(&trust).unwrap();
        assert_eq!(loaded.generation, 0);
        assert_eq!(loaded.current, verifying(winner, true, 0).unwrap());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 3, "stage remained after ordinary failure");
    }

    #[test]
    fn existing_trust_is_not_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("artificial.pub");
        let other = tmp.path().join("other.pub");
        let trust = tmp.path().join("trust");
        synthetic_public(&root, 7);
        synthetic_public(&other, 8);
        init_trust(&root, &trust).unwrap();
        let old_root = fs::read(trust.join("root.pub")).unwrap();
        let old_current = fs::read(trust.join("current.pub")).unwrap();
        assert!(init_trust(&other, &trust).is_err());
        assert_eq!(fs::read(trust.join("root.pub")).unwrap(), old_root);
        assert_eq!(fs::read(trust.join("current.pub")).unwrap(), old_current);
        assert_eq!(load_trust(&trust).unwrap().generation, 0);
    }
}
