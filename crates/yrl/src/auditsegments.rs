//! Crash-safe rotation metadata for Audit journals.  Record framing remains in `auditlog`;
//! these signed envelopes connect independently verifiable files into one segment chain.
use crate::auditlog::{Hash, Journal};
use anyhow::{bail, Context, Result};
use crate::auditsign::{Public, Purpose, Sign, Verify};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const FORMAT: &str = "YRL-AUDIT-SEGMENT-1";

#[derive(Clone, Copy, Debug)]
pub struct RotationPolicy {
    pub max_bytes: u64,
    pub max_age_secs: u64,
    pub max_total_bytes: u64,
    pub retain_segments: u64,
    pub min_free_bytes: u64,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            max_bytes: 64 << 20,
            max_age_secs: 24 * 60 * 60,
            max_total_bytes: 4 << 30,
            retain_segments: 64,
            min_free_bytes: 256 << 20,
        }
    }
}

impl RotationPolicy {
    pub fn from_env() -> Result<Self> {
        fn n(name: &str, default: u64) -> Result<u64> {
            Ok(std::env::var(name)
                .ok()
                .map(|v| v.parse())
                .transpose()?
                .unwrap_or(default))
        }
        let d = Self::default();
        let p = Self {
            max_bytes: n("YRL_AUDIT_SEGMENT_BYTES", d.max_bytes)?,
            max_age_secs: n("YRL_AUDIT_SEGMENT_SECS", d.max_age_secs)?,
            max_total_bytes: n("YRL_AUDIT_TOTAL_BYTES", d.max_total_bytes)?,
            retain_segments: n("YRL_AUDIT_RETAIN_SEGMENTS", d.retain_segments)?,
            min_free_bytes: n("YRL_AUDIT_FREE_RESERVE", d.min_free_bytes)?,
        };
        if p.max_bytes < 1 << 20
            || p.max_age_secs < 60
            || p.max_total_bytes < p.max_bytes * 2
            || p.retain_segments < 2
        {
            bail!("unsafe Audit rotation limits");
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentSeal {
    pub journal: Journal,
    pub generation: u64,
    pub started: u64,
    pub ended: u64,
    pub records: u64,
    pub last_seq: u64,
    pub last_hash: Hash,
    pub file_hash: Hash,
    pub previous_seal: Hash,
}

impl SegmentSeal {
    fn body(&self) -> String {
        format!(
            "{} {} {} {} {} {} {} {} {} {}",
            FORMAT,
            self.journal.file(),
            self.generation,
            self.started,
            self.ended,
            self.records,
            self.last_seq,
            hex::encode(self.last_hash),
            hex::encode(self.file_hash),
            hex::encode(self.previous_seal)
        )
    }

    pub fn encode(&self, key: &SigningKey) -> Vec<u8> {
        self.encode_signed(key).expect("Ed25519 signing is infallible")
    }

    pub(crate) fn encode_signed(&self, key: &impl Sign) -> Result<Vec<u8>> {
        let body = self.body();
        let sig = key.sign_bytes(body.as_bytes())?;
        Ok(format!("{body} {}\n", hex::encode(sig)).into_bytes())
    }

    pub fn decode(bytes: &[u8], key: &impl Verify) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let f: Vec<_> = text.split_whitespace().collect();
        if f.len() != 11 || f[0] != FORMAT {
            bail!("invalid segment seal");
        }
        let journal = match f[1] {
            "ordinary" => Journal::Ordinary,
            "security" => Journal::Security,
            _ => bail!("invalid journal"),
        };
        let seal = Self {
            journal,
            generation: f[2].parse()?,
            started: f[3].parse()?,
            ended: f[4].parse()?,
            records: f[5].parse()?,
            last_seq: f[6].parse()?,
            last_hash: hex::decode(f[7])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid last hash"))?,
            file_hash: hex::decode(f[8])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid file hash"))?,
            previous_seal: hex::decode(f[9])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid previous seal"))?,
        };
        let body = seal.body();
        let sig = hex::decode(f[10])?;
        key.verify_bytes(body.as_bytes(), &sig)
            .context("invalid segment signature")?;
        Ok(seal)
    }

    pub fn digest(&self, key: &SigningKey) -> Hash {
        *blake3::hash(&self.encode(key)).as_bytes()
    }
}

#[derive(Clone, Debug)]
pub struct Active {
    pub generation: u64,
    pub started: u64,
    pub previous_seal: Hash,
}

fn state_message(j: Journal, a: &Active) -> String {
    format!(
        "YRL-AUDIT-ACTIVE-1 {} {} {} {}",
        j.file(),
        a.generation,
        a.started,
        hex::encode(a.previous_seal)
    )
}

pub fn write_active(base: &Path, j: Journal, a: &Active, key: &impl Sign) -> Result<()> {
    let body = state_message(j, a);
    let text = format!(
        "{body} {}\n",
        hex::encode(key.sign_bytes(body.as_bytes())?)
    );
    atomic_write(
        &base.join(format!("{}.active", j.file())),
        text.as_bytes(),
        0o600,
    )
}

pub fn read_active(base: &Path, j: Journal, key: &impl Verify, now: u64) -> Result<Active> {
    let path = base.join(format!("{}.active", j.file()));
    if !path.exists() {
        return Ok(Active {
            generation: 0,
            started: now,
            previous_seal: [0; 32],
        });
    }
    let text = fs::read_to_string(path)?;
    let f: Vec<_> = text.split_whitespace().collect();
    if f.len() != 6 || f[0] != "YRL-AUDIT-ACTIVE-1" || f[1] != j.file() {
        bail!("invalid active segment state");
    }
    let a = Active {
        generation: f[2].parse()?,
        started: f[3].parse()?,
        previous_seal: hex::decode(f[4])?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid previous seal"))?,
    };
    let sig = hex::decode(f[5])?;
    key.verify_bytes(state_message(j, &a).as_bytes(), &sig)
        .context("invalid active segment signature")?;
    Ok(a)
}

pub fn archived(base: &Path, j: Journal, generation: u64, ext: &str) -> PathBuf {
    base.join(format!("{}.{generation:020}.{ext}", j.file()))
}

pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let published = (|| -> io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if let Err(error) = published {
        // Only this invocation's private staging file is eligible for cleanup.
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    File::open(path.parent().context("file without parent")?)?.sync_all()?;
    Ok(())
}

pub fn free_bytes(path: &Path) -> Result<u64> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

pub fn total_bytes(base: &Path) -> Result<u64> {
    let mut total = 0u64;
    for e in fs::read_dir(base)? {
        let e = e?;
        let m = e.metadata()?;
        if m.is_file() {
            total = total.checked_add(m.len()).context("Audit size overflow")?;
        }
    }
    Ok(total)
}

pub fn append_deletion(
    base: &Path,
    j: Journal,
    generation: u64,
    seal_hash: Hash,
    file_hash: Hash,
    key: &impl Sign,
    at: u64,
) -> Result<()> {
    let body = format!(
        "YRL-AUDIT-DELETE-1 {} {} {} {} {}",
        j.file(),
        generation,
        at,
        hex::encode(seal_hash),
        hex::encode(file_hash)
    );
    let line = format!(
        "{body} {}\n",
        hex::encode(key.sign_bytes(body.as_bytes())?)
    );
    let path = base.join("deletions.log");
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    f.write_all(line.as_bytes())?;
    f.sync_data()?;
    Ok(())
}

/// An optional Audit file is absent only on NotFound. A readable regular
/// descriptor is mandatory whenever the file exists.
pub(crate) fn open_optional_file(path: &Path) -> Result<Option<File>> {
    let file = match OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening Audit file {}", path.display())),
    };
    if !file.metadata()?.is_file() {
        bail!("invalid Audit file type: {}", path.display());
    }
    Ok(Some(file))
}

pub(crate) fn read_optional_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let Some(mut file) = open_optional_file(path)? else { return Ok(None) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).with_context(|| format!("reading Audit file {}", path.display()))?;
    Ok(Some(bytes))
}

// A signed checkpoint's signature is also a bounded record field. Allow
// the hex representation plus sequence, journal, hash, and whitespace.
const HEAD_FILE_LIMIT: usize = 2 * crate::auditlog::MAX_FIELD + 256;

pub(crate) fn read_optional_head(path: &Path) -> Result<Option<Vec<u8>>> {
    let Some(file) = open_optional_file(path)? else { return Ok(None) };
    let mut bytes = Vec::new();
    file.take((HEAD_FILE_LIMIT + 1) as u64).read_to_end(&mut bytes)
        .with_context(|| format!("reading Audit head {}", path.display()))?;
    if bytes.len() > HEAD_FILE_LIMIT {
        bail!("oversized Audit head: {}", path.display());
    }
    Ok(Some(bytes))
}

pub fn safe_regular(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.nlink() != 1 {
        bail!("unsafe Audit archive {}", path.display());
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deletion {
    pub journal: Journal,
    pub generation: u64,
    pub at: u64,
    pub seal_hash: Hash,
    pub file_hash: Hash,
}

fn deletion_body(d: &Deletion) -> String {
    format!(
        "YRL-AUDIT-DELETE-1 {} {} {} {} {}",
        d.journal.file(),
        d.generation,
        d.at,
        hex::encode(d.seal_hash),
        hex::encode(d.file_hash)
    )
}

pub fn read_deletions(base: &Path, keys: &[Public]) -> Result<BTreeMap<(u8, u64), Deletion>> {
    let text = match fs::read_to_string(base.join("deletions.log")) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() != 7 || f[0] != "YRL-AUDIT-DELETE-1" {
            bail!("invalid Audit deletion witness");
        }
        let d = Deletion {
            journal: match f[1] {
                "ordinary" => Journal::Ordinary,
                "security" => Journal::Security,
                _ => bail!("invalid deletion journal"),
            },
            generation: f[2].parse()?,
            at: f[3].parse()?,
            seal_hash: hex::decode(f[4])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid seal hash"))?,
            file_hash: hex::decode(f[5])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid file hash"))?,
        };
        let sig = hex::decode(f[6])?;
        if !keys
            .iter()
            .any(|key| key.verify_bytes(deletion_body(&d).as_bytes(), &sig).is_ok())
        {
            bail!("invalid deletion witness signature");
        }
        if out.insert((d.journal as u8, d.generation), d).is_some() {
            bail!("duplicate Audit deletion witness");
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorPoint {
    pub journal: Journal,
    pub generation: u64,
    pub seq: Option<u64>,
    pub hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    pub created: u64,
    pub key: Vec<u8>,
    pub points: [AnchorPoint; 2],
}

impl TrustAnchor {
    fn body(&self) -> String {
        let p = |x: &AnchorPoint| {
            format!(
                "{} {} {} {}",
                x.journal.file(),
                x.generation,
                x.seq.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                hex::encode(x.hash)
            )
        };
        format!(
            "YRL-AUDIT-ANCHOR-1 {} {} {} {}",
            self.created,
            hex::encode(&self.key),
            p(&self.points[0]),
            p(&self.points[1])
        )
    }
    pub(crate) fn encode(&self, key: &impl Sign) -> Result<Vec<u8>> {
        let body = self.body();
        Ok(format!("{body} {} END\n", hex::encode(key.sign_bytes(body.as_bytes())?)).into_bytes())
    }
    pub fn decode(bytes: &[u8], trusted: Option<&Public>) -> Result<Self> {
        let f: Vec<_> = std::str::from_utf8(bytes)?.split_whitespace().collect();
        if f.len() != 13 || f[0] != "YRL-AUDIT-ANCHOR-1" || f[12] != "END" {
            bail!("invalid Audit trust anchor");
        }
        let key_bytes = hex::decode(f[2])?;
        let key = Public::decode(&key_bytes, Purpose::Journal, None)?;
        if trusted.is_some_and(|t| t != &key) {
            bail!("anchor is signed by an unexpected key");
        }
        let point = |at: usize, journal: Journal| -> Result<AnchorPoint> {
            if f[at] != journal.file() {
                bail!("anchor journals are out of order");
            }
            Ok(AnchorPoint {
                journal,
                generation: f[at + 1].parse()?,
                seq: if f[at + 2] == "-" {
                    None
                } else {
                    Some(f[at + 2].parse()?)
                },
                hash: hex::decode(f[at + 3])?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid anchor hash"))?,
            })
        };
        let anchor = Self {
            created: f[1].parse()?,
            key: key_bytes,
            points: [point(3, Journal::Ordinary)?, point(7, Journal::Security)?],
        };
        key.verify_bytes(
            anchor.body().as_bytes(),
            &hex::decode(f[11])?,
        )
        .context("invalid anchor signature")?;
        Ok(anchor)
    }
}

#[derive(Debug)]
pub struct ChainReport {
    pub archived: u64,
    pub deleted: u64,
    pub active_records: u64,
    pub revoked_key_segments: u64,
}

pub fn decode_seal_any(
    bytes: &[u8],
    history: &crate::auditkeys::KeyHistory,
) -> Result<(SegmentSeal, u64, Public)> {
    for (generation, key) in &history.keys {
        if let Ok(seal) = SegmentSeal::decode(bytes, key) {
            return Ok((seal, *generation, key.clone()));
        }
    }
    bail!("segment seal is not signed by a trusted Audit key generation")
}

/// Hash precisely the bytes delivered by the same reader used to verify
/// records. On a structural fault the caller still hashes the remaining tail.
struct DigestReader<R> {
    inner: R,
    digest: blake3::Hasher,
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.digest.update(&buf[..n]);
        Ok(n)
    }
}

fn open_archived_log(path: &Path) -> Result<File> {
    let file = open_optional_file(path)?
        .with_context(|| format!("missing Audit archive {}", path.display()))?;
    if file.metadata()?.nlink() != 1 {
        bail!("unsafe Audit archive {}", path.display());
    }
    Ok(file)
}

fn hash_log(file: File, path: &Path) -> Result<Hash> {
    let mut hash = blake3::Hasher::new();
    hash.update_reader(file)
        .with_context(|| format!("hashing Audit log {}", path.display()))?;
    Ok(*hash.finalize().as_bytes())
}

pub(crate) fn hash_active_log(path: &Path) -> Result<Hash> {
    let file = open_optional_file(path)?
        .with_context(|| format!("missing active Audit log {}", path.display()))?;
    hash_log(file, path)
}

pub(crate) fn hash_archived_log(path: &Path) -> Result<Hash> {
    hash_log(open_archived_log(path)?, path)
}

/// Result bound to one exact, independently pinned archive, not merely a
/// sequence number that can recur after rotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedEventProof {
    generation: u64,
    seal_digest: Hash,
    event: crate::auditlog::PublishedEventProof,
}

impl SealedEventProof {
    pub fn location(&self) -> (Journal, u64, Hash) {
        self.event.location()
    }

    pub fn archive(&self) -> (u64, Hash) {
        (self.generation, self.seal_digest)
    }

    pub fn covered_through(&self) -> (u64, Hash) {
        self.event.covered_through()
    }
}

/// Read-only verification against one immutable archive snapshot. The
/// caller must independently supply the exact seal digest and trusted signer.
/// Does not discover trust, prove continuity to the current chain, prove
/// retention or durability, or serve as an updater receipt.
pub fn verify_sealed_event(
    base: &Path, journal: Journal, generation: u64, seal_digest: &Hash, key: &Public,
    expected: &crate::auditlog::ExpectedPublishedEvent<'_>,
) -> Result<Option<SealedEventProof>> {
    // The seal has one bounded signature plus fixed-width metadata.
    let path = archived(base, journal, generation, "seal");
    let file = open_archived_log(&path)?;
    let limit = 2 * crate::auditlog::MAX_FIELD + 512;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit || blake3::hash(&bytes).as_bytes() != seal_digest {
        bail!("Audit archive seal does not match the independent pin");
    }
    let seal = SegmentSeal::decode(&bytes, key)?;
    if seal.journal != journal || seal.generation != generation {
        bail!("Audit archive seal identity mismatch");
    }

    let log = archived(base, journal, generation, "log");
    let head = read_optional_head(&archived(base, journal, generation, "head"))?;
    let file = open_archived_log(&log)?;
    let mut reader = BufReader::new(DigestReader { inner: file, digest: blake3::Hasher::new() });
    let outcome = crate::auditlog::verify_event_reader(&mut reader, journal, key, head.as_deref(), expected);
    // Compare the entire file seen by the scanner, including any unread suffix.
    io::copy(&mut reader, &mut io::sink())?;
    if reader.get_ref().digest.finalize().as_bytes() != &seal.file_hash {
        bail!("Audit segment file hash mismatch");
    }
    let (report, proof) = outcome?;
    if report.records != seal.records || report.last != Some((seal.last_seq, seal.last_hash)) {
        bail!("Audit segment records do not match its seal");
    }
    Ok(proof.map(|event| SealedEventProof { generation, seal_digest: *seal_digest, event }))
}

fn verify_archived_log(
    path: &Path,
    head_path: &Path,
    seal: &SegmentSeal,
    key: &Public,
    point: Option<&AnchorPoint>,
) -> Result<()> {
    let file = open_archived_log(path)?;
    let mut reader = BufReader::new(DigestReader { inner: file, digest: blake3::Hasher::new() });
    let sought = point.and_then(|p| p.seq);
    let mut observed = None;
    let report = match read_optional_head(head_path) {
        Ok(head) => Ok(crate::auditlog::verify_reader_observing(&mut reader, seal.journal, key, head.as_deref(), |seq, hash| {
            if sought == Some(seq) {
                observed = Some(hash);
            }
        }).with_context(|| format!("reading Audit archive {}", path.display()))?),
        Err(err) => Err(err),
    };
    // A structural fault may return before EOF. Preserve file-digest
    // precedence and match the seal against all bytes, not just a prefix.
    io::copy(&mut reader, &mut io::sink()).with_context(|| format!("reading Audit archive {}", path.display()))?;
    if reader.get_ref().digest.finalize().as_bytes() != &seal.file_hash {
        bail!("Audit segment file hash mismatch");
    }
    let r = report?;
    if r.fault.is_some()
        || r.records != seal.records
        || r.last != Some((seal.last_seq, seal.last_hash))
    {
        bail!("Audit segment records do not match its seal");
    }
    if observed != point.and_then(|p| p.seq.map(|_| p.hash)) {
        bail!("Audit history does not extend trusted anchor");
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct MissingRetainedAnchor {
    journal: Journal,
    generation: u64,
}

impl std::fmt::Display for MissingRetainedAnchor {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "trusted Audit checkpoint is no longer retained: {} generation {}",
            self.journal.file(), self.generation)
    }
}

impl std::error::Error for MissingRetainedAnchor {}

pub fn verify_chain(dir: &Path, external: Option<&TrustAnchor>) -> Result<ChainReport> {
    let base = dir.join("audit");
    let history = crate::auditkeys::load(dir)?;
    let key = &history.current;
    if external.is_some_and(|a| !history.keys.values().any(|k| k.to_bytes() == a.key)) {
        bail!("trusted anchor key is not in the Audit transition chain");
    }
    let all_keys: Vec<_> = history.keys.values().cloned().collect();
    let deletions = read_deletions(&base, &all_keys)?;
    let mut out = ChainReport {
        archived: 0,
        deleted: 0,
        active_records: 0,
        revoked_key_segments: 0,
    };
    let mut missing_anchor = None;
    for journal in [Journal::Ordinary, Journal::Security] {
        let active = read_active(&base, journal, key, 0)?;
        let point = external.and_then(|a| a.points.iter().find(|p| p.journal == journal));
        let mut previous = [0u8; 32];
        for generation in 0..active.generation {
            let seal_path = archived(&base, journal, generation, "seal");
            if seal_path.exists() {
                safe_regular(&seal_path)?;
                let seal_bytes = fs::read(&seal_path)?;
                let (seal, key_generation, segment_key) = decode_seal_any(&seal_bytes, &history)?;
                if seal.generation != generation
                    || seal.journal != journal
                    || seal.previous_seal != previous
                {
                    bail!("broken Audit segment sequence");
                }
                let log = archived(&base, journal, generation, "log");
                let head = archived(&base, journal, generation, "head");
                verify_archived_log(&log, &head, &seal, &segment_key,
                    point.filter(|p| p.generation == generation))?;
                previous = *blake3::hash(&seal_bytes).as_bytes();
                out.archived += 1;
                if history.revoked.contains(&key_generation) {
                    out.revoked_key_segments += 1;
                }
            } else if let Some(d) = deletions.get(&(journal as u8, generation)) {
                // A deletion witness connects the segment chain, not a
                // particular record/hash claimed in an independent anchor.
                if point.is_some_and(|p| p.generation == generation && p.seq.is_some()) {
                    missing_anchor.get_or_insert(MissingRetainedAnchor { journal, generation });
                }
                previous = d.seal_hash;
                out.deleted += 1;
            } else {
                bail!(
                    "missing Audit segment {} generation {}",
                    journal.file(),
                    generation
                );
            }
        }
        if active.previous_seal != previous {
            bail!("active Audit segment is detached from its history");
        }
        let wanted = point.filter(|p| p.generation == active.generation).and_then(|p| p.seq);
        let mut observed = None;
        let path = base.join(format!("{}.log", journal.file()));
        let head = base.join(format!("{}.head", journal.file()));
        let r = crate::auditlog::verify_file(&path, &head, journal, key, |seq, hash| {
            if wanted == Some(seq) {
                observed = Some(hash);
            }
        })?;
        if let Some(f) = r.fault {
            bail!("active Audit journal fault: {f:?}");
        }
        if let Some(p) = point {
            if active.generation < p.generation {
                bail!("Audit journal was rolled back before trusted generation");
            }
            if active.generation == p.generation && observed != p.seq.map(|_| p.hash) {
                bail!("active Audit journal does not extend trusted checkpoint");
            }
        }
        out.active_records += r.records;
    }
    // Check both journals before classifying a known retention gap so it
    // cannot hide a separate structural or signature verification failure.
    if let Some(error) = missing_anchor {
        return Err(error.into());
    }
    Ok(out)
}

#[cfg(test)]
mod journal_read_diagnostic_tests {
    use super::*;
    use crate::{audit::AuditService, auditexport, auditlog};

    #[test]
    fn exact_sealed_event_is_bound_to_archive_across_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let service = AuditService::open_with_policy(temp.path(), 100, RotationPolicy::default()).unwrap();
        let key = service.verifying_key();
        let journal = Journal::Ordinary;
        let source = auditlog::Source::Executor;
        let first = auditlog::Event::new("pty", auditlog::LEVEL_NONE, auditlog::RESULT_OK).request(11);
        let second = first.clone().request(12);
        let active_hash = |sequence| {
            let mut observed = None;
            let report = auditlog::verify_file(
                &base.join("ordinary.log"), &base.join("ordinary.head"), journal, &key,
                |seq, hash| if seq == sequence { observed = Some(hash) },
            ).unwrap();
            assert!(report.fault.is_none());
            observed.unwrap()
        };
        let sequence = service.append(source, first.clone()).unwrap();
        let first_hash = active_hash(sequence);
        service.rotate_all().unwrap();
        let pin = |generation| *blake3::hash(
            &fs::read(archived(&base, journal, generation, "seal")).unwrap()
        ).as_bytes();
        let first_pin = pin(0);
        let reused = service.append(source, second.clone()).unwrap();
        assert_eq!(sequence, reused, "legacy sequence starts again after rotation");
        let second_hash = active_hash(reused);
        service.rotate_all().unwrap();
        let second_pin = pin(1);
        drop(service);

        let expected = auditlog::ExpectedPublishedEvent {
            sequence, record_hash: first_hash, source, event: &first,
        };
        let snapshot = || {
            (0..2).flat_map(|generation| ["log", "head", "seal"].map(|ext| {
                fs::read(archived(&base, journal, generation, ext)).unwrap()
            })).collect::<Vec<_>>()
        };
        let before = snapshot();
        let verify = |generation, digest, expected| verify_sealed_event(
            &base, journal, generation, digest, &key, expected,
        );
        let first_proof = verify(0, &first_pin, &expected).unwrap().unwrap();
        assert_eq!(first_proof.archive(), (0, first_pin));
        assert_eq!(first_proof.location(), (journal, sequence, first_hash));
        assert!(verify(1, &first_pin, &expected).is_err());
        assert!(verify(1, &second_pin, &expected).unwrap().is_none());
        let next = auditlog::ExpectedPublishedEvent { record_hash: second_hash, event: &second, ..expected };
        assert_eq!(verify(1, &second_pin, &next).unwrap().unwrap().archive(), (1, second_pin));
        let other_key = Public::Classical(SigningKey::from_bytes(&[23; 32]).verifying_key());
        assert!(verify_sealed_event(&base, journal, 0, &first_pin, &other_key, &expected).is_err());
        assert_eq!(snapshot(), before, "all archive inputs remain intact");

        fs::remove_file(archived(&base, journal, 0, "head")).unwrap();
        assert!(verify(0, &first_pin, &expected).unwrap().is_none());
        let log = archived(&base, journal, 0, "log");
        OpenOptions::new().append(true).open(log).unwrap().write_all(b"suffix").unwrap();
        assert_eq!(verify(0, &first_pin, &expected).unwrap_err().to_string(), "Audit segment file hash mismatch");
    }

    #[test]
    fn head_file_bounds_are_checked_separately_from_log_frames() {
        let temp = tempfile::tempdir().unwrap();
        let head = temp.path().join("test.head");
        assert!(read_optional_head(&head).unwrap().is_none());
        std::fs::write(&head, vec![b'X'; HEAD_FILE_LIMIT]).unwrap();
        assert_eq!(read_optional_head(&head).unwrap().unwrap().len(), HEAD_FILE_LIMIT);
        std::fs::OpenOptions::new().append(true).open(&head).unwrap().write_all(b"X").unwrap();
        assert!(read_optional_head(&head).unwrap_err().to_string().contains("oversized Audit head"));
    }

    #[test]
    fn audit_atomic_writer_cleans_only_its_failed_staging_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("journal.head");
        let stage = path.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();

        assert!(atomic_write(&path, b"synthetic publication", 0o600).is_err());
        assert!(path.is_dir());
        assert!(!stage.exists(), "writer must clean its failed staging file");

        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&stage, b"other staging content").unwrap();
        assert!(atomic_write(&path, b"synthetic publication", 0o600).is_err());
        assert_eq!(std::fs::read(&stage).unwrap(), b"other staging content");
        assert!(!path.exists());

        std::fs::remove_file(&stage).unwrap();
        atomic_write(&path, b"synthetic publication", 0o600).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"synthetic publication");
        assert!(!stage.exists());
    }

    #[test]
    fn archived_digest_includes_suffix_after_structural_fault() {
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("archive.log");
        let head = temp.path().join("archive.head");
        // The zero length is rejected immediately, leaving much more than
        // BufReader's read-ahead still unread. The seal digest covers it all.
        let bytes = vec![0u8; 128 * 1024];
        std::fs::write(&log, &bytes).unwrap();
        let key = Public::Classical(SigningKey::from_bytes(&[39; 32]).verifying_key());
        let seal = SegmentSeal {
            journal: Journal::Ordinary, generation: 0, started: 0, ended: 0,
            records: 1, last_seq: 0, last_hash: [0; 32],
            file_hash: *blake3::hash(&bytes).as_bytes(), previous_seal: [0; 32],
        };
        let err = verify_archived_log(&log, &head, &seal, &key, None).unwrap_err();
        assert_eq!(err.to_string(), "Audit segment records do not match its seal");
    }

    #[test]
    fn audit_absent_optional_files_still_verify_on_fresh_state() {
        let temp = tempfile::tempdir().unwrap();
        drop(AuditService::open(temp.path(), 10).unwrap());
        assert_eq!(auditexport::verify(temp.path(), None).0, auditexport::Outcome::Full);
        assert!(auditlog::verify_dir(temp.path(), Journal::Ordinary).is_ok());
        AuditService::open(temp.path(), 10).unwrap();
    }

    #[test]
    fn audit_file_io_errors_must_not_look_like_empty_journals() {
        for name in ["ordinary.log", "ordinary.head"] {
            let temp = tempfile::tempdir().unwrap();
            drop(AuditService::open(temp.path(), 10).unwrap());
            let path = temp.path().join("audit").join(name);
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            fs::create_dir(path).unwrap(); // Deterministic local input error, not permissions-sensitive.
            assert_eq!(auditexport::verify(temp.path(), None).0, auditexport::Outcome::Damaged,
                       "offline verification must not turn a file read error into absence ({name})");
            assert!(auditlog::verify_dir(temp.path(), Journal::Ordinary).is_err());
            assert!(AuditService::open(temp.path(), 10).is_err());
        }
    }
}
