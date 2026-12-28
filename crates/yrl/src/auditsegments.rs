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
    decode_active(j, key, &text)
}

fn decode_active(j: Journal, key: &impl Verify, text: &str) -> Result<Active> {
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
pub(crate) const PREPARATION_ANCHOR_LIMIT: usize = 2 * HEAD_FILE_LIMIT;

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
    verify_sealed_event_with(base, journal, generation, seal_digest, key, |reader, head| {
        crate::auditlog::verify_event_reader(reader, journal, key, head, expected)
    })
}

/// Resolve one exact event after an unconfirmed reply, against a stable and
/// independently pinned archive. The expected contents must be independently
/// retained in their persisted representation. The identity here is local
/// (source, session, request_id, operation); repeat or conflicting contents
/// are not proof, even if an earlier copy matched. Absence of proof is not
/// evidence that the event was never written. This cannot attest to uniqueness
/// across segments, Audit retention, generation binding or recovery authority.
pub fn resolve_sealed_event(
    base: &Path,
    journal: Journal,
    generation: u64,
    seal_digest: &Hash,
    key: &Public,
    source: crate::auditlog::Source,
    expected: &crate::auditlog::Event,
) -> Result<Option<SealedEventProof>> {
    if expected.session.is_empty() || expected.request_id == 0 {
        bail!("an independent nonempty Audit request identity is required");
    }
    verify_sealed_event_with(base, journal, generation, seal_digest, key, |reader, head| {
        crate::auditlog::resolve_event_reader(reader, journal, key, head, source, expected)
    })
}

fn verify_sealed_event_with(
    base: &Path,
    journal: Journal,
    generation: u64,
    seal_digest: &Hash,
    key: &Public,
    verify: impl FnOnce(
        &mut dyn Read, Option<&[u8]>,
    ) -> Result<(crate::auditlog::Report, Option<crate::auditlog::PublishedEventProof>)>,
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
    let outcome = verify(&mut reader, head.as_deref());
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

#[derive(Debug)]
pub struct AuditPreparationHistory {
    pub chain: ChainReport,
    pub security_anchor: AnchorPoint,
}

/// A public anchor checked against independent coordinator pins. This
/// type is not an authorization or evidence the journal is readable.
pub struct CheckedAuditPreparationAnchor {
    anchor: TrustAnchor,
    #[cfg(all(target_os = "linux", feature = "lab-local-prepare"))]
    envelope_sha256: [u8; 32],
}

#[cfg(target_os = "linux")]
impl CheckedAuditPreparationAnchor {
    pub(crate) fn security_point(&self) -> &AnchorPoint {
        &self.anchor.points[1]
    }

    #[cfg(feature = "lab-local-prepare")]
    pub(crate) fn envelope_sha256(&self) -> [u8; 32] {
        self.envelope_sha256
    }

    #[cfg(test)]
    pub(crate) fn fixture_retained_anchor(&self) -> &TrustAnchor {
        &self.anchor
    }
}

/// Check the exact signed anchor and its Security floor without reading
/// any private Audit directory. The receiver supplies both pins from its
/// authenticated retained intent, not from the untrusted envelope.
pub fn verify_preparation_anchor(
    bytes: &[u8],
    trusted_key: &Public,
    expected_sha256: [u8; 32],
    expected_security_floor: Option<(u64, Hash)>,
) -> Result<CheckedAuditPreparationAnchor> {
    use sha2::{Digest, Sha256};
    if bytes.len() > PREPARATION_ANCHOR_LIMIT
        || <[u8; 32]>::from(Sha256::digest(bytes)) != expected_sha256
    {
        bail!("unexpected independently retained Audit anchor bytes");
    }
    let anchor = TrustAnchor::decode(bytes, Some(trusted_key))?;
    let security = &anchor.points[1];
    let matches = match expected_security_floor {
        None => security.seq.is_none() && security.hash == [0; 32],
        Some((seq, hash)) => security.seq == Some(seq) && security.hash == hash,
    };
    if !matches {
        bail!("retained Audit anchor differs from stopped security Audit floor");
    }
    Ok(CheckedAuditPreparationAnchor {
        anchor,
        #[cfg(all(target_os = "linux", feature = "lab-local-prepare"))]
        envelope_sha256: expected_sha256,
    })
}

struct AuditReadWindow<'a> {
    base: &'a Path,
    parent: fs::Metadata,
    lock: File,
}

impl<'a> AuditReadWindow<'a> {
    fn open_lock(base: &Path, parent: &fs::Metadata) -> Result<File> {
        let lock = open_optional_file(&base.join("lock"))?.context("missing existing Audit lock")?;
        let meta = lock.metadata()?;
        if meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 || meta.dev() != parent.dev()
            || meta.uid() != parent.uid()
        {
            bail!("unsafe Audit lock in preparation view");
        }
        Ok(lock)
    }

    fn open(base: &'a Path) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let parent = fs::symlink_metadata(base)?;
        if !parent.is_dir() {
            bail!("Audit preparation store is not a trusted directory");
        }
        let lock = Self::open_lock(base, &parent)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error()).context("Audit preparation cannot share the existing journal lock");
        }
        let window = Self { base, parent, lock };
        window.verify_identity()?;
        Ok(window)
    }

    fn verify_identity(&self) -> Result<fs::Metadata> {
        let directory = fs::symlink_metadata(self.base)?;
        if !directory.is_dir() || directory.dev() != self.parent.dev()
            || directory.ino() != self.parent.ino() || directory.uid() != self.parent.uid()
            || directory.mode() != self.parent.mode()
            || metadata_observation(&Self::open_lock(self.base, &directory)?.metadata()?)
                != metadata_observation(&self.lock.metadata()?)
        {
            bail!("Audit preparation directory or lock changed");
        }
        Ok(directory)
    }
}

/// Verify independently anchored existing history for a preparation-only
/// observer under the existing Audit role's permissions. Use a quiescent
/// or frozen trusted view; acquire only a nonblocking shared lock on the
/// existing inode. Never open a writer, create state, complete rotations,
/// read private signing keys, or grant a generation permit.
pub fn observe_verified_preparation_history(
    dir: &Path,
    checked_anchor: &CheckedAuditPreparationAnchor,
) -> Result<AuditPreparationHistory> {
    observe_preparation_history(dir, checked_anchor, false)
}

/// Verify that both journal tails still end at the exact independently
/// pinned signed source anchor while the ordinary writer is absent.
/// This is an observation under the existing Audit permissions, not
/// proof of process retirement, a closure event, or authority to write.
pub fn observe_exact_retired_preparation_history(
    dir: &Path,
    checked_anchor: &CheckedAuditPreparationAnchor,
) -> Result<AuditPreparationHistory> {
    observe_preparation_history(dir, checked_anchor, true)
}

fn observe_preparation_history(
    dir: &Path,
    checked_anchor: &CheckedAuditPreparationAnchor,
    exact_tail: bool,
) -> Result<AuditPreparationHistory> {
    let anchor = &checked_anchor.anchor;
    let base = dir.join("audit");
    let window = AuditReadWindow::open(&base)?;
    let inspect = || -> Result<Vec<_>> {
        let directory = window.verify_identity()?;
        let mut observed = vec![metadata_observation(&directory)];
        for journal in [Journal::Ordinary, Journal::Security] {
            let path = base.join(format!("{}.active", journal.file()));
            let file = open_optional_file(&path)?.context("missing signed active Audit descriptor")?;
            let metadata = file.metadata()?;
            if metadata.nlink() != 1 || metadata.len() > HEAD_FILE_LIMIT as u64 {
                bail!("unsafe active Audit descriptor in preparation view");
            }
            observed.push(metadata_observation(&metadata));
        }
        for entry in fs::read_dir(&base)? {
            let name = entry?.file_name();
            let raw = name.as_encoded_bytes();
            if (raw.starts_with(b"ordinary.") || raw.starts_with(b"security."))
                && raw.ends_with(b".seal.pending")
            {
                bail!("Audit rotation recovery required before preparation");
            }
        }
        Ok(observed)
    };
    let before = inspect()?;
    let checked = verify_chain_inner(dir, Some(anchor), exact_tail)?;
    if before != inspect()? {
        bail!("Audit preparation view changed during verification");
    }
    Ok(AuditPreparationHistory { chain: checked, security_anchor: anchor.points[1].clone() })
}

/// A coordinator's independently retained selection of an unrotated
/// journal checkpoint. These are exact file digests, not just a sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveCheckpointPin {
    pub generation: u64,
    pub active_sha256: [u8; 32],
    pub head_sha256: [u8; 32],
}

/// Proof only for the selected checkpointed active segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveCheckpointEventProof {
    checkpoint: ActiveCheckpointPin,
    event: crate::auditlog::PublishedEventProof,
}

impl ActiveCheckpointEventProof {
    pub fn checkpoint(&self) -> ActiveCheckpointPin {
        self.checkpoint
    }

    pub fn location(&self) -> (Journal, u64, Hash) {
        self.event.location()
    }
}

/// Read-only reconciliation after an ambiguous reply, for one stable
/// unrotated snapshot. Require a pre-existing, independently retained
/// signed metadata/head pair and exact independently retained event.
/// None means unproven, not absent. This is not a live writer ACK,
/// full-chain uniqueness proof, recovery authority or durability claim.
pub fn resolve_checkpointed_active_event(
    base: &Path,
    journal: Journal,
    pin: ActiveCheckpointPin,
    key: &Public,
    source: crate::auditlog::Source,
    expected: &crate::auditlog::Event,
) -> Result<Option<ActiveCheckpointEventProof>> {
    use sha2::{Digest, Sha256};
    if expected.session.is_empty() || expected.request_id == 0 {
        bail!("an independent nonempty Audit request identity is required");
    }
    let window = AuditReadWindow::open(base)?;
    let active_path = base.join(format!("{}.active", journal.file()));
    let data = || -> Result<Vec<u8>> {
        let file = open_optional_file(&active_path)?.context("missing active Audit descriptor")?;
        if file.metadata()?.nlink() != 1 {
            bail!("unsafe active Audit descriptor");
        }
        let mut bytes = Vec::new();
        file.take(HEAD_FILE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > HEAD_FILE_LIMIT || <[u8; 32]>::from(Sha256::digest(&bytes)) != pin.active_sha256 {
            bail!("active Audit descriptor does not match independent pin");
        }
        Ok(bytes)
    };
    let active = decode_active(journal, key, std::str::from_utf8(&data()?)?)?;
    let require_active = || -> Result<()> {
        if active.generation != pin.generation
            || open_optional_file(&archived(base, journal, pin.generation, "seal.pending"))?.is_some()
            || open_optional_file(&archived(base, journal, pin.generation, "seal"))?.is_some()
        {
            bail!("pinned Audit segment is not the selected active generation");
        }
        Ok(())
    };
    require_active()?;
    let head_path = base.join(format!("{}.head", journal.file()));
    let Some(head) = read_optional_head(&head_path)? else { return Ok(None) };
    if <[u8; 32]>::from(Sha256::digest(&head)) != pin.head_sha256 {
        bail!("active Audit head does not match independent pin");
    }
    let log_path = base.join(format!("{}.log", journal.file()));
    let Some(file) = open_optional_file(&log_path)? else { return Ok(None) };
    let log_metadata = file.metadata()?;
    if log_metadata.nlink() != 1 {
        bail!("unsafe active Audit log");
    }
    let mut reader = BufReader::new(&file);
    let (_report, proof) = crate::auditlog::resolve_event_reader(
        &mut reader, journal, key, Some(&head), source, expected,
    )?;
    window.verify_identity()?;
    let current_log = open_optional_file(&log_path)?.context("active Audit log disappeared")?;
    if metadata_observation(&log_metadata) != metadata_observation(&file.metadata()?)
        || metadata_observation(&log_metadata) != metadata_observation(&current_log.metadata()?)
    {
        bail!("active Audit log changed during verification");
    }
    require_active()?;
    data()?;
    if read_optional_head(&head_path)?.as_deref() != Some(&head) {
        bail!("active Audit head changed during verification");
    }
    Ok(proof.map(|event| ActiveCheckpointEventProof { checkpoint: pin, event }))
}

fn metadata_observation(meta: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (meta.dev(), meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec(),
     meta.ctime(), meta.ctime_nsec())
}

pub fn verify_chain(dir: &Path, external: Option<&TrustAnchor>) -> Result<ChainReport> {
    verify_chain_inner(dir, external, false)
}

fn verify_chain_inner(dir: &Path, external: Option<&TrustAnchor>, exact_tail: bool) -> Result<ChainReport> {
    let base = dir.join("audit");
    let history = crate::auditkeys::load(dir)?;
    let key = &history.current;
    if exact_tail && !external.is_some_and(|anchor| anchor.key == key.to_bytes()) {
        bail!("exact retired Audit anchor does not use the current signer");
    }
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
        if exact_tail && !point.is_some_and(|p| {
            active.generation == p.generation && r.unsealed == 0
                && r.last == p.seq.map(|seq| (seq, p.hash))
        }) {
            bail!("Audit journal no longer ends at the exact retired anchor: {}", journal.file());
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
    fn preparation_history_is_anchored_and_never_opens_writer_or_recovers_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let service = AuditService::open_with_policy(temp.path(), 100, RotationPolicy::default()).unwrap();
        let key = service.verifying_key();
        let event = auditlog::Event::new("pty", auditlog::LEVEL_NONE, auditlog::RESULT_OK).request(71);
        service.append(auditlog::Source::Executor, event).unwrap();
        use sha2::{Digest, Sha256};
        let anchor = service.trust_anchor().unwrap();
        let hash: [u8; 32] = Sha256::digest(&anchor).into();
        let point = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
        let floor = Some((point.seq.unwrap(), point.hash));
        let checked = verify_preparation_anchor(&anchor, &key, hash, floor).unwrap();
        assert!(verify_preparation_anchor(&anchor, &key, [0; 32], floor).is_err());
        assert!(verify_preparation_anchor(&anchor, &key, hash, None).is_err());
        let live_head = fs::read(base.join("ordinary.head")).unwrap();
        let refused = observe_verified_preparation_history(temp.path(), &checked).unwrap_err();
        assert_eq!(refused.downcast_ref::<io::Error>().unwrap().kind(), ErrorKind::WouldBlock);
        assert_eq!(fs::read(base.join("ordinary.head")).unwrap(), live_head);
        service.rotate_all().unwrap();
        drop(service);
        // A read-only preparation observer does not require the writer key.
        fs::remove_file(base.join("sign.key")).unwrap();
        let snapshot = || {
            fs::read_dir(&base).unwrap().map(|e| e.unwrap().path())
                .filter(|p| p.is_file())
                .map(|p| (p.file_name().unwrap().to_os_string(), fs::read(&p).unwrap()))
                .collect::<BTreeMap<_, _>>()
        };
        let before = snapshot();
        let report = observe_verified_preparation_history(temp.path(), &checked).unwrap();
        assert!(report.chain.archived > 0);
        let wrong = Public::Classical(SigningKey::from_bytes(&[29; 32]).verifying_key());
        assert!(verify_preparation_anchor(&anchor, &wrong, hash, floor).is_err());
        assert_eq!(snapshot(), before);

        let pending = archived(&base, Journal::Ordinary, 1, "seal.pending");
        fs::write(&pending, b"synthetic incomplete rotation").unwrap();
        let before = snapshot();
        assert!(observe_verified_preparation_history(temp.path(), &checked).unwrap_err()
            .to_string().contains("rotation recovery required"));
        assert_eq!(snapshot(), before);
        fs::remove_file(pending).unwrap();

        fs::remove_file(base.join("security.active")).unwrap();
        let before = snapshot();
        assert!(observe_verified_preparation_history(temp.path(), &checked).unwrap_err()
            .to_string().contains("missing signed active Audit descriptor"));
        assert_eq!(snapshot(), before);
        assert!(!base.join("sign.key").exists());

        fs::remove_file(base.join("lock")).unwrap();
        let before = snapshot();
        assert!(observe_verified_preparation_history(temp.path(), &checked).unwrap_err()
            .to_string().contains("missing existing Audit lock"));
        assert_eq!(snapshot(), before);
        assert!(!base.join("lock").exists());
    }

    #[test]
    fn exact_retired_preparation_history_requires_both_unchanged_tails() {
        use sha2::{Digest, Sha256};
        for scenario in ["same", "ordinary-unsealed", "ordinary-sealed", "security-sealed", "rotated"] {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().join("audit");
            let service = AuditService::open_with_policy(
                temp.path(), 100, RotationPolicy::default()).unwrap();
            let key = service.verifying_key();
            let ordinary = |n| auditlog::Event::new("pty", auditlog::LEVEL_NONE, auditlog::RESULT_OK).request(n);
            service.append(auditlog::Source::Executor, ordinary(1)).unwrap();
            let bytes = service.trust_anchor().unwrap();
            let anchor = TrustAnchor::decode(&bytes, Some(&key)).unwrap();
            let floor = anchor.points[1].seq.map(|seq| (seq, anchor.points[1].hash));
            let checked = verify_preparation_anchor(&bytes, &key, Sha256::digest(&bytes).into(), floor).unwrap();
            let busy = observe_exact_retired_preparation_history(temp.path(), &checked).unwrap_err();
            assert_eq!(busy.downcast_ref::<io::Error>().unwrap().kind(), ErrorKind::WouldBlock);
            match scenario {
                "same" => {}
                "ordinary-unsealed" | "ordinary-sealed" => {
                    service.append(auditlog::Source::Executor, ordinary(2)).unwrap();
                    if scenario == "ordinary-sealed" { service.seal().unwrap(); }
                }
                "security-sealed" => {
                    service.append(auditlog::Source::Gatekeeper, auditlog::Event::new(
                        "spa_ok", auditlog::LEVEL_NONE, auditlog::RESULT_OK)).unwrap();
                    service.seal().unwrap();
                }
                "rotated" => service.rotate_all().unwrap(),
                _ => unreachable!(),
            }
            drop(service);
            fs::remove_file(base.join("sign.key")).unwrap();
            let snapshot = || {
                fs::read_dir(&base).unwrap().map(|e| e.unwrap().path())
                    .filter(|p| p.is_file())
                    .map(|p| {
                        assert_ne!(p.file_name().unwrap(), "sign.key");
                        (p.file_name().unwrap().to_os_string(), fs::read(&p).unwrap())
                    })
                    .collect::<BTreeMap<_, _>>()
            };
            let before = snapshot();
            let exact = observe_exact_retired_preparation_history(temp.path(), &checked);
            if scenario == "same" {
                assert!(exact.is_ok(), "{exact:?}");
            } else {
                assert!(exact.unwrap_err().to_string().contains("exact retired anchor"), "{scenario}");
            }
            // Existing history verification checks continuity, not final equality.
            assert!(observe_verified_preparation_history(temp.path(), &checked).is_ok(), "{scenario}");
            assert_eq!(snapshot(), before);
        }
    }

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
    fn reconcile_checkpointed_active_event_requires_exact_pins_before_rotation() {
        use sha2::{Digest, Sha256};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let service = AuditService::open_with_policy(temp.path(), 100, RotationPolicy::default()).unwrap();
        let key = service.verifying_key();
        let journal = Journal::Ordinary;
        let source = auditlog::Source::Executor;
        let first = auditlog::Event::new("pty", auditlog::LEVEL_NONE, auditlog::RESULT_OK)
            .session(b"synthetic transaction").request(61);
        service.append(source, first.clone()).unwrap();
        service.seal().unwrap();
        let log = base.join("ordinary.log");
        let head = base.join("ordinary.head");
        let active = base.join("ordinary.active");
        let pin = ActiveCheckpointPin {
            generation: 0,
            active_sha256: Sha256::digest(fs::read(&active).unwrap()).into(),
            head_sha256: Sha256::digest(fs::read(&head).unwrap()).into(),
        };
        let resolve = |pin, expected: &auditlog::Event| resolve_checkpointed_active_event(
            &base, journal, pin, &key, source, expected,
        );
        assert_eq!(resolve(pin, &first).unwrap_err().downcast_ref::<io::Error>().unwrap().kind(),
            ErrorKind::WouldBlock);
        drop(service);
        let before = [&log, &head, &active].map(|p| fs::read(p).unwrap());
        let proof = resolve(pin, &first).unwrap().unwrap();
        assert_eq!(proof.checkpoint(), pin);
        assert!(resolve(pin, &first.clone().request(62)).unwrap().is_none());
        assert!(resolve(ActiveCheckpointPin { generation: 1, ..pin }, &first).is_err());
        assert!(resolve(ActiveCheckpointPin { head_sha256: [0; 32], ..pin }, &first).is_err());
        assert!(resolve(ActiveCheckpointPin { active_sha256: [0; 32], ..pin }, &first).is_err());
        assert_eq!([&log, &head, &active].map(|p| fs::read(p).unwrap()), before);
        fs::remove_file(&head).unwrap();
        assert!(resolve(pin, &first).unwrap().is_none());
        fs::write(&head, &before[1]).unwrap();

        let service = AuditService::open_with_policy(temp.path(), 100, RotationPolicy::default()).unwrap();
        service.rotate_all().unwrap();
        drop(service);
        assert!(resolve(pin, &first).is_err(), "the old active pin cannot select the new active slot");
        let seal = *blake3::hash(&fs::read(archived(&base, journal, 0, "seal")).unwrap()).as_bytes();
        let archived = resolve_sealed_event(&base, journal, 0, &seal, &key, source, &first)
            .unwrap().unwrap();
        assert_eq!(archived.location(), proof.location());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordinary_receipt_interval_binds_checkpointed_events_across_rotation() {
        use sha2::{Digest, Sha256};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let open = || AuditService::open(temp.path(), 100).unwrap();
        let writer = open();
        let key = writer.verifying_key();
        let source = auditlog::Source::Executor;
        let event = |request| auditlog::Event::new("pty", auditlog::LEVEL_NONE, auditlog::RESULT_OK)
            .session(b"ordinary-receipt-fixture").request(request);
        writer.append(source, event(1)).unwrap();
        let anchor = writer.trust_anchor().unwrap();
        let signed = TrustAnchor::decode(&anchor, Some(&key)).unwrap();
        let point = &signed.points[0];
        let anchor_hash = Sha256::digest(&anchor).into();
        let floor = point.seq.map(|seq| (seq, point.hash));
        let checked = verify_ordinary_receipt_anchor(&anchor, &key, anchor_hash, 0, floor).unwrap();
        assert!(verify_ordinary_receipt_anchor(&anchor, &key, anchor_hash, 1, floor).is_err());
        assert!(verify_ordinary_receipt_anchor(&anchor, &key, anchor_hash, 0, None).is_err());
        let ordinary_log = base.join("ordinary.log");
        let ordinary_head = base.join("ordinary.head");
        let ordinary_active = base.join("ordinary.active");
        let pin = |generation| ActiveCheckpointPin {
            generation,
            active_sha256: Sha256::digest(fs::read(&ordinary_active).unwrap()).into(),
            head_sha256: Sha256::digest(fs::read(&ordinary_head).unwrap()).into(),
        };
        let observe = |pin, expected: &auditlog::Event| observe_ordinary_receipt_window(
            &base, &checked, pin, &key, source, expected);
        let before_rotation = event(2);
        let old_ack = writer.append(source, before_rotation.clone()).unwrap();
        drop(writer);
        assert_eq!(observe(pin(0), &before_rotation).unwrap(), AuditReceiptWindow::Unproven);
        let writer = open();
        writer.rotate_all().unwrap();
        let empty = writer.trust_anchor().unwrap();
        let empty_anchor = TrustAnchor::decode(&empty, Some(&key)).unwrap();
        assert_eq!(empty_anchor.points[0].generation, 1);
        assert!(empty_anchor.points[0].seq.is_none());
        assert!(verify_ordinary_receipt_anchor(&empty, &key, Sha256::digest(&empty).into(), 1, None).is_err(),
            "a legitimate empty next segment lacks a retained checkpoint to start a receipt interval");
        writer.append(source, event(3)).unwrap();
        writer.append(source, event(4)).unwrap();
        let after_rotation = event(5);
        let new_ack = writer.append(source, after_rotation.clone()).unwrap();
        assert_eq!(old_ack, new_ack, "legacy sequence alone is ambiguous");
        writer.seal().unwrap();
        drop(writer);
        let old_log = archived(&base, Journal::Ordinary, 0, "log");
        let old_head = archived(&base, Journal::Ordinary, 0, "head");
        let old_seal = archived(&base, Journal::Ordinary, 0, "seal");
        let paths = [&ordinary_log, &ordinary_head, &ordinary_active, &old_log, &old_head, &old_seal];
        let snapshot = || paths.map(|p| fs::read(p).unwrap());
        let before = snapshot();
        let proof = |expected| {
            let AuditReceiptWindow::Observed { generation, sequence, hash, .. } =
                observe(pin(1), expected).unwrap()
            else { panic!("ordinary event not covered by its pinned checkpoint"); };
            (generation, sequence, hash)
        };
        let prior = proof(&before_rotation);
        let current = proof(&after_rotation);
        assert_eq!((prior.0, prior.1), (0, old_ack));
        assert_eq!((current.0, current.1), (1, new_ack));
        assert_ne!(prior.2, current.2);
        assert_eq!(observe(pin(1), &event(21)).unwrap(), AuditReceiptWindow::Unproven);
        assert_eq!(observe(pin(1), &auditlog::Event::new("pty", auditlog::LEVEL_NONE,
            auditlog::RESULT_DENIED).session(b"ordinary-receipt-fixture").request(2)).unwrap(),
            AuditReceiptWindow::Ambiguous);
        assert!(observe(ActiveCheckpointPin { head_sha256: [0; 32], ..pin(1) }, &before_rotation).is_err());
        assert_eq!(snapshot(), before);
        let writer = open();
        writer.append(source, before_rotation.clone()).unwrap();
        drop(writer);
        // The new copy is not checkpointed, but selecting the old one
        // would be ambiguous in the observed interval.
        assert_eq!(observe(pin(1), &before_rotation).unwrap(), AuditReceiptWindow::Ambiguous);
        fs::remove_file(old_log).unwrap();
        assert!(observe(pin(1), &before_rotation).is_err());
    }

    #[test]
    fn reconcile_unconfirmed_event_without_sequence_after_normal_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let service = AuditService::open_with_policy(temp.path(), 100, RotationPolicy::default()).unwrap();
        let key = service.verifying_key();
        let journal = Journal::Ordinary;
        let source = auditlog::Source::Executor;
        let first = auditlog::Event::new("pty", auditlog::LEVEL_NONE, auditlog::RESULT_OK)
            .session(b"synthetic transaction").request(11);
        let second = first.clone().request(12);
        // Keep only the request expectation, as if no ACK had been received.
        service.append(source, first.clone()).unwrap();
        service.rotate_all().unwrap();
        service.append(source, second.clone()).unwrap();
        service.rotate_all().unwrap();
        service.append(source, first.clone()).unwrap();
        let mut conflict = first.clone();
        conflict.code = 7;
        service.append(source, conflict).unwrap();
        service.rotate_all().unwrap();
        service.append(source, first.clone()).unwrap();
        service.append(source, first.clone()).unwrap();
        service.rotate_all().unwrap();
        drop(service);
        let pin = |generation| *blake3::hash(
            &fs::read(archived(&base, journal, generation, "seal")).unwrap(),
        ).as_bytes();
        let pins = [pin(0), pin(1), pin(2), pin(3)];
        let snapshot = || {
            (0..4).flat_map(|generation| ["log", "head", "seal"].map(|ext| {
                fs::read(archived(&base, journal, generation, ext)).unwrap()
            })).collect::<Vec<_>>()
        };
        let before = snapshot();
        let resolve = |generation: usize, event: &auditlog::Event| resolve_sealed_event(
            &base, journal, generation as u64, &pins[generation], &key, source, event,
        );
        let one = resolve(0, &first).unwrap().unwrap();
        let two = resolve(1, &second).unwrap().unwrap();
        assert_eq!(one.archive(), (0, pins[0]));
        assert_eq!(two.archive(), (1, pins[1]));
        assert_eq!(one.location().1, two.location().1, "sequence reused in distinct segments");
        assert_ne!(one.location().2, two.location().2);
        assert!(resolve(1, &first).unwrap().is_none());
        assert!(resolve(2, &first).unwrap().is_none(), "conflicting canonical event");
        assert!(resolve(3, &first).unwrap().is_none(), "duplicate canonical event");
        assert!(resolve(0, &first.clone().request(0)).is_err());
        assert!(resolve_sealed_event(&base, journal, 0, &pins[1], &key, source, &first).is_err());
        assert_eq!(snapshot(), before);
        fs::remove_file(archived(&base, journal, 0, "head")).unwrap();
        assert!(resolve(0, &first).unwrap().is_none());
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

/// One bounded, read-only Audit observation. A legacy ACK is not evidence
/// for this result; it is not produced by or sent back on the legacy IPC.
/// A conflicting identity anywhere in the retained interval, including
/// a visible uncheckpointed suffix, is ambiguous. Unproven is not absent.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditReceiptWindow {
    Unproven,
    Ambiguous,
    Observed { generation: u64, sequence: u64, hash: Hash,
        terminal_head: (u64, Hash), terminal_coverage: (u64, Hash) },
}

#[cfg(target_os = "linux")]
pub(crate) fn observe_security_receipt_window(
    base: &Path,
    prior: &CheckedAuditPreparationAnchor,
    terminal: ActiveCheckpointPin,
    trusted_key: &Public,
    source: crate::auditlog::Source,
    expected: &crate::auditlog::Event,
) -> Result<AuditReceiptWindow> {
    if prior.anchor.key != trusted_key.to_bytes() {
        bail!("Audit receipt interval uses a different signer");
    }
    observe_receipt_window(base, Journal::Security, prior.security_point(),
        terminal, trusted_key, source, expected)
}

/// Independently checked ordinary-journal reference. Private fields prevent
/// taking claimed start coordinates directly from an unverified envelope.
#[cfg(target_os = "linux")]
pub struct CheckedOrdinaryReceiptAnchor {
    anchor: TrustAnchor,
}

/// Check exact retained anchor bytes, signer, and independently retained
/// ordinary segment and checkpoint coordinates. None is the empty
/// genesis only, not a wildcard or a history reference after rotation.
/// This does not read or write the journal.
#[cfg(target_os = "linux")]
pub fn verify_ordinary_receipt_anchor(
    bytes: &[u8],
    trusted_key: &Public,
    expected_sha256: [u8; 32],
    expected_generation: u64,
    expected_checkpoint: Option<(u64, Hash)>,
) -> Result<CheckedOrdinaryReceiptAnchor> {
    use sha2::{Digest, Sha256};
    if bytes.len() > PREPARATION_ANCHOR_LIMIT
        || <[u8; 32]>::from(Sha256::digest(bytes)) != expected_sha256
    {
        bail!("unexpected independently retained ordinary Audit anchor bytes");
    }
    let anchor = TrustAnchor::decode(bytes, Some(trusted_key))?;
    let ordinary = &anchor.points[0];
    if ordinary.generation != expected_generation
        || ordinary.seq.map(|seq| (seq, ordinary.hash)) != expected_checkpoint
        || (ordinary.seq.is_none() && (ordinary.generation != 0 || ordinary.hash != [0; 32]))
    {
        bail!("retained ordinary Audit anchor does not match the pinned start");
    }
    Ok(CheckedOrdinaryReceiptAnchor { anchor })
}

/// Reconcile one independently retained ordinary event across a selected
/// intact range, using an earlier signed anchor and a later pinned active
/// checkpoint under the same signer. The expected event must be its exact
/// persisted content and use a unique request identity chosen by the caller.
/// This does not prove its absence outside the interval, provide a new live
/// ACK, offer retry permission or establish retention after the read.
#[cfg(target_os = "linux")]
pub fn observe_ordinary_receipt_window(
    base: &Path,
    prior: &CheckedOrdinaryReceiptAnchor,
    terminal: ActiveCheckpointPin,
    trusted_key: &Public,
    source: crate::auditlog::Source,
    expected: &crate::auditlog::Event,
) -> Result<AuditReceiptWindow> {
    if prior.anchor.key != trusted_key.to_bytes() {
        bail!("ordinary Audit receipt interval uses a different signer");
    }
    observe_receipt_window(base, Journal::Ordinary, &prior.anchor.points[0],
        terminal, trusted_key, source, expected)
}

#[cfg(target_os = "linux")]
fn observe_receipt_window(
    base: &Path,
    segment: Journal,
    start: &AnchorPoint,
    terminal: ActiveCheckpointPin,
    trusted_key: &Public,
    source: crate::auditlog::Source,
    expected: &crate::auditlog::Event,
) -> Result<AuditReceiptWindow> {
    use crate::auditlog::{Record, FLAG_REPEAT, KIND_EVENT};
    use sha2::{Digest, Sha256};
    const MAX_ARCHIVES: u64 = 16;
    const MAX_LOG_BYTES: u64 = 128 << 20;
    const MAX_SEAL_BYTES: u64 = (2 * crate::auditlog::MAX_FIELD + 512) as u64;
    if start.journal != segment || Journal::of(&expected.op) != segment
        || expected.session.is_empty() || expected.request_id == 0
        || !terminal.generation.checked_sub(start.generation).is_some_and(|n| n <= MAX_ARCHIVES)
    {
        bail!("Audit receipt interval exceeds its pinned signer, journal or bounds");
    }
    // V1 anchors for an empty post-rotation segment contain neither a
    // checkpoint hash nor its predecessor seal. Exact signed bytes and
    // an independently trusted key cannot supply that missing link.
    if start.seq.is_none() && (start.generation != 0 || start.hash != [0; 32]) {
        bail!("an empty Audit receipt start is valid only at genesis");
    }
    let base_window = AuditReadWindow::open(base)?;
    let active_path = base.join(format!("{}.active", segment.file()));
    let active_view = || -> Result<Active> {
        let file = open_optional_file(&active_path)?.context("missing pinned active Audit descriptor")?;
        if file.metadata()?.nlink() != 1 {
            bail!("unsafe active Audit descriptor");
        }
        let mut bytes = Vec::new();
        file.take(HEAD_FILE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > HEAD_FILE_LIMIT
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != terminal.active_sha256 {
            bail!("active Audit descriptor does not match the retained endpoint");
        }
        let active = decode_active(segment, trusted_key, std::str::from_utf8(&bytes)?)?;
        if active.generation != terminal.generation
            || (active.generation == 0 && active.previous_seal != [0; 32])
            || open_optional_file(&archived(base, segment, terminal.generation, "seal"))?.is_some()
        {
            bail!("retained terminal Audit segment is not active");
        }
        Ok(active)
    };
    let active = active_view()?;
    let head_path = base.join(format!("{}.head", segment.file()));
    let head = read_optional_head(&head_path)?.context("retained Audit endpoint has no signed head")?;
    if <[u8; 32]>::from(Sha256::digest(&head)) != terminal.head_sha256 {
        bail!("active Audit head does not match the retained endpoint");
    }

    let mut budget = 0u64;
    let mut previous_seal = None;
    let mut previous_point = None;
    let mut matched = None;
    let mut verified_endpoint = None;
    let mut observed_identity = false;
    let mut ambiguous = false;
    let mut covered = false;
    for generation in start.generation..=active.generation {
        if open_optional_file(&archived(base, segment, generation, "seal.pending"))?.is_some() {
            bail!("pending Audit rotation in the retained receipt interval");
        }
        let path = if generation == active.generation { base.join(format!("{}.log", segment.file())) }
            else { archived(base, segment, generation, "log") };
        let file = open_optional_file(&path)?.context("a retained Audit interval log is missing")?;
        let meta = file.metadata()?;
        budget = budget.checked_add(meta.len()).context("Audit receipt interval size overflow")?;
        if meta.nlink() != 1 || budget > MAX_LOG_BYTES {
            bail!("Audit receipt interval exceeds its work bound");
        }
        let mut inspect = |record: &Record, hash: Hash| {
            let at_start = generation == start.generation;
            if at_start && start.seq == Some(record.seq) {
                previous_point = Some(hash);
            }
            if record.kind == KIND_EVENT && record.source == source
                && record.ev.session == expected.session && record.ev.request_id == expected.request_id
                && record.ev.op == expected.op
            {
                if observed_identity || &record.ev != expected || record.flags & FLAG_REPEAT != 0
                    || (at_start && start.seq.is_some_and(|seq| record.seq <= seq))
                {
                    ambiguous = true;
                } else {
                    matched = Some((generation, record.seq, hash));
                }
                observed_identity = true;
            }
        };
        let prefix = if generation == active.generation {
            if previous_seal.is_some_and(|hash| hash != active.previous_seal) {
                bail!("retained Audit endpoint is detached from the interval");
            }
            let (_, prefix) = crate::auditlog::verify_prefix_reader(
                BufReader::new(&file), segment, trusted_key, Some(&head), &mut inspect)?;
            let prefix = prefix.context("retained Audit endpoint lacks in-log checkpoint coverage")?;
            // The head signs the checkpoint record; the in-log
            // checkpoint signs the preceding covered prefix. They are
            // distinct even in the freshly sealed normal case.
            let head_coordinate = crate::auditlog::parse_head(&head, segment, trusted_key)
                .context("invalid retained Audit head")?;
            verified_endpoint = Some((head_coordinate, prefix.covered_through()));
            Some(prefix)
        } else {
            let seal_path = archived(base, segment, generation, "seal");
            let seal_file = open_optional_file(&seal_path)?.context("unretained interval seal")?;
            if seal_file.metadata()?.nlink() != 1 {
                bail!("unsafe retained interval seal");
            }
            let mut bytes = Vec::new();
            seal_file.take(MAX_SEAL_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_SEAL_BYTES {
                bail!("oversized retained interval seal");
            }
            let seal = SegmentSeal::decode(&bytes, trusted_key)?;
            if seal.generation != generation || seal.journal != segment
                || (generation == 0 && seal.previous_seal != [0; 32])
                || previous_seal.is_some_and(|hash| hash != seal.previous_seal)
            {
                bail!("retained Audit interval has a generation gap or wrong seal ancestry");
            }
            let digest = *blake3::hash(&bytes).as_bytes();
            let mut covered_prefix = None;
            verify_sealed_event_with(base, segment, generation, &digest, trusted_key, |reader, head| {
                let (report, prefix) = crate::auditlog::verify_prefix_reader(reader, segment,
                    trusted_key, head, &mut inspect)?;
                covered_prefix = prefix;
                Ok((report, None))
            })?;
            previous_seal = Some(digest);
            covered_prefix
        };
        if generation == start.generation && previous_point != start.seq.map(|_| start.hash) {
            bail!("retained Audit interval does not extend the earlier trusted point");
        }
        if let Some((g, seq, _)) = matched {
            if g == generation {
                covered = prefix.is_some_and(|prefix| seq <= prefix.covered_through().0);
            }
        }
        let on_path = open_optional_file(&path)?.context("retained Audit log disappeared")?;
        if metadata_observation(&file.metadata()?) != metadata_observation(&meta)
            || metadata_observation(&on_path.metadata()?) != metadata_observation(&meta) {
            bail!("retained Audit interval changed during verification");
        }
    }
    base_window.verify_identity()?;
    if active_view()?.previous_seal != active.previous_seal
        || read_optional_head(&head_path)?.as_deref() != Some(&head)
    {
        bail!("retained Audit interval endpoint moved during verification");
    }
    let (terminal_head, terminal_coverage) = verified_endpoint.context("missing verified Audit endpoint")?;
    Ok(if ambiguous { AuditReceiptWindow::Ambiguous }
        else if let Some((generation, sequence, hash)) = matched.filter(|_| covered) {
            AuditReceiptWindow::Observed { generation, sequence, hash, terminal_head, terminal_coverage }
        } else { AuditReceiptWindow::Unproven })
}
