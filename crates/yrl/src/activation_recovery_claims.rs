//! Signed coordinator recovery declarations, not dry-run evidence.
use crate::{
    activation_codec::{parse_envelope, MAX_RECORD},
    activation_slot::SlotPhase,
    update::VerifiedStableCoordinatorRelease,
};
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(crate) const ARTIFACT: &str = "coordinator-recovery.claims";
const MAGIC: &[u8] = b"YRL-COORDINATOR-RECOVERY-1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequiredCoordinatorRecovery {
    pub schema: u32,
    pub phase: SlotPhase,
}

/// Holds only authentic declared coverage. It is not proof that the
/// selected executable actually recovers the retained on-disk state.
#[derive(Debug)]
#[must_use]
pub struct VerifiedCoordinatorRecoveryClaims {
    release: (u64, [u8; 32]),
    claims_digest: [u8; 32],
    directory_identity: (u64, u64),
}
impl VerifiedCoordinatorRecoveryClaims {
    pub fn release(&self) -> (u64, [u8; 32]) { self.release }
    pub fn claims_digest(&self) -> [u8; 32] { self.claims_digest }
}

fn phase(value: SlotPhase) -> &'static str {
    match value {
        SlotPhase::Serving => "SERVING",
        SlotPhase::Prepared => "PREPARED",
        SlotPhase::Closed => "CLOSED",
        SlotPhase::OldStopped => "OLD_STOPPED",
        SlotPhase::AuditH => "AUDIT_H",
        SlotPhase::Starting => "STARTING",
        SlotPhase::Ready => "READY",
        SlotPhase::Committing => "COMMITTING",
        SlotPhase::RecoveryRequired => "RECOVERY_REQUIRED",
    }
}

fn verify_coverage(bytes: &[u8], bootstrap_version: u32, required: &[RequiredCoordinatorRecovery]) -> Result<()> {
    if required.is_empty() || bootstrap_version == 0 {
        bail!("an independent nonempty recovery inventory is required");
    }
    let v = parse_envelope(bytes, MAGIC, |v| v.as_object().is_some_and(|o| {
        let exact = ["minimum_bootstrap", "recover_schema_3", "recover_schema_4"];
        o.len() == exact.len() && exact.iter().all(|key| o.contains_key(*key))
    })).map_err(|_| anyhow::anyhow!("invalid coordinator recovery claims envelope"))?;
    let minimum = v["minimum_bootstrap"].as_u64().and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n != 0).context("invalid minimum bootstrap version")?;
    if bootstrap_version < minimum { bail!("installed bootstrap is below the signed declaration"); }
    const ALL: [&str; 9] = ["AUDIT_H", "CLOSED", "COMMITTING", "OLD_STOPPED", "PREPARED", "READY",
        "RECOVERY_REQUIRED", "SERVING", "STARTING"];
    let mut schemas = [Vec::new(), Vec::new()];
    for (i, name) in ["recover_schema_3", "recover_schema_4"].into_iter().enumerate() {
        let list = v[name].as_array().filter(|a| a.len() <= ALL.len()).context("invalid phase list")?;
        for entry in list {
            let item = entry.as_str().context("invalid recovery phase claim")?;
            if !ALL.contains(&item) || schemas[i].last().is_some_and(|previous| *previous >= item) {
                bail!("unknown or noncanonical recovery phase claim");
            }
            schemas[i].push(item);
        }
    }
    for next in required {
        let index = match next.schema {
            3 => 0, 4 => 1, _ => bail!("unknown retained activation schema"),
        };
        if !schemas[index].contains(&phase(next.phase)) { bail!("retained phase not covered by signed declaration"); }
    }
    Ok(())
}

fn directory_identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn owned_directory(metadata: &Metadata, owner: u32) -> bool {
    metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0
}

fn open_claims_at(directory: &File) -> io::Result<File> {
    let name = CString::new(ARTIFACT)?;
    // Pin the reviewed parent across the entire bounded artifact read.
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { File::from_raw_fd(fd) }) }
}

fn same_claims_metadata(a: &Metadata, b: &Metadata) -> bool {
    a.is_file() && b.is_file() &&
        (a.dev(), a.ino(), a.mode(), a.uid(), a.gid(), a.nlink(), a.len(),
            a.mtime(), a.mtime_nsec(), a.ctime(), a.ctime_nsec())
        == (b.dev(), b.ino(), b.mode(), b.uid(), b.gid(), b.nlink(), b.len(),
            b.mtime(), b.mtime_nsec(), b.ctime(), b.ctime_nsec())
}

fn require_claims_binding(path: &Path, directory: &File, original: &Metadata,
    observed: &Metadata, owner: u32) -> Result<()> {
    let held = directory.metadata()?;
    let named = std::fs::symlink_metadata(path)?;
    if !owned_directory(&held, owner) || !owned_directory(&named, owner)
        || directory_identity(&held) != directory_identity(&named)
        || !same_claims_metadata(original, observed)
        || !same_claims_metadata(observed, &open_claims_at(directory)?.metadata()?)
    {
        bail!("coordinator claims directory or named artifact changed during observation");
    }
    Ok(())
}

/// The existing signed release manifest pins the named claims artifact
/// by length and digest. Verify those exact bytes again before using
/// their declarations. The caller supplies the protected artifact
/// directory and independently derived retained-state inventory.
pub fn verify_coordinator_recovery_claims(
    artifacts: &Path,
    release: &VerifiedStableCoordinatorRelease,
    bootstrap_version: u32,
    required: &[RequiredCoordinatorRecovery],
) -> Result<VerifiedCoordinatorRecoveryClaims> {
    let (length, digest) = release.recovery_claims_artifact().context("signed coordinator recovery claims are missing")?;
    if length == 0 || length > MAX_RECORD as u64 { bail!("invalid size of signed coordinator recovery claims"); }
    let owner = unsafe { libc::geteuid() };
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(artifacts)?;
    let parent = directory.metadata()?;
    if !owned_directory(&parent, owner) {
        bail!("untrusted coordinator claims directory");
    }
    let f = open_claims_at(&directory)?;
    let before = f.metadata()?;
    if !before.is_file() || before.uid() != owner || before.mode() & 0o022 != 0
        || before.nlink() != 1 || before.len() != length
    { bail!("untrusted coordinator claims file"); }
    let mut bytes = Vec::new();
    (&f).take(length + 1).read_to_end(&mut bytes)?;
    let after = f.metadata()?;
    if bytes.len() as u64 != length || after.len() != length
        || !same_claims_metadata(&before, &after)
        || crate::release::digest_artifact(&bytes[..], length)? != digest
    { bail!("coordinator recovery claims differ from the signed artifact"); }
    verify_coverage(&bytes, bootstrap_version, required)?;
    require_claims_binding(artifacts, &directory, &before, &after, owner)?;
    Ok(VerifiedCoordinatorRecoveryClaims { release: release.identity(), claims_digest: digest,
        directory_identity: directory_identity(&parent) })
}

/// Both independently authenticated slots declare coverage of the
/// same retained inventory. This requires signed metadata on the
/// incumbent as well as the candidate: switching cannot strand its
/// old recovery path. It still requires real read-only dry runs.
#[must_use]
#[derive(Debug)]
pub struct VerifiedCoordinatorRecoveryPair {
    pub incumbent: VerifiedCoordinatorRecoveryClaims,
    pub candidate: VerifiedCoordinatorRecoveryClaims,
}

pub fn verify_coordinator_recovery_pair(
    incumbent_artifacts: &Path,
    incumbent: &VerifiedStableCoordinatorRelease,
    candidate_artifacts: &Path,
    candidate: &VerifiedStableCoordinatorRelease,
    bootstrap_version: u32,
    required: &[RequiredCoordinatorRecovery],
) -> Result<VerifiedCoordinatorRecoveryPair> {
    let a = std::fs::symlink_metadata(incumbent_artifacts)?;
    let b = std::fs::symlink_metadata(candidate_artifacts)?;
    if (a.dev(), a.ino()) == (b.dev(), b.ino())
        || incumbent.identity().0 >= candidate.identity().0
        || incumbent.trust_policy_sha256() != candidate.trust_policy_sha256()
    {
        bail!("coordinator recovery preflight requires two distinct monotonic slots under the retained trust");
    }
    let incumbent = verify_coordinator_recovery_claims(incumbent_artifacts, incumbent, bootstrap_version, required)?;
    let candidate = verify_coordinator_recovery_claims(candidate_artifacts, candidate, bootstrap_version, required)?;
    if incumbent.directory_identity != directory_identity(&a)
        || candidate.directory_identity != directory_identity(&b)
        || incumbent.directory_identity == candidate.directory_identity
    {
        bail!("coordinator recovery slot directory changed during preflight");
    }
    Ok(VerifiedCoordinatorRecoveryPair { incumbent, candidate })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{release, update::{verify_stable_coordinator_release, StableCoordinatorReleasePin}};
    use sha2::{Digest, Sha256};

    fn claims(schema3: &[&str], schema4: &[&str], bootstrap: u32) -> Vec<u8> {
        let v = serde_json::json!({
            "minimum_bootstrap": bootstrap, "recover_schema_3": schema3, "recover_schema_4": schema4,
        });
        let mut bytes = Vec::new();
        crate::activation_codec::canonical(&v, &mut bytes).unwrap();
        let mut record = format!("{}\n{}\n{}\n", std::str::from_utf8(MAGIC).unwrap(),
            bytes.len(), hex::encode(Sha256::digest(&bytes))).into_bytes();
        record.extend_from_slice(&bytes);
        record.push(b'\n');
        record
    }

    #[test]
    fn claims_binding_refuses_replaced_synthetic_directory_or_named_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("artifacts");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join(ARTIFACT), b"synthetic metadata").unwrap();
        let directory = OpenOptions::new().read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path).unwrap();
        let file = open_claims_at(&directory).unwrap();
        let before = file.metadata().unwrap();
        let uid = unsafe { libc::geteuid() };
        require_claims_binding(&path, &directory, &before, &file.metadata().unwrap(), uid).unwrap();
        // A new directory name cannot stand in for the one already observed,
        // even if its synthetic bytes happen to match.
        let moved = tmp.path().join("retained");
        std::fs::rename(&path, &moved).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join(ARTIFACT), b"synthetic metadata").unwrap();
        assert!(require_claims_binding(&path, &directory, &before, &file.metadata().unwrap(), uid).is_err());
        require_claims_binding(&moved, &directory, &before, &file.metadata().unwrap(), uid).unwrap();
        std::fs::rename(moved.join(ARTIFACT), moved.join("retained.claims")).unwrap();
        std::fs::write(moved.join(ARTIFACT), b"synthetic metadata").unwrap();
        assert!(require_claims_binding(&moved, &directory, &before, &file.metadata().unwrap(), uid).is_err());
    }

    #[test]
    fn coordinator_recovery_claims_pair_cannot_strand_the_incumbent() {
        let tmp = tempfile::tempdir().unwrap();
        let d = |name| tmp.path().join(name);
        let trust = d("trust");
        release::generate_key(&d("root.key"), &d("root.pub")).unwrap();
        release::init_trust(&d("root.pub"), &trust).unwrap();
        release::generate_key(&d("delegate.key"), &d("delegate.pub")).unwrap();
        let make = |name, number, phases: &[&str]| {
            let bundle = d(name);
            let artifacts = bundle.join("artifacts");
            std::fs::create_dir_all(&artifacts).unwrap();
            std::fs::write(artifacts.join("yrl-activation-coordinator"), name).unwrap();
            std::fs::write(artifacts.join(ARTIFACT), claims(&["CLOSED"], phases, 1)).unwrap();
            let del = bundle.join("delegation.txt");
            let manifest = bundle.join("manifest.txt");
            let sig = bundle.join("manifest.sig");
            release::delegate(&trust, &d("root.key"), &d("delegate.pub"), 1, 1, 200, 1, 5, &del).unwrap();
            release::create_manifest(&artifacts, number, "1", std::env::consts::OS,
                std::env::consts::ARCH, 1, 1, 1, 10, 100, 1, &manifest).unwrap();
            release::sign_manifest(&manifest, &del, &d("delegate.key"), &sig, &trust).unwrap();
            let pin = StableCoordinatorReleasePin {
                number, manifest_sha256: Sha256::digest(std::fs::read(&manifest).unwrap()).into(),
                trust_policy_sha256: release::load_trust(&trust).unwrap().activation_policy_sha256(),
                minimum_release: 1, time_floor: 20,
            };
            (artifacts, verify_stable_coordinator_release(&bundle, &trust, 30, pin).unwrap())
        };
        let (a, old) = make("slot-a", 3, &["AUDIT_H", "STARTING"]);
        let (b, next) = make("slot-b", 4, &["AUDIT_H", "STARTING"]);
        let (c, lacking) = make("old-missing-phase", 3, &["AUDIT_H"]);
        let required = [
            RequiredCoordinatorRecovery { schema: 3, phase: SlotPhase::Closed },
            RequiredCoordinatorRecovery { schema: 4, phase: SlotPhase::Starting },
        ];
        let both = verify_coordinator_recovery_pair(&a, &old, &b, &next, 1, &required).unwrap();
        assert_eq!(both.incumbent.release(), old.identity());
        assert_eq!(both.candidate.release(), next.identity());
        assert!(verify_coordinator_recovery_pair(&c, &lacking, &b, &next, 1, &required).is_err());
        assert!(verify_coordinator_recovery_pair(&b, &next, &a, &old, 1, &required).is_err());
        assert!(verify_coordinator_recovery_pair(&a, &old, &a, &next, 1, &required).is_err());
    }

    #[test]
    fn coordinator_recovery_claims_require_exact_signed_coverage() {
        let tmp = tempfile::tempdir().unwrap();
        let d = |name| tmp.path().join(name);
        let trust = d("trust");
        let bundle = d("bundle");
        let artifacts = bundle.join("artifacts");
        std::fs::create_dir_all(&artifacts).unwrap();
        release::generate_key(&d("root.key"), &d("root.pub")).unwrap();
        release::init_trust(&d("root.pub"), &trust).unwrap();
        release::generate_key(&d("delegate.key"), &d("delegate.pub")).unwrap();
        let delegation = bundle.join("delegation.txt");
        let manifest = bundle.join("manifest.txt");
        let signature = bundle.join("manifest.sig");
        release::delegate(&trust, &d("root.key"), &d("delegate.pub"), 1, 1, 200, 1, 5,
            &delegation).unwrap();
        std::fs::write(artifacts.join("yrl-activation-coordinator"), b"synthetic coordinator bytes").unwrap();
        let prepared = || {
            for path in [&manifest, &signature] {
                if path.exists() { std::fs::remove_file(path).unwrap(); }
            }
            release::create_manifest(&artifacts, 4, "1", std::env::consts::OS, std::env::consts::ARCH,
                1, 1, 1, 10, 100, 1, &manifest).unwrap();
            release::sign_manifest(&manifest, &delegation, &d("delegate.key"), &signature, &trust).unwrap();
            let pin = StableCoordinatorReleasePin {
                number: 4, manifest_sha256: Sha256::digest(std::fs::read(&manifest).unwrap()).into(),
                trust_policy_sha256: release::load_trust(&trust).unwrap().activation_policy_sha256(),
                minimum_release: 3, time_floor: 20,
            };
            verify_stable_coordinator_release(&bundle, &trust, 30, pin).unwrap()
        };
        let required = [
            RequiredCoordinatorRecovery { schema: 3, phase: SlotPhase::OldStopped },
            RequiredCoordinatorRecovery { schema: 4, phase: SlotPhase::AuditH },
            RequiredCoordinatorRecovery { schema: 4, phase: SlotPhase::Starting },
        ];
        let f = artifacts.join(ARTIFACT);
        assert!(verify_coordinator_recovery_claims(&artifacts, &prepared(), 2, &required).is_err());
        let signed = claims(&["CLOSED", "OLD_STOPPED"], &["AUDIT_H", "STARTING"], 2);
        std::fs::write(&f, &signed).unwrap();
        let release = prepared();
        let matching = verify_coordinator_recovery_claims(&artifacts, &release, 2, &required).unwrap();
        assert_eq!(matching.release(), release.identity());
        assert_eq!(matching.claims_digest(), *blake3::hash(&signed).as_bytes());
        assert!(verify_coordinator_recovery_claims(&artifacts, &release, 1, &required).is_err());
        assert!(verify_coordinator_recovery_claims(&artifacts, &release, 2, &[]).is_err());
        assert!(verify_coordinator_recovery_claims(&artifacts, &release, 2,
            &[RequiredCoordinatorRecovery { schema: 4, phase: SlotPhase::Ready }]).is_err());
        assert!(verify_coordinator_recovery_claims(&artifacts, &release, 2,
            &[RequiredCoordinatorRecovery { schema: 5, phase: SlotPhase::AuditH }]).is_err());
        std::fs::write(&f, claims(&["CLOSED", "OLD_STOPPED"], &["AUDIT_H", "READY"], 2)).unwrap();
        assert!(verify_coordinator_recovery_claims(&artifacts, &release, 2, &required).is_err());
        for malformed in [
            claims(&["CLOSED", "OLD_STOPPED"], &["STARTING", "AUDIT_H"], 2),
            claims(&["CLOSED", "OLD_STOPPED"], &["AUDIT_H", "AUDIT_H", "STARTING"], 2),
            claims(&["CLOSED", "OLD_STOPPED", "UNKNOWN"], &["AUDIT_H", "STARTING"], 2),
        ] {
            std::fs::write(&f, malformed).unwrap();
            assert!(verify_coordinator_recovery_claims(&artifacts, &prepared(), 2, &required).is_err());
        }
    }
}
