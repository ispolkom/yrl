//! Read-only correlation of a pending rollback and a verified Audit receipt.
use super::*;
use crate::{
    auditsegments::{ActiveCheckpointPin, AuditReceiptWindow},
    auditsign::Public,
};
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[derive(Debug)]
#[must_use]
pub struct ObservedRollbackAuditReceipt {
    intent: [u8; 32],
    signer: [u8; 32],
    location: (u64, u64, [u8; 32]),
}

/// Numeric ACKs and ambiguous or incomplete intervals cannot construct
/// this diagnostic value. Neither can an activation Audit receipt.
#[allow(clippy::too_many_arguments)]
pub fn observe_exact_rollback_audit_receipt(
    intent: &[u8], intent_sha256: [u8; 32], base: &Path,
    anchor: &[u8], anchor_sha256: [u8; 32], start_generation: u64,
    start: Option<(u64, [u8; 32])>, end: ActiveCheckpointPin, signer: &Public,
) -> Result<ObservedRollbackAuditReceipt> {
    match observe_rollback_audit_receipt(
        intent, intent_sha256, base, anchor, anchor_sha256, start_generation, start, end, signer,
    )? {
        AuditReceiptWindow::Observed { generation, sequence, hash, .. } => {
            Ok(ObservedRollbackAuditReceipt {
                intent: intent_sha256, signer: digest(&signer.to_bytes()),
                location: (generation, sequence, hash),
            })
        }
        AuditReceiptWindow::Ambiguous => bail!("rollback Audit receipt is ambiguous"),
        AuditReceiptWindow::Unproven => bail!("rollback Audit receipt is not proven"),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RollbackAuditInstallationPin {
    pub ledger_state_sha256: [u8; 32],
    pub target_manifest_sha256: [u8; 32],
    pub trust_policy_sha256: [u8; 32],
    pub audit_signer_sha256: [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
pub struct RollbackAuditInstallationInspection {
    pub source: u64,
    pub target: u64,
    pub maximum: u64,
    pub receipt: (u64, u64, [u8; 32]),
}

/// Correlate independently retained pins against a quiescent installation
/// or immutable view. The existing update lock is opened read-only. This
/// does not verify running images, authorize admission/settlement, create
/// a lock, or change the installation. The result is not a future lease.
pub fn inspect_rollback_audit_installation(
    trust: &Path, root: &Path, ledger: &Path, pin: RollbackAuditInstallationPin,
    receipt: &ObservedRollbackAuditReceipt,
) -> Result<RollbackAuditInstallationInspection> {
    if pin.audit_signer_sha256 != receipt.signer {
        bail!("rollback receipt uses a different installed Audit signer");
    }
    let directories = bootstrap_legacy_directories(root, ledger)?;
    check_dir(&root.join("releases"))?;
    let lock_path = ledger.join("lock");
    let lock = read_private(&lock_path).context("existing update lock required")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).context("update ledger is not quiescent");
    }
    let stat = lock.metadata()?;
    let pending_path = ledger.join("transaction");
    let pending = read_metadata(&pending_path)?;
    if digest(pending.as_bytes()) != receipt.intent {
        bail!("rollback receipt refers to a different retained intent");
    }
    let (source, target, maximum, retained_manifest) = parse_pending_rollback_audit_record(&pending)?;
    let state_path = ledger.join("state");
    let state_bytes = read_metadata(&state_path)?;
    if digest(state_bytes.as_bytes()) != pin.ledger_state_sha256 {
        bail!("installed ledger differs from separately retained rollback state");
    }
    let state = State::parse(state_bytes.as_bytes())?;
    if state.encode() != state_bytes.as_bytes()
        || state.current != Some(source) || state.previous != Some(target) || state.max != maximum
    {
        bail!("installed ledger does not match pending rollback");
    }
    require_current(root, Some(source))?;

    let (manifest, signed_bytes, policy) = verify_rollback_with_manifest_bytes(root, target, trust)?;
    if manifest.platform != std::env::consts::OS || manifest.arch != std::env::consts::ARCH
        || manifest.data_target != state.data_format
        || !(manifest.data_min..=manifest.data_max).contains(&state.data_format)
        || blake3::hash(&manifest.encode()).to_hex().as_str() != retained_manifest
        || digest(&signed_bytes) != pin.target_manifest_sha256
        || policy.activation_policy_sha256() != pin.trust_policy_sha256
    {
        bail!("signed rollback target differs from independently retained release authority");
    }
    verify_activation_executables(&manifest, &release_dir(root, target).join("artifacts"), "rollback target")?;
    let now_lock = read_private(&lock_path)?.metadata()?;
    if (stat.dev(), stat.ino()) != (now_lock.dev(), now_lock.ino())
        || bootstrap_legacy_directories(root, ledger)? != directories
        || read_metadata(&pending_path)? != pending || read_metadata(&state_path)? != state_bytes
    {
        bail!("rollback installation inputs changed during inspection");
    }
    require_current(root, Some(source))?;
    Ok(RollbackAuditInstallationInspection {
        source, target, maximum, receipt: receipt.location,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{audit::AuditService, auditlog::Source, auditsegments::TrustAnchor, release::*};

    #[test]
    fn rollback_inspection_matches_receipt_signed_target_and_unchanged_source_view() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        let root = base.join("install");
        let ledger = base.join("ledger");
        let trust = base.join("trust");
        let release = release_dir(&root, 9);
        let artifacts = release.join("artifacts");
        let metadata = release.join("metadata");
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir(&metadata).unwrap();
        ensure_dir(&ledger, 0o700).unwrap();
        let root_key = base.join("root.key");
        let root_pub = base.join("root.pub");
        let delegate_key = base.join("delegate.key");
        let delegate_pub = base.join("delegate.pub");
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &trust).unwrap();
        generate_key(&delegate_key, &delegate_pub).unwrap();
        let cert = metadata.join("delegation.txt");
        let manifest_path = metadata.join("manifest.txt");
        let signature = metadata.join("manifest.sig");
        delegate(&trust, &root_key, &delegate_pub, 1, 10, 100, 1, 9, &cert).unwrap();
        for name in ["yrld", "yrl-update"] {
            let path = artifacts.join(name);
            fs::write(&path, format!("synthetic {name}")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        create_manifest(&artifacts, 9, "9", std::env::consts::OS, std::env::consts::ARCH,
            1, 1, 1, 20, 90, 1, &manifest_path).unwrap();
        sign_manifest(&manifest_path, &cert, &delegate_key, &signature, &trust).unwrap();
        let manifest = verify_rollback(&root, 9, &trust).unwrap();
        let pending = ledger.join("transaction");
        let intent = |tag: &str| format!("{ROLLBACK_AUDIT_PENDING} 11 9 13 {} {tag}\n",
            blake3::hash(&manifest.encode()).to_hex());
        let exact = intent(&"a".repeat(32));
        atomic(&pending, exact.as_bytes()).unwrap();
        let state = State { max: 13, current: Some(11), previous: Some(9), time_floor: 91,
            metadata_expiry: 110, ..State::default() };
        save_state(&ledger, &state).unwrap();
        switch(&root, Some(11)).unwrap();

        let writer = AuditService::open(base, 100).unwrap();
        let key = writer.verifying_key();
        let anchor = writer.trust_anchor().unwrap();
        let point = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
        let floor = point.seq.map(|n| (n, point.hash));
        writer.append(Source::Owner, pending_rollback_audit_event(&exact).unwrap()).unwrap();
        writer.rotate_all().unwrap();
        writer.append(Source::Owner, Event::new("update_prepare", LEVEL_NONE, RESULT_OK)
            .target("later synthetic checkpoint")).unwrap();
        writer.seal().unwrap();
        drop(writer);
        let audit = base.join("audit");
        let end = ActiveCheckpointPin { generation: 1,
            active_sha256: digest(&fs::read(audit.join("security.active")).unwrap()),
            head_sha256: digest(&fs::read(audit.join("security.head")).unwrap()) };
        let observed = observe_exact_rollback_audit_receipt(exact.as_bytes(), digest(exact.as_bytes()),
            &audit, &anchor, digest(&anchor), point.generation, floor, end, &key).unwrap();
        let pin = RollbackAuditInstallationPin { ledger_state_sha256: digest(&state.encode()),
            target_manifest_sha256: digest(&fs::read(&manifest_path).unwrap()),
            trust_policy_sha256: load_trust(&trust).unwrap().activation_policy_sha256(),
            audit_signer_sha256: digest(&key.to_bytes()) };
        let check = |pin| inspect_rollback_audit_installation(&trust, &root, &ledger, pin, &observed);
        assert!(check(pin).is_err());
        assert!(!ledger.join("lock").exists());
        let lock = lock_ledger(&ledger).unwrap();
        assert!(check(pin).unwrap_err().to_string().contains("not quiescent"));
        drop(lock);
        let result = check(pin).unwrap();
        assert_eq!((result.source, result.target, result.maximum), (11, 9, 13));
        assert_eq!(result.receipt, observed.location);
        for bad in [
            RollbackAuditInstallationPin { ledger_state_sha256: [1; 32], ..pin },
            RollbackAuditInstallationPin { target_manifest_sha256: [2; 32], ..pin },
            RollbackAuditInstallationPin { trust_policy_sha256: [3; 32], ..pin },
            RollbackAuditInstallationPin { audit_signer_sha256: [4; 32], ..pin },
        ] { assert!(check(bad).is_err()); }
        switch(&root, Some(9)).unwrap();
        assert!(check(pin).is_err());
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(9)));
        switch(&root, Some(11)).unwrap();
        atomic(&pending, intent(&"b".repeat(32)).as_bytes()).unwrap();
        assert!(check(pin).is_err());
        assert_eq!(read_metadata(&pending).unwrap(), intent(&"b".repeat(32)));
        atomic(&pending, exact.as_bytes()).unwrap();
        let original_state = fs::read(ledger.join("state")).unwrap();
        check(pin).unwrap();
        assert_eq!(fs::read(ledger.join("state")).unwrap(), original_state);
        assert_eq!(read_metadata(&pending).unwrap(), exact);
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(11)));
    }
}
