//! Read-only correlation between the signed install and verified Audit.
use super::*;

/// Evidence observed from a unique event covered by a verified Security
/// checkpoint interval. Public callers cannot create this from an ACK
/// or journal claim. It is not a permission to settle a transaction.
#[derive(Debug)]
#[must_use]
pub struct ObservedActivationAuditReceipt {
    intent_sha256: [u8; 32],
    signer_sha256: [u8; 32],
    segment: u64,
    sequence: u64,
    record_hash: [u8; 32],
}

impl ObservedActivationAuditReceipt {
    pub fn location(&self) -> (u64, u64, [u8; 32]) {
        (self.segment, self.sequence, self.record_hash)
    }
}

impl CheckedActivationAuditIntent {
    /// Verify a previously signed, independently pinned Audit package
    /// without contacting the writer or needing its live lock. Stage a
    /// bounded private diagnostic copy on the same filesystem and put a
    /// scratch-only lock on the copy, never in the signed source.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_exact_security_receipt_from_sealed_copy(
        &self, source: &Path, scratch: &Path, export_manifest_sha256: [u8; 32],
        anchor_bytes: &[u8], anchor_sha256: [u8; 32], start_generation: u64,
        start: Option<(u64, [u8; 32])>, end: crate::auditsegments::ActiveCheckpointPin,
        signer: &crate::auditsign::Public,
    ) -> Result<ObservedActivationAuditReceipt> {
        crate::auditexport::with_private_sealed_journal(source, scratch, signer, export_manifest_sha256,
            |audit| self.observe_exact_security_receipt(audit, anchor_bytes, anchor_sha256,
                start_generation, start, end, signer))
    }

    /// Require exactly one verified observation; neither an ambiguous
    /// nor an incomplete interval constructs an installation input.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_exact_security_receipt(
        &self, base: &Path, anchor_bytes: &[u8], anchor_sha256: [u8; 32], start_generation: u64,
        start: Option<(u64, [u8; 32])>, end: crate::auditsegments::ActiveCheckpointPin,
        signer: &crate::auditsign::Public,
    ) -> Result<ObservedActivationAuditReceipt> {
        use crate::auditsegments::AuditReceiptWindow;
        use sha2::{Digest, Sha256};
        match self.observe_security_interval(base, anchor_bytes, anchor_sha256, start_generation, start, end, signer)? {
            AuditReceiptWindow::Observed { generation, sequence, hash, .. } => Ok(ObservedActivationAuditReceipt {
                intent_sha256: self.intent_sha256,
                signer_sha256: Sha256::digest(signer.to_bytes()).into(),
                segment: generation, sequence, record_hash: hash,
            }),
            AuditReceiptWindow::Ambiguous => bail!("activation Audit receipt is ambiguous"),
            AuditReceiptWindow::Unproven => bail!("activation Audit receipt is not proven"),
        }
    }
}

/// Independently retained installation facts. Copying these values from
/// the release under inspection does not establish trusted provenance.
#[derive(Clone, Copy, Debug)]
pub struct ActivationAuditSettlementPin {
    pub ledger_state_sha256: [u8; 32],
    pub manifest_sha256: [u8; 32],
    pub trust_policy_sha256: [u8; 32],
    pub audit_signer_sha256: [u8; 32],
}

#[derive(Debug, Eq, PartialEq)]
pub struct ActivationAuditSettlementInspection {
    pub target: u64,
    pub previous: Option<u64>,
    pub manifest_sha256: [u8; 32],
    pub receipt: (u64, u64, [u8; 32]),
}

/// Check whether an exact offline receipt refers to the update still
/// recorded on the installation. Use an independently owned, quiescent
/// installation or immutable view. Takes the existing legacy ledger
/// lock read-only and performs no Audit IPC, rename, recovery or clear.
/// Does not retain an authorization, a CP2 gate or a future lease.
pub fn inspect_activation_audit_settlement(
    trust: &Path, root: &Path, ledger: &Path, now: u64, pin: ActivationAuditSettlementPin,
    receipt: &ObservedActivationAuditReceipt,
) -> Result<ActivationAuditSettlementInspection> {
    use sha2::{Digest, Sha256};
    let hash = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    if pin.audit_signer_sha256 != receipt.signer_sha256 {
        bail!("activation receipt uses a different installed Audit signer");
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
    if hash(pending.as_bytes()) != receipt.intent_sha256 {
        bail!("activation receipt refers to a different retained intent");
    }
    let (target, previous, retained_manifest) = parse_pending_activation_audit_record(&pending)?;
    let source = ledger.join("state");
    let state_bytes = read_metadata(&source)?;
    if hash(state_bytes.as_bytes()) != pin.ledger_state_sha256 {
        bail!("installed ledger differs from separately retained state");
    }
    let state = State::parse(state_bytes.as_bytes())?;
    if state.encode() != state_bytes.as_bytes() || state.current != Some(target)
        || state.previous != previous || state.max != target || now < state.time_floor
    {
        bail!("installed update state does not match the retained activation");
    }
    require_current(root, Some(target))?;
    let dir = release_dir(root, target);
    let (manifest, signed_bytes, policy) = verify_staged_with_manifest_bytes(&dir, trust, now)?;
    if manifest.number != target || manifest.platform != std::env::consts::OS
        || manifest.arch != std::env::consts::ARCH
        || manifest.data_target != state.data_format
        || !(manifest.data_min..=manifest.data_max).contains(&state.data_format)
        || state.metadata_expiry != manifest.expires
        || blake3::hash(&manifest.encode()).to_hex().as_str() != retained_manifest
        || hash(&signed_bytes) != pin.manifest_sha256
        || policy.activation_policy_sha256() != pin.trust_policy_sha256
    {
        bail!("signed installed release differs from retained activation authority");
    }
    verify_activation_executables(&manifest, &dir.join("artifacts"), "settlement candidate")?;
    // The verifier can be slow. Under the same shared lock, recheck
    // the installation, protected bytes and active pointer again.
    let now_lock = read_private(&lock_path)?.metadata()?;
    if (stat.dev(), stat.ino()) != (now_lock.dev(), now_lock.ino())
        || bootstrap_legacy_directories(root, ledger)? != directories
        || read_metadata(&pending_path)? != pending || read_metadata(&source)? != state_bytes
    {
        bail!("activation settlement inputs changed during inspection");
    }
    require_current(root, Some(target))?;
    Ok(ActivationAuditSettlementInspection { target, previous,
        manifest_sha256: pin.manifest_sha256, receipt: receipt.location() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{audit::AuditService, auditlog::Source, auditsegments::{ActiveCheckpointPin, TrustAnchor}, release::*};
    use sha2::{Digest, Sha256};

    #[test]
    fn activation_settlement_requires_the_same_receipt_signed_release_and_installed_ledger() {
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
        let manifest = verify_staged(&release, &trust, 30).unwrap();
        let intent = |tag: &str| format!("{ACTIVATION_AUDIT_PENDING} 9 2 {} {tag}\n",
            blake3::hash(&manifest.encode()).to_hex());
        let exact = intent(&"a".repeat(32));
        let other_exact = intent(&"b".repeat(32));
        let pending = ledger.join("transaction");
        atomic(&pending, exact.as_bytes()).unwrap();
        let state = State { max: 9, current: Some(9), previous: Some(2), time_floor: 25,
            metadata_expiry: 90, ..State::default() };
        save_state(&ledger, &state).unwrap();
        switch(&root, Some(9)).unwrap();
        let hash = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
        let writer = AuditService::open(base, 100).unwrap();
        let key = writer.verifying_key();
        let anchor = writer.trust_anchor().unwrap();
        let point = TrustAnchor::decode(&anchor, Some(&key)).unwrap().points[1].clone();
        let floor = point.seq.map(|n| (n, point.hash));
        let audit = base.join("audit");
        let endpoint = || ActiveCheckpointPin { generation: 0,
            active_sha256: hash(&fs::read(audit.join("security.active")).unwrap()),
            head_sha256: hash(&fs::read(audit.join("security.head")).unwrap()) };
        let checked = verify_activation_audit_intent(exact.as_bytes(), hash(exact.as_bytes())).unwrap();
        writer.append(Source::Owner, pending_activation_audit_event(&exact).unwrap()).unwrap();
        drop(writer);
        let receipt = |intent: &CheckedActivationAuditIntent| intent.observe_exact_security_receipt(
            &audit, &anchor, hash(&anchor), point.generation, floor, endpoint(), &key);
        assert!(receipt(&checked).unwrap_err().to_string().contains("not proven"));
        let writer = AuditService::open(base, 100).unwrap();
        writer.seal().unwrap();
        drop(writer);
        let observed = receipt(&checked).unwrap();
        let other = verify_activation_audit_intent(other_exact.as_bytes(), hash(other_exact.as_bytes())).unwrap();
        assert!(receipt(&other).is_err());
        let expected = ActivationAuditSettlementPin {
            ledger_state_sha256: hash(&state.encode()),
            manifest_sha256: hash(&fs::read(&manifest_path).unwrap()),
            trust_policy_sha256: load_trust(&trust).unwrap().activation_policy_sha256(),
            audit_signer_sha256: hash(&key.to_bytes()),
        };
        let check = |pin| inspect_activation_audit_settlement(&trust, &root, &ledger, 30, pin, &observed);
        assert!(check(expected).is_err());
        assert!(!ledger.join("lock").exists(), "inspection creates no new lock");
        let ordinary_lock = lock_ledger(&ledger).unwrap();
        assert!(check(expected).unwrap_err().to_string().contains("not quiescent"));
        drop(ordinary_lock);
        let snap = check(expected).unwrap();
        assert_eq!((snap.target, snap.previous), (9, Some(2)));
        assert_eq!(snap.receipt, observed.location());
        for pin in [
            ActivationAuditSettlementPin { audit_signer_sha256: [1; 32], ..expected },
            ActivationAuditSettlementPin { trust_policy_sha256: [2; 32], ..expected },
            ActivationAuditSettlementPin { manifest_sha256: [3; 32], ..expected },
            ActivationAuditSettlementPin { ledger_state_sha256: [4; 32], ..expected },
        ] { assert!(check(pin).is_err()); }
        switch(&root, Some(2)).unwrap();
        assert!(check(expected).unwrap_err().to_string().contains("pointer disagrees"));
        switch(&root, Some(9)).unwrap();
        atomic(&pending, other_exact.as_bytes()).unwrap();
        assert!(check(expected).unwrap_err().to_string().contains("different retained intent"));
        assert_eq!(read_metadata(&pending).unwrap(), other_exact);
        atomic(&pending, exact.as_bytes()).unwrap();
        let before = fs::read(&pending).unwrap();
        let heads = fs::read(audit.join("security.head")).unwrap();
        assert_eq!(check(expected).unwrap(), snap);
        assert_eq!(fs::read(&pending).unwrap(), before);
        assert_eq!(fs::read(audit.join("security.head")).unwrap(), heads);
        assert_eq!(load_state(&ledger).unwrap().encode(), state.encode());
        assert_eq!(active_pointer(&root).unwrap(), Some(pointer(9)));
    }
}
