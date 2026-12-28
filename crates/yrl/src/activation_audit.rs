//! Deterministic reconstruction of an Audit event from independent managed
//! update intent. This module neither emits an event nor retries a write.
use crate::{
    activation_slot::PreparedStateIntent,
    auditlog::{Event, Source, LEVEL_NONE, MANAGED_UPDATE_TARGET_PREFIX, RESULT_ERROR, RESULT_OK},
};
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedTransitionAuditStage {
    Prepared,
    Activated,
    RolledBack,
    Failed,
}

#[derive(Clone, Debug)]
pub struct ExpectedManagedTransitionAudit {
    source: Source,
    event: Event,
}

impl ExpectedManagedTransitionAudit {
    pub fn source(&self) -> Source { self.source }

    pub fn event(&self) -> &Event { &self.event }

    pub(crate) fn audit_ready(event: Event) -> Self {
        debug_assert_eq!(event.op, "audit_ready");
        Self { source: Source::Audit, event }
    }
}

/// Compute exactly what an existing Owner update event would persist.
/// The caller supplies the authentic durable transaction, state sequence,
/// epoch and canonical state payload digest. Do not recover these fields
/// from the journal being checked. The public transaction tag is not a
/// session credential. This verifies neither authority nor durability.
pub fn expected_managed_transition_audit(
    intent: &PreparedStateIntent,
    stage: ManagedTransitionAuditStage,
    state_seq: u64,
    epoch: u64,
    state_payload_sha256: [u8; 32],
) -> io::Result<ExpectedManagedTransitionAudit> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData,
        "managed Audit expectation is incompatible with the retained intent");
    let g = &intent.fence;
    if g.transaction_id == [0; 16] || g.source_epoch == 0 || g.base_seq == 0
        || g.source_generation == 0 || intent.target_generation <= g.source_generation || state_payload_sha256 == [0; 32]
    {
        return Err(bad());
    }
    let prepared = g.base_seq.checked_add(1).ok_or_else(bad)?;
    let (operation, result, generation) = match stage {
        ManagedTransitionAuditStage::Prepared
            if state_seq == prepared && epoch == g.source_epoch =>
            ("update_prepare", RESULT_OK, intent.target_generation),
        ManagedTransitionAuditStage::Activated
            if state_seq >= g.base_seq.checked_add(8).ok_or_else(bad)?
                && epoch == g.source_epoch.checked_add(1).ok_or_else(bad)? =>
            ("update_activate", RESULT_OK, intent.target_generation),
        ManagedTransitionAuditStage::RolledBack
            if state_seq == g.base_seq.checked_add(3).ok_or_else(bad)?
                && epoch == g.source_epoch =>
            ("update_rollback", RESULT_OK, g.source_generation),
        ManagedTransitionAuditStage::Failed
            if state_seq >= prepared && epoch == g.source_epoch =>
            ("update_failed", RESULT_ERROR, intent.target_generation),
        _ => return Err(bad()),
    };
    let mut tag = b"YRL-ACT-CP4-1\0".to_vec();
    tag.extend_from_slice(&g.transaction_id);
    let summary = format!(
        "{MANAGED_UPDATE_TARGET_PREFIX}generation={generation};epoch={epoch};target={};state={}",
        hex::encode(intent.target_manifest_sha256), hex::encode(state_payload_sha256),
    );
    if summary.len() > 256 {
        return Err(bad());
    }
    let event = Event::new(operation, LEVEL_NONE, result)
        .session(&tag).request(state_seq).target(&summary);
    Ok(ExpectedManagedTransitionAudit { source: Source::Owner, event })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activation_codec::ClosingFenceClaim, activation_slot::RetainedAuditFloor,
        audit::AuditService, auditlog::Journal, auditsegments::{self, ActiveCheckpointPin, RotationPolicy}};
    use sha2::{Digest, Sha256};
    use std::fs;

    fn intent() -> PreparedStateIntent {
        PreparedStateIntent {
            fence: ClosingFenceClaim {
                base_seq: 10, source_epoch: 7, source_generation: 20,
                source_manifest_sha256: [0x91; 32], transaction_id: [0x92; 16],
            },
            target_generation: 21, target_manifest_sha256: [0x93; 32],
            source_ledger_sha256: [0x94; 32], ledger_sha256: [0x95; 32],
            retained_audit_floor: RetainedAuditFloor::Genesis, trust_sha256: [0x96; 32],
        }
    }

    #[test]
    fn managed_audit_expectation_distinguishes_committing_from_serving() {
        let intent = intent();
        let event = |stage, seq, epoch| {
            expected_managed_transition_audit(&intent, stage, seq, epoch, [0x97; 32])
        };
        use ManagedTransitionAuditStage::*;
        assert!(event(Activated, 17, 8).is_err());
        assert!(event(Activated, 18, 7).is_err());
        assert_eq!(event(Activated, 18, 8).unwrap().event().op, "update_activate");
        assert!(event(RolledBack, 12, 7).is_err());
        assert_eq!(event(RolledBack, 13, 7).unwrap().event().op, "update_rollback");
        assert_eq!(event(Failed, 12, 7).unwrap().event().result, RESULT_ERROR);
    }

    #[test]
    fn managed_audit_event_reconstructs_exact_update_intent_before_and_after_rotation() {
        let intent = intent();
        let phase = ManagedTransitionAuditStage::Prepared;
        let generate = |intent, seq, epoch, digest| expected_managed_transition_audit(intent, phase, seq, epoch, digest);
        let expected = generate(&intent, 11, 7, [0x97; 32]).unwrap();
        assert_eq!(expected.event(), generate(&intent, 11, 7, [0x97; 32]).unwrap().event());
        assert!(generate(&intent, 10, 7, [0x97; 32]).is_err());
        assert!(generate(&intent, 11, 8, [0x97; 32]).is_err());
        assert!(generate(&intent, 11, 7, [0; 32]).is_err());
        let mut other = intent.clone();
        other.fence.transaction_id[0] ^= 1;
        let wrong_transaction = generate(&other, 11, 7, [0x97; 32]).unwrap();
        let wrong_state = generate(&intent, 11, 7, [0x98; 32]).unwrap();

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let open = || AuditService::open_with_policy(temp.path(), 100, RotationPolicy::default()).unwrap();
        let writer = open();
        let key = writer.verifying_key();
        writer.append_managed_transition_fixture(&expected).unwrap();
        writer.seal().unwrap();
        drop(writer);
        let active = ActiveCheckpointPin {
            generation: 0,
            active_sha256: Sha256::digest(fs::read(base.join("security.active")).unwrap()).into(),
            head_sha256: Sha256::digest(fs::read(base.join("security.head")).unwrap()).into(),
        };
        let locate = |value: &ExpectedManagedTransitionAudit| auditsegments::resolve_checkpointed_active_event(
            &base, Journal::Security, active, &key, value.source(), value.event(),
        ).unwrap();
        let before = locate(&expected).unwrap();
        assert!(locate(&wrong_transaction).is_none());
        assert!(locate(&wrong_state).is_none());
        let writer = open();
        writer.rotate_all().unwrap();
        drop(writer);
        let name = auditsegments::archived(&base, Journal::Security, 0, "seal");
        let seal = *blake3::hash(&fs::read(name).unwrap()).as_bytes();
        let locate_sealed = |value: &ExpectedManagedTransitionAudit| auditsegments::resolve_sealed_event(
            &base, Journal::Security, 0, &seal, &key, value.source(), value.event(),
        ).unwrap();
        assert_eq!(locate_sealed(&expected).unwrap().location(), before.location());
        assert!(locate_sealed(&wrong_transaction).is_none());
        assert!(locate_sealed(&wrong_state).is_none());
    }

    #[test]
    fn ordinary_owner_audit_cannot_write_reserved_transition_events() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let writer = AuditService::open_with_policy(temp.path(), 1, RotationPolicy {
            // A permitted Security append triggers rotation and a new head.
            max_bytes: 1, ..RotationPolicy::default()
        }).unwrap();
        fn snapshot_at(path: &std::path::Path,
            output: &mut std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>>,
        ) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let kind = entry.file_type().unwrap();
                let path = entry.path();
                if kind.is_dir() {
                    output.insert(path.clone(), None);
                    snapshot_at(&path, output);
                } else {
                    assert!(kind.is_file(), "fixture must have regular files and directories only");
                    output.insert(path.clone(), Some(fs::read(path).unwrap()));
                }
            }
        }
        let snapshot = || {
            let mut output = std::collections::BTreeMap::new();
            snapshot_at(&base, &mut output);
            output
        };
        let before = snapshot();
        let intent = intent();
        use ManagedTransitionAuditStage::*;
        for (stage, seq, epoch) in [(Prepared, 11, 7), (Activated, 18, 8),
            (RolledBack, 13, 7), (Failed, 12, 7)]
        {
            let expected = expected_managed_transition_audit(&intent, stage, seq, epoch, [0x97; 32]).unwrap();
            let bytes = crate::audit::encode_event(expected.event()).unwrap();
            let event = crate::audit::decode_event(&bytes).unwrap();
            assert!(writer.append(Source::Owner, event.clone()).is_err());
            // Reserved even when the request lacks a sequence.
            assert!(writer.append(Source::Owner, event.request(0)).is_err());
            assert_eq!(snapshot(), before);
        }
        writer.append(Source::Owner, Event::new("update_prepare", LEVEL_NONE, RESULT_OK)
            .target("release=21")).unwrap();
        assert_ne!(snapshot(), before);
        assert!(auditsegments::archived(&base, Journal::Security, 0, "seal").is_file());
    }

}
