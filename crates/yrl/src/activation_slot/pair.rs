//! Check CP0.3 local structure without granting service admission.
use super::{checked_value, SlotError, SlotRecord, KEYS, PHASES};
use crate::activation_codec::{canonical, ClaimedServingTuple, FenceMarker, SyntaxError};
use crate::update::VerifiedActivationSource;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Fence(SyntaxError),
    Slot { index: usize, source: SlotError },
    Parity,
    Sequence,
    Edge,
    Field,
    Floor,
    Binding,
    NotServing,
    FenceTupleMismatch,
}

/// Neither variant grants permission. CLOSED is always a refusal, not
/// authentication of the coordinator or validation of a recovery path.
#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotObservation {
    Closed,
    BoundOpenClaim(ClaimedServingTuple),
}

impl SnapshotObservation {
    /// Match an OPEN marker to two locally consistent adjacent slots.
    /// This does not verify ledger, trusted Audit history, rollback
    /// witnesses, current process/peer identity, or freshness.
    pub fn parse(fence: &[u8], slots: [&[u8]; 2]) -> Result<Self, SnapshotError> {
        Ok(match read_open_pair(fence, slots)? {
            Some(pair) => Self::BoundOpenClaim(pair.serving),
            None => Self::Closed,
        })
    }
}

struct OpenPair {
    serving: ClaimedServingTuple,
    slots: [Value; 2],
}

fn read_open_pair(fence: &[u8], slots: [&[u8]; 2]) -> Result<Option<OpenPair>, SnapshotError> {
    let marker = FenceMarker::parse(fence).map_err(SnapshotError::Fence)?;
    let FenceMarker::OpenClaim(open) = marker else {
        return Ok(None);
    };
    let read = |index: usize| {
        checked_value(slots[index]).map_err(|source| SnapshotError::Slot { index, source })
    };
    let even = read(0)?;
    let odd = read(1)?;
    let sequence = |v: &Value| v["seq"].as_u64().expect("checked shape");
    if sequence(&even) % 2 != 0 || sequence(&odd) % 2 != 1 {
        return Err(SnapshotError::Parity);
    }
    let (old, new) = if sequence(&even) < sequence(&odd) {
        (&even, &odd)
    } else {
        (&odd, &even)
    };
    pair_fields(old, new)?;
    let record = SlotRecord::from_checked(new).map_err(|source| SnapshotError::Slot {
        index: (sequence(new) % 2) as usize,
        source,
    })?;
    let serving = record.serving_claim.ok_or(SnapshotError::NotServing)?;
    if serving != open {
        return Err(SnapshotError::FenceTupleMismatch);
    }
    Ok(Some(OpenPair {
        serving: open,
        slots: [even, odd],
    }))
}

#[derive(Debug, PartialEq, Eq)]
pub enum BootstrapSourceObservation {
    Closed,
    MatchesCurrentBootstrapSource(ClaimedServingTuple),
}

#[derive(Debug, PartialEq, Eq)]
pub enum BootstrapSourceError {
    Structure(SnapshotError),
    HistoricalEvidenceRequired,
    Release,
    Ledger,
    Trust,
}

impl BootstrapSourceObservation {
    /// Compare only a pure bootstrap pair with one independently checked
    /// legacy installation snapshot. Transitional records, historical
    /// ledger/ACKs and rollback outcomes are not evaluated here.
    /// The caller still supplies the independently trusted bootstrap root, Audit and live peers.
    pub fn compare(
        fence: &[u8],
        slots: [&[u8]; 2],
        source: &VerifiedActivationSource,
    ) -> Result<Self, BootstrapSourceError> {
        let Some(pair) = read_open_pair(fence, slots).map_err(BootstrapSourceError::Structure)?
        else {
            return Ok(Self::Closed);
        };
        if pair.slots.iter().any(|slot| {
            slot["outcome"] != "bootstrap" || slot["audit_floor_seq"].as_u64() != Some(0)
        }) {
            return Err(BootstrapSourceError::HistoricalEvidenceRequired);
        }
        if (pair.serving.generation, pair.serving.manifest_sha256) != source.release_identity() {
            return Err(BootstrapSourceError::Release);
        }
        let (ledger_sha256, max_release, time_floor, metadata_expiry, data_format) =
            source.ledger_snapshot();
        let ledger_digest = hex::encode(ledger_sha256);
        for slot in &pair.slots {
            if slot["trust_sha256"] != hex::encode(source.trust_policy_sha256()) {
                return Err(BootstrapSourceError::Trust);
            }
            if slot["ledger_sha256"] != ledger_digest
                || slot["max_release"].as_u64() != Some(max_release)
                || slot["time_floor"].as_u64() != Some(time_floor)
                || slot["metadata_expiry"].as_u64() != Some(metadata_expiry)
                || slot["data_format"].as_u64() != Some(u64::from(data_format))
            {
                return Err(BootstrapSourceError::Ledger);
            }
        }
        Ok(Self::MatchesCurrentBootstrapSource(pair.serving))
    }
}

// Only call with values that passed checked().
/// The expected historical Audit floor from independent coordinator
/// evidence. This value does not verify a checkpoint or attest to its origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedAuditFloor {
    Genesis,
    Checkpoint {
        sequence: std::num::NonZeroU64,
        digest: [u8; 32],
    },
}

impl RetainedAuditFloor {
    fn require(self, slot: &Value) -> Result<(), SnapshotError> {
        let matches = match self {
            Self::Genesis => slot["audit_floor_seq"].as_u64() == Some(0)
                && slot["audit_floor_sha256"].is_null(),
            Self::Checkpoint { sequence, digest } => {
                slot["audit_floor_seq"].as_u64() == Some(sequence.get())
                    && slot["audit_floor_sha256"] == hex::encode(digest)
            }
        };
        if !matches {
            return Err(SnapshotError::Floor);
        }
        Ok(())
    }
}

/// Independent inputs required from the coordinator. Comparing these bytes
/// is not a substitute for checking the signed release, ledger and Audit
/// intent before reaching this API.
#[derive(Clone, Debug)]
pub struct PreparedStateIntent {
    pub fence: crate::activation_codec::ClosingFenceClaim,
    pub target_generation: u64,
    pub target_manifest_sha256: [u8; 32],
    pub source_ledger_sha256: [u8; 32],
    // The local first PREPARED and drained CLOSED steps do not advance Audit.
    // Read this from independently retained history, never from either slot.
    pub retained_audit_floor: RetainedAuditFloor,
    // Digest of the independently verified intent ledger for PREPARED.
    pub ledger_sha256: [u8; 32],
    pub trust_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparedStateObservation {
    ClosedBeforePrepared,
    MatchingPrepared { seq: u64 },
}

fn checked_closed_pair(
    fence: &[u8],
    slots: [&[u8]; 2],
    intent: &PreparedStateIntent,
) -> Result<(Value, Value), SnapshotError> {
    let marker = FenceMarker::parse(fence).map_err(SnapshotError::Fence)?;
    if marker != FenceMarker::Closed(intent.fence.clone()) {
        return Err(SnapshotError::Binding);
    }
    let slot = |index: usize| {
        checked_value(slots[index]).map_err(|source| SnapshotError::Slot { index, source })
    };
    let even = slot(0)?;
    let odd = slot(1)?;
    if state_seq(&even) % 2 != 0 || state_seq(&odd) % 2 != 1 {
        return Err(SnapshotError::Parity);
    }
    let (older, current) = if state_seq(&even) < state_seq(&odd) {
        (even, odd)
    } else {
        (odd, even)
    };
    pair_fields(&older, &current)?;
    Ok((older, current))
}

fn state_seq(slot: &Value) -> u64 {
    slot["seq"].as_u64().expect("checked shape")
}

fn matches_independent_source(
    slot: &Value,
    intent: &PreparedStateIntent,
) -> Result<(), SnapshotError> {
    let record = SlotRecord::from_checked(slot).map_err(|source| SnapshotError::Slot {
        index: (state_seq(slot) % 2) as usize,
        source,
    })?;
    let Some(open) = record.serving_claim else {
        return Err(SnapshotError::NotServing);
    };
    if crate::activation_codec::ClosingFenceClaim::from_open_claim(
        &open,
        intent.fence.transaction_id,
    ) != intent.fence
    {
        return Err(SnapshotError::FenceTupleMismatch);
    }
    if slot["ledger_sha256"] != hex::encode(intent.source_ledger_sha256)
        || slot["trust_sha256"] != hex::encode(intent.trust_sha256)
    {
        return Err(SnapshotError::Binding);
    }
    intent.retained_audit_floor.require(slot)
}

fn matches_independent_candidate(
    next: &Value,
    intent: &PreparedStateIntent,
) -> Result<(), SnapshotError> {
    if next["phase"] != "PREPARED"
        || next["transaction_id"] != hex::encode(intent.fence.transaction_id)
        || next["target"]["number"].as_u64() != Some(intent.target_generation)
        || next["target"]["manifest_sha256"] != hex::encode(intent.target_manifest_sha256)
        || next["ledger_sha256"] != hex::encode(intent.ledger_sha256)
        || next["trust_sha256"] != hex::encode(intent.trust_sha256)
    {
        return Err(SnapshotError::Binding);
    }
    intent.retained_audit_floor.require(next)
}

pub(crate) fn prepared_slot_index(
    fence: &[u8],
    slots: [&[u8]; 2],
    proposed: &[u8],
    intent: &PreparedStateIntent,
) -> Result<usize, SnapshotError> {
    let (_, current) = checked_closed_pair(fence, slots, intent)?;
    matches_independent_source(&current, intent)?;
    let index = 1 - (state_seq(&current) % 2) as usize;
    let next = checked_value(proposed).map_err(|source| SnapshotError::Slot { index, source })?;
    pair_fields(&current, &next)?;
    matches_independent_candidate(&next, intent)?;
    Ok(index)
}

/// Derive CLOSED from the current PREPARED slot. Keep every other field
/// unchanged, including the Audit floor. The coordinator cannot invent a
/// later floor without a separately verified Audit event.
pub(crate) fn close_prepared_slot(
    fence: &[u8],
    slots: [&[u8]; 2],
    intent: &PreparedStateIntent,
) -> Result<(usize, Vec<u8>), SnapshotError> {
    let (older, current) = checked_closed_pair(fence, slots, intent)?;
    matches_independent_source(&older, intent)?;
    matches_independent_candidate(&current, intent)?;
    let next_seq = state_seq(&current)
        .checked_add(1)
        .ok_or(SnapshotError::Sequence)?;
    let index = (next_seq % 2) as usize;
    let mut next = current.clone();
    next["seq"] = next_seq.into();
    next["phase"] = "CLOSED".into();
    pair_fields(&current, &next)?;
    let mut payload = Vec::new();
    canonical(&next, &mut payload).map_err(SnapshotError::Fence)?;
    let mut encoded = super::STATE_MAGIC.to_vec();
    encoded.extend_from_slice(
        format!(
            "\n{}\n{}\n",
            payload.len(),
            hex::encode(Sha256::digest(&payload))
        )
        .as_bytes(),
    );
    encoded.extend_from_slice(&payload);
    encoded.push(b'\n');
    checked_value(&encoded).map_err(|source| SnapshotError::Slot { index, source })?;
    Ok((index, encoded))
}

/// Match the visible first edge after a coordinator restart. This is not
/// durability, peer attestation, a proof of Audit delivery, or permission to
/// reopen. Later phases and ambiguous slot reads are refused here.
pub(crate) fn observe_prepared_state(
    fence: &[u8],
    slots: [&[u8]; 2],
    intent: &PreparedStateIntent,
) -> Result<PreparedStateObservation, SnapshotError> {
    let (older, current) = checked_closed_pair(fence, slots, intent)?;
    match current["phase"].as_str() {
        Some("SERVING") => {
            matches_independent_source(&current, intent)?;
            Ok(PreparedStateObservation::ClosedBeforePrepared)
        }
        Some("PREPARED") => {
            matches_independent_source(&older, intent)?;
            matches_independent_candidate(&current, intent)?;
            Ok(PreparedStateObservation::MatchingPrepared {
                seq: state_seq(&current),
            })
        }
        _ => Err(SnapshotError::Edge),
    }
}

/// Reconcile the first drained CLOSED record after the old SERVING slot
/// has been rotated out. The original source proof cannot be rebuilt from
/// the two remaining slots; it must come from an independently reverified
/// pre-transition view. This observes state only and authorizes no advance.
pub(crate) fn observe_drained_closed(
    fence: &[u8],
    slots: [&[u8]; 2],
    intent: &PreparedStateIntent,
    source: &VerifiedActivationSource,
) -> Result<u64, SnapshotError> {
    let (older, current) = checked_closed_pair(fence, slots, intent)?;
    matches_independent_candidate(&older, intent)?;
    if current["phase"] != "CLOSED" {
        return Err(SnapshotError::Edge);
    }
    let prepared_seq = intent
        .fence
        .base_seq
        .checked_add(1)
        .ok_or(SnapshotError::Sequence)?;
    if state_seq(&older) != prepared_seq {
        return Err(SnapshotError::Sequence);
    }
    if source.release_identity()
        != (
            intent.fence.source_generation,
            intent.fence.source_manifest_sha256,
        )
        || older["source"]["number"].as_u64() != Some(intent.fence.source_generation)
        || older["source"]["manifest_sha256"] != hex::encode(intent.fence.source_manifest_sha256)
        || older["epoch"].as_u64() != Some(intent.fence.source_epoch)
    {
        return Err(SnapshotError::FenceTupleMismatch);
    }
    let (ledger, max_release, time_floor, expiry, format) = source.ledger_snapshot();
    if ledger != intent.source_ledger_sha256
        || source.trust_policy_sha256() != intent.trust_sha256
        || current["max_release"].as_u64() != Some(max_release)
        || current["data_format"].as_u64() != Some(u64::from(format))
        || current["time_floor"].as_u64().expect("checked shape") < time_floor
        || current["metadata_expiry"].as_u64().expect("checked shape") < expiry
    {
        return Err(SnapshotError::Binding);
    }
    // The independently checked PREPARED floor must survive rotation.
    // A real Audit advance requires another path with verified evidence.
    intent.retained_audit_floor.require(&current)?;
    Ok(state_seq(&current))
}

/// Compare the first Audit-H preparation edge with the exact CLOSED and
/// OLD_STOPPED envelopes retained independently by the coordinator. This
/// does not produce the stop witness or establish Audit writer authority.
pub(crate) fn observe_initial_audit_h_pair(
    fence: &[u8],
    slots: [&[u8]; 2],
    source: &VerifiedActivationSource,
    intent: &PreparedStateIntent,
    expected_closed_sha256: [u8; 32],
    expected_stopped_sha256: [u8; 32],
    expected_stopped_floor: RetainedAuditFloor,
) -> Result<(u64, u64), SnapshotError> {
    let (closed, stopped) = checked_closed_pair(fence, slots, intent)?;
    if closed["phase"] != "CLOSED" || stopped["phase"] != "OLD_STOPPED" {
        return Err(SnapshotError::Edge);
    }
    let closed_seq = intent.fence.base_seq.checked_add(2).ok_or(SnapshotError::Sequence)?;
    if state_seq(&closed) != closed_seq {
        return Err(SnapshotError::Sequence);
    }
    let expected_g = (intent.fence.source_generation, intent.fence.source_manifest_sha256);
    let (ledger, release_floor, time, expiry, format) = source.ledger_snapshot();
    if source.release_identity() != expected_g
        || ledger != intent.source_ledger_sha256
        || source.trust_policy_sha256() != intent.trust_sha256
        || closed["epoch"].as_u64() != Some(intent.fence.source_epoch)
        || closed["transaction_id"] != hex::encode(intent.fence.transaction_id)
        || closed["source"]["number"].as_u64() != Some(expected_g.0)
        || closed["source"]["manifest_sha256"] != hex::encode(expected_g.1)
        || closed["target"]["number"].as_u64() != Some(intent.target_generation)
        || closed["target"]["manifest_sha256"] != hex::encode(intent.target_manifest_sha256)
        || closed["trust_sha256"] != hex::encode(intent.trust_sha256)
        || closed["ledger_sha256"] != hex::encode(intent.ledger_sha256)
        || closed["max_release"].as_u64() != Some(release_floor)
        || closed["data_format"].as_u64() != Some(u64::from(format))
        || closed["time_floor"].as_u64().ok_or(SnapshotError::Field)? < time
        || closed["metadata_expiry"].as_u64().ok_or(SnapshotError::Field)? < expiry
    {
        return Err(SnapshotError::Binding);
    }
    let index = (closed_seq % 2) as usize;
    if <[u8; 32]>::from(Sha256::digest(slots[index])) != expected_closed_sha256
        || <[u8; 32]>::from(Sha256::digest(slots[1 - index])) != expected_stopped_sha256
    {
        return Err(SnapshotError::Binding);
    }
    intent.retained_audit_floor.require(&closed)?;
    expected_stopped_floor.require(&stopped)?;
    let candidate_epoch = intent.fence.source_epoch.checked_add(1).ok_or(SnapshotError::Sequence)?;
    Ok((state_seq(&stopped), candidate_epoch))
}

pub(super) fn pair_fields(old: &Value, new: &Value) -> Result<(), SnapshotError> {
    let number = |v: &Value, k: &str| v[k].as_u64().expect("checked shape");
    if number(old, "seq").checked_add(1) != Some(number(new, "seq")) {
        return Err(SnapshotError::Sequence);
    }

    let before = old["phase"].as_str().expect("checked shape");
    let after = new["phase"].as_str().expect("checked shape");
    let mut allowed = vec!["seq", "phase"];
    match (before, after) {
        ("SERVING", "SERVING") | ("RECOVERY_REQUIRED", "RECOVERY_REQUIRED") => {}
        ("SERVING", "PREPARED") => {
            allowed.extend([
                "transaction_id",
                "source",
                "target",
                "serving",
                "allowed_start",
                "outcome",
                "ack",
                "rollback_sha256",
                "rollback_closed_seq",
                "ledger_sha256",
                "time_floor",
                "metadata_expiry",
            ]);
            if new["transaction_id"] == old["transaction_id"]
                || new["source"] != old["serving"]
                || number(&new["target"], "number") <= number(old, "max_release")
            {
                return Err(SnapshotError::Binding);
            }
        }
        ("CLOSED", "SERVING") => {
            allowed.extend([
                "outcome",
                "serving",
                "allowed_start",
                "rollback_sha256",
                "rollback_closed_seq",
            ]);
            if new["outcome"] != "rollback" || new["rollback_closed_seq"] != old["seq"] {
                return Err(SnapshotError::Binding);
            }
        }
        (phase, "RECOVERY_REQUIRED") if PHASES[1..8].contains(&phase) => {
            allowed.push("resume_phase");
            if new["resume_phase"] != old["phase"] {
                return Err(SnapshotError::Binding);
            }
        }
        ("RECOVERY_REQUIRED", _) if new["phase"] == old["resume_phase"] => {
            allowed.push("resume_phase");
        }
        ("PREPARED", "CLOSED")
        | ("AUDIT_H", "STARTING")
        | ("STARTING", "READY")
        | ("READY", "COMMITTING") => {
            allowed.extend(["audit_floor_seq", "audit_floor_sha256"]);
        }
        ("CLOSED", "OLD_STOPPED") => {
            allowed.extend(["allowed_start", "audit_floor_seq", "audit_floor_sha256"]);
        }
        ("OLD_STOPPED", "AUDIT_H") => {
            allowed.extend(["ack", "audit_floor_seq", "audit_floor_sha256"]);
            let ack = &new["ack"];
            let mut payload = new.clone();
            payload
                .as_object_mut()
                .expect("checked shape")
                .remove("ack");
            let mut canonical_payload = Vec::new();
            canonical(&payload, &mut canonical_payload).map_err(SnapshotError::Fence)?;
            if ack["state_seq"] != new["seq"]
                || number(ack, "audit_seq") <= number(old, "audit_floor_seq")
                || ack["state_sha256"] != hex::encode(Sha256::digest(&canonical_payload))
            {
                return Err(SnapshotError::Binding);
            }
        }
        ("COMMITTING", "SERVING") => {
            allowed.extend([
                "epoch",
                "max_release",
                "ledger_sha256",
                "outcome",
                "serving",
                "audit_floor_seq",
                "audit_floor_sha256",
            ]);
            if new["outcome"] != "forward"
                || number(old, "epoch").checked_add(1) != Some(number(new, "epoch"))
                || new["max_release"] != new["target"]["number"]
            {
                return Err(SnapshotError::Binding);
            }
        }
        _ => return Err(SnapshotError::Edge),
    }
    for k in [
        "max_release",
        "time_floor",
        "metadata_expiry",
        "audit_floor_seq",
    ] {
        if number(new, k) < number(old, k) {
            return Err(SnapshotError::Floor);
        }
    }
    let old_floor = number(old, "audit_floor_seq");
    let new_floor = number(new, "audit_floor_seq");
    if old_floor == new_floor && old["audit_floor_sha256"] != new["audit_floor_sha256"] {
        return Err(SnapshotError::Floor);
    }
    if KEYS
        .iter()
        .any(|k| old[*k] != new[*k] && !allowed.contains(k))
    {
        return Err(SnapshotError::Field);
    }
    Ok(())
}
