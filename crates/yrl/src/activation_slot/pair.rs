//! Check CP0.3 local structure without granting service admission.
use super::{KEYS, PHASES, SlotError, SlotRecord, checked_value};
use crate::activation_codec::{ClaimedServingTuple, FenceMarker, SyntaxError, canonical};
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
}

impl BootstrapSourceObservation {
    /// Compare only a pure bootstrap pair with one independently checked
    /// legacy installation snapshot. Transitional records, historical
    /// ledger/ACKs and rollback outcomes are not evaluated here.
    /// This does not authenticate the CP2 trust field, Audit or live peers.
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
