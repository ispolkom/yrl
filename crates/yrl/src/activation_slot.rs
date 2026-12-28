//! CP0.3 checks for one bounded local slot, with no permission decision.
use crate::activation_codec::{
    decode, lower_hex, parse_envelope, ClaimedServingTuple, SyntaxError,
};
use serde_json::Value;

mod pair;
pub(crate) use pair::{
    close_prepared_slot, observe_drained_closed, observe_initial_audit_h_pair,
    observe_prepared_state, prepared_slot_index,
};
pub use pair::{
    BootstrapSourceError, BootstrapSourceObservation, PreparedStateIntent,
    PreparedStateObservation, RetainedAuditFloor, SnapshotError, SnapshotObservation,
};

const STATE_MAGIC: &[u8] = b"YRL-ACTIVATION-3";
const KEYS: &[&str] = &[
    "ack",
    "allowed_start",
    "audit_floor_seq",
    "audit_floor_sha256",
    "data_format",
    "epoch",
    "ledger_sha256",
    "max_release",
    "metadata_expiry",
    "outcome",
    "phase",
    "resume_phase",
    "rollback_closed_seq",
    "rollback_sha256",
    "seq",
    "serving",
    "source",
    "target",
    "time_floor",
    "transaction_id",
    "trust_sha256",
];
const PHASES: &[&str] = &[
    "SERVING",
    "PREPARED",
    "CLOSED",
    "OLD_STOPPED",
    "AUDIT_H",
    "STARTING",
    "READY",
    "COMMITTING",
    "RECOVERY_REQUIRED",
];

#[derive(Debug, PartialEq, Eq)]
pub enum SlotError {
    Syntax(SyntaxError),
    Floor,
    Checkpoint,
    RollbackReference,
    Bootstrap,
    Generation,
    Serving,
    Pending,
    Ack,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotPhase {
    Serving,
    Prepared,
    Closed,
    OldStopped,
    AuditH,
    Starting,
    Ready,
    Committing,
    RecoveryRequired,
}

impl SlotPhase {
    fn parse(value: &Value) -> Result<Self, SlotError> {
        match value.as_str() {
            Some("SERVING") => Ok(Self::Serving),
            Some("PREPARED") => Ok(Self::Prepared),
            Some("CLOSED") => Ok(Self::Closed),
            Some("OLD_STOPPED") => Ok(Self::OldStopped),
            Some("AUDIT_H") => Ok(Self::AuditH),
            Some("STARTING") => Ok(Self::Starting),
            Some("READY") => Ok(Self::Ready),
            Some("COMMITTING") => Ok(Self::Committing),
            Some("RECOVERY_REQUIRED") => Ok(Self::RecoveryRequired),
            _ => Err(SlotError::Syntax(SyntaxError::Shape)),
        }
    }
}

/// A single record checked for syntax and internal consistency. Its
/// references remain unauthenticated, even for a SERVING record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotRecord {
    pub seq: u64,
    pub epoch: u64,
    pub phase: SlotPhase,
    pub serving_claim: Option<ClaimedServingTuple>,
}

impl SlotRecord {
    pub fn parse(bytes: &[u8]) -> Result<Self, SlotError> {
        let v = checked_value(bytes)?;
        Self::from_checked(&v)
    }

    fn from_checked(v: &Value) -> Result<Self, SlotError> {
        let phase = SlotPhase::parse(&v["phase"])?;
        let number = |v: &Value| v.as_u64().ok_or(SlotError::Syntax(SyntaxError::Shape));
        let seq = number(&v["seq"])?;
        let epoch = number(&v["epoch"])?;
        let serving_claim = if phase == SlotPhase::Serving {
            Some(ClaimedServingTuple {
                base_seq: seq,
                epoch,
                generation: number(&v["serving"]["number"])?,
                manifest_sha256: decode(&v["serving"]["manifest_sha256"])
                    .map_err(SlotError::Syntax)?,
                transaction_id: (!v["transaction_id"].is_null())
                    .then(|| decode(&v["transaction_id"]))
                    .transpose()
                    .map_err(SlotError::Syntax)?,
            })
        } else {
            None
        };
        Ok(Self {
            seq,
            epoch,
            phase,
            serving_claim,
        })
    }
}

fn checked_value(bytes: &[u8]) -> Result<Value, SlotError> {
    let v = parse_envelope(bytes, STATE_MAGIC, state_shape).map_err(SlotError::Syntax)?;
    validate_fields(&v)?;
    Ok(v)
}

fn fields(v: &Value, names: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == names.len() && names.iter().all(|k| o.contains_key(*k)))
}

fn positive(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n > 0)
}
fn hash(v: &Value) -> bool {
    v.as_str().is_some_and(|s| lower_hex(s.as_bytes(), 64))
}
fn tx(v: &Value) -> bool {
    v.as_str().is_some_and(|s| lower_hex(s.as_bytes(), 32))
}

fn generation(v: &Value) -> bool {
    fields(v, &["manifest_sha256", "number"])
        && hash(&v["manifest_sha256"])
        && positive(&v["number"])
}

fn ack(v: &Value) -> bool {
    fields(
        v,
        &[
            "audit_seq",
            "digest",
            "epoch",
            "generation",
            "kind",
            "state_seq",
            "state_sha256",
            "transaction_id",
        ],
    ) && ["audit_seq", "epoch", "state_seq"]
        .iter()
        .all(|k| positive(&v[*k]))
        && hash(&v["digest"])
        && hash(&v["state_sha256"])
        && v["kind"] == "audit_ready"
        && generation(&v["generation"])
        && tx(&v["transaction_id"])
}

fn choice(v: &Value, allowed: &[&str]) -> bool {
    v.as_str().is_some_and(|s| allowed.contains(&s))
}

fn state_shape(value: &Value) -> bool {
    fields(value, KEYS)
        && ["seq", "epoch", "data_format", "max_release"]
            .iter()
            .all(|k| positive(&value[*k]))
        && ["time_floor", "metadata_expiry", "audit_floor_seq"]
            .iter()
            .all(|k| value[*k].as_u64().is_some())
        && ["ledger_sha256", "trust_sha256"]
            .iter()
            .all(|k| hash(&value[*k]))
        && ["audit_floor_sha256", "rollback_sha256"]
            .iter()
            .all(|k| value[*k].is_null() || hash(&value[*k]))
        && ["allowed_start", "serving", "source", "target"]
            .iter()
            .all(|k| value[*k].is_null() || generation(&value[*k]))
        && (value["ack"].is_null() || ack(&value["ack"]))
        && (value["transaction_id"].is_null() || tx(&value["transaction_id"]))
        && (value["rollback_closed_seq"].is_null() || positive(&value["rollback_closed_seq"]))
        && choice(&value["phase"], PHASES)
        && (value["resume_phase"].is_null() || choice(&value["resume_phase"], PHASES))
        && choice(
            &value["outcome"],
            &["bootstrap", "pending", "forward", "rollback"],
        )
}

fn validate_fields(v: &Value) -> Result<(), SlotError> {
    let n = |k: &str| v[k].as_u64().unwrap_or_default();
    let floor = n("audit_floor_seq");
    if (floor == 0) != v["audit_floor_sha256"].is_null() {
        return Err(SlotError::Floor);
    }

    let phase = v["phase"].as_str().unwrap_or_default();
    let outcome = v["outcome"].as_str().unwrap_or_default();
    let effective = if phase == "RECOVERY_REQUIRED" {
        let checkpoint = v["resume_phase"].as_str().ok_or(SlotError::Checkpoint)?;
        // Exclude serving and recovery itself: only the seven closed phases.
        if !PHASES[1..8].contains(&checkpoint) {
            return Err(SlotError::Checkpoint);
        }
        checkpoint
    } else {
        if !v["resume_phase"].is_null() {
            return Err(SlotError::Checkpoint);
        }
        phase
    };

    let rollback = outcome == "rollback";
    match v["rollback_closed_seq"].as_u64() {
        Some(origin) if rollback && origin < n("seq") => {}
        None if !rollback => {}
        _ => return Err(SlotError::RollbackReference),
    }
    if rollback == v["rollback_sha256"].is_null() {
        return Err(SlotError::RollbackReference);
    }

    let source = &v["source"];
    let target = &v["target"];
    let serving = &v["serving"];
    let allowed = &v["allowed_start"];
    let received = &v["ack"];
    let tx_id = &v["transaction_id"];
    let generation_number = |g: &Value| g["number"].as_u64();

    if outcome == "bootstrap" {
        if phase != "SERVING"
            || !tx_id.is_null()
            || !source.is_null()
            || !target.is_null()
            || serving.is_null()
            || allowed != serving
            || !received.is_null()
        {
            return Err(SlotError::Bootstrap);
        }
    } else {
        match (generation_number(source), generation_number(target)) {
            (Some(src), Some(dst)) if !tx_id.is_null() && src < dst && src <= n("max_release") => {}
            _ => return Err(SlotError::Generation),
        }

        if phase == "SERVING" {
            let expected = match outcome {
                "forward" => target,
                "rollback" => source,
                _ => return Err(SlotError::Serving),
            };
            if serving != expected || allowed != expected {
                return Err(SlotError::Serving);
            }
        } else {
            let expected = if matches!(effective, "PREPARED" | "CLOSED") {
                &Value::Null
            } else {
                target
            };
            if outcome != "pending" || !serving.is_null() || allowed != expected {
                return Err(SlotError::Pending);
            }
        }

        let needs_ack = outcome == "forward"
            || matches!(effective, "AUDIT_H" | "STARTING" | "READY" | "COMMITTING");
        if needs_ack == received.is_null() {
            return Err(SlotError::Ack);
        }
        if needs_ack {
            let expected_epoch = n("epoch").checked_add(u64::from(outcome != "forward"));
            let ack_seq = received["audit_seq"].as_u64().ok_or(SlotError::Ack)?;
            if expected_epoch.is_none()
                || received["epoch"].as_u64() != expected_epoch
                || &received["transaction_id"] != tx_id
                || &received["generation"] != target
                || received["state_seq"].as_u64().ok_or(SlotError::Ack)? > n("seq")
                || ack_seq > floor
                || (ack_seq == floor && received["digest"] != v["audit_floor_sha256"])
            {
                return Err(SlotError::Ack);
            }
        }
    }

    if generation_number(serving).is_some_and(|generation| generation > n("max_release")) {
        return Err(SlotError::Generation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activation_codec::canonical;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    const BOOT: &[u8] = include_bytes!("../tests/fixtures/rev009_cp03_bootstrap.txt");

    fn model_boot() -> Value {
        parse_envelope(BOOT, STATE_MAGIC, state_shape).unwrap()
    }

    fn envelope(magic: &str, body: &[u8]) -> Vec<u8> {
        let mut bytes = format!(
            "{magic}\n{}\n{}\n",
            body.len(),
            hex::encode(Sha256::digest(body))
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        bytes.push(b'\n');
        bytes
    }

    fn encode(v: &Value) -> Vec<u8> {
        let mut body = Vec::new();
        canonical(v, &mut body).unwrap();
        envelope("YRL-ACTIVATION-3", &body)
    }
    fn check(v: &Value) -> Result<SlotRecord, SlotError> {
        SlotRecord::parse(&encode(v))
    }
    fn pending(phase: &str) -> Value {
        let mut v = model_boot();
        v["source"] = v["serving"].take();
        v["target"] = json!({"manifest_sha256":"d".repeat(64),"number":2});
        v["allowed_start"] = if matches!(phase, "PREPARED" | "CLOSED") {
            Value::Null
        } else {
            v["target"].clone()
        };
        v["phase"] = json!(phase);
        v["outcome"] = json!("pending");
        v["transaction_id"] = json!("e".repeat(32));
        v["seq"] = json!(5);
        v
    }

    #[test]
    fn exact_python_bootstrap_decodes_to_a_claim_not_a_permit() {
        let r = SlotRecord::parse(BOOT).unwrap();
        assert_eq!((r.seq, r.epoch, r.phase), (1, 1, SlotPhase::Serving));
        let claim = r.serving_claim.unwrap();
        assert_eq!(claim.generation, 1);
        assert_eq!(
            hex::encode(claim.manifest_sha256),
            "711430f6164e93803d93428bc1fab80f41e213bb197689307de8606d437c3038"
        );
        assert_eq!(claim.transaction_id, None);
    }

    #[test]
    fn reject_legacy_schema_noncanonical_and_wrong_shape() {
        let boot = model_boot();
        let body = BOOT.splitn(4, |b| *b == b'\n').nth(3).unwrap();
        let body = &body[..body.len() - 1];
        assert_eq!(
            SlotRecord::parse(&envelope("YRL-ACTIVATION-2", body)),
            Err(SlotError::Syntax(SyntaxError::Envelope))
        );
        let duplicate =
            std::str::from_utf8(body)
                .unwrap()
                .replacen("\"seq\":1", "\"seq\":1,\"seq\":1", 1);
        assert_eq!(
            SlotRecord::parse(&envelope("YRL-ACTIVATION-3", duplicate.as_bytes())),
            Err(SlotError::Syntax(SyntaxError::NonCanonical))
        );
        for (field, invalid) in [
            ("epoch", json!(true)),
            ("seq", json!(1.0)),
            ("max_release", json!(0)),
            ("ack", json!({})),
            ("extra", json!(0)),
        ] {
            let mut wrong = boot.clone();
            wrong[field] = invalid;
            assert_eq!(
                check(&wrong),
                Err(SlotError::Syntax(SyntaxError::Shape)),
                "{field}"
            );
        }
    }

    #[test]
    fn closed_and_recovery_never_present_as_serving() {
        let closed = pending("CLOSED");
        assert_eq!(check(&closed).unwrap().serving_claim, None);
        let mut wrong = closed.clone();
        wrong["allowed_start"] = wrong["target"].clone();
        assert_eq!(check(&wrong), Err(SlotError::Pending));
        let mut recovery = closed;
        recovery["phase"] = json!("RECOVERY_REQUIRED");
        recovery["resume_phase"] = json!("CLOSED");
        assert_eq!(check(&recovery).unwrap().phase, SlotPhase::RecoveryRequired);
        recovery["resume_phase"] = json!("SERVING");
        assert_eq!(check(&recovery), Err(SlotError::Checkpoint));
    }

    #[test]
    fn rejects_inconsistent_ack_floor_and_exhausted_epoch() {
        let mut v = pending("AUDIT_H");
        assert_eq!(check(&v), Err(SlotError::Ack));
        v["audit_floor_seq"] = json!(8);
        assert_eq!(check(&v), Err(SlotError::Floor));
        v["audit_floor_sha256"] = json!("1".repeat(64));
        v["ack"] = json!({"audit_seq":8,"digest":v["audit_floor_sha256"],"epoch":2,
            "generation":v["target"],"kind":"audit_ready","state_seq":5,"state_sha256":"2".repeat(64),
            "transaction_id":v["transaction_id"]});
        assert_eq!(check(&v).unwrap().serving_claim, None);
        let mut wrong = v.clone();
        wrong["ack"]["transaction_id"] = json!("f".repeat(32));
        assert_eq!(check(&wrong), Err(SlotError::Ack));
        wrong = v.clone();
        wrong["ack"]["digest"] = json!("3".repeat(64));
        assert_eq!(check(&wrong), Err(SlotError::Ack));
        v["epoch"] = json!(u64::MAX);
        assert_eq!(check(&v), Err(SlotError::Ack));
    }

    fn fence(v: &Value) -> Value {
        json!({"base_seq":v["seq"], "epoch":v["epoch"], "generation":v["serving"],
               "mode":"OPEN", "transaction_id":v["transaction_id"]})
    }
    fn marker(v: &Value) -> Vec<u8> {
        let mut body = Vec::new();
        canonical(v, &mut body).unwrap();
        envelope("YRL-ADMISSION-FENCE-1", &body)
    }
    fn snapshot(
        f: &Value,
        even: &Value,
        odd: &Value,
    ) -> Result<SnapshotObservation, SnapshotError> {
        SnapshotObservation::parse(&marker(f), [&encode(even), &encode(odd)])
    }

    #[test]
    fn binds_open_to_newer_serving_in_either_slot_but_never_returns_a_permit() {
        let a = model_boot();
        let mut b = a.clone();
        b["seq"] = json!(2);
        let mut c = a.clone();
        c["seq"] = json!(3);
        for (f, odd) in [(fence(&b), &a), (fence(&c), &c)] {
            assert!(matches!(
                snapshot(&f, &b, odd),
                Ok(SnapshotObservation::BoundOpenClaim(_))
            ));
        }
        assert_eq!(
            snapshot(&fence(&b), &b, &c),
            Err(SnapshotError::FenceTupleMismatch)
        );
        assert_eq!(snapshot(&fence(&b), &a, &b), Err(SnapshotError::Parity));
        c["seq"] = json!(5);
        assert_eq!(snapshot(&fence(&c), &b, &c), Err(SnapshotError::Sequence));
        assert!(matches!(
            SnapshotObservation::parse(&marker(&fence(&b)), [&encode(&b), b""]),
            Err(SnapshotError::Slot { index: 1, .. })
        ));
        assert!(matches!(
            SnapshotObservation::parse(&marker(&fence(&b)), [b"", &encode(&a)]),
            Err(SnapshotError::Slot { index: 0, .. })
        ));
    }

    #[test]
    fn binds_all_open_fields_and_rejects_modified_checkpoint_copies() {
        let a = model_boot();
        let mut b = a.clone();
        b["seq"] = json!(2);
        for (field, wrong) in [
            ("base_seq", json!(1)),
            ("epoch", json!(2)),
            ("transaction_id", json!("a".repeat(32))),
            (
                "generation",
                json!({"number":1,"manifest_sha256":"a".repeat(64)}),
            ),
        ] {
            let mut f = fence(&b);
            f[field] = wrong;
            assert_eq!(
                snapshot(&f, &b, &a),
                Err(SnapshotError::FenceTupleMismatch),
                "{field}"
            );
        }
        b["time_floor"] = json!(b["time_floor"].as_u64().unwrap() + 1);
        assert_eq!(snapshot(&fence(&b), &b, &a), Err(SnapshotError::Field));
        let mut high = a;
        high["time_floor"] = json!(b["time_floor"].as_u64().unwrap() + 1);
        assert_eq!(snapshot(&fence(&b), &b, &high), Err(SnapshotError::Floor));
    }

    #[test]
    fn pending_record_does_not_match_open_and_closed_is_refusal_even_without_slots() {
        let a = model_boot();
        let mut b = pending("PREPARED");
        b["seq"] = json!(2);
        assert_eq!(snapshot(&fence(&a), &b, &a), Err(SnapshotError::NotServing));
        b["phase"] = json!("CLOSED");
        assert_eq!(snapshot(&fence(&a), &b, &a), Err(SnapshotError::Edge));
        let mut f = fence(&a);
        f["mode"] = json!("CLOSED");
        f["transaction_id"] = b["transaction_id"].clone();
        assert_eq!(
            SnapshotObservation::parse(&marker(&f), [b"", b""]),
            Ok(SnapshotObservation::Closed)
        );
    }

    #[test]
    fn forward_transition_checks_the_canonical_ack_payload_and_still_needs_external_evidence() {
        fn step(old: &Value, phase: &str) -> Value {
            let mut v = old.clone();
            v["phase"] = json!(phase);
            v["seq"] = json!(old["seq"].as_u64().unwrap() + 1);
            v
        }
        let boot = model_boot();
        let mut prepared = pending("PREPARED");
        prepared["seq"] = json!(2);
        let closed = step(&prepared, "CLOSED");
        let mut stopped = step(&closed, "OLD_STOPPED");
        stopped["allowed_start"] = stopped["target"].clone();
        let mut acked = step(&stopped, "AUDIT_H");
        acked["audit_floor_seq"] = json!(8);
        acked["audit_floor_sha256"] = json!("a".repeat(64));
        let mut payload = acked.clone();
        payload.as_object_mut().unwrap().remove("ack");
        let mut canonical_payload = Vec::new();
        canonical(&payload, &mut canonical_payload).unwrap();
        acked["ack"] = json!({"audit_seq":8,"digest":acked["audit_floor_sha256"],"epoch":2,
            "generation":acked["target"],"kind":"audit_ready","state_seq":acked["seq"],
            "state_sha256":hex::encode(Sha256::digest(&canonical_payload)),
            "transaction_id":acked["transaction_id"]});
        let starting = step(&acked, "STARTING");
        let ready = step(&starting, "READY");
        let committing = step(&ready, "COMMITTING");
        let mut serving = step(&committing, "SERVING");
        serving["outcome"] = json!("forward");
        serving["serving"] = serving["target"].clone();
        serving["epoch"] = json!(2);
        serving["max_release"] = json!(2);

        let states = [
            &boot,
            &prepared,
            &closed,
            &stopped,
            &acked,
            &starting,
            &ready,
            &committing,
            &serving,
        ];
        for window in states.windows(2) {
            let old = checked_value(&encode(window[0])).unwrap();
            let new = checked_value(&encode(window[1])).unwrap();
            assert_eq!(
                pair::pair_fields(&old, &new),
                Ok(()),
                "{} -> {}",
                old["phase"],
                new["phase"]
            );
        }
        assert!(matches!(
            snapshot(&fence(&serving), &committing, &serving),
            Ok(SnapshotObservation::BoundOpenClaim(_))
        ));
        let mut wrong = acked.clone();
        wrong["ack"]["state_sha256"] = json!("b".repeat(64));
        let wrong = checked_value(&encode(&wrong)).unwrap();
        assert_eq!(
            pair::pair_fields(&checked_value(&encode(&stopped)).unwrap(), &wrong),
            Err(SnapshotError::Binding)
        );
    }

    #[test]
    fn checks_rollback_reference_shape_without_verifying_the_witness() {
        let mut v = pending("CLOSED");
        v["phase"] = json!("SERVING");
        v["outcome"] = json!("rollback");
        v["serving"] = v["source"].clone();
        v["allowed_start"] = v["source"].clone();
        assert_eq!(check(&v), Err(SlotError::RollbackReference));
        v["rollback_closed_seq"] = json!(4);
        v["rollback_sha256"] = json!("3".repeat(64));
        assert_eq!(
            check(&v).unwrap().serving_claim.unwrap().transaction_id,
            Some([0xee; 16])
        );
        v["rollback_closed_seq"] = json!(5);
        assert_eq!(check(&v), Err(SlotError::RollbackReference));
    }
}
