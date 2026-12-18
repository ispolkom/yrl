//! Test-only CP0.3 §9 transition checks; no admission result or trust authority.
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Structure {
    ConsistentOnly,
    NeedsExternalEvidence,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PairError {
    Slot(RecordError),
    Sequence,
    Edge,
    Field,
    Floor,
    Binding,
}

pub(super) fn checked(blob: &[u8]) -> Result<Value, PairError> {
    let v = parse_syntax(blob).map_err(|e| PairError::Slot(RecordError::Syntax(e)))?;
    validate_fields(&v).map_err(PairError::Slot)?;
    Ok(v)
}

fn pair(old: &[u8], new: &[u8]) -> Result<Structure, PairError> {
    pair_fields(&checked(old)?, &checked(new)?)
}

// Only call with values that passed checked().
pub(super) fn pair_fields(old: &Value, new: &Value) -> Result<Structure, PairError> {
    let number = |v: &Value, k: &str| v[k].as_u64().expect("checked shape");
    if number(old, "seq").checked_add(1) != Some(number(new, "seq")) {
        return Err(PairError::Sequence);
    }

    let before = old["phase"].as_str().expect("checked shape");
    let after = new["phase"].as_str().expect("checked shape");
    let mut allowed = vec!["seq", "phase"];
    let mut outside = false;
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
                return Err(PairError::Binding);
            }
            // Fresh transaction ID and verified intent cannot come from these slots.
            outside = true;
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
                return Err(PairError::Binding);
            }
            outside = true;
        }
        (phase, "RECOVERY_REQUIRED") if PHASES[1..8].contains(&phase) => {
            allowed.push("resume_phase");
            if new["resume_phase"] != old["phase"] {
                return Err(PairError::Binding);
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
            if ack["state_seq"] != new["seq"]
                || number(ack, "audit_seq") <= number(old, "audit_floor_seq")
                || ack["state_sha256"] != hex::encode(Sha256::digest(bytes(&payload)))
            {
                return Err(PairError::Binding);
            }
            outside = true;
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
                return Err(PairError::Binding);
            }
            outside = true;
        }
        _ => return Err(PairError::Edge),
    }
    for k in [
        "max_release",
        "time_floor",
        "metadata_expiry",
        "audit_floor_seq",
    ] {
        if number(new, k) < number(old, k) {
            return Err(PairError::Floor);
        }
    }
    let old_floor = number(old, "audit_floor_seq");
    let new_floor = number(new, "audit_floor_seq");
    if old_floor == new_floor && old["audit_floor_sha256"] != new["audit_floor_sha256"] {
        return Err(PairError::Floor);
    }
    if KEYS
        .iter()
        .any(|k| old[*k] != new[*k] && !allowed.contains(k))
    {
        return Err(PairError::Field);
    }
    // Historical ACK and rollback references in either slot still need evidence,
    // even on a checkpoint copy or if an intent clears them in the newer slot.
    if outside
        || [old, new].iter().any(|v| {
            number(v, "audit_floor_seq") != 0 || !v["ack"].is_null() || v["outcome"] == "rollback"
        })
    {
        Ok(Structure::NeedsExternalEvidence)
    } else {
        Ok(Structure::ConsistentOnly)
    }
}

fn probe(a: &Value, b: &Value) -> Result<Structure, PairError> {
    pair(&envelope(&bytes(a)), &envelope(&bytes(b)))
}

fn step(old: &Value, phase: &str) -> Value {
    let mut v = old.clone();
    v["seq"] = Value::from(old["seq"].as_u64().unwrap() + 1);
    v["phase"] = Value::from(phase);
    v
}

fn new_ack(old: &Value) -> Value {
    let mut v = step(old, "AUDIT_H");
    v["audit_floor_seq"] = Value::from(8);
    v["audit_floor_sha256"] = Value::from("a".repeat(64));
    let mut payload = v.clone();
    payload.as_object_mut().unwrap().remove("ack");
    v["ack"] = serde_json::json!({"audit_seq":8, "digest":v["audit_floor_sha256"],
        "epoch":2, "generation":v["target"], "kind":"audit_ready","state_seq":v["seq"],
        "state_sha256":hex::encode(Sha256::digest(bytes(&payload))),
        "transaction_id":v["transaction_id"]});
    v
}

#[test]
fn forward_chain_never_returns_admission() {
    use Structure::*;
    let boot = bootstrap();
    let mut prepared = trial("PREPARED");
    prepared["seq"] = Value::from(2);
    let closed = step(&prepared, "CLOSED");
    let mut stopped = step(&closed, "OLD_STOPPED");
    stopped["allowed_start"] = stopped["target"].clone();
    let acked = new_ack(&stopped);
    let starting = step(&acked, "STARTING");
    let ready = step(&starting, "READY");
    let committing = step(&ready, "COMMITTING");
    let mut serving = step(&committing, "SERVING");
    serving["outcome"] = Value::from("forward");
    serving["serving"] = serving["target"].clone();
    serving["epoch"] = Value::from(2);
    serving["max_release"] = Value::from(2);
    let copied = step(&serving, "SERVING");
    let states = [
        boot, prepared, closed, stopped, acked, starting, ready, committing, serving, copied,
    ];
    let expected = [
        NeedsExternalEvidence,
        ConsistentOnly,
        ConsistentOnly,
        NeedsExternalEvidence,
        NeedsExternalEvidence,
        NeedsExternalEvidence,
        NeedsExternalEvidence,
        NeedsExternalEvidence,
        NeedsExternalEvidence,
    ];
    for (p, expected) in states.windows(2).zip(expected) {
        assert_eq!(probe(&p[0], &p[1]), Ok(expected));
    }
}

#[test]
fn preserves_recovery_checkpoint_and_rejects_phase_skipping() {
    let prepared = trial("PREPARED");
    let mut recovery = step(&prepared, "RECOVERY_REQUIRED");
    recovery["resume_phase"] = Value::from("PREPARED");
    let retry = step(&recovery, "RECOVERY_REQUIRED");
    let mut resume = step(&retry, "PREPARED");
    resume["resume_phase"] = Value::Null;
    for (a, b) in [
        (&prepared, &recovery),
        (&recovery, &retry),
        (&retry, &resume),
    ] {
        assert_eq!(probe(a, b), Ok(Structure::ConsistentOnly));
    }
    let mut wrong = step(&retry, "CLOSED");
    wrong["resume_phase"] = Value::Null;
    assert_eq!(probe(&retry, &wrong), Err(PairError::Edge));
    let mut wrong_checkpoint = step(&recovery, "RECOVERY_REQUIRED");
    wrong_checkpoint["resume_phase"] = Value::from("CLOSED");
    assert_eq!(probe(&recovery, &wrong_checkpoint), Err(PairError::Field));
}

#[test]
fn keeps_rollback_witness_external_after_checkpoint_copy() {
    let closed = trial("CLOSED");
    let mut serving = step(&closed, "SERVING");
    serving["outcome"] = Value::from("rollback");
    serving["serving"] = serving["source"].clone();
    serving["allowed_start"] = serving["source"].clone();
    serving["rollback_closed_seq"] = closed["seq"].clone();
    serving["rollback_sha256"] = Value::from("d".repeat(64));
    assert_eq!(
        probe(&closed, &serving),
        Ok(Structure::NeedsExternalEvidence)
    );
    let checkpoint = step(&serving, "SERVING");
    assert_eq!(
        probe(&serving, &checkpoint),
        Ok(Structure::NeedsExternalEvidence)
    );
    serving["rollback_closed_seq"] = Value::from(4);
    assert_eq!(probe(&closed, &serving), Err(PairError::Binding));
}

#[test]
fn checks_carried_fields_floor_and_ack_payload() {
    let stopped = trial("OLD_STOPPED");
    let audit = new_ack(&stopped);
    let mut inconsistent = audit.clone();
    inconsistent["ack"]["state_sha256"] = Value::from("3".repeat(64));
    assert_eq!(probe(&stopped, &inconsistent), Err(PairError::Binding));
    let mut starting = step(&audit, "STARTING");
    starting["audit_floor_seq"] = Value::from(9);
    starting["audit_floor_sha256"] = Value::from("c".repeat(64));
    assert_eq!(
        probe(&audit, &starting),
        Ok(Structure::NeedsExternalEvidence)
    );
    let mut next = step(&starting, "READY");
    next["audit_floor_sha256"] = Value::from("e".repeat(64));
    assert_eq!(probe(&starting, &next), Err(PairError::Floor));
    next["audit_floor_sha256"] = starting["audit_floor_sha256"].clone();
    next["trust_sha256"] = Value::from("e".repeat(64));
    assert_eq!(probe(&starting, &next), Err(PairError::Field));
    next["trust_sha256"] = starting["trust_sha256"].clone();
    next["audit_floor_seq"] = Value::from(8);
    next["audit_floor_sha256"] = audit["audit_floor_sha256"].clone();
    assert_eq!(probe(&starting, &next), Err(PairError::Floor));
}

#[test]
fn fails_on_gapped_and_exhausted_sequences_and_invalid_slot() {
    let boot = bootstrap();
    let adjacent = step(&boot, "SERVING");
    assert_eq!(probe(&boot, &adjacent), Ok(Structure::ConsistentOnly));
    let mut distant = adjacent.clone();
    distant["seq"] = Value::from(u64::MAX);
    assert_eq!(probe(&boot, &distant), Err(PairError::Sequence));
    assert_eq!(probe(&distant, &boot), Err(PairError::Sequence));
    let mut invalid = adjacent;
    invalid["allowed_start"] = Value::Null;
    assert_eq!(
        probe(&boot, &invalid),
        Err(PairError::Slot(RecordError::Bootstrap))
    );
}

#[test]
fn rejects_mixed_transaction_context_between_individually_valid_records() {
    let prepared = trial("PREPARED");
    let mut closed = step(&prepared, "CLOSED");
    closed["transaction_id"] = Value::from("f".repeat(32));
    assert_eq!(check(&closed), Ok(()));
    assert_eq!(probe(&prepared, &closed), Err(PairError::Field));

    let acked = new_ack(&trial("OLD_STOPPED"));
    let mut starting = step(&acked, "STARTING");
    starting["ack"]["state_sha256"] = Value::from("5".repeat(64));
    assert_eq!(check(&starting), Ok(()));
    assert_eq!(probe(&acked, &starting), Err(PairError::Field));
}
