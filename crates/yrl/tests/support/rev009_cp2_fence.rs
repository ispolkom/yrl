//! Test-only structural fence binding. Never opens a fence or waives external evidence.
use super::{adjacent, *};

pub(super) const FENCE_MAGIC: &[u8] = b"YRL-ADMISSION-FENCE-1";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FenceObservation {
    ClosedMarker,
    OpenTupleNeedsExternalEvidence,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FenceError {
    MissingFence,
    FenceSyntax(SyntaxError),
    MissingSlot,
    Slots(adjacent::PairError),
    SlotParity,
    NotServing,
    TupleMismatch,
}

pub(super) fn fence_shape(v: &Value) -> bool {
    fields(
        v,
        &["base_seq", "epoch", "generation", "mode", "transaction_id"],
    ) && positive(&v["base_seq"])
        && positive(&v["epoch"])
        && generation(&v["generation"])
        && choice(&v["mode"], &["OPEN", "CLOSED"])
        && (tx(&v["transaction_id"]) || (v["mode"] == "OPEN" && v["transaction_id"].is_null()))
}

// Fixed array positions represent state.0 and state.1. No filesystem reads,
// writes or authorization here. CLOSED does not validate intent or its origin.
pub(super) fn observe(
    fence: Option<&[u8]>,
    slots: [Option<&[u8]>; 2],
) -> Result<FenceObservation, FenceError> {
    let bytes = fence.ok_or(FenceError::MissingFence)?;
    let v = parse_envelope(bytes, FENCE_MAGIC, fence_shape).map_err(FenceError::FenceSyntax)?;
    if v["mode"] == "CLOSED" {
        return Ok(FenceObservation::ClosedMarker);
    }
    let [Some(a), Some(b)] = slots else {
        return Err(FenceError::MissingSlot);
    };
    let even = adjacent::checked(a).map_err(FenceError::Slots)?;
    let odd = adjacent::checked(b).map_err(FenceError::Slots)?;
    let sequence = |r: &Value| r["seq"].as_u64().expect("checked shape");
    if sequence(&even) % 2 != 0 || sequence(&odd) % 2 != 1 {
        return Err(FenceError::SlotParity);
    }
    let (old, new) = if sequence(&even) < sequence(&odd) {
        (&even, &odd)
    } else {
        (&odd, &even)
    };
    adjacent::pair_fields(old, new).map_err(FenceError::Slots)?;
    if new["phase"] != "SERVING" {
        return Err(FenceError::NotServing);
    }
    if v["base_seq"] != new["seq"]
        || v["epoch"] != new["epoch"]
        || v["generation"] != new["serving"]
        || v["transaction_id"] != new["transaction_id"]
    {
        return Err(FenceError::TupleMismatch);
    }
    Ok(FenceObservation::OpenTupleNeedsExternalEvidence)
}

fn marker(state: &Value) -> Value {
    serde_json::json!({"base_seq":state["seq"], "epoch":state["epoch"],
        "generation":state["serving"], "mode":"OPEN", "transaction_id":state["transaction_id"]})
}

fn record(seq: u64) -> Value {
    let mut v = bootstrap();
    v["seq"] = Value::from(seq);
    v
}

fn verify(fence: &Value, even: &Value, odd: &Value) -> Result<FenceObservation, FenceError> {
    let f = encode_envelope(FENCE_MAGIC, &bytes(fence));
    observe(
        Some(&f),
        [Some(&envelope(&bytes(even))), Some(&envelope(&bytes(odd)))],
    )
}

#[test]
fn binds_latest_slot_in_both_write_directions_without_authorizing() {
    let r1 = record(1);
    let r2 = record(2);
    let r3 = record(3);
    for (fence, even, odd) in [(marker(&r2), &r2, &r1), (marker(&r3), &r2, &r3)] {
        assert_eq!(
            verify(&fence, even, odd),
            Ok(FenceObservation::OpenTupleNeedsExternalEvidence)
        );
    }
    assert_eq!(verify(&marker(&r2), &r1, &r2), Err(FenceError::SlotParity));
    assert_eq!(verify(&marker(&r3), &r3, &r3), Err(FenceError::SlotParity));
    assert_eq!(
        verify(&marker(&r2), &r2, &record(5)),
        Err(FenceError::Slots(adjacent::PairError::Sequence))
    );
    assert_eq!(
        verify(&marker(&r2), &r2, &r3),
        Err(FenceError::TupleMismatch)
    );
}

#[test]
fn open_tuple_requires_every_identity_field() {
    let r1 = record(1);
    let r2 = record(2);
    for (field, value) in [
        ("base_seq", Value::from(1)),
        ("epoch", Value::from(2)),
        (
            "generation",
            serde_json::json!({"number":1,"manifest_sha256":"d".repeat(64)}),
        ),
        ("transaction_id", Value::from("e".repeat(32))),
    ] {
        let mut f = marker(&r2);
        f[field] = value;
        assert_eq!(
            verify(&f, &r2, &r1),
            Err(FenceError::TupleMismatch),
            "{field}"
        );
    }
}

#[test]
fn rejects_missing_corrupt_or_semantically_invalid_slot() {
    let r = record(2);
    let f = encode_envelope(FENCE_MAGIC, &bytes(&marker(&r)));
    let good = envelope(&bytes(&r));
    assert_eq!(
        observe(Some(&f), [Some(&good), None]),
        Err(FenceError::MissingSlot)
    );
    assert_eq!(observe(None, [None, None]), Err(FenceError::MissingFence));
    assert_eq!(
        observe(Some(&f), [Some(&good), Some(b"")]),
        Err(FenceError::Slots(adjacent::PairError::Slot(
            RecordError::Syntax(SyntaxError::Envelope)
        )))
    );
    let mut invalid = record(1);
    invalid["allowed_start"] = Value::Null;
    assert_eq!(
        verify(&marker(&r), &r, &invalid),
        Err(FenceError::Slots(adjacent::PairError::Slot(
            RecordError::Bootstrap
        )))
    );
}

#[test]
fn pending_phase_and_closed_marker_cannot_be_open() {
    let closed = trial("CLOSED");
    let mut prepared = trial("PREPARED");
    prepared["seq"] = Value::from(4);
    let mut f = marker(&record(5));
    assert_eq!(verify(&f, &prepared, &closed), Err(FenceError::NotServing));
    f["mode"] = Value::from("CLOSED");
    assert_eq!(
        verify(&f, &prepared, &closed),
        Err(FenceError::FenceSyntax(SyntaxError::Shape))
    );
    f["transaction_id"] = closed["transaction_id"].clone();
    assert_eq!(
        verify(&f, &prepared, &closed),
        Ok(FenceObservation::ClosedMarker)
    );
}

#[test]
fn fence_has_distinct_magic_and_strict_canonical_schema() {
    let mut f = marker(&record(2));
    let payload = bytes(&f);
    assert_eq!(
        observe(Some(&envelope(&payload)), [None, None]),
        Err(FenceError::FenceSyntax(SyntaxError::Envelope))
    );
    let duplicate = String::from_utf8(payload).unwrap().replacen(
        "\"base_seq\":2",
        "\"base_seq\":2,\"base_seq\":2",
        1,
    );
    assert_eq!(
        observe(
            Some(&encode_envelope(FENCE_MAGIC, duplicate.as_bytes())),
            [None, None]
        ),
        Err(FenceError::FenceSyntax(SyntaxError::NonCanonical))
    );
    f["extra"] = Value::Null;
    assert_eq!(
        verify(&f, &record(2), &record(1)),
        Err(FenceError::FenceSyntax(SyntaxError::Shape))
    );
    assert_eq!(
        observe(
            Some(&encode_envelope(FENCE_MAGIC, &[b'x'; MAX_PAYLOAD + 1])),
            [None, None]
        ),
        Err(FenceError::FenceSyntax(SyntaxError::Length))
    );
}

#[test]
fn rollback_tuple_still_needs_evidence_with_a_nonnull_matching_transaction() {
    let closed = trial("CLOSED");
    let mut serving = closed.clone();
    serving["seq"] = Value::from(6);
    serving["phase"] = Value::from("SERVING");
    serving["outcome"] = Value::from("rollback");
    serving["serving"] = serving["source"].clone();
    serving["allowed_start"] = serving["source"].clone();
    serving["rollback_closed_seq"] = closed["seq"].clone();
    serving["rollback_sha256"] = Value::from("d".repeat(64));
    let mut f = marker(&serving);
    assert_eq!(
        verify(&f, &serving, &closed),
        Ok(FenceObservation::OpenTupleNeedsExternalEvidence)
    );
    f["transaction_id"] = Value::Null;
    assert_eq!(
        verify(&f, &serving, &closed),
        Err(FenceError::TupleMismatch)
    );
}
