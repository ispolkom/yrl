//! CP2 fixture-only: compare an OPEN observation to explicitly separate
//! immutable evidence fixtures. No services, I/O, signature verification,
//! providers, lease, or admission permission are implemented here.
use super::{adjacent, fence, *};
use serde_json::json;

#[derive(Clone, Copy)]
struct AtRevision<T> {
    revision: u64,
    data: T,
}

struct LedgerSnapshot {
    active_digest: String,
    records: Vec<LedgerRecord>,
}

struct LedgerRecord {
    digest: String,
    active_generation: Value,
    max_release: u64,
    time_floor: u64,
    metadata_expiry: u64,
    data_format: u64,
}

struct AuditSnapshot {
    floor_points: Vec<(u64, String)>,
    ready_events: Vec<Value>,
}

struct RollbackAttestation {
    // This typed fixture represents independently confirmed no effects.
    // The test reader cannot construct it from the activation slots.
    digest: String,
    closed_seq: u64,
    tx: String,
    source: Value,
    target: Value,
    epoch: u64,
    ledger_digest: String,
    trust_digest: String,
}

pub(super) struct Evidence {
    // The expected revision would come from a separately pinned authority,
    // never from the two activation records or an unverified caller string.
    ledger: Option<AtRevision<LedgerSnapshot>>,
    trust: Option<AtRevision<String>>,
    audit: Option<AtRevision<AuditSnapshot>>,
    rollback: Option<AtRevision<Vec<RollbackAttestation>>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Finding {
    Closed,
    CoherentFixtureNotAdmission,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    Structure,
    NoLedger,
    Ledger,
    NoTrust,
    Trust,
    NoAudit,
    AuditFloor,
    AuditReady,
    NoRollback,
    Rollback,
    Revision,
}

fn pinned<T>(
    revision: u64,
    source: Option<&AtRevision<T>>,
    missing: Refusal,
) -> Result<&T, Refusal> {
    let source = source.ok_or(missing)?;
    if revision == 0 || source.revision != revision {
        return Err(Refusal::Revision);
    }
    Ok(&source.data)
}

fn one<T>(mut matches: impl Iterator<Item = T>) -> Option<T> {
    let only = matches.next()?;
    matches.next().is_none().then_some(only)
}

pub(super) fn compare(
    marker: Option<&[u8]>,
    slots: [Option<&[u8]>; 2],
    revision: u64,
    external: &Evidence,
) -> Result<Finding, Refusal> {
    match fence::observe(marker, slots).map_err(|_| Refusal::Structure)? {
        fence::FenceObservation::ClosedMarker => return Ok(Finding::Closed),
        fence::FenceObservation::OpenTupleNeedsExternalEvidence => (),
    }
    // Same immutable input bytes, not a second file read outside the lock.
    let [Some(a), Some(b)] = slots else {
        return Err(Refusal::Structure);
    };
    let a = adjacent::checked(a).map_err(|_| Refusal::Structure)?;
    let b = adjacent::checked(b).map_err(|_| Refusal::Structure)?;
    let n = |v: &Value, k: &str| v[k].as_u64().expect("checked state shape");
    let (old, new) = if n(&a, "seq") < n(&b, "seq") {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let ledger = pinned(revision, external.ledger.as_ref(), Refusal::NoLedger)?;
    let trust = pinned(revision, external.trust.as_ref(), Refusal::NoTrust)?;
    let audit = pinned(revision, external.audit.as_ref(), Refusal::NoAudit)?;

    if new["ledger_sha256"] != ledger.active_digest.as_str() {
        return Err(Refusal::Ledger);
    }
    for slot in [old, new] {
        let record = one(ledger
            .records
            .iter()
            .filter(|r| slot["ledger_sha256"] == r.digest.as_str()))
        .ok_or(Refusal::Ledger)?;
        if n(slot, "max_release") != record.max_release
            || n(slot, "time_floor") != record.time_floor
            || n(slot, "metadata_expiry") != record.metadata_expiry
            || n(slot, "data_format") != record.data_format
            || (slot["phase"] == "SERVING" && slot["serving"] != record.active_generation)
        {
            return Err(Refusal::Ledger);
        }
        if slot["trust_sha256"] != trust.as_str() {
            return Err(Refusal::Trust);
        }
        let floor = n(slot, "audit_floor_seq");
        if floor != 0 {
            let at = one(audit.floor_points.iter().filter(|(seq, _)| *seq == floor))
                .ok_or(Refusal::AuditFloor)?;
            if slot["audit_floor_sha256"] != at.1.as_str() {
                return Err(Refusal::AuditFloor);
            }
        }
        if !slot["ack"].is_null() {
            let wanted = &slot["ack"];
            let record = one(audit
                .ready_events
                .iter()
                .filter(|event| event["audit_seq"] == wanted["audit_seq"]))
            .ok_or(Refusal::AuditReady)?;
            if record != wanted {
                return Err(Refusal::AuditReady);
            }
        }
        if slot["outcome"] == "rollback" {
            let records = pinned(revision, external.rollback.as_ref(), Refusal::NoRollback)?;
            let record = one(records
                .iter()
                .filter(|r| slot["transaction_id"] == r.tx.as_str()))
            .ok_or(Refusal::Rollback)?;
            if slot["rollback_sha256"] != record.digest.as_str()
                || n(slot, "rollback_closed_seq") != record.closed_seq
                || slot["source"] != record.source
                || slot["target"] != record.target
                || n(slot, "epoch") != record.epoch
                || slot["ledger_sha256"] != record.ledger_digest.as_str()
                || slot["trust_sha256"] != record.trust_digest.as_str()
            {
                return Err(Refusal::Rollback);
            }
        }
    }
    Ok(Finding::CoherentFixtureNotAdmission)
}

// Fixture state builders and an independently defined authority fixture; the
// authority fixture does not hash or read the states that compare() consumes.
fn gen(n: u64, hash: &str) -> Value {
    json!({"number":n,"manifest_sha256":hash.repeat(64)})
}
pub(super) fn external_bootstrap() -> Evidence {
    let digest = "b".repeat(64);
    Evidence {
        ledger: Some(AtRevision {
            revision: 42,
            data: LedgerSnapshot {
                active_digest: digest.clone(),
                records: vec![LedgerRecord {
                    digest,
                    active_generation: gen(1, "a"),
                    max_release: 1,
                    time_floor: 0,
                    metadata_expiry: 0,
                    data_format: 1,
                }],
            },
        }),
        trust: Some(AtRevision {
            revision: 42,
            data: "c".repeat(64),
        }),
        audit: Some(AtRevision {
            revision: 42,
            data: AuditSnapshot {
                floor_points: vec![],
                ready_events: vec![],
            },
        }),
        rollback: None,
    }
}
fn two_bootstrap() -> (Value, Value) {
    let a = bootstrap();
    let mut b = a.clone();
    b["seq"] = json!(2);
    (a, b)
}
fn marker(v: &Value, mode: &str) -> Value {
    json!({"base_seq":v["seq"], "epoch":v["epoch"], "generation":v["serving"],
        "transaction_id":v["transaction_id"], "mode":mode})
}
fn probe(a: &Value, b: &Value, proof: &Evidence) -> Result<Finding, Refusal> {
    let f = encode_envelope(fence::FENCE_MAGIC, &bytes(&marker(b, "OPEN")));
    assert_eq!(a["seq"].as_u64().unwrap() % 2, 1);
    compare(
        Some(&f),
        [Some(&envelope(&bytes(b))), Some(&envelope(&bytes(a)))],
        42,
        proof,
    )
}

fn two_forward() -> (Value, Value) {
    // The older slot still references the pre-commit ledger and floor.
    let mut a = trial_with_ack();
    a["seq"] = json!(9);
    a["phase"] = json!("COMMITTING");
    let mut b = a.clone();
    b["seq"] = json!(10);
    b["phase"] = json!("SERVING");
    b["outcome"] = json!("forward");
    b["epoch"] = json!(2);
    b["max_release"] = json!(2);
    b["ledger_sha256"] = json!("5".repeat(64));
    b["serving"] = gen(2, "d");
    b["audit_floor_seq"] = json!(9);
    b["audit_floor_sha256"] = json!("3".repeat(64));
    (a, b)
}

fn external_forward() -> Evidence {
    let mut d = external_bootstrap();
    let l = &mut d.ledger.as_mut().unwrap().data;
    l.active_digest = "5".repeat(64);
    l.records.push(LedgerRecord {
        digest: "5".repeat(64),
        active_generation: gen(2, "d"),
        max_release: 2,
        time_floor: 0,
        metadata_expiry: 0,
        data_format: 1,
    });
    let a = &mut d.audit.as_mut().unwrap().data;
    a.floor_points = vec![(8, "1".repeat(64)), (9, "3".repeat(64))];
    a.ready_events = vec![json!({"audit_seq":8,"digest":"1".repeat(64),"epoch":2,
        "generation":gen(2,"d"),"kind":"audit_ready","state_seq":5,
        "state_sha256":"2".repeat(64),"transaction_id":"e".repeat(32)})];
    d
}

fn rollback_slots() -> (Value, Value) {
    let a = trial("CLOSED");
    let mut b = a.clone();
    b["seq"] = json!(6);
    b["phase"] = json!("SERVING");
    b["outcome"] = json!("rollback");
    b["serving"] = gen(1, "a");
    b["allowed_start"] = gen(1, "a");
    b["rollback_closed_seq"] = json!(5);
    b["rollback_sha256"] = json!("4".repeat(64));
    (a, b)
}

fn rollback_fixture() -> RollbackAttestation {
    RollbackAttestation {
        digest: "4".repeat(64),
        closed_seq: 5,
        tx: "e".repeat(32),
        source: gen(1, "a"),
        target: gen(2, "d"),
        epoch: 1,
        ledger_digest: "b".repeat(64),
        trust_digest: "c".repeat(64),
    }
}

#[test]
fn matching_independent_fixture_cannot_return_admission() {
    let (a, b) = two_bootstrap();
    assert_eq!(
        probe(&a, &b, &external_bootstrap()),
        Ok(Finding::CoherentFixtureNotAdmission)
    );
}
#[test]
fn absence_of_each_external_source_refuses_even_exact_structural_state() {
    let (a, b) = two_bootstrap();
    let mut proof = external_bootstrap();
    proof.ledger = None;
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::NoLedger));
    let mut proof = external_bootstrap();
    proof.trust = None;
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::NoTrust));
    let mut proof = external_bootstrap();
    proof.audit = None;
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::NoAudit));
}
#[test]
fn mismatched_revision_and_correct_release_number_with_wrong_manifest_fail() {
    let (a, b) = two_bootstrap();
    let mut proof = external_bootstrap();
    proof.ledger.as_mut().unwrap().data.records[0].active_generation = gen(1, "f");
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::Ledger));
    proof.ledger.as_mut().unwrap().data.records[0].active_generation = gen(1, "a");
    proof.ledger.as_mut().unwrap().data.active_digest = "7".repeat(64);
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::Ledger));
    let mut proof = external_bootstrap();
    proof.trust.as_mut().unwrap().revision = 41;
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::Revision));
    proof.trust.as_mut().unwrap().revision = 42;
    proof.trust.as_mut().unwrap().data = "7".repeat(64);
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::Trust));
}
#[test]
fn older_slot_must_bind_its_own_ledger_not_the_latest_only() {
    let (a, b) = two_forward();
    let mut proof = external_forward();
    proof.ledger.as_mut().unwrap().data.records.remove(0);
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::Ledger));
}
#[test]
fn older_slot_still_needs_its_floor_and_exact_historical_ack() {
    let (a, b) = two_forward();
    let mut proof = external_forward();
    assert_eq!(
        probe(&a, &b, &proof),
        Ok(Finding::CoherentFixtureNotAdmission)
    );
    proof.audit.as_mut().unwrap().data.floor_points.remove(0);
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::AuditFloor));
    proof
        .audit
        .as_mut()
        .unwrap()
        .data
        .floor_points
        .push((8, "1".repeat(64)));
    proof.audit.as_mut().unwrap().data.floor_points[0].1 = "9".repeat(64);
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::AuditFloor));
    proof.audit.as_mut().unwrap().data.floor_points[0].1 = "3".repeat(64);
    proof.audit.as_mut().unwrap().data.ready_events[0]["state_sha256"] = json!("7".repeat(64));
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::AuditReady));
    proof.audit.as_mut().unwrap().data.ready_events.clear();
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::AuditReady));
}
#[test]
fn duplicate_floor_or_event_at_the_same_verified_number_is_ambiguous() {
    let (a, b) = two_forward();
    let mut proof = external_forward();
    let audit = &mut proof.audit.as_mut().unwrap().data;
    audit.ready_events.push(audit.ready_events[0].clone());
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::AuditReady));
    let audit = &mut proof.audit.as_mut().unwrap().data;
    audit.ready_events.pop();
    audit.floor_points.push((8, "1".repeat(64)));
    assert_eq!(probe(&a, &b, &proof), Err(Refusal::AuditFloor));
}
#[test]
fn rollback_requires_exact_attestation_after_closed_slot_has_rotated_out() {
    let (closed, serving) = rollback_slots();
    let mut proof = external_bootstrap();
    assert_eq!(probe(&closed, &serving, &proof), Err(Refusal::NoRollback));
    proof.rollback = Some(AtRevision {
        revision: 42,
        data: vec![rollback_fixture()],
    });
    assert_eq!(
        probe(&closed, &serving, &proof),
        Ok(Finding::CoherentFixtureNotAdmission)
    );
    let mut copied = serving.clone();
    copied["seq"] = json!(7);
    let mut copied_again = copied.clone();
    copied_again["seq"] = json!(8);
    assert_eq!(
        probe(&copied, &copied_again, &proof),
        Ok(Finding::CoherentFixtureNotAdmission)
    );
    proof.rollback.as_mut().unwrap().data[0].target = gen(2, "f");
    assert_eq!(
        probe(&copied, &copied_again, &proof),
        Err(Refusal::Rollback)
    );
    proof.rollback = None;
    assert_eq!(
        probe(&copied, &copied_again, &proof),
        Err(Refusal::NoRollback)
    );
}
#[test]
fn closed_never_uses_even_matching_external_fixtures() {
    let (a, b) = rollback_slots();
    let f = encode_envelope(fence::FENCE_MAGIC, &bytes(&marker(&b, "CLOSED")));
    assert_eq!(
        compare(
            Some(&f),
            [Some(&envelope(&bytes(&b))), Some(&envelope(&bytes(&a)))],
            42,
            &external_bootstrap()
        ),
        Ok(Finding::Closed)
    );
}
