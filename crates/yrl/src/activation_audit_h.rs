//! CP4 pre-write commitment and read-only post-write observations.
//! Neither operation authorizes writing or opening a generation.
use crate::{
    activation_audit::ExpectedManagedTransitionAudit,
    activation_lock::{InitialAuditHExpectation, InitialAuditHObservation},
    activation_slot::{PreparedStateIntent, RetainedAuditFloor},
    auditlog::{Event, Journal, LEVEL_NONE, MANAGED_UPDATE_TARGET_PREFIX, RESULT_OK},
    auditsegments::{self, ActiveCheckpointPin, CheckedAuditPreparationAnchor},
    auditsign::Public,
};
use sha2::{Digest, Sha256};
use std::{io, path::Path};

#[derive(Clone, Debug)]
pub struct AuditHWriteIntent {
    canonical: Vec<u8>,
    digest: [u8; 32],
    previous_segment: u64,
    previous_sequence: Option<u64>,
    previous_hash: [u8; 32],
    expected: ExpectedManagedTransitionAudit,
}

impl AuditHWriteIntent {
    pub fn canonical_bytes(&self) -> &[u8] { &self.canonical }
    pub fn digest(&self) -> [u8; 32] { self.digest }
    pub fn expected_event(&self) -> &ExpectedManagedTransitionAudit { &self.expected }

    #[cfg(test)]
    pub(crate) fn matches_fixture_handoff_anchor(&self, anchor: &CheckedAuditPreparationAnchor) -> bool {
        let p = anchor.security_point();
        (p.generation, p.seq, p.hash) == (self.previous_segment, self.previous_sequence, self.previous_hash)
    }
}

/// Called after checking the exact stopped pair. No field comes from
/// the record that this intent asks Audit to write.
pub(crate) fn prepare(intent: &PreparedStateIntent, stopped: InitialAuditHObservation,
    expected: InitialAuditHExpectation, anchor: &CheckedAuditPreparationAnchor) -> io::Result<AuditHWriteIntent> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData,
        "Audit H write intent disagrees with stopped state or independent Audit floor");
    let g = &intent.fence;
    let previous = anchor.security_point();
    if expected.boot == [0; 16] || g.transaction_id == [0; 16]
        || expected.stopped_sha256 == [0; 32] || expected.closed_sha256 == [0; 32]
        || g.source_generation == 0 || intent.target_generation <= g.source_generation
        || stopped.state_seq != g.base_seq.checked_add(3).ok_or_else(bad)?
        || stopped.candidate_epoch != g.source_epoch.checked_add(1).ok_or_else(bad)?
    {
        return Err(bad());
    }
    let before = match expected.stopped_audit_floor {
        RetainedAuditFloor::Genesis => None,
        RetainedAuditFloor::Checkpoint { sequence, digest } => Some((sequence.get(), digest)),
    };
    if previous.journal != Journal::Security
        || previous.seq.map(|seq| (seq, previous.hash)) != before
        || (before.is_none() && previous.hash != [0; 32])
    {
        return Err(bad());
    }
    let state_seq = stopped.state_seq.checked_add(1).ok_or_else(bad)?;
    let value = serde_json::json!({
        "kind": "YRL-AUDIT-H-INTENT-1", "event": "audit_ready",
        "transaction_id": hex::encode(g.transaction_id), "boot_id": hex::encode(expected.boot),
        "before": {"closed_sha256": hex::encode(expected.closed_sha256),
            "old_stopped_seq": stopped.state_seq, "old_stopped_sha256": hex::encode(expected.stopped_sha256)},
        "after": {"phase": "AUDIT_H", "state_seq": state_seq, "epoch": g.source_epoch,
            "candidate_epoch": stopped.candidate_epoch},
        "source": {"number": g.source_generation, "manifest_sha256": hex::encode(g.source_manifest_sha256)},
        "target": {"number": intent.target_generation, "manifest_sha256": hex::encode(intent.target_manifest_sha256)},
        "ledger_sha256": hex::encode(intent.ledger_sha256), "trust_sha256": hex::encode(intent.trust_sha256),
        "previous_audit": {"journal": "security", "generation": previous.generation,
            "sequence": previous.seq, "hash": hex::encode(previous.hash)},
    });
    let mut canonical = Vec::new();
    crate::activation_codec::canonical(&value, &mut canonical).map_err(|_| bad())?;
    let digest = Sha256::digest(&canonical).into();
    AuditHWriteIntent::recover_from_canonical(&canonical, digest)
}

fn intent_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or unpinned Audit H intent")
}

fn exact_object(value: &serde_json::Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}

fn positive(value: &serde_json::Value) -> io::Result<u64> {
    value.as_u64().filter(|n| *n != 0).ok_or_else(intent_error)
}

fn fixed_hex<const N: usize>(value: &serde_json::Value) -> io::Result<[u8; N]> {
    let v = value.as_str().ok_or_else(intent_error)?;
    if !crate::activation_codec::lower_hex(v.as_bytes(), N * 2) {
        return Err(intent_error());
    }
    crate::activation_codec::decode(value).map_err(|_| intent_error())
}

fn generation_number(value: &serde_json::Value) -> io::Result<u64> {
    if !exact_object(value, &["number", "manifest_sha256"])
        || fixed_hex::<32>(&value["manifest_sha256"])? == [0; 32]
    {
        return Err(intent_error());
    }
    positive(&value["number"])
}

impl AuditHWriteIntent {
    /// Recover the expectation on another process or boot using exact
    /// bytes and a separately retained pre-dispatch digest. The historical
    /// boot is validated as a field, not reclassified as the current boot.
    /// This does not retry, promote, or authorize a write on this boot.
    pub fn recover_from_canonical(bytes: &[u8], retained_digest: [u8; 32]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > 4096 || retained_digest == [0; 32]
            || <[u8; 32]>::from(Sha256::digest(bytes)) != retained_digest
        {
            return Err(intent_error());
        }
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| intent_error())?;
        let mut canonical = Vec::new();
        crate::activation_codec::canonical(&value, &mut canonical).map_err(|_| intent_error())?;
        if canonical != bytes || !exact_object(&value, &[
            "kind", "event", "transaction_id", "boot_id", "before", "after",
            "source", "target", "ledger_sha256", "trust_sha256", "previous_audit",
        ]) || value["kind"] != "YRL-AUDIT-H-INTENT-1" || value["event"] != "audit_ready" {
            return Err(intent_error());
        }
        let transaction_id = fixed_hex::<16>(&value["transaction_id"])?;
        if transaction_id == [0; 16] || fixed_hex::<16>(&value["boot_id"])? == [0; 16]
            || fixed_hex::<32>(&value["trust_sha256"])? == [0; 32]
            || fixed_hex::<32>(&value["ledger_sha256"])? == [0; 32]
            || generation_number(&value["target"])? <= generation_number(&value["source"])?
        {
            return Err(intent_error());
        }
        let before = &value["before"];
        let after = &value["after"];
        if !exact_object(before, &["closed_sha256", "old_stopped_seq", "old_stopped_sha256"])
            || !exact_object(after, &["phase", "state_seq", "epoch", "candidate_epoch"])
            || fixed_hex::<32>(&before["closed_sha256"])? == [0; 32]
            || fixed_hex::<32>(&before["old_stopped_sha256"])? == [0; 32]
            || after["phase"] != "AUDIT_H"
        {
            return Err(intent_error());
        }
        let state_seq = positive(&after["state_seq"])?;
        if positive(&before["old_stopped_seq"])?.checked_add(1) != Some(state_seq)
            || positive(&after["epoch"])?.checked_add(1) != Some(positive(&after["candidate_epoch"])?)
        {
            return Err(intent_error());
        }
        let previous = &value["previous_audit"];
        if !exact_object(previous, &["journal", "generation", "sequence", "hash"])
            || previous["journal"] != "security"
        {
            return Err(intent_error());
        }
        let previous_segment = previous["generation"].as_u64().ok_or_else(intent_error)?;
        let previous_sequence = if previous["sequence"].is_null() { None } else {
            Some(previous["sequence"].as_u64().ok_or_else(intent_error)?)
        };
        let previous_hash = fixed_hex::<32>(&previous["hash"])?;
        if (previous_sequence.is_none()) != (previous_hash == [0; 32]) {
            return Err(intent_error());
        }
        let mut tag = b"YRL-AUDIT-H-INTENT-1:".to_vec();
        tag.extend_from_slice(&transaction_id);
        let summary = format!("{MANAGED_UPDATE_TARGET_PREFIX}intent={}", hex::encode(retained_digest));
        let event = Event::new("audit_ready", LEVEL_NONE, RESULT_OK)
            .session(&tag).request(state_seq).target(&summary);
        Ok(Self {
            canonical, digest: retained_digest, previous_segment, previous_sequence, previous_hash,
            expected: ExpectedManagedTransitionAudit::audit_ready(event),
        })
    }
}

/// The exact event from one independently pinned checkpoint/archive.
/// Not continuity, interval uniqueness, a persisted state ACK, or authority
/// to advance the floor. Coordinates include a segment-local position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditHReceiptObservation {
    pub intent_sha256: [u8; 32],
    pub journal: Journal,
    pub segment: u64,
    pub sequence: u64,
    pub record_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditHReceiptWindow {
    Unproven,
    Ambiguous,
    Observed(AuditHVerifiedInterval),
}

/// A complete observation only over the requested retained interval.
/// Creation is private; its checkpoint coordinates are not a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditHVerifiedInterval {
    event: AuditHReceiptObservation,
    terminal: ActiveCheckpointPin,
    terminal_head: (u64, [u8; 32]),
    terminal_coverage: (u64, [u8; 32]),
}

impl AuditHVerifiedInterval {
    pub fn event(&self) -> AuditHReceiptObservation { self.event }
    pub fn terminal_pin(&self) -> ActiveCheckpointPin { self.terminal }
    pub fn terminal_head(&self) -> (u64, [u8; 32]) { self.terminal_head }
    pub fn terminal_coverage(&self) -> (u64, [u8; 32]) { self.terminal_coverage }

    /// Canonical post-write evidence, not a phase advance. Only accept the
    /// exact independently retained pre-write expectation.
    pub(crate) fn canonical_receipt(&self, retained: &AuditHWriteIntent) -> io::Result<Vec<u8>> {
        if self.event.intent_sha256 != retained.digest || self.event.journal != Journal::Security {
            return Err(intent_error());
        }
        let value = serde_json::json!({
            "kind": "YRL-AUDIT-H-RECEIPT-1", "intent_sha256": hex::encode(retained.digest),
            "event": {"journal": "security", "segment": self.event.segment,
                "sequence": self.event.sequence, "record_hash": hex::encode(self.event.record_hash)},
            "endpoint": {"segment": self.terminal.generation,
                "active_sha256": hex::encode(self.terminal.active_sha256),
                "head_sha256": hex::encode(self.terminal.head_sha256),
                "head": {"sequence": self.terminal_head.0, "hash": hex::encode(self.terminal_head.1)},
                "coverage": {"sequence": self.terminal_coverage.0, "hash": hex::encode(self.terminal_coverage.1)}}
        });
        let mut bytes = Vec::new();
        crate::activation_codec::canonical(&value, &mut bytes).map_err(|_| intent_error())?;
        Ok(bytes)
    }
}

impl AuditHWriteIntent {
    /// Read a bounded retained Security interval under one Audit read
    /// lock. Requires an independently pinned active endpoint and the
    /// same previous signed point already named by the intent.
    /// Key transitions are deliberately refused by this narrow profile.
    pub fn observe_retained_interval(&self, base: &Path, prior: &CheckedAuditPreparationAnchor,
        terminal: ActiveCheckpointPin, key: &Public) -> anyhow::Result<AuditHReceiptWindow> {
        let point = prior.security_point();
        if (point.generation, point.seq, point.hash)
            != (self.previous_segment, self.previous_sequence, self.previous_hash) {
            anyhow::bail!("Audit receipt interval does not start at the pinned intent point");
        }
        let expected = self.expected_event();
        use auditsegments::AuditReceiptWindow::*;
        Ok(match auditsegments::observe_security_receipt_window(base, prior, terminal, key,
            expected.source(), expected.event())? {
            Unproven => AuditHReceiptWindow::Unproven,
            Ambiguous => AuditHReceiptWindow::Ambiguous,
            Observed { generation, sequence, hash, terminal_head, terminal_coverage } =>
                AuditHReceiptWindow::Observed(AuditHVerifiedInterval {
                    event: self.observed(generation, (Journal::Security, sequence, hash))
                        .expect("receipt scanner enforces the lower bound"),
                    terminal, terminal_head, terminal_coverage,
                }),
        })
    }

    fn observed(&self, segment: u64, location: (Journal, u64, [u8; 32])) -> Option<AuditHReceiptObservation> {
        if segment < self.previous_segment || (segment == self.previous_segment
            && self.previous_sequence.is_some_and(|seq| location.1 <= seq))
        {
            return None;
        }
        Some(AuditHReceiptObservation { intent_sha256: self.digest, journal: location.0,
            segment, sequence: location.1, record_hash: location.2 })
    }

    pub fn observe_active_receipt(&self, base: &Path, pin: ActiveCheckpointPin,
        key: &Public) -> anyhow::Result<Option<AuditHReceiptObservation>> {
        let expected = self.expected_event();
        let proof = auditsegments::resolve_checkpointed_active_event(base,
            Journal::Security, pin, key, expected.source(), expected.event())?;
        Ok(proof.and_then(|p| self.observed(p.checkpoint().generation, p.location())))
    }

    pub fn observe_archived_receipt(&self, base: &Path, segment: u64, seal_digest: &[u8; 32],
        key: &Public) -> anyhow::Result<Option<AuditHReceiptObservation>> {
        let expected = self.expected_event();
        let proof = auditsegments::resolve_sealed_event(base, Journal::Security,
            segment, seal_digest, key, expected.source(), expected.event())?;
        Ok(proof.and_then(|p| self.observed(p.archive().0, p.location())))
    }
}


/// A prospective local V4 AUDIT_H record. No V3 reader can accept it.
/// Retaining or constructing these bytes does not publish a slot.
#[must_use]
#[derive(Debug)]
pub struct AuditHStateV4Candidate {
    envelope: Vec<u8>,
    sequence: u64,
}

impl AuditHStateV4Candidate {
    pub fn envelope(&self) -> &[u8] { &self.envelope }
    pub fn sequence(&self) -> u64 { self.sequence }
}

pub(crate) fn build_audit_h_v4_candidate(
    stopped_envelope: &[u8],
    expected_stopped_sha256: [u8; 32],
    retained: &AuditHWriteIntent,
    verification: &AuditHVerifiedInterval,
) -> io::Result<AuditHStateV4Candidate> {
    use crate::activation_slot::{SlotPhase, SlotRecord};
    if <[u8; 32]>::from(Sha256::digest(stopped_envelope)) != expected_stopped_sha256 {
        return Err(intent_error());
    }
    let stopped = SlotRecord::parse(stopped_envelope).map_err(|_| intent_error())?;
    if stopped.phase != SlotPhase::OldStopped {
        return Err(intent_error());
    }
    let canonical_intent: serde_json::Value =
        serde_json::from_slice(retained.canonical_bytes()).map_err(|_| intent_error())?;
    let sequence = stopped.seq.checked_add(1).ok_or_else(intent_error)?;
    if canonical_intent["before"]["old_stopped_sha256"] != hex::encode(expected_stopped_sha256)
        || canonical_intent["before"]["old_stopped_seq"].as_u64() != Some(stopped.seq)
        || canonical_intent["after"]["state_seq"].as_u64() != Some(sequence)
        || canonical_intent["after"]["epoch"].as_u64() != Some(stopped.epoch)
    {
        return Err(intent_error());
    }
    let receipt_bytes = verification.canonical_receipt(retained)?;
    let active = verification.terminal_pin();
    let (floor_seq, floor_hash) = verification.terminal_coverage();
    if active.generation < retained.previous_segment
        || (active.generation == retained.previous_segment
            && retained.previous_sequence.is_some_and(|seq| floor_seq <= seq))
        || (active.generation, floor_seq) < (verification.event.segment, verification.event.sequence)
    {
        return Err(intent_error());
    }

    // The pinned V3 parser has already validated this exact predecessor.
    // Copy its non-Audit state and explicitly replace the three V3
    // receipt/floor fields. Do not silently reinterpret them as V4.
    let payload = stopped_envelope.splitn(4, |b| *b == b'\n').nth(3).ok_or_else(intent_error)?;
    let mut value: serde_json::Value = serde_json::from_slice(payload).map_err(|_| intent_error())?;
    let object = value.as_object_mut().ok_or_else(intent_error)?;
    for legacy in ["audit_floor_seq", "audit_floor_sha256", "ack"] {
        object.remove(legacy).ok_or_else(intent_error)?;
    }
    object.insert("seq".into(), serde_json::json!(sequence));
    object.insert("phase".into(), serde_json::json!("AUDIT_H"));
    object.insert("audit_floor".into(), serde_json::json!({
        "journal": "security", "segment": active.generation, "sequence": floor_seq,
        "record_hash": hex::encode(floor_hash),
    }));
    object.insert("audit_receipt".into(), serde_json::json!({
        "kind": "YRL-AUDIT-H-RECEIPT-1", "intent_sha256": hex::encode(retained.digest()),
        "receipt_sha256": hex::encode(Sha256::digest(receipt_bytes)),
        "segment": verification.event.segment, "sequence": verification.event.sequence,
        "record_hash": hex::encode(verification.event.record_hash),
    }));
    let mut canonical = Vec::new();
    crate::activation_codec::canonical(&value, &mut canonical).map_err(|_| intent_error())?;
    let mut envelope = format!("YRL-ACTIVATION-4\n{}\n{}\n",
        canonical.len(), hex::encode(Sha256::digest(&canonical))).into_bytes();
    envelope.extend(canonical);
    envelope.push(b'\n');
    Ok(AuditHStateV4Candidate { envelope, sequence })
}

/// The narrow next V4 step preserves the Audit receipt and checkpoint
/// floor exactly. This is a staged candidate, never OPEN, ready or
/// a persisted successor.
#[must_use]
#[derive(Debug)]
pub struct StartingStateV4Candidate {
    envelope: Vec<u8>,
    sequence: u64,
    predecessor_sha256: [u8; 32],
}

impl StartingStateV4Candidate {
    pub fn envelope(&self) -> &[u8] { &self.envelope }
    pub fn sequence(&self) -> u64 { self.sequence }
    pub fn predecessor_sha256(&self) -> [u8; 32] { self.predecessor_sha256 }
}

pub(crate) fn build_starting_v4_candidate(
    audited: &AuditHStateV4Candidate,
) -> io::Result<StartingStateV4Candidate> {
    let mut value = crate::activation_codec::parse_envelope(
        audited.envelope(), b"YRL-ACTIVATION-4", |v| v.is_object(),
    ).map_err(|_| intent_error())?;
    if value["phase"] != "AUDIT_H" || value["seq"].as_u64() != Some(audited.sequence())
        || value["audit_receipt"].as_object().is_none() || value["audit_floor"].as_object().is_none()
        || !value["serving"].is_null()
    {
        return Err(intent_error());
    }
    let seq = audited.sequence().checked_add(1).ok_or_else(intent_error)?;
    let fields = value.as_object_mut().ok_or_else(intent_error)?;
    fields.insert("phase".into(), serde_json::json!("STARTING"));
    fields.insert("seq".into(), serde_json::json!(seq));
    let mut payload = Vec::new();
    crate::activation_codec::canonical(&value, &mut payload).map_err(|_| intent_error())?;
    if payload.len() > crate::activation_codec::MAX_PAYLOAD {
        return Err(intent_error());
    }
    let mut envelope = format!("YRL-ACTIVATION-4\n{}\n{}\n",
        payload.len(), hex::encode(Sha256::digest(&payload))).into_bytes();
    envelope.extend(payload);
    envelope.push(b'\n');
    Ok(StartingStateV4Candidate {
        envelope, sequence: seq, predecessor_sha256: Sha256::digest(audited.envelope()).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activation_codec::ClosingFenceClaim, audit::AuditService, auditlog::Source};
    use std::{fs, num::NonZeroU64};

    fn intent_fixture(prior: RetainedAuditFloor) -> (PreparedStateIntent, InitialAuditHObservation, InitialAuditHExpectation) {
        (PreparedStateIntent {
            fence: ClosingFenceClaim { base_seq: 10, source_epoch: 7, source_generation: 20,
                source_manifest_sha256: [0x11; 32], transaction_id: [0x12; 16] },
            target_generation: 21, target_manifest_sha256: [0x13; 32],
            source_ledger_sha256: [0x14; 32], ledger_sha256: [0x15; 32],
            retained_audit_floor: prior, trust_sha256: [0x16; 32],
        }, InitialAuditHObservation { state_seq: 13, candidate_epoch: 8 },
        InitialAuditHExpectation { boot: [17; 16], closed_sha256: [18; 32], stopped_sha256: [19; 32],
            stopped_audit_floor: prior })
    }

    fn active_pin(base: &Path) -> ActiveCheckpointPin {
        ActiveCheckpointPin {
            generation: 0,
            active_sha256: Sha256::digest(fs::read(base.join("security.active")).unwrap()).into(),
            head_sha256: Sha256::digest(fs::read(base.join("security.head")).unwrap()).into(),
        }
    }

    #[test]
    fn audit_h_intent_precedes_real_write_and_survives_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let writer = AuditService::open(temp.path(), 100).unwrap();
        let key = writer.verifying_key();
        let encoded = writer.trust_anchor().unwrap();
        let anchor = auditsegments::TrustAnchor::decode(&encoded, Some(&key)).unwrap();
        let old = &anchor.points[1];
        let old_seq = old.seq.unwrap();
        let prior = RetainedAuditFloor::Checkpoint { sequence: NonZeroU64::new(old_seq).unwrap(), digest: old.hash };
        let checked = auditsegments::verify_preparation_anchor(&encoded, &key,
            Sha256::digest(&encoded).into(), Some((old_seq, old.hash))).unwrap();
        let (input, observed, expected) = intent_fixture(prior);
        let write_intent = prepare(&input, observed, expected, &checked).unwrap();
        let preimage = write_intent.canonical_bytes().to_vec();
        let parsed: serde_json::Value = serde_json::from_slice(&preimage).unwrap();
        let saved_digest = write_intent.digest();
        let recovered = AuditHWriteIntent::recover_from_canonical(&preimage, saved_digest).unwrap();
        assert_eq!(recovered.expected_event().event(), write_intent.expected_event().event());
        assert!(AuditHWriteIntent::recover_from_canonical(&preimage, [0x44; 32]).is_err());
        let mut noncanonical = preimage.clone();
        noncanonical.push(b' ');
        assert!(AuditHWriteIntent::recover_from_canonical(&noncanonical, Sha256::digest(&noncanonical).into()).is_err());
        let mut contaminated = parsed.clone();
        contaminated["ack"] = serde_json::Value::Null;
        let mut wrong_bytes = Vec::new();
        crate::activation_codec::canonical(&contaminated, &mut wrong_bytes).unwrap();
        assert!(AuditHWriteIntent::recover_from_canonical(&wrong_bytes, Sha256::digest(&wrong_bytes).into()).is_err());
        assert_eq!(parsed["previous_audit"]["sequence"], old_seq);
        assert!(parsed.get("ack").is_none());
        assert!(parsed.get("audit_floor_sha256").is_none());
        assert_eq!(write_intent.expected_event().source(), Source::Audit);
        let mut wrong = expected;
        wrong.stopped_audit_floor = RetainedAuditFloor::Genesis;
        assert!(prepare(&input, observed, wrong, &checked).is_err());
        let mut changed = input.clone();
        changed.target_manifest_sha256[0] ^= 0x80;
        let wrong_intent = prepare(&changed, observed, expected, &checked).unwrap();
        assert_ne!(wrong_intent.digest(), write_intent.digest());

        let event = write_intent.expected_event().event().clone();
        assert!(writer.append(Source::Audit, event.clone()).is_err());
        assert!(writer.append(Source::Owner, event).is_err());
        drop(writer);
        assert!(write_intent.observe_active_receipt(&base, active_pin(&base), &key).unwrap().is_none());

        let writer = AuditService::open(temp.path(), 100).unwrap();
        let actual_sequence = writer.append_managed_transition_fixture(write_intent.expected_event()).unwrap();
        drop(writer);
        // Durable append is not a published checkpoint. No covered
        // receipt before the existing Audit writer publishes one.
        let unsealed = active_pin(&base);
        assert!(write_intent.observe_active_receipt(&base, unsealed, &key).unwrap().is_none());
        assert_eq!(write_intent.observe_retained_interval(&base, &checked, unsealed, &key).unwrap(),
            AuditHReceiptWindow::Unproven);
        let writer = AuditService::open(temp.path(), 100).unwrap();
        writer.seal().unwrap();
        drop(writer);
        let active = write_intent.observe_active_receipt(&base, active_pin(&base), &key).unwrap().unwrap();
        assert!(active.sequence > old_seq);
        assert_eq!((active.journal, active.segment, active.sequence), (Journal::Security, 0, actual_sequence));
        assert_eq!(active.intent_sha256, write_intent.digest());
        assert_ne!(active.record_hash, old.hash);
        assert!(wrong_intent.observe_active_receipt(&base, active_pin(&base), &key).unwrap().is_none());

        let writer = AuditService::open(temp.path(), 100).unwrap();
        writer.rotate_all().unwrap();
        drop(writer);
        let seal = *blake3::hash(&fs::read(auditsegments::archived(&base, Journal::Security, 0, "seal")).unwrap()).as_bytes();
        assert_eq!(write_intent.observe_archived_receipt(&base, 0, &seal, &key).unwrap(), Some(active));
        assert_eq!(recovered.observe_archived_receipt(&base, 0, &seal, &key).unwrap(), Some(active));
        assert!(wrong_intent.observe_archived_receipt(&base, 0, &seal, &key).unwrap().is_none());
        assert_eq!(prepare(&input, observed, expected, &checked).unwrap().canonical_bytes(), preimage);
        let writer = AuditService::open(temp.path(), 100).unwrap();
        writer.seal().unwrap();
        drop(writer);
        let pin_next = || ActiveCheckpointPin { generation: 1, ..active_pin(&base) };
        let AuditHReceiptWindow::Observed(interval) =
            recovered.observe_retained_interval(&base, &checked, pin_next(), &key).unwrap()
        else { panic!("exact receipt must be covered by the pinned interval"); };
        assert_eq!(interval.event(), active);
        let pin = pin_next();
        let signed_head = crate::auditlog::parse_head(
            &fs::read(base.join("security.head")).unwrap(), Journal::Security, &key).unwrap();
        assert_eq!(interval.terminal_pin(), pin);
        assert_eq!(interval.terminal_head(), signed_head);
        assert_eq!(interval.terminal_coverage().0 + 1, interval.terminal_head().0);
        assert_ne!(interval.terminal_coverage().1, interval.terminal_head().1);
        let persisted = interval.canonical_receipt(&recovered).unwrap();
        let receipt: serde_json::Value = serde_json::from_slice(&persisted).unwrap();
        assert_eq!(receipt["intent_sha256"], hex::encode(saved_digest));
        assert_eq!(receipt["event"]["segment"], 0);
        assert_eq!(receipt["endpoint"]["segment"], 1);
        assert_ne!(receipt["endpoint"]["head"], receipt["endpoint"]["coverage"]);
        assert!(interval.canonical_receipt(&wrong_intent).is_err());
        let wrong_head = ActiveCheckpointPin { head_sha256: [0; 32], ..pin };
        assert!(recovered.observe_retained_interval(&base, &checked, wrong_head, &key).is_err());
        let far = ActiveCheckpointPin { generation: 17, ..pin };
        assert!(recovered.observe_retained_interval(&base, &checked, far, &key).is_err());

        // Only the synthetic test writer can produce a repeated managed
        // identity. A receipt reader must never choose one copy.
        let writer = AuditService::open(temp.path(), 100).unwrap();
        writer.append_managed_transition_fixture(write_intent.expected_event()).unwrap();
        writer.seal().unwrap();
        drop(writer);
        assert_eq!(recovered.observe_retained_interval(&base, &checked, pin_next(), &key).unwrap(),
            AuditHReceiptWindow::Ambiguous);
        fs::remove_file(auditsegments::archived(&base, Journal::Security, 0, "log")).unwrap();
        assert!(recovered.observe_retained_interval(&base, &checked, pin_next(), &key).is_err());
    }

    #[test]
    fn audit_h_restricted_writer_does_not_bootstrap_rotate_or_replay() {
        use crate::{audit::AuditHFixtureWriter, auditsegments::RotationPolicy};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("audit");
        let service = AuditService::open(temp.path(), 100).unwrap();
        let key = service.verifying_key();
        let encoded = service.trust_anchor().unwrap();
        let anchor = auditsegments::TrustAnchor::decode(&encoded, Some(&key)).unwrap();
        let previous = &anchor.points[1];
        let seq = previous.seq.unwrap();
        let prior = RetainedAuditFloor::Checkpoint { sequence: NonZeroU64::new(seq).unwrap(), digest: previous.hash };
        let checked = auditsegments::verify_preparation_anchor(&encoded, &key,
            Sha256::digest(&encoded).into(), Some((seq, previous.hash))).unwrap();
        let (input, observed, expected) = intent_fixture(prior);
        let write_intent = prepare(&input, observed, expected, &checked).unwrap();
        assert!(AuditHFixtureWriter::open_existing(temp.path(), &checked,
            write_intent.clone(), RotationPolicy::default()).is_err());
        drop(service);

        let snapshot = || -> std::collections::BTreeMap<_, _> {
            fs::read_dir(&base).unwrap().map(|e| {
                let e = e.unwrap();
                let name = e.file_name();
                let bytes = if matches!(name.to_str(), Some("sign.key"))
                    || !e.file_type().unwrap().is_file() { None }
                else { Some(fs::read(e.path()).unwrap()) };
                (name, bytes)
            }).collect()
        };
        let empty = tempfile::tempdir().unwrap();
        assert!(AuditHFixtureWriter::open_existing(empty.path(), &checked,
            write_intent.clone(), RotationPolicy::default()).is_err());
        assert!(!empty.path().join("audit").exists());
        let pending = auditsegments::archived(&base, Journal::Security, 0, "seal.pending");
        fs::write(&pending, b"artificial interrupted rotation").unwrap();
        let before = snapshot();
        assert!(AuditHFixtureWriter::open_existing(temp.path(), &checked,
            write_intent.clone(), RotationPolicy::default()).is_err());
        assert_eq!(snapshot(), before);
        fs::remove_file(pending).unwrap();

        let before = snapshot();
        let limited = AuditHFixtureWriter::open_existing(temp.path(), &checked,
            write_intent.clone(), RotationPolicy { max_bytes: 1, ..RotationPolicy::default() }).unwrap();
        assert_eq!(snapshot(), before);
        assert!(limited.publish().is_err());
        assert_eq!(snapshot(), before);

        let writer = AuditHFixtureWriter::open_existing(temp.path(), &checked,
            write_intent.clone(), RotationPolicy::default()).unwrap();
        assert_eq!(snapshot(), before, "restricted open cannot write a startup event");
        assert_eq!(writer.publish().unwrap(), seq + 1);
        let changed = snapshot();
        assert_eq!(before.keys().collect::<Vec<_>>(), changed.keys().collect::<Vec<_>>());
        for (name, original) in before {
            if !matches!(name.to_str(), Some("security.log" | "security.head")) {
                assert_eq!(changed[&name], original);
            }
        }
        let pin = active_pin(&base);
        let AuditHReceiptWindow::Observed(receipt) =
            write_intent.observe_retained_interval(&base, &checked, pin, &key).unwrap()
        else { panic!("restricted append must publish the exact covered checkpoint"); };
        assert_eq!(receipt.event().sequence, seq + 1);
        assert!(AuditHFixtureWriter::open_existing(temp.path(), &checked, write_intent,
            RotationPolicy::default()).is_err(), "never append again after this prior point moved");
        assert_eq!(snapshot(), changed);
    }

}
