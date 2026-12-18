use std::os::unix::fs::PermissionsExt;
use yrl::audit::AuditService;
use yrl::auditlog::{Event, Journal, Source, LEVEL_USER, RESULT_OK};
use yrl::auditsegments::{verify_chain, RotationPolicy, SegmentSeal, TrustAnchor};

fn policy() -> RotationPolicy {
    RotationPolicy {
        max_bytes: 1,
        max_age_secs: u64::MAX,
        max_total_bytes: 1 << 30,
        retain_segments: 3,
        min_free_bytes: 0,
    }
}

#[test]
fn r61_rotation_has_signed_boundaries_and_a_fresh_active_segment() {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let svc = AuditService::open_with_policy(d.path(), 100, policy()).unwrap();
    svc.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK))
        .unwrap();
    svc.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK))
        .unwrap();
    let base = d.path().join("audit");
    let seal = std::fs::read(base.join("ordinary.00000000000000000000.seal")).unwrap();
    let decoded = SegmentSeal::decode(&seal, &svc.verifying_key()).unwrap();
    assert_eq!(decoded.journal, Journal::Ordinary);
    let bytes = std::fs::read(base.join("ordinary.00000000000000000000.log")).unwrap();
    assert_eq!(decoded.file_hash, *blake3::hash(&bytes).as_bytes());
    assert!(base.join("ordinary.log").exists());
}

#[test]
fn r61_retention_writes_evidence_before_removing_old_archives() {
    let d = tempfile::tempdir().unwrap();
    let svc = AuditService::open_with_policy(d.path(), 100, policy()).unwrap();
    for _ in 0..8 {
        svc.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK))
            .unwrap();
    }
    let evidence = std::fs::read_to_string(d.path().join("audit/deletions.log")).unwrap();
    assert!(evidence.contains("YRL-AUDIT-DELETE-1 ordinary"));
}

#[test]
fn active_chain_extends_an_earlier_trusted_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let service = AuditService::open(dir.path(), 100).unwrap();
    service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    let anchor = TrustAnchor::decode(&service.trust_anchor().unwrap(), Some(&service.verifying_key())).unwrap();
    let anchored_seq = anchor.points[0].seq.unwrap();
    service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    drop(service);

    let latest = yrl::auditlog::verify_dir(dir.path(), Journal::Ordinary).unwrap();
    assert!(latest.last.unwrap().0 > anchored_seq);
    assert!(verify_chain(dir.path(), Some(&anchor)).is_ok());

    // Negative contract cases at the verifier boundary. This API receives an
    // already-decoded anchor; these variants need not be serialized.
    let mut mismatched = anchor.clone();
    mismatched.points[0].hash[0] ^= 1;
    assert!(verify_chain(dir.path(), Some(&mismatched)).unwrap_err().to_string().contains("trusted checkpoint"));
    let mut ahead = anchor;
    ahead.points[0].generation += 1;
    assert!(verify_chain(dir.path(), Some(&ahead)).unwrap_err().to_string().contains("trusted generation"));
}

#[test]
fn archived_chain_extends_anchor_and_checks_exact_file_digest() {
    let dir = tempfile::tempdir().unwrap();
    let service = AuditService::open(dir.path(), 100).unwrap();
    service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    let anchor = TrustAnchor::decode(&service.trust_anchor().unwrap(), Some(&service.verifying_key())).unwrap();
    service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    service.rotate_all().unwrap();
    drop(service);

    let base = dir.path().join("audit");
    let g = anchor.points[0].generation;
    let archived = yrl::auditsegments::archived(&base, Journal::Ordinary, g, "log");
    assert!(archived.is_file());
    assert!(verify_chain(dir.path(), Some(&anchor)).unwrap().archived >= 1);
    let mut wrong = anchor.clone();
    wrong.points[0].hash[0] ^= 1;
    assert!(verify_chain(dir.path(), Some(&wrong)).unwrap_err().to_string().contains("trusted anchor"));

    // Add a partial tail to a synthetic fixture. Exact file-digest failure
    // remains the primary result even though the same log cannot parse.
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(archived).unwrap().write_all(b"\x00").unwrap();
    assert!(verify_chain(dir.path(), Some(&anchor)).unwrap_err().to_string().contains("segment file hash mismatch"));
}

#[test]
fn pruned_record_anchor_is_unverifiable_but_unanchored_retention_is_partial() {
    use yrl::auditexport::{verify, Outcome};
    let d = tempfile::tempdir().unwrap();
    let service = AuditService::open_with_policy(d.path(), 100, policy()).unwrap();
    service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    let anchor = TrustAnchor::decode(&service.trust_anchor().unwrap(), Some(&service.verifying_key())).unwrap();
    let point = &anchor.points[0];
    assert!(point.seq.is_some());
    // Normal retention of artificial records; no manual modifications of
    // any bytes or signatures and no service listener.
    for _ in 0..8 {
        service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    }
    drop(service);
    assert!(!yrl::auditsegments::archived(&d.path().join("audit"), point.journal, point.generation, "log").exists());
    assert_eq!(verify(d.path(), None).0, Outcome::Partial);
    let (result, detail) = verify(d.path(), Some(&anchor));
    assert_eq!(result, Outcome::Unverifiable);
    assert!(detail.contains("trusted Audit checkpoint is no longer retained"));

    // A genuine validation failure in the other synthetic journal takes
    // precedence over the missing historical checkpoint.
    std::fs::write(d.path().join("audit/security.active"), b"invalid fixture active state").unwrap();
    assert_eq!(verify(d.path(), Some(&anchor)).0, Outcome::Damaged);
}

#[test]
fn retained_record_anchor_still_verifies_after_other_segments_were_pruned() {
    use yrl::auditexport::{verify, Outcome};
    let d = tempfile::tempdir().unwrap();
    let service = AuditService::open_with_policy(d.path(), 100, policy()).unwrap();
    for _ in 0..8 {
        service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    }
    let anchor = TrustAnchor::decode(&service.trust_anchor().unwrap(), Some(&service.verifying_key())).unwrap();
    assert!(anchor.points[0].seq.is_some());
    service.rotate_all().unwrap();
    drop(service);
    let base = d.path().join("audit");
    let point = &anchor.points[0];
    assert!(yrl::auditsegments::archived(&base, point.journal, point.generation, "log").is_file());
    assert!(verify_chain(d.path(), Some(&anchor)).unwrap().deleted > 0);
    assert_eq!(verify(d.path(), Some(&anchor)).0, Outcome::Partial);
}

#[test]
fn active_published_prefix_does_not_follow_the_unsealed_tail() {
    use yrl::auditlog::verify_published_checkpoint_prefix;

    let dir = tempfile::tempdir().unwrap();
    let service = AuditService::open(dir.path(), 100).unwrap();
    let key = service.verifying_key();
    let base = dir.path().join("audit");
    let log = base.join("ordinary.log");
    let head = base.join("ordinary.head");
    // All operations are synchronous, on a private journal, without a listener.
    let prefix = || verify_published_checkpoint_prefix(&log, &head, Journal::Ordinary, &key);
    assert!(prefix().unwrap().is_none());
    let first = service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    service.seal().unwrap();
    let sealed = prefix().unwrap().unwrap();
    assert_eq!(sealed.covered_through().0, first);
    let next = service.append(Source::Executor, Event::new("exec", LEVEL_USER, RESULT_OK)).unwrap();
    let bytes = (std::fs::read(&log).unwrap(), std::fs::read(&head).unwrap());
    assert_eq!(prefix().unwrap(), Some(sealed));
    assert_eq!(bytes, (std::fs::read(&log).unwrap(), std::fs::read(&head).unwrap()));
    service.seal().unwrap();
    let latest = prefix().unwrap().unwrap();
    assert_eq!(latest.journal(), Journal::Ordinary);
    assert_eq!(latest.covered_through().0, next);
    assert_ne!(latest.covered_through().1, sealed.covered_through().1);
}
