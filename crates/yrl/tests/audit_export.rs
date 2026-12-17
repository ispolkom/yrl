use yrl::auditsign::Verify;
use yrl::audit::AuditService;
use yrl::auditexport::{verify, Outcome};
use yrl::auditlog::{Event, Source, LEVEL_USER, RESULT_OK};
use yrl::auditsegments::TrustAnchor;

#[test]
fn r63_offline_verifier_needs_only_public_material() {
    let d = tempfile::tempdir().unwrap();
    let svc = AuditService::open(d.path(), 10).unwrap();
    svc.append(
        Source::Executor,
        Event::new("exec", LEVEL_USER, RESULT_OK).hidden_target(b"secret command"),
    )
    .unwrap();
    std::fs::remove_file(d.path().join("audit/sign.key")).unwrap();
    let (outcome, _) = verify(d.path(), None);
    assert_eq!(outcome, Outcome::Full);
}

#[test]
fn r63_export_manifest_signature_is_domain_separated_and_bound_to_anchor() {
    let d = tempfile::tempdir().unwrap();
    let svc = AuditService::open(d.path(), 10).unwrap();
    let digest = *blake3::hash(b"manifest").as_bytes();
    let auth = svc.sign_export(&digest).unwrap();
    let n = u32::from_be_bytes(auth[..4].try_into().unwrap()) as usize;
    let anchor = TrustAnchor::decode(&auth[4..4 + n], Some(&svc.verifying_key())).unwrap();
    let mut message = b"yrl-audit-export-v1".to_vec();
    message.extend_from_slice(&digest);
    message.extend_from_slice(blake3::hash(&auth[4..4 + n]).as_bytes());
    svc.verifying_key()
        .verify_bytes(&message, &auth[4 + n..])
        .unwrap();
    assert_eq!(anchor.key, svc.verifying_key().to_bytes());
}

#[test]
fn anchor_and_export_sign_seal_pending_audit_tail_but_do_not_append_twice() {
    for use_export in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let svc = AuditService::open(d.path(), 100).unwrap();
        let log = d.path().join("audit/security.log");
        let head = log.with_extension("head");
        let checkpoint = || {
            if use_export {
                let digest = *blake3::hash(b"synthetic release evidence").as_bytes();
                svc.sign_export(&digest).unwrap()
            } else {
                svc.trust_anchor().unwrap()
            }
        };
        let before = std::fs::metadata(&log).unwrap().len();
        let _ = checkpoint();
        let after = std::fs::metadata(&log).unwrap().len();
        let published_head = std::fs::read(&head).unwrap();
        assert!(after > before);
        assert!(!published_head.is_empty());

        let _ = checkpoint();
        assert_eq!(std::fs::metadata(&log).unwrap().len(), after);
        assert_eq!(std::fs::read(&head).unwrap(), published_head);
    }
}
