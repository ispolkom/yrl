#![cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
use std::fs;
use std::process::Command;
use yrl::{audit::AuditService, auditlog::{Event, Source, LEVEL_NONE, RESULT_OK}, auditsegments::TrustAnchor};

#[test]
fn cli_reports_evidence_not_raw_event_or_legacy_ack() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let base = state.join("audit");
    let anchor_path = state.join("saved-anchor");
    let event_path = state.join("saved-event");
    let pins_path = state.join("trusted-pins");
    let source = Source::Executor;
    let event = |id| Event::new("pty", LEVEL_NONE, RESULT_OK)
        .session(b"ordinary fixture never printed").request(id);
    let intent = yrl::audit::encode_event(&event(2)).unwrap();
    fs::write(&event_path, &intent).unwrap();
    let open = || AuditService::open(state, 100).unwrap();
    let svc = open();
    let key = svc.verifying_key();
    svc.append(source, event(1)).unwrap();
    let anchor = svc.trust_anchor().unwrap();
    fs::write(&anchor_path, &anchor).unwrap();
    let trust = TrustAnchor::decode(&anchor, Some(&key)).unwrap();
    let start = &trust.points[0];
    let write_pins = |end| {
        let active = fs::read(base.join("ordinary.active")).unwrap();
        let head = fs::read(base.join("ordinary.head")).unwrap();
        fs::write(&pins_path, format!(
            "YRL-ORDINARY-RECEIPT-QUERY-1\nsource executor\nsigner {}\nanchor-sha256 {}\nstart {} {} {}\nend {} {} {}\nevent-sha256 {}\n",
            hex::encode(key.to_bytes()), hex::encode(Sha256::digest(&anchor)), start.generation,
            start.seq.unwrap(), hex::encode(start.hash), end, hex::encode(Sha256::digest(active)),
            hex::encode(Sha256::digest(head)), hex::encode(Sha256::digest(&intent)),
        )).unwrap();
    };
    let invoke = || Command::new(env!("CARGO_BIN_EXE_yrl-audit")).arg("reconcile-ordinary")
        .args([state, &anchor_path, &event_path, &pins_path]).output().unwrap();
    svc.append(source, event(2)).unwrap();
    drop(svc);
    write_pins(0);
    let unsealed = invoke();
    assert_eq!(unsealed.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&unsealed.stdout).contains("not proven"));

    let svc = open();
    svc.rotate_all().unwrap();
    svc.append(source, event(3)).unwrap();
    svc.seal().unwrap();
    drop(svc);
    write_pins(1);
    let observed = invoke();
    assert_eq!(observed.status.code(), Some(0), "{}", String::from_utf8_lossy(&observed.stderr));
    let out = String::from_utf8_lossy(&observed.stdout);
    assert!(out.contains("segment=0 sequence="));
    assert!(out.contains("record_hash="));
    assert!(!out.contains("ordinary fixture never printed"));

    let svc = open();
    svc.append(source, event(2)).unwrap();
    drop(svc);
    let repeated = invoke();
    assert_eq!(repeated.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("ambiguous"));

    fs::write(&event_path, yrl::audit::encode_event(&event(99)).unwrap()).unwrap();
    let changed = invoke();
    assert_eq!(changed.status.code(), Some(64));
    assert!(changed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("retained digest"));
}
