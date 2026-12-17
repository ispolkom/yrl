use std::process::Command;

use rand::{rngs::StdRng, SeedableRng};
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};
use yrl_link::netlayer::encryption::{EncryptionManager, Session, SessionKey};
use yrl_link::netlayer::peer::PeerInfo;
use yrl_link::util::HashId;

const DONE: &str = "crypto logging fixture completed";

fn fixture_shared_secret() -> SharedSecret {
    // All material in this fixture is synthetic and local to the test process.
    let mut rng = StdRng::seed_from_u64(42);
    let left = EphemeralSecret::random_from_rng(&mut rng);
    let right = EphemeralSecret::random_from_rng(&mut rng);
    left.diffie_hellman(&PublicKey::from(&right))
}

#[test]
#[ignore = "run only as a child with stdout and stderr captured"]
fn crypto_logging_fixture() {
    let (a_id, b_id) = (HashId([1; 32]), HashId([2; 32]));
    let peer_a = PeerInfo::new(a_id, "127.0.0.1:9000");
    let peer_b = PeerInfo::new(b_id, "127.0.0.1:9001");
    let mut a = EncryptionManager::new(a_id);
    let mut b = EncryptionManager::new(b_id);
    let (a_public, b_public) = (a.local_keys.get_public(), b.local_keys.get_public());

    a.handle_key_exchange(&peer_b, &b_public).unwrap();
    b.handle_key_exchange(&peer_a, &a_public).unwrap();
    let sent = a.encrypt(&peer_b, b"synthetic A to B").unwrap();
    assert!(b.decrypt(&peer_a, &sent).unwrap().starts_with(b"synthetic A to B"));
    let sent = b.encrypt(&peer_a, b"synthetic B to A").unwrap();
    let (sender, data) = a.decrypt_by_peer_id(&sent).unwrap();
    assert_eq!(sender, b_id);
    assert!(data.starts_with(b"synthetic B to A"));

    // Exercise the public diagnostics API as well as the ordinary packet path.
    let session = Session::new(a_id, SessionKey::derive(&fixture_shared_secret()), 1);
    println!("fixture debug: {:?}", session.key);
    println!("fixture legacy diagnostic: {}", session.key_hash());
    println!("{DONE}");
}

#[test]
fn crypto_logging_omits_secret_material_in_production_library() {
    // This integration test links the normal library, not the cfg(test) library.
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crypto_logging_fixture", "--ignored", "--nocapture"])
        .output()
        .expect("run the isolated logging fixture");
    assert!(output.status.success(), "logging fixture failed (output withheld)");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.lines().any(|line| line == DONE), "fixture did not complete");

    let mut violations = Vec::new();
    for (kind, marker) in [
        ("raw ECDH prefix", "[encryption] Shared: "),
        ("raw session-key prefix", "[encryption] Session key derived: "),
        ("raw packet key prefix", ", key="),
        ("raw Debug key", "SessionKey { key:"),
    ] {
        if stdout.contains(marker) || stderr.contains(marker) {
            violations.push(kind);
        }
    }

    // Independently compute the synthetic fixture key to catch renamed log labels.
    let shared = fixture_shared_secret();
    let mut expected = [0; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, shared.as_bytes())
        .expand(b"YANDI session key", &mut expected)
        .unwrap();
    if [hex::encode(&expected[..4]), hex::encode(&expected[..8]), hex::encode(expected)]
        .iter()
        .any(|value| stdout.contains(value) || stderr.contains(value))
    {
        violations.push("known synthetic key bytes");
    }
    assert!(violations.is_empty(), "secret logging detected ({violations:?}); child output withheld");
    assert!(stdout.contains("fixture debug: SessionKey([REDACTED])"));
    assert!(stdout.contains("fixture legacy diagnostic: [REDACTED]"));
}

#[test]
fn identity_and_resume_debug_omit_secret_material() {
    use yrl_link::{core::NodeIdentity, netlayer::pairing::SessionToken};

    let identity = NodeIdentity::new();
    let mut token = SessionToken::new(1);
    token.session_key_hex = Some(hex::encode([42; 32]));
    // Boolean assertions intentionally withhold formatted values on failure.
    assert!(format!("{identity:?}") == "NodeIdentity([REDACTED])");
    assert!(format!("{token:?}") == "SessionToken([REDACTED])");
}
