//! Compile-time properties of the actual linked YRL core. No environment policy is read here.
use crate::crypto_profile::{self, CLASSICAL_V1, HYBRID_MUTUAL_SIGNATURES, HYBRID_X25519_MLKEM768};
use serde_json::{json, Value};

pub fn value() -> Value {
    let features: Vec<_> = env!("YRL_BUILD_FEATURES")
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    let profiles: Vec<String> = [
        CLASSICAL_V1,
        HYBRID_X25519_MLKEM768,
        HYBRID_MUTUAL_SIGNATURES,
    ]
    .into_iter()
    .filter(|id| crypto_profile::suite(*id).is_some())
    .map(|id| format!("0x{id:08x}"))
    .collect();
    let mut auth = vec!["device-key", "password-argon2id"];
    if cfg!(feature = "opaque-rfc9807") {
        auth.push("opaque-rfc9807");
    }
    if cfg!(feature = "fido2") {
        auth.push("fido2");
    }
    let floor = if cfg!(windows) {
        "dpapi-user-profile-store"
    } else {
        "file-profile-store"
    };
    json!({
        "schema_version": 1,
        "git_commit": env!("YRL_BUILD_COMMIT"),
        "source_tree_clean": env!("YRL_BUILD_CLEAN") == "true",
        "yrl_version": env!("CARGO_PKG_VERSION"),
        "target": env!("YRL_BUILD_TARGET"),
        "target_os": std::env::consts::OS,
        "target_arch": std::env::consts::ARCH,
        "rustc": env!("YRL_BUILD_RUSTC"),
        "cargo_lock_sha256": env!("YRL_BUILD_LOCK_SHA256"),
        "compiled": {
            "cargo_features": features,
            "wire_format": if cfg!(feature = "crypto-profiles") { "negotiated-v1" } else { "legacy-v1" },
            "crypto_profiles": profiles,
            "authentication": auth,
            "key_storage": ["application-managed-exportable-x25519"],
            "profile_floor_storage": floor
        },
        "defaults": {"minimum_crypto_profile": "0x00010001", "enabled_crypto_profiles": ["0x00010001"]},
        "effective_policy": Value::Null
    })
}
pub fn json() -> String {
    value().to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn feature_description_tracks_compilation() {
        let v = super::value();
        let features = v["compiled"]["cargo_features"].as_array().unwrap();
        for (name, enabled) in [
            ("default", cfg!(feature = "default")),
            ("crypto-profiles", cfg!(feature = "crypto-profiles")),
            ("pq-hybrid", cfg!(feature = "pq-hybrid")),
            ("opaque-rfc9807", cfg!(feature = "opaque-rfc9807")),
            ("hybrid-signatures", cfg!(feature = "hybrid-signatures")),
            ("fido2", cfg!(feature = "fido2")),
            ("tpm2", cfg!(feature = "tpm2")),
        ] {
            assert_eq!(features.iter().any(|f| f == name), enabled, "{name}");
        }
        assert_eq!(
            v["compiled"]["wire_format"] == "negotiated-v1",
            cfg!(feature = "crypto-profiles")
        );
        assert_eq!(
            v["compiled"]["crypto_profiles"].as_array().unwrap().len() > 1,
            cfg!(feature = "pq-hybrid")
        );
    }
}
