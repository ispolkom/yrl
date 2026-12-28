//! Compile-time properties of the actual linked YRL core. No environment policy is read here.
use crate::crypto_profile::{self, CLASSICAL_V1, HYBRID_MUTUAL_SIGNATURES, HYBRID_X25519_MLKEM768};
use serde_json::{json, Value};

#[derive(Clone, Copy)]
pub enum ComponentRole {
    Client,
    Server,
    Relay,
    Audit,
    ReleaseTool,
    UpdateTool,
    WindowsClient,
    AndroidClient,
    HandshakeProbe,
    ManagedStartProbe,
}
impl ComponentRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
            Self::Relay => "relay",
            Self::Audit => "audit",
            Self::ReleaseTool => "release-tool",
            Self::UpdateTool => "update-tool",
            Self::WindowsClient => "windows-client",
            Self::AndroidClient => "android-client",
            Self::HandshakeProbe => "handshake-probe",
            Self::ManagedStartProbe => "managed-start-probe",
        }
    }
}

pub fn value(role: ComponentRole) -> Value {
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
    if cfg!(feature = "hybrid-signatures") {
        auth.push("hybrid-ed25519-mldsa65");
    }
    let mut key_storage = vec!["application-managed-exportable-x25519"];
    if cfg!(feature = "tpm2") {
        key_storage.push("tpm2-key-operations-compiled");
    }
    let floor = if cfg!(windows) {
        "dpapi-user-profile-store"
    } else {
        "file-profile-store"
    };
    let default_policy = crypto_profile::Policy::default();
    let default_profiles: Vec<String> = default_policy
        .supported
        .iter()
        .map(|id| format!("0x{id:08x}"))
        .collect();
    let default_minimum = format!("0x{:08x}", default_policy.minimum);
    json!({
        "schema_version": 1,
        "component_role": role.label(),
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
            "key_storage": key_storage,
            "profile_floor_storage": floor
        },
        "defaults": {"minimum_crypto_profile": default_minimum, "enabled_crypto_profiles": default_profiles},
        "effective_policy": Value::Null
    })
}
pub fn json(role: ComponentRole) -> String {
    value(role).to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn feature_description_tracks_compilation() {
        let v = super::value(super::ComponentRole::Client);
        assert_eq!(v["component_role"], "client");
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
