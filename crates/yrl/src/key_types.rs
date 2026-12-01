//! Portable Noise key types. Platform-specific persistence belongs elsewhere.
use zeroize::Zeroizing;

pub const PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

#[derive(Clone)]
pub struct KeyPair {
    pub private: Zeroizing<Vec<u8>>,
    pub public: Vec<u8>,
}

pub fn generate() -> KeyPair {
    let kp = snow::Builder::new(PARAMS.parse().unwrap()).generate_keypair().unwrap();
    KeyPair { private: Zeroizing::new(kp.private), public: kp.public }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorized {
    pub public: Vec<u8>,
    pub label: String,
    pub rights: Vec<String>,
}
