//! Portable SPA packet builder shared with every client platform.
use crate::key_types::KeyPair;

pub const LEN: usize = 94;
pub const MAGIC: &[u8; 4] = b"YSPA";
pub const VERSION: u8 = 1;
/// the only service so far: the YRL work port
pub const SERVICE_WORK: u8 = 1;

pub fn client_id(public: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"yrl-spa-client");
    h.update(public);
    h.finalize().as_bytes()[..8].try_into().unwrap()
}

pub fn server_id(public: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"yrl-spa-server");
    h.update(public);
    h.finalize().as_bytes()[..8].try_into().unwrap()
}

/// the device's address inside the overlay: derived from its key, so key and address cannot be told apart from each other
pub fn virtual_ipv6(public: &[u8]) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"yrl-vip-v1");
    h.update(public);
    let mut a = [0u8; 16];
    a[0] = 0xfd;
    a[1..].copy_from_slice(&h.finalize().as_bytes()[..15]);
    a
}

pub(crate) fn mac_key(private: &[u8], public: &[u8]) -> Option<[u8; 32]> {
    let sk: [u8; 32] = private.try_into().ok()?;
    let pk: [u8; 32] = public.try_into().ok()?;
    let shared = x25519_dalek::StaticSecret::from(sk).diffie_hellman(&x25519_dalek::PublicKey::from(pk));
    let mut h = blake3::Hasher::new();
    h.update(b"yrl-spa-mac-key-v1");
    h.update(shared.as_bytes());
    Some(*h.finalize().as_bytes())
}

/// the client's side: one packet
pub fn build(client: &KeyPair, server_public: &[u8], service: u8, now: u64) -> Vec<u8> {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    build_with(client, server_public, service, now, nonce)
}

pub fn build_with(client: &KeyPair, server_public: &[u8], service: u8, now: u64, nonce: [u8; 16]) -> Vec<u8> {
    build_raw(client, server_public, service, now, nonce, virtual_ipv6(&client.public))
}

/// with any virtual address (for tests of what a careless or hostile sender could do; a proper client never calls this)
pub fn build_raw(client: &KeyPair, server_public: &[u8], service: u8, now: u64, nonce: [u8; 16], vip: [u8; 16]) -> Vec<u8> {
    let mut p = Vec::with_capacity(LEN);
    p.extend_from_slice(MAGIC);
    p.push(VERSION);
    p.extend_from_slice(&client_id(&client.public));
    p.extend_from_slice(&server_id(server_public));
    p.push(service);
    p.extend_from_slice(&now.to_be_bytes());
    p.extend_from_slice(&nonce);
    p.extend_from_slice(&vip);
    let key = mac_key(&client.private, server_public).expect("keys are 32 bytes");
    let mac = blake3::keyed_hash(&key, &p);
    p.extend_from_slice(mac.as_bytes());
    p
}
