// src/netlayer/encryption.rs
//! Session Encryption
//! ===================
//!
//! ECDH key exchange and AES-256-GCM encryption for peer sessions

use crate::util::HashId;
use crate::netlayer::peer::PeerInfo;
use std::collections::HashMap;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use rand::Rng;
use rand::RngCore;
use rand::SeedableRng;
use sha2::Digest;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};

/// Local X25519 key pair
///
/// Stores reusable secret for consistent ECDH
#[derive(Clone)]
pub struct LocalX25519 {
    pub public: [u8; 32],
    secret_bytes: [u8; 32],  // Seed for reusable secret
}

impl Default for LocalX25519 {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalX25519 {
    /// Generate new X25519 key pair with deterministic seed
    pub fn new() -> Self {
        // Generate random seed
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);

        // Use hash of seed as entropy for EphemeralSecret
        let mut hasher = sha2::Sha256::new();
        hasher.update(&seed);
        let hashed_seed = hasher.finalize();

        // Create deterministic RNG from hashed seed
        let mut rng = rand::rngs::StdRng::from_seed(hashed_seed.into());
        let secret = EphemeralSecret::random_from_rng(&mut rng);
        let public = PublicKey::from(&secret).to_bytes();

        println!("[encryption] Generated X25519 key pair (deterministic)");
        println!("[encryption] Public key: {}", hex::encode(&public[..8]));

        Self { public, secret_bytes: seed }
    }

    /// Get public key
    pub fn get_public(&self) -> [u8; 32] {
        self.public
    }

    /// Perform ECDH with remote public key (deterministic)
    pub fn diffie_hellman(&self, remote_public: &[u8; 32]) -> SharedSecret {
        // Hash stored seed to get same secret
        let mut hasher = sha2::Sha256::new();
        hasher.update(&self.secret_bytes);
        let hashed_seed = hasher.finalize();

        // Recreate deterministic RNG from hashed seed
        let mut rng = rand::rngs::StdRng::from_seed(hashed_seed.into());
        let secret = EphemeralSecret::random_from_rng(&mut rng);

        // Convert bytes to PublicKey
        let remote_key = PublicKey::from(*remote_public);

        // Compute shared secret (will be same each time with same peer)
        let shared_secret = secret.diffie_hellman(&remote_key);

        println!("[encryption] ECDH shared secret computed");

        shared_secret
    }
}

/// Session key derived from ECDH shared secret
#[derive(Clone)]
pub struct SessionKey {
    key: [u8; 32],
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey([REDACTED])")
    }
}

/// Session with versioning to prevent replay attacks
#[derive(Clone, Debug)]
pub struct Session {
    pub node_id: HashId,
    pub key: SessionKey,
    pub version: u64,
    pub created_at: u128,
    pub last_used: u128,
    pub seen_nonces: Vec<[u8; 12]>,  // Anti-replay: store recently seen nonces
}

impl Session {
    pub fn new(node_id: HashId, key: SessionKey, version: u64) -> Self {
        let now = now_millis();
        Self {
            node_id,
            key,
            version,
            created_at: now,
            last_used: now,
            seen_nonces: Vec::new(),
        }
    }

    pub fn touch(&mut self) {
        self.last_used = now_millis();
    }
    
    /// Check if nonce has been seen before (anti-replay)
    pub fn check_and_add_nonce(&mut self, nonce: &[u8; 12]) -> bool {
        if self.seen_nonces.contains(nonce) {
            return false;
        }
        self.seen_nonces.push(*nonce);
        // Keep only last 1024 nonces (sliding window)
        if self.seen_nonces.len() > 1024 {
            self.seen_nonces.remove(0);
        }
        true
    }

    pub fn age_ms(&self) -> u128 {
        now_millis().saturating_sub(self.created_at)
    }

    pub fn idle_ms(&self) -> u128 {
        now_millis().saturating_sub(self.last_used)
    }

    /// Create AES-256-GCM cipher
    pub fn aes(&self) -> Aes256Gcm {
        self.key.aes()
    }

    /// Legacy diagnostic API. Raw key bytes must never be returned for logging.
    /// Use the peer ID and local session version to correlate diagnostics.
    pub fn key_hash(&self) -> String {
        "[REDACTED]".to_owned()
    }
}

fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

impl SessionKey {
    /// Derive session key from shared secret using HKDF-SHA256
    pub fn derive(shared_secret: &SharedSecret) -> Self {
        use sha2::Sha256;
        use hkdf::Hkdf;

        // Extract shared secret bytes
        let ikm = shared_secret.as_bytes();

        // HKDF with SHA-256
        let hk = Hkdf::<Sha256>::new(None, ikm);

        // Derive 32-byte key
        let mut key = [0u8; 32];
        hk.expand(b"YANDI session key", &mut key)
            .expect("HKDF expansion should not fail");

        Self { key }
    }

    /// Create AES-256-GCM cipher
    pub fn aes(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key).unwrap()
    }
}

/// Encryption manager for peer sessions
///
/// Manages:
/// - Local X25519 key pair
/// - Session keys for each peer (with versioning)
/// - Encryption/decryption operations
#[derive(Clone)]
pub struct EncryptionManager {
    pub local_keys: LocalX25519,
    our_id: HashId,  // Our node_id for sender_id in packet header
    sessions: HashMap<HashId, Session>,
    session_counter: u64,
}

impl Default for EncryptionManager {
    fn default() -> Self {
        // Generate random node_id for Default (used in tests only)
        let mut our_id = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut our_id);
        Self::new(HashId(our_id))
    }
}

impl EncryptionManager {
    /// Create new encryption manager
    pub fn new(our_id: HashId) -> Self {
        println!("[encryption] Initializing EncryptionManager");

        Self {
            local_keys: LocalX25519::new(),
            our_id,
            sessions: HashMap::new(),
            session_counter: 0,
        }
    }

    /// Handle key exchange with peer
    ///
    /// Called after Hello packet exchange to establish session key
    /// Handle key exchange with peer (with duplicate protection)
    ///
    /// Called after Hello packet exchange to establish session key
    /// Returns error if session already exists and is too fresh (replay protection)
    pub fn handle_key_exchange(&mut self, peer: &PeerInfo, remote_public: &[u8; 32]) -> Result<u64, String> {
        println!("[encryption] Handling key exchange with peer: {}", hex::encode(&peer.id.0[..8]));

        // Ключ — из постоянных на время работы ключей обеих сторон, поэтому встречное знакомство даёт тот же ключ.
        // Тот же ключ — сессия остаётся как есть; другой ключ — сосед перезапустился: принимаем сразу. Раньше новый ключ
        // 5 минут отвергался как «дубликат», и все пакеты перезапущенного соседа не расшифровывались (найдено на тренировочной
        // сети). Повтор старых приветствий отсекается раньше (подпись, время и одноразовые номера приветствий).
        let shared_secret = self.local_keys.diffie_hellman(remote_public);
        let session_key = SessionKey::derive(&shared_secret);
        if let Some(existing) = self.sessions.get_mut(&peer.id) {
            if existing.key.key == session_key.key {
                existing.touch();
                return Ok(existing.version);
            }
            println!("[encryption] 🔄 peer {} re-keyed (restarted) — new session", hex::encode(&peer.id.0[..8]));
        }

        // Increment session counter
        self.session_counter += 1;
        let version = self.session_counter;

        // Create and store session with version
        let session = Session::new(peer.id, session_key, version);
        self.sessions.insert(peer.id, session);

        println!("[encryption] ✅ Session v{} established with peer: {}", version, hex::encode(&peer.id.0[..8]));

        Ok(version)
    }

    /// Check if session exists for peer
    pub fn has_session(&self, peer: &PeerInfo) -> bool {
        self.sessions.contains_key(&peer.id)
    }

    /// 🔐 Hardening Step 2: восстановить session-key напрямую (без ECDH-handshake'а),
    /// например после успешного resume по 0xC0/0xC1. Если уже есть сессия — заменим.
    /// Возвращает новую version-метку. Используется когда session-key был сохранён
    /// в SessionToken и pair'инг нужно «оживить» после рестарта.
    pub fn restore_session(&mut self, peer_id: HashId, session_key: [u8; 32]) -> u64 {
        self.session_counter += 1;
        let version = self.session_counter;
        let key = SessionKey { key: session_key };
        let session = Session::new(peer_id, key, version);
        let replacing = self.sessions.insert(peer_id, session).is_some();
        println!(
            "[encryption] 🔁 restore_session v{} for peer {} ({})",
            version,
            hex::encode(&peer_id.0[..8]),
            if replacing { "replacing" } else { "fresh" }
        );
        version
    }

    /// Hardening Step 2: извлечь session-key (32B) для peer'а, если сессия активна.
    /// Используется чтобы анкорить session_key в SessionToken после ECDH-handshake'а.
    pub fn session_key_bytes(&self, peer_id: HashId) -> Option<[u8; 32]> {
        self.sessions.get(&peer_id).map(|s| s.key.key)
    }

    /// Encrypt data for peer
    ///
    /// Returns: [nonce:12][encrypted_data][auth_tag:16]
    pub fn encrypt(&self, peer: &PeerInfo, data: &[u8]) -> Result<Vec<u8>, String> {
        let session = self.sessions.get(&peer.id)
            .ok_or_else(|| format!("No session for peer: {}", hex::encode(&peer.id.0[..8])))?;

        let cipher = session.aes();

        // Generate random nonce (12 bytes)
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Add smart padding BEFORE encryption (only for small packets)
        // Small packets (< 64 bytes): add 8-32 bytes padding
        // Large packets (>= 64 bytes): minimal padding (0-8 bytes)
        let mut padded_data = data.to_vec();
        let (min_pad, max_pad) = if data.len() < 64 {
            (8, 32)  // Significant padding for small packets
        } else {
            (0, 8)   // Minimal padding for large packets
        };
        let padding_size = if min_pad == 0 && max_pad == 0 {
            0
        } else {
            rand::thread_rng().gen_range(min_pad..=max_pad)
        };
        if padding_size > 0 {
            padded_data.extend(std::iter::repeat(0u8).take(padding_size));
        }


        // Encrypt data WITH padding
        let encrypted = cipher.encrypt(nonce, &padded_data[..])
            .map_err(|e| format!("Encryption failed: {}", e))?;

        // NEW FORMAT: [sender_id:32][nonce:12][encrypted_data][tag:16]
        // sender_id is OUR ID (PLAINTEXT) so receiver can find our session
        let mut out = Vec::with_capacity(32 + 12 + encrypted.len());

        // 1. Prepend sender_id = OUR ID (PLAINTEXT - not encrypted)
        out.extend_from_slice(&self.our_id.0);

        // 2. Prepend nonce
        out.extend_from_slice(&nonce_bytes);

        // 3. Append encrypted data (includes auth tag)
        out.extend_from_slice(&encrypted);

        // Silent logging for heartbeat (check message type)
        let is_heartbeat = data.len() >= 1 && (data[0] == 0x01 || data[0] == 0x02);
        if !is_heartbeat {
            println!("[encryption] Encrypted {} bytes for peer: {}, v={}",
                     data.len(), hex::encode(&peer.id.0[..8]), session.version);
        }

        Ok(out)
    }

    /// Decrypt data from peer
    ///
    /// New format: [sender_id:32][nonce:12][encrypted_data][auth_tag:16]
    /// sender_id is PLAINTEXT and is the SENDER'S ID (who encrypted the packet)
    pub fn decrypt(&mut self, peer: &PeerInfo, data: &[u8]) -> Result<Vec<u8>, String> {
        // New format: [sender_id:32][nonce:12][encrypted_data][tag:16]
        if data.len() < 32 + 12 {
            return Err("Encrypted data too short (missing sender_id or nonce)".to_string());
        }

        // Extract sender_id from packet (PLAINTEXT header)
        let mut sender_id_bytes = [0u8; 32];
        sender_id_bytes.copy_from_slice(&data[..32]);
        let packet_sender_id = HashId(sender_id_bytes);

        // Verify: the sender_id in packet should match peer.id (who we expect it from)
        if peer.id != packet_sender_id {
            return Err(format!("Sender ID mismatch: expected {}, got {}",
                hex::encode(&peer.id.0[..8]),
                hex::encode(&packet_sender_id.0[..8])
            ));
        }

        // Split nonce and ciphertext (skip sender_id:32)
        let encrypted_part = &data[32..];
        let (nonce_bytes, ciphertext) = encrypted_part.split_at(12);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce_bytes);
        let nonce = Nonce::from_slice(nonce_bytes);

        let session = self.sessions.get_mut(&peer.id)
            .ok_or_else(|| format!("No session for peer: {}", hex::encode(&peer.id.0[..8])))?;

        let cipher = session.aes();

        // Decrypt data
        let decrypted = cipher.decrypt(nonce, ciphertext)
            .map_err(|e| format!("Decryption failed: {}", e))?;

        // Node Identity Binding Fix — Barrier 4 (session-layer replay).
        // See decrypt_by_peer_id() for the full rationale — same fix,
        // same previously-dead check_and_add_nonce() mechanism.
        if !session.check_and_add_nonce(&nonce_arr) {
            return Err(format!("REPLAY: nonce already seen for peer {}", hex::encode(&peer.id.0[..8])));
        }

        // Silent logging for heartbeat (check message type)
        let is_heartbeat = decrypted.len() >= 1 && (decrypted[0] == 0x01 || decrypted[0] == 0x02);
        if !is_heartbeat {
            println!("[encryption] Decrypted {} bytes from peer: {}",
                     decrypted.len(), hex::encode(&peer.id.0[..8]));
        }

        Ok(decrypted)
    }

    /// Extract sender_id from encrypted packet header
    ///
    /// Returns sender_id from the packet without decrypting
    /// Packet format: [sender_id:32][nonce:12][encrypted_data][tag:16]
    pub fn extract_peer_id(data: &[u8]) -> Result<HashId, String> {
        if data.len() < 32 {
            return Err("Packet too short to extract sender_id".to_string());
        }
        let mut sender_id_bytes = [0u8; 32];
        sender_id_bytes.copy_from_slice(&data[..32]);
        Ok(HashId(sender_id_bytes))
    }

    /// Decrypt data by sender_id lookup
    ///
    /// Extracts sender_id from packet, looks up sender in sessions, decrypts
    /// This is the preferred method for decrypting incoming packets
    pub fn decrypt_by_peer_id(&mut self, data: &[u8]) -> Result<(HashId, Vec<u8>), String> {
        // Extract sender_id from packet header
        let sender_id = Self::extract_peer_id(data)?;

        // Split nonce and ciphertext (skip sender_id:32)
        if data.len() < 32 + 12 {
            return Err("Encrypted data too short (missing nonce)".to_string());
        }
        let encrypted_part = &data[32..];
        let (nonce_bytes, ciphertext) = encrypted_part.split_at(12);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce_bytes);
        let nonce = Nonce::from_slice(nonce_bytes);

        // Check if we have a session for this sender
        let session = self.sessions.get_mut(&sender_id)
            .ok_or_else(|| format!("No session for sender_id: {}", hex::encode(&sender_id.0[..8])))?;

        let cipher = session.aes();

        // Decrypt data
        let decrypted = cipher.decrypt(nonce, ciphertext)
            .map_err(|e| format!("Decryption failed for sender {}: {}",
                hex::encode(&sender_id.0[..8]), e))?;

        // Node Identity Binding Fix — Barrier 4 (session-layer replay).
        // The AEAD tag proves this ciphertext is authentic and unmodified —
        // it does NOT prove it was sent just now rather than captured once
        // and resent later. `Session::check_and_add_nonce` already existed
        // for exactly this but was never called anywhere in the codebase;
        // every message type routed through this decrypt path (chat, DHT,
        // peer-exchange gossip, proxy/tunnel data, etc.) was silently
        // replayable. Checked only AFTER a successful decrypt, so a
        // sliding window fills with real, authenticated nonces only — an
        // attacker without the session key can't waste it with garbage.
        if !session.check_and_add_nonce(&nonce_arr) {
            return Err(format!("REPLAY: nonce already seen for sender {}", hex::encode(&sender_id.0[..8])));
        }

        // Silent logging for heartbeat
        let is_heartbeat = decrypted.len() >= 1 && (decrypted[0] == 0x01 || decrypted[0] == 0x02);
        if !is_heartbeat {
            println!("[encryption] Decrypted {} bytes from: {}, v={}",
                     decrypted.len(), hex::encode(&sender_id.0[..8]), session.version);
        }

        Ok((sender_id, decrypted))
    }

    /// Remove stale sessions (idle for more than 5 minutes)
    pub fn cleanup_stale_sessions(&mut self) {
        let now = now_millis();
        let mut removed = 0;
        self.sessions.retain(|node_id, session| {
            let idle = session.idle_ms();
            if idle > 300_000 {  // 5 минут
                println!("[encryption] 🧹 Cleanup: removing session v{} for {} (idle={}ms)",
                    session.version, hex::encode(&node_id.0[..8]), idle);
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed > 0 {
            println!("[encryption] 🧹 Cleanup complete: removed {} sessions, {} active",
                removed, self.sessions.len());
        }
    }

    /// Remove session for peer
    pub fn remove_session(&mut self, peer: &PeerInfo) {
        self.sessions.remove(&peer.id);
        println!("[encryption] Session removed for peer: {}", hex::encode(&peer.id.0[..8]));
    }

    /// Get session count
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

/// Simple encryption function for direct use (e.g., in privacy tunnels)
pub fn encrypt_data(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut encrypted = cipher.encrypt(nonce, data)
        .map_err(|_| "Encryption failed")?;

    // Prepend nonce
    let mut result = nonce_bytes.to_vec();
    result.append(&mut encrypted);

    Ok(result)
}

/// Simple decryption function for direct use
pub fn decrypt_data(encrypted_data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    if encrypted_data.len() < 12 {
        return Err("Encrypted data too short".to_string());
    }

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));

    let (nonce_bytes, ciphertext) = encrypted_data.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher.decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed".to_string())
        .map(|v| v.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Сосед перезапустился (новый ключ): новая сессия принимается сразу; повтор того же приветствия — та же сессия; встречное
    /// знакомство — один и тот же ключ у обоих.
    #[test]
    fn a_restarted_peer_is_accepted_at_once_and_repeats_keep_the_session() {
        let (a_id, b_id) = (HashId([1; 32]), HashId([2; 32]));
        let (pa, pb) = (PeerInfo::new(a_id, "a"), PeerInfo::new(b_id, "b"));
        let mut a = EncryptionManager::new(a_id);
        let b = EncryptionManager::new(b_id);
        let v1 = a.handle_key_exchange(&pb, &b.local_keys.public).unwrap();
        assert_eq!(a.handle_key_exchange(&pb, &b.local_keys.public).unwrap(), v1, "the same hello again keeps the session");
        let mut b = b;
        b.handle_key_exchange(&pa, &a.local_keys.public).unwrap();
        // (основная связь добавляет нули-заполнитель и не снимает их — форматы пакетов сами знают свою длину)
        let unpad = |v: Vec<u8>| { let n = v.iter().rposition(|&x| x != 0).map(|i| i + 1).unwrap_or(0); v[..n].to_vec() };
        let ct = a.encrypt(&pb, b"crossing is fine").unwrap();
        assert_eq!(unpad(b.decrypt(&pa, &ct).unwrap()), b"crossing is fine");
        // B перезапустился: новые ключи — A принимает сразу, без пятиминутного отказа
        let mut b2 = EncryptionManager::new(b_id);
        let v2 = a.handle_key_exchange(&pb, &b2.local_keys.public).unwrap();
        assert!(v2 > v1);
        b2.handle_key_exchange(&pa, &a.local_keys.public).unwrap();
        let ct = b2.encrypt(&pa, b"after restart").unwrap();
        assert_eq!(unpad(a.decrypt(&pb, &ct).unwrap()), b"after restart");
    }

    #[test]
    fn test_local_x25519_generation() {
        let key = LocalX25519::new();
        assert_eq!(key.public.len(), 32);
    }

    #[test]
    fn test_session_establishment() {
        let (a_id, b_id, other_id) = (HashId([1; 32]), HashId([2; 32]), HashId([3; 32]));
        let peer_a = PeerInfo::new(a_id, "127.0.0.1:9000");
        let peer_b = PeerInfo::new(b_id, "127.0.0.1:9001");
        let other_peer = PeerInfo::new(other_id, "127.0.0.1:9002");

        let mut manager_a = EncryptionManager::new(a_id);
        let mut manager_b = EncryptionManager::new(b_id);
        let other = EncryptionManager::new(other_id);

        // Give B a different session history: version counters are local.
        manager_b
            .handle_key_exchange(&other_peer, &other.local_keys.public)
            .expect("B must establish its unrelated session");

        let version_a = manager_a
            .handle_key_exchange(&peer_b, &manager_b.local_keys.public)
            .expect("A must establish a session with B");
        let version_b = manager_b
            .handle_key_exchange(&peer_a, &manager_a.local_keys.public)
            .expect("B must establish a session with A");

        let session_a = manager_a.sessions.get(&b_id).expect("A must store B's session");
        let session_b = manager_b.sessions.get(&a_id).expect("B must store A's session");
        assert_eq!(version_a, session_a.version);
        assert_eq!(version_b, session_b.version);
        assert_ne!(version_a, version_b, "different local session histories");
        // Use a boolean assertion so a failure does not print the key bytes.
        assert!(
            session_a.key.key == session_b.key.key,
            "both peers must derive the same session key"
        );
    }

    #[test]
    fn test_restore_session_round_trip() {
        // Hardening Step 2: store→restore→encrypt→decrypt without ECDH.
        use crate::core::NodeIdentity;
        let identity_a = NodeIdentity::new();
        let identity_b = NodeIdentity::new();
        let mut manager_a = EncryptionManager::new(identity_a.node_id());
        let mut manager_b = EncryptionManager::new(identity_b.node_id());

        // 1. Эстаблишим session обычным путём чтобы получить session-key.
        let peer_b = PeerInfo::new(identity_b.node_id(), "127.0.0.1:9001");
        let peer_a = PeerInfo::new(identity_a.node_id(), "127.0.0.1:9000");
        manager_a.handle_key_exchange(&peer_b, &manager_b.local_keys.public).unwrap();
        manager_b.handle_key_exchange(&peer_a, &manager_a.local_keys.public).unwrap();

        // 2. Сохраняем session_key (как будто пишем в SessionToken).
        let stored_key_a = manager_a.session_key_bytes(identity_b.node_id()).unwrap();
        let stored_key_b = manager_b.session_key_bytes(identity_a.node_id()).unwrap();
        assert_eq!(stored_key_a, stored_key_b, "session-key должен быть симметричен");

        // 3. Симуляция рестарта: пересоздаём manager'ы (теряем in-memory state).
        let mut manager_a2 = EncryptionManager::new(identity_a.node_id());
        let mut manager_b2 = EncryptionManager::new(identity_b.node_id());

        // 4. Restore через сохранённый key — без ECDH.
        manager_a2.restore_session(identity_b.node_id(), stored_key_a);
        manager_b2.restore_session(identity_a.node_id(), stored_key_b);

        // 5. Encrypt на A → decrypt на B.
        // (decrypt возвращает данные с trailing-padding'ом — это baseline-quirk
        // EncryptionManager'а, разбирается в Step 9. Сравниваем префикс.)
        let plaintext = b"resumed-after-restart";
        let enc = manager_a2.encrypt(&peer_b, plaintext).unwrap();
        let dec = manager_b2.decrypt(&peer_a, &enc).unwrap();
        assert!(dec.len() >= plaintext.len());
        assert_eq!(&dec[..plaintext.len()], plaintext.as_slice());
    }

    #[test]
    fn test_encryption_decryption() {
        // Step 9 fix: encrypt() добавляет случайный padding (8..32 байт для коротких
        // payload'ов; 0..8 для длинных) ДО шифрования, но decrypt() padding не стрипит.
        // Это сознательное упрощение анти-fingerprint'а (см. encrypt()), убрать его
        // прямо в decrypt'е нельзя без потери совместимости с уже работающими callsite'ами.
        // Поэтому тест сравнивает префикс decrypted ==  plaintext (zero-padding
        // приходит после нашего payload'а).
        use crate::core::NodeIdentity;

        let identity_a = NodeIdentity::new();
        let identity_b = NodeIdentity::new();

        let mut manager_a = EncryptionManager::new(identity_a.node_id());
        let mut manager_b = EncryptionManager::new(identity_b.node_id());

        let peer_a = PeerInfo::new(identity_a.node_id(), "127.0.0.1:9000");
        let peer_b = PeerInfo::new(identity_b.node_id(), "127.0.0.1:9001");

        // Establish sessions
        manager_a.handle_key_exchange(&peer_b, &manager_b.local_keys.public).unwrap();
        manager_b.handle_key_exchange(&peer_a, &manager_a.local_keys.public).unwrap();

        // Encrypt from A to B
        let plaintext = b"Hello, encrypted world!";
        let encrypted = manager_a.encrypt(&peer_b, plaintext).unwrap();

        // Decrypt on B
        let decrypted = manager_b.decrypt(&peer_a, &encrypted).unwrap();

        // decrypted = plaintext + zero-padding (8..32 байт).
        assert!(decrypted.len() >= plaintext.len());
        assert_eq!(&decrypted[..plaintext.len()], plaintext.as_slice());
        // Хвост — нули (padding).
        assert!(decrypted[plaintext.len()..].iter().all(|&b| b == 0));
    }

    /// Node Identity Binding Fix — Barrier 4 live exploit + regression test.
    /// A captured, real ciphertext (byte-for-byte, real AEAD tag) resent
    /// later must be rejected as a replay, not decrypted and processed a
    /// second time. Before this fix, `decrypt_by_peer_id`/`decrypt` never
    /// called the already-existing `Session::check_and_add_nonce`, so any
    /// message on this channel (chat/DHT/gossip/proxy/tunnel data — every
    /// production caller) was silently replayable.
    #[test]
    fn replayed_ciphertext_is_rejected_but_fresh_messages_still_work() {
        use crate::core::NodeIdentity;

        let identity_a = NodeIdentity::new();
        let identity_b = NodeIdentity::new();

        let mut manager_a = EncryptionManager::new(identity_a.node_id());
        let mut manager_b = EncryptionManager::new(identity_b.node_id());

        let peer_a = PeerInfo::new(identity_a.node_id(), "127.0.0.1:9000");
        let peer_b = PeerInfo::new(identity_b.node_id(), "127.0.0.1:9001");

        manager_a.handle_key_exchange(&peer_b, &manager_b.local_keys.public).unwrap();
        manager_b.handle_key_exchange(&peer_a, &manager_a.local_keys.public).unwrap();

        // A real message, encrypted once by A — this is the "captured packet".
        let captured = manager_a.encrypt(&peer_b, b"transfer: 1 hour to bob").unwrap();

        // First delivery: B accepts it, exactly as normal.
        let first = manager_b.decrypt_by_peer_id(&captured);
        assert!(first.is_ok(), "the real, first delivery must be accepted");

        // An attacker (or a dropped-and-retried network path) resends the
        // exact same bytes later. Must now be rejected, not processed again.
        let replay = manager_b.decrypt_by_peer_id(&captured);
        assert!(
            replay.is_err(),
            "REPLAY SUCCEEDED: the exact same ciphertext was decrypted and accepted twice"
        );
        assert!(
            replay.unwrap_err().contains("REPLAY"),
            "rejection must be attributed to replay detection, not some other failure"
        );

        // A genuinely NEW message (fresh random nonce from encrypt()) from
        // the same real peer must still go through normally — the fix must
        // not break ordinary continued conversation.
        let second_real = manager_a.encrypt(&peer_b, b"transfer: 1 hour to alice").unwrap();
        assert_ne!(captured, second_real, "two calls to encrypt() must use different nonces");
        let second = manager_b.decrypt_by_peer_id(&second_real);
        assert!(second.is_ok(), "a genuinely new message must still be accepted");
    }
}
