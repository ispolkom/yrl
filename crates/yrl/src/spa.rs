//! Single Packet Authorization: one small datagram that asks the machine to let the sender's address try to reach the real YRL port for a short while.
//! It carries no trust. It opens no session, shows no banner, gets NO answer of any kind (so it cannot be used to reflect or amplify anything), and its only effect is a
//! temporary entry in the firewall's allow-set, made by the separate firewall program. After it, the real port still demands the full key + login handshake.
//!
//! Packet (94 bytes, fixed): `YSPA` ver(1) client_id(8) server_id(8) service(1) timestamp(8) nonce(16) virtual_ipv6(16) mac(32).
//! The mac is a keyed BLAKE3 over everything before it, keyed with a secret that only the device's private key and the server's public key (or the other way round) can make:
//! X25519(device private, server public) = X25519(server private, device public). No new key to manage: the keys that are already registered are the ones that count.
//! The server id is in the mac, so a packet for one server is useless at another. The address that is let through is the one the datagram really CAME FROM, never one written inside.
use crate::keys::{read_authorized, KeyPair};
use crate::spa_wire::mac_key;
pub use crate::spa_wire::{build, build_raw, build_with, client_id, server_id, virtual_ipv6, LEN, MAGIC, VERSION, SERVICE_WORK};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Mutex;

/// why a packet was not accepted - for the LOCAL journal only; nothing of it ever goes back to the sender
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reject {
    Size,
    Format,
    WrongServer,
    RateLimited,
    UnknownClient,
    ClockSkew,
    Replay,
    BadMac,
    VipMismatch,
    ServiceDisabled,
    CacheFull,
}

impl Reject {
    pub fn name(self) -> &'static str {
        match self {
            Reject::Size => "size",
            Reject::Format => "format",
            Reject::WrongServer => "wrong-server",
            Reject::RateLimited => "rate-limited",
            Reject::UnknownClient => "unknown-client",
            Reject::ClockSkew => "clock-skew",
            Reject::Replay => "replay",
            Reject::BadMac => "bad-signature",
            Reject::VipMismatch => "virtual-address-mismatch",
            Reject::ServiceDisabled => "service-disabled",
            Reject::CacheFull => "replay-cache-full",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Accepted {
    pub client_public: Vec<u8>,
    pub vip: [u8; 16],
    pub service: u8,
}

pub struct SpaConfig {
    /// accepted if the packet's time differs from ours by at most this many seconds
    pub window: u64,
    /// most packets from one source address per second before the rest are dropped without looking at them
    pub per_source_per_sec: u32,
    /// most packets of all per second
    pub global_per_sec: u32,
    pub max_replay_entries: usize,
    pub enabled_services: Vec<u8>,
}

impl Default for SpaConfig {
    fn default() -> Self {
        SpaConfig { window: 30, per_source_per_sec: 5, global_per_sec: 500, max_replay_entries: 100_000, enabled_services: vec![SERVICE_WORK] }
    }
}

struct Clients {
    map: HashMap<[u8; 8], Vec<u8>>,
    loaded: u64,
}

pub struct SpaVerifier {
    server: KeyPair,
    dir: PathBuf,
    cfg: SpaConfig,
    clients: Mutex<Clients>,
    /// (client id, nonce) -> when it may be forgotten
    replay: Mutex<HashMap<([u8; 8], [u8; 16]), u64>>,
    rate: Mutex<(u64, HashMap<IpAddr, u32>, u32)>,
    /// how many times the expensive check was done (tests: a packet that is dropped early must not cost one)
    pub mac_checks: AtomicU64,
}

impl SpaVerifier {
    pub fn new(server: KeyPair, dir: PathBuf, cfg: SpaConfig) -> SpaVerifier {
        SpaVerifier { server, dir, cfg, clients: Mutex::new(Clients { map: HashMap::new(), loaded: 0 }), replay: Mutex::new(HashMap::new()), rate: Mutex::new((0, HashMap::new(), 0)), mac_checks: AtomicU64::new(0) }
    }

    fn lookup(&self, id: &[u8; 8], now: u64) -> Option<Vec<u8>> {
        let mut c = self.clients.lock().unwrap();
        if c.loaded == 0 || now > c.loaded {
            // the list of devices is re-read at most once a second: a removed device stops being let in within a second
            c.map = read_authorized(&self.dir.join("authorized_keys")).into_iter().map(|a| (client_id(&a.public), a.public)).collect();
            c.loaded = now;
        }
        c.map.get(id).cloned()
    }

    /// `now` is the server's own clock in seconds
    pub fn verify(&self, bytes: &[u8], src: IpAddr, now: u64) -> Result<Accepted, Reject> {
        // 1. only things that cost nothing
        if bytes.len() != LEN {
            return Err(Reject::Size);
        }
        if &bytes[..4] != MAGIC || bytes[4] != VERSION {
            return Err(Reject::Format);
        }
        if bytes[13..21] != server_id(&self.server.public) {
            return Err(Reject::WrongServer);
        }
        {
            // everything together is limited before anything else is looked at
            let mut r = self.rate.lock().unwrap();
            if r.0 != now {
                *r = (now, HashMap::new(), 0);
            }
            r.2 += 1;
            if r.2 > self.cfg.global_per_sec {
                return Err(Reject::RateLimited);
            }
        }
        let cid: [u8; 8] = bytes[5..13].try_into().unwrap();
        let Some(client_pub) = self.lookup(&cid, now) else { return Err(Reject::UnknownClient) };
        {
            // a source is limited only for packets that name a device we know: whoever does not know a device id cannot use up that device's turns by faking its address
            let mut r = self.rate.lock().unwrap();
            if r.1.len() > 10_000 {
                return Err(Reject::RateLimited);
            }
            let n = r.1.entry(src).or_insert(0);
            *n += 1;
            if *n > self.cfg.per_source_per_sec {
                return Err(Reject::RateLimited);
            }
        }
        let ts = u64::from_be_bytes(bytes[22..30].try_into().unwrap());
        if ts.abs_diff(now) > self.cfg.window {
            return Err(Reject::ClockSkew);
        }
        let nonce: [u8; 16] = bytes[30..46].try_into().unwrap();
        let ttl_end = now + 2 * self.cfg.window + 10;
        {
            let mut rp = self.replay.lock().unwrap();
            if rp.get(&(cid, nonce)).is_some_and(|until| *until > now) {
                return Err(Reject::Replay);
            }
            if rp.len() >= self.cfg.max_replay_entries {
                rp.retain(|_, until| *until > now);
                if rp.len() >= self.cfg.max_replay_entries {
                    return Err(Reject::CacheFull); // full of live entries: refuse rather than forget
                }
            }
        }
        // 2. the one expensive thing
        self.mac_checks.fetch_add(1, SeqCst);
        let key = mac_key(&self.server.private, &client_pub).ok_or(Reject::BadMac)?;
        let want = blake3::keyed_hash(&key, &bytes[..LEN - 32]);
        if want != blake3::Hash::from_bytes(bytes[LEN - 32..].try_into().unwrap()) {
            return Err(Reject::BadMac);
        }
        let vip: [u8; 16] = bytes[46..62].try_into().unwrap();
        if vip != virtual_ipv6(&client_pub) {
            return Err(Reject::VipMismatch);
        }
        let service = bytes[21];
        if !self.cfg.enabled_services.contains(&service) {
            return Err(Reject::ServiceDisabled);
        }
        // only a packet that passed everything is remembered, so that garbage cannot fill the cache
        self.replay.lock().unwrap().insert((cid, nonce), ttl_end);
        Ok(Accepted { client_public: client_pub, vip, service })
    }
}
