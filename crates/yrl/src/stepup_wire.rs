//! Portable step-up operation and handshake wire format.
use crate::wire::WireError;
use std::time::Duration;

pub const STEPUP_BEGIN: u8 = 70;
pub const STEPUP_CHALLENGE: u8 = 71;
pub const STEPUP_PROOF: u8 = 72;
pub const STEPUP_RESULT: u8 = 73;
pub const FIDO_STEPUP_BEGIN: u8 = 74;
pub const FIDO_STEPUP_CHALLENGE: u8 = 75;
pub const FIDO_STEPUP_ASSERTION: u8 = 76;

pub const NOISE_XK: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2s";
pub const MAX_PHRASE: usize = 256;
pub const MIN_PHRASE: usize = 12;
pub const PENDING_LIFE: Duration = Duration::from_secs(30);
pub const CAP_LIFE: Duration = Duration::from_secs(60);
pub const MAX_PENDING: usize = 4;

pub const R_OK: u8 = 0;
/// wrong phrase, no right for the level, wrong device key, a level that does not fit the operation: all the same answer
pub const R_DENIED: u8 = 1;
pub const R_LOCKED: u8 = 2;
pub const R_EXPIRED: u8 = 3;
pub const R_UNKNOWN: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Level {
    Sudo,
    Root,
}

impl Level {
    pub fn code(self) -> u8 {
        match self {
            Level::Sudo => 1,
            Level::Root => 2,
        }
    }
    pub fn from_code(c: u8) -> Option<Level> {
        match c {
            1 => Some(Level::Sudo),
            2 => Some(Level::Root),
            _ => None,
        }
    }
    /// the right an account and a key must both carry to even try this level
    pub fn right(self) -> &'static str {
        match self {
            Level::Sudo => "sudo",
            Level::Root => "root",
        }
    }
}

/// the operations that need more than USER; a list of exact, typed things - never "run this command"
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// needs nothing; answers that the broker is alive
    Status,
    /// does nothing but report the level it was approved at (for tests of the whole chain)
    TestPrivileged(String),
    RestartService(String),
}

pub fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'@' | b'-'))
}

impl Op {
    /// the level this operation needs; None = none
    pub fn required(&self) -> Option<Level> {
        match self {
            Op::Status => None,
            Op::TestPrivileged(_) => Some(Level::Sudo),
            Op::RestartService(_) => Some(Level::Root),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let (k, arg): (u8, &str) = match self {
            Op::Status => (1, ""),
            Op::TestPrivileged(s) => (2, s),
            Op::RestartService(s) => (3, s),
        };
        let mut v = vec![k];
        v.extend_from_slice(&(arg.len() as u16).to_be_bytes());
        v.extend_from_slice(arg.as_bytes());
        v
    }
    pub fn decode(b: &[u8]) -> Result<Op, WireError> {
        if b.len() < 3 {
            return Err(WireError::Short);
        }
        let n = u16::from_be_bytes([b[1], b[2]]) as usize;
        if n > 64 {
            return Err(WireError::TooLarge);
        }
        if b.len() != 3 + n {
            return Err(WireError::Malformed);
        }
        let arg = std::str::from_utf8(&b[3..]).map_err(|_| WireError::Malformed)?.to_string();
        match b[0] {
            1 if arg.is_empty() => Ok(Op::Status),
            2 if arg.is_empty() || name_ok(&arg) => Ok(Op::TestPrivileged(arg)),
            3 if name_ok(&arg) => Ok(Op::RestartService(arg)),
            _ => Err(WireError::Malformed),
        }
    }
    pub fn digest(&self) -> [u8; 32] {
        *blake3::hash(&self.encode()).as_bytes()
    }
}

/// everything both sides mix into the handshake before it starts: what is being asked, for which request, from which executor
pub fn prologue(request_id: u64, level: Level, op: &Op, executor_public: &[u8]) -> Vec<u8> {
    let mut p = b"yrl-stepup-v1".to_vec();
    p.extend_from_slice(&request_id.to_be_bytes());
    p.push(level.code());
    p.extend_from_slice(&op.digest());
    p.extend_from_slice(executor_public);
    p
}

#[cfg(feature = "hybrid-signatures")]
pub(crate) fn proof_context(level: Level) -> crate::crypto_profile::Context {
    match level {
        Level::Sudo => crate::crypto_profile::Context::Executor,
        Level::Root => crate::crypto_profile::Context::Broker,
    }
}

pub(crate) fn hybrid_required(level: Level) -> bool {
    let setting = match level {
        Level::Sudo => "YRL_HYBRID_EXECUTOR_KEYS",
        Level::Root => "YRL_HYBRID_BROKER_KEYS",
    };
    std::env::var_os(setting).is_some()
}

pub(crate) fn proof_prologue(request_id: u64, level: Level, op: &Op, public: &[u8], hybrid: bool) -> Vec<u8> {
    let mut p = prologue(request_id, level, op, public);
    if hybrid {
        p.extend_from_slice(b"\0YRL Ed25519 ML-DSA step-up 1");
    }
    p
}

#[cfg(feature = "hybrid-signatures")]
pub(crate) fn hybrid_stepup_body(level: Level, handshake_hash: &[u8], device: &[u8], authority: &[u8], signer: u8) -> Vec<u8> {
    let mut bytes = b"YRL hybrid step-up proof v1\0".to_vec();
    bytes.extend_from_slice(&crate::hybrid_signature::PROFILE.to_be_bytes());
    bytes.push(proof_context(level) as u8);
    bytes.push(signer);
    bytes.extend_from_slice(handshake_hash);
    bytes.extend_from_slice(device);
    bytes.extend_from_slice(authority);
    bytes
}

pub(crate) fn proof_buffer(hybrid: bool) -> usize {
    if hybrid { 4096 } else { 512 }
}

/// BEGIN: `[request_id u64][level u8][op_len u16][op][noise message 1]`, exact
pub fn encode_begin(request_id: u64, level: Level, op: &Op, msg1: &[u8]) -> Vec<u8> {
    let o = op.encode();
    let mut v = request_id.to_be_bytes().to_vec();
    v.push(level.code());
    v.extend_from_slice(&(o.len() as u16).to_be_bytes());
    v.extend_from_slice(&o);
    v.extend_from_slice(msg1);
    v
}

pub fn decode_begin(b: &[u8]) -> Result<(u64, Level, Op, Vec<u8>), WireError> {
    if b.len() < 11 {
        return Err(WireError::Short);
    }
    let level = Level::from_code(b[8]).ok_or(WireError::Malformed)?;
    let n = u16::from_be_bytes([b[9], b[10]]) as usize;
    if n > 80 || b.len() < 11 + n + 1 {
        return Err(if n > 80 { WireError::TooLarge } else { WireError::Short });
    }
    let op = Op::decode(&b[11..11 + n])?;
    let msg1 = b[11 + n..].to_vec();
    if msg1.len() > 200 {
        return Err(WireError::TooLarge);
    }
    Ok((u64::from_be_bytes(b[..8].try_into().unwrap()), level, op, msg1))
}

/// CHALLENGE / PROOF: `[request_id u64][noise message]`
pub fn encode_msg(request_id: u64, msg: &[u8]) -> Vec<u8> {
    let mut v = request_id.to_be_bytes().to_vec();
    v.extend_from_slice(msg);
    v
}

pub fn decode_msg(b: &[u8]) -> Result<(u64, &[u8]), WireError> {
    decode_proof_msg(b, false)
}

pub(crate) fn decode_proof_msg(b: &[u8], hybrid: bool) -> Result<(u64, &[u8]), WireError> {
    if b.len() < 9 {
        return Err(WireError::Short);
    }
    let max = if hybrid { proof_buffer(true) } else { 400 };
    if b.len() > 8 + max {
        return Err(WireError::TooLarge);
    }
    Ok((u64::from_be_bytes(b[..8].try_into().unwrap()), &b[8..]))
}

/// RESULT: `[request_id u64][status u8][text]`
pub fn encode_result(request_id: u64, status: u8, text: &str) -> Vec<u8> {
    let mut v = request_id.to_be_bytes().to_vec();
    v.push(status);
    v.extend_from_slice(text.as_bytes());
    v
}

pub fn decode_result(b: &[u8]) -> Result<(u64, u8, String), WireError> {
    if b.len() < 9 {
        return Err(WireError::Short);
    }
    Ok((u64::from_be_bytes(b[..8].try_into().unwrap()), b[8], String::from_utf8_lossy(&b[9..]).into_owned()))
}
