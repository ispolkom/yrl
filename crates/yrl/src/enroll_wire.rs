//! Portable enrollment request format and public-key fingerprint.

pub const ENROLL: u8 = 80;
pub const ENROLL_OK: u8 = 81;
pub const ENROLL_FAIL: u8 = 82;

pub(crate) const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// what both people read aloud and compare: the first 15 bytes of a hash of the key, in five groups
pub fn fingerprint(public: &[u8]) -> String {
    let h = blake3::hash(public);
    let b = h.as_bytes();
    let mut s = String::new();
    for i in 0..5 {
        let v = u32::from_be_bytes([0, b[i * 3], b[i * 3 + 1], b[i * 3 + 2]]);
        let mut g = String::new();
        for k in 0..4 {
            g.push(ALPHABET[((v >> (5 * k)) & 31) as usize] as char);
        }
        if i > 0 {
            s.push('-');
        }
        s.push_str(&g);
    }
    s
}

/// `[code_len u8][code][label_len u8][label]`, exact
pub fn encode_request(code: &str, label: &str) -> Result<Vec<u8>, crate::wire::WireError> {
    if code.is_empty() || code.len() > 32 || !label_ok(label) {
        return Err(crate::wire::WireError::TooLarge);
    }
    let mut v = vec![code.len() as u8];
    v.extend_from_slice(code.as_bytes());
    v.push(label.len() as u8);
    v.extend_from_slice(label.as_bytes());
    Ok(v)
}

pub fn decode_request(b: &[u8]) -> Result<(String, String), crate::wire::WireError> {
    use crate::wire::WireError::*;
    let n = *b.first().ok_or(Short)? as usize;
    if n == 0 || n > 32 || b.len() < 2 + n {
        return Err(if n > 32 { TooLarge } else { Short });
    }
    let m = b[1 + n] as usize;
    if b.len() != 2 + n + m {
        return Err(Malformed);
    }
    let code = std::str::from_utf8(&b[1..1 + n]).map_err(|_| Malformed)?.to_string();
    let label = std::str::from_utf8(&b[2 + n..]).map_err(|_| Malformed)?.to_string();
    if !label_ok(&label) {
        return Err(Malformed);
    }
    Ok((code, label))
}

pub fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 32 && l.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}
