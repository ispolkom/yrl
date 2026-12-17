//! Frames inside the encrypted channel: `[kind u8][stream u32][payload]`. Parsing is bounded: nothing is allocated from a declared length before it is checked.
pub const MAX_FRAME: usize = 65_519;
pub(crate) const FRAME_HEADER_LEN: usize = 5;
pub const MAX_ARGS: usize = 256;
pub const MAX_ARG_LEN: usize = 4096;

pub const PING: u8 = 0;
pub const PONG: u8 = 1;
pub const EXEC_REQ: u8 = 2;
pub const STDOUT: u8 = 3;
pub const STDERR: u8 = 4;
pub const EXIT: u8 = 5;
pub const ERROR: u8 = 6;
pub const CLOSE: u8 = 7;
pub const OP_STATUS: u8 = 17;
pub const OP_STATUS_RESULT: u8 = 18;
pub const OP_ACCEPTED: u8 = 19;
pub const OP_RESULT_ACK: u8 = 26;

pub const E_OPERATION_RECORDED: u16 = 30;
pub const E_OPERATION_JOURNAL: u16 = 31;
pub const E_SESSION_LOST: u16 = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    Short,
    TooLarge,
    Malformed,
}

impl Frame {
    pub fn new(kind: u8, stream: u32, payload: Vec<u8>) -> Frame {
        Frame { kind, stream, payload }
    }
    pub(crate) fn encoded_len(&self) -> Result<usize, WireError> {
        FRAME_HEADER_LEN.checked_add(self.payload.len()).filter(|n| *n <= MAX_FRAME).ok_or(WireError::TooLarge)
    }
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut v = Vec::with_capacity(self.encoded_len()?);
        v.push(self.kind);
        v.extend_from_slice(&self.stream.to_be_bytes());
        v.extend_from_slice(&self.payload);
        Ok(v)
    }
    /// Encode a frame directly from borrowed payload segments.
    pub(crate) fn encode_parts(kind: u8, stream: u32, parts: &[&[u8]]) -> Result<Vec<u8>, WireError> {
        let size = parts.iter().try_fold(FRAME_HEADER_LEN, |len, part| {
            len.checked_add(part.len()).filter(|n| *n <= MAX_FRAME).ok_or(WireError::TooLarge)
        })?;
        let mut bytes = Vec::with_capacity(size);
        bytes.push(kind);
        bytes.extend_from_slice(&stream.to_be_bytes());
        for part in parts {
            bytes.extend_from_slice(part);
        }
        Ok(bytes)
    }
    pub fn decode(b: &[u8]) -> Result<Frame, WireError> {
        if b.len() < 5 {
            return Err(WireError::Short);
        }
        if b.len() > MAX_FRAME {
            return Err(WireError::TooLarge);
        }
        Ok(Frame { kind: b[0], stream: u32::from_be_bytes(b[1..5].try_into().unwrap()), payload: b[5..].to_vec() })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecReq {
    pub request_id: u64,
    pub timeout_ms: u32,
    pub argv: Vec<Vec<u8>>,
}

pub(crate) fn encode_exec_args<'a>(
    request_id: u64,
    timeout_ms: u32,
    argv: impl ExactSizeIterator<Item = &'a [u8]> + Clone,
) -> Result<Vec<u8>, WireError> {
    let count = argv.len();
    if count == 0 || count > MAX_ARGS {
        return Err(WireError::TooLarge);
    }
    let size = argv.clone().try_fold(14usize, |size, arg| {
        if arg.len() > MAX_ARG_LEN || size + 2 + arg.len() > MAX_FRAME - FRAME_HEADER_LEN {
            return Err(WireError::TooLarge);
        }
        Ok(size + 2 + arg.len())
    })?;
    let mut v = Vec::with_capacity(size);
    v.extend_from_slice(&request_id.to_be_bytes());
    v.extend_from_slice(&timeout_ms.to_be_bytes());
    v.extend_from_slice(&(count as u16).to_be_bytes());
    for a in argv {
        v.extend_from_slice(&(a.len() as u16).to_be_bytes());
        v.extend_from_slice(a);
    }
    Ok(v)
}

impl ExecReq {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        encode_exec_args(self.request_id, self.timeout_ms, self.argv.iter().map(Vec::as_slice))
    }

    pub fn decode(b: &[u8]) -> Result<ExecReq, WireError> {
        if b.len() < 14 {
            return Err(WireError::Short);
        }
        let request_id = u64::from_be_bytes(b[0..8].try_into().unwrap());
        let timeout_ms = u32::from_be_bytes(b[8..12].try_into().unwrap());
        let argc = u16::from_be_bytes(b[12..14].try_into().unwrap()) as usize;
        if argc == 0 || argc > MAX_ARGS {
            return Err(WireError::TooLarge);
        }
        let mut at = 14;
        let mut argv = Vec::with_capacity(argc.min(16));
        for _ in 0..argc {
            if b.len() < at + 2 {
                return Err(WireError::Short);
            }
            let n = u16::from_be_bytes(b[at..at + 2].try_into().unwrap()) as usize;
            at += 2;
            if n > MAX_ARG_LEN {
                return Err(WireError::TooLarge);
            }
            if b.len() < at + n {
                return Err(WireError::Short);
            }
            argv.push(b[at..at + n].to_vec());
            at += n;
        }
        if at != b.len() {
            return Err(WireError::Malformed);
        }
        Ok(ExecReq { request_id, timeout_ms, argv })
    }
}

/// `[request_id u64][rest]` used by STDOUT, STDERR, EXIT, ERROR
pub fn with_id(request_id: u64, rest: &[u8]) -> Vec<u8> {
    let mut v = request_id.to_be_bytes().to_vec();
    v.extend_from_slice(rest);
    v
}

pub fn split_id(p: &[u8]) -> Result<(u64, &[u8]), WireError> {
    if p.len() < 8 {
        return Err(WireError::Short);
    }
    Ok((u64::from_be_bytes(p[..8].try_into().unwrap()), &p[8..]))
}

pub const LOGIN: u8 = 8;
pub const LOGIN_OK: u8 = 9;
pub const LOGIN_FAIL: u8 = 10;
/// RFC 9807 OPAQUE KE1/KE2/KE3. These are accepted only when the build enables
/// `opaque-rfc9807`; there is no automatic fallback to `LOGIN`.
pub const OPAQUE_LOGIN_START: u8 = 110;
pub const OPAQUE_LOGIN_RESPONSE: u8 = 111;
pub const OPAQUE_LOGIN_FINISH: u8 = 112;
pub const OPAQUE_REG_START: u8 = 113;
pub const OPAQUE_REG_RESPONSE: u8 = 114;
pub const OPAQUE_REG_FINISH: u8 = 115;
pub const OPAQUE_REG_OK: u8 = 116;
pub const HYBRID_CLIENT_PROOF: u8 = 117;
pub const HYBRID_SERVER_PROOF: u8 = 118;
pub const FIDO_LOGIN_BEGIN: u8 = 119;
pub const FIDO_CHALLENGE: u8 = 120;
pub const FIDO_ASSERTION: u8 = 121;
pub const MAX_LOGIN: usize = 64;
pub const MAX_PASSWORD: usize = 256;

pub fn encode_opaque_start(login: &[u8], ke1: &[u8]) -> Result<Vec<u8>, WireError> {
    if login.is_empty() || login.len() > MAX_LOGIN || ke1.is_empty() || ke1.len() > 4096 { return Err(WireError::TooLarge) }
    let mut out = vec![login.len() as u8];
    out.extend_from_slice(login);
    out.extend_from_slice(ke1);
    Ok(out)
}

pub fn decode_opaque_start(input: &[u8]) -> Result<(&[u8], &[u8]), WireError> {
    let n = *input.first().ok_or(WireError::Short)? as usize;
    if n == 0 || n > MAX_LOGIN || input.len() <= 1 + n || input.len() > 1 + MAX_LOGIN + 4096 { return Err(WireError::TooLarge) }
    Ok((&input[1..1+n], &input[1+n..]))
}

/// `[login_len u8][login][password_len u16][password]`; both bounded, nothing trailing.
pub fn encode_login(login: &[u8], password: &[u8]) -> Result<Vec<u8>, WireError> {
    if login.is_empty() || login.len() > MAX_LOGIN || password.len() > MAX_PASSWORD {
        return Err(WireError::TooLarge);
    }
    let mut v = vec![login.len() as u8];
    v.extend_from_slice(login);
    v.extend_from_slice(&(password.len() as u16).to_be_bytes());
    v.extend_from_slice(password);
    Ok(v)
}

pub fn decode_login(b: &[u8]) -> Result<(&[u8], &[u8]), WireError> {
    let n = *b.first().ok_or(WireError::Short)? as usize;
    if n == 0 || n > MAX_LOGIN {
        return Err(WireError::TooLarge);
    }
    if b.len() < 1 + n + 2 {
        return Err(WireError::Short);
    }
    let login = &b[1..1 + n];
    let m = u16::from_be_bytes(b[1 + n..3 + n].try_into().unwrap()) as usize;
    if m > MAX_PASSWORD {
        return Err(WireError::TooLarge);
    }
    if b.len() != 3 + n + m {
        return Err(WireError::Malformed);
    }
    Ok((login, &b[3 + n..]))
}

pub const PTY_OPEN: u8 = 11;
pub const PTY_IN: u8 = 12;
pub const PTY_OUT: u8 = 13;
pub const PTY_RESIZE: u8 = 14;
pub const PTY_EXIT: u8 = 15;
pub const PTY_CLOSE: u8 = 16;
pub const MAX_TERM: usize = 32;
pub const MAX_DIM: u16 = 1000;

/// `[id u64][rows u16][cols u16][term_len u8][term]`, exact; 1 <= rows, cols <= MAX_DIM
pub fn encode_pty_open(id: u64, rows: u16, cols: u16, term: &[u8]) -> Result<Vec<u8>, WireError> {
    if term.len() > MAX_TERM || !(1..=MAX_DIM).contains(&rows) || !(1..=MAX_DIM).contains(&cols) {
        return Err(WireError::TooLarge);
    }
    let mut v = with_id(id, &rows.to_be_bytes());
    v.extend_from_slice(&cols.to_be_bytes());
    v.push(term.len() as u8);
    v.extend_from_slice(term);
    Ok(v)
}

pub fn decode_pty_open(b: &[u8]) -> Result<(u64, u16, u16, &[u8]), WireError> {
    if b.len() < 13 {
        return Err(WireError::Short);
    }
    let id = u64::from_be_bytes(b[..8].try_into().unwrap());
    let (rows, cols, n) = (u16::from_be_bytes([b[8], b[9]]), u16::from_be_bytes([b[10], b[11]]), b[12] as usize);
    if n > MAX_TERM || !(1..=MAX_DIM).contains(&rows) || !(1..=MAX_DIM).contains(&cols) {
        return Err(WireError::TooLarge);
    }
    if b.len() != 13 + n {
        return Err(WireError::Malformed);
    }
    Ok((id, rows, cols, &b[13..]))
}

/// `[id u64][rows u16][cols u16]`, exact
pub fn encode_resize(id: u64, rows: u16, cols: u16) -> Vec<u8> {
    let mut v = with_id(id, &rows.to_be_bytes());
    v.extend_from_slice(&cols.to_be_bytes());
    v
}

pub fn decode_resize(b: &[u8]) -> Result<(u64, u16, u16), WireError> {
    if b.len() != 12 {
        return Err(if b.len() < 12 { WireError::Short } else { WireError::Malformed });
    }
    let (rows, cols) = (u16::from_be_bytes([b[8], b[9]]), u16::from_be_bytes([b[10], b[11]]));
    if !(1..=MAX_DIM).contains(&rows) || !(1..=MAX_DIM).contains(&cols) {
        return Err(WireError::TooLarge);
    }
    Ok((u64::from_be_bytes(b[..8].try_into().unwrap()), rows, cols))
}

#[cfg(test)]
mod link_wire_size_tests {
    use super::*;

    #[test]
    fn fragmented_envelope_is_byte_identical_at_the_existing_limit() {
        let seq = 0x0102_0304_0506_0708u64.to_be_bytes();
        let data = vec![7; MAX_FRAME - FRAME_HEADER_LEN - seq.len()];
        let mut payload = seq.to_vec();
        payload.extend_from_slice(&data);
        let reference = Frame::new(crate::link::SEQ, 0, payload).encode().unwrap();
        assert_eq!(reference.len(), MAX_FRAME);
        assert_eq!(Frame::encode_parts(crate::link::SEQ, 0, &[&seq, &data]).unwrap(), reference);
        assert_eq!(
            Frame::encode_parts(crate::link::SEQ, 0, &[&seq, &data, b"x"]),
            Err(WireError::TooLarge),
        );
    }

    #[test]
    fn borrowed_exec_encoding_matches_the_existing_bytes_and_limits() {
        let argv = [b"a".as_slice(), b"b".as_slice()];
        let bytes = encode_exec_args(1, 2, argv.iter().copied()).unwrap();
        assert_eq!(bytes, [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 2, 0, 1, b'a', 0, 1, b'b']);
        let decoded = ExecReq::decode(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        let chunk = [7u8; MAX_ARG_LEN];
        let over = [chunk.as_slice(); 17];
        assert_eq!(encode_exec_args(1, 2, over.iter().copied()), Err(WireError::TooLarge));
    }

    #[test]
    fn admitted_length_matches_the_unchanged_frame_bytes() {
        let f = Frame::new(STDOUT, 0x0102_0304, vec![0, 0x7f, 0xff]);
        let golden = [3, 1, 2, 3, 4, 0, 0x7f, 0xff];
        assert_eq!(f.encoded_len(), Ok(golden.len()));
        assert_eq!(f.encode().unwrap(), golden);
        assert_eq!(Frame::decode(&golden), Ok(f));
        assert_eq!(Frame::new(PING, 0, vec![]).encoded_len(), Ok(5));
    }

    #[test]
    fn admitted_frame_size_accepts_the_exact_limit_but_not_one_more_byte() {
        let max = Frame::new(STDOUT, 1, vec![7; MAX_FRAME - 5]);
        assert_eq!(max.encoded_len(), Ok(MAX_FRAME));
        assert_eq!(Frame::decode(&max.encode().unwrap()), Ok(max));
        let over = Frame::new(STDOUT, 1, vec![7; MAX_FRAME - 4]);
        assert_eq!(over.encoded_len(), Err(WireError::TooLarge));
        assert_eq!(over.encode(), Err(WireError::TooLarge));
        assert_eq!(Frame::decode(&vec![0; MAX_FRAME + 1]), Err(WireError::TooLarge));
    }
}
