//! Portable directory-operation wire format. Keep server filesystem policy in `fsops`.
use crate::filewire::MAX_PATH;
use crate::wire::{with_id, WireError};

pub const FS_REQ: u8 = 50;
pub const FS_RESP: u8 = 51;
pub const FS_DONE: u8 = 52;

pub const OP_LS: u8 = 1;
pub const OP_STAT: u8 = 2;
pub const OP_MKDIR: u8 = 3;
pub const OP_RM: u8 = 4;
pub const OP_MV: u8 = 5;
/// the canonical absolute path of a path (links resolved), as the name of one entry
pub const OP_REAL: u8 = 6;

pub const E_EXISTS: u16 = 16;
pub const E_NOTEMPTY: u16 = 17;
pub const MAX_ENTRIES: usize = 100_000;
pub(crate) const MAX_NAME: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub kind: Kind,
    pub size: u64,
    pub mtime: i64,
    pub mode: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FsReq {
    pub id: u64,
    pub op: u8,
    pub a: Vec<u8>,
    pub b: Vec<u8>,
}

pub(crate) fn path_ok(p: &[u8]) -> bool {
    !p.is_empty() && p.len() <= MAX_PATH && !p.contains(&0)
}

impl FsReq {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let b_needed = matches!(self.op, OP_MKDIR | OP_MV);
        if !(OP_LS..=OP_REAL).contains(&self.op) || !path_ok(&self.a) || self.b.len() > MAX_PATH || (b_needed && self.b.is_empty()) || (!b_needed && !self.b.is_empty()) || self.b.contains(&0) {
            return Err(WireError::TooLarge);
        }
        let mut v = with_id(self.id, &[self.op]);
        v.extend_from_slice(&(self.a.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.a);
        v.extend_from_slice(&(self.b.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.b);
        Ok(v)
    }
    pub fn decode(b: &[u8]) -> Result<FsReq, WireError> {
        if b.len() < 13 {
            return Err(WireError::Short);
        }
        let (id, op) = (u64::from_be_bytes(b[..8].try_into().unwrap()), b[8]);
        let al = u16::from_be_bytes([b[9], b[10]]) as usize;
        if al > MAX_PATH || b.len() < 11 + al + 2 {
            return Err(if al > MAX_PATH { WireError::TooLarge } else { WireError::Short });
        }
        let a = b[11..11 + al].to_vec();
        let bl = u16::from_be_bytes([b[11 + al], b[12 + al]]) as usize;
        if bl > MAX_PATH {
            return Err(WireError::TooLarge);
        }
        if b.len() != 13 + al + bl {
            return Err(WireError::Malformed);
        }
        let bb = b[13 + al..].to_vec();
        let r = FsReq { id, op, a, b: bb };
        r.encode().map_err(|_| WireError::Malformed)?; // the same rules in both directions
        Ok(r)
    }
}

pub fn encode_entries(id: u64, entries: &[DirEntry]) -> Vec<u8> {
    let mut v = with_id(id, &(entries.len() as u16).to_be_bytes());
    for e in entries {
        v.push(match e.kind {
            Kind::File => 0,
            Kind::Dir => 1,
            Kind::Symlink => 2,
            Kind::Other => 3,
        });
        v.extend_from_slice(&e.size.to_be_bytes());
        v.extend_from_slice(&e.mtime.to_be_bytes());
        v.extend_from_slice(&e.mode.to_be_bytes());
        v.extend_from_slice(&(e.name.len() as u16).to_be_bytes());
        v.extend_from_slice(&e.name);
    }
    v
}

/// payload after the id; every length is checked before anything is taken
pub fn decode_entries(b: &[u8]) -> Result<Vec<DirEntry>, WireError> {
    if b.len() < 2 {
        return Err(WireError::Short);
    }
    let n = u16::from_be_bytes([b[0], b[1]]) as usize;
    let mut at = 2;
    let mut out = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        if b.len() < at + 21 {
            return Err(WireError::Short);
        }
        let kind = match b[at] {
            0 => Kind::File,
            1 => Kind::Dir,
            2 => Kind::Symlink,
            3 => Kind::Other,
            _ => return Err(WireError::Malformed),
        };
        let size = u64::from_be_bytes(b[at + 1..at + 9].try_into().unwrap());
        let mtime = i64::from_be_bytes(b[at + 9..at + 17].try_into().unwrap());
        let mode = u16::from_be_bytes([b[at + 17], b[at + 18]]);
        let nl = u16::from_be_bytes([b[at + 19], b[at + 20]]) as usize;
        if nl > MAX_NAME {
            return Err(WireError::TooLarge);
        }
        at += 21;
        if b.len() < at + nl {
            return Err(WireError::Short);
        }
        out.push(DirEntry { name: b[at..at + nl].to_vec(), kind, size, mtime, mode });
        at += nl;
    }
    if at != b.len() {
        return Err(WireError::Malformed);
    }
    Ok(out)
}
