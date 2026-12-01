//! Portable operation status and wire representation.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Accepted = 1,
    Running = 2,
    Completed = 3,
    Failed = 4,
    Unknown = 5,
    Acknowledged = 6,
}

pub const KIND_EXEC: u8 = 1;
pub const KIND_SUDO: u8 = 2;
pub const KIND_ROOT: u8 = 3;

impl State {
    pub(crate) fn parse(n: u8) -> Option<Self> {
        Some(match n {
            1 => Self::Accepted,
            2 => Self::Running,
            3 => Self::Completed,
            4 => Self::Failed,
            5 => Self::Unknown,
            6 => Self::Acknowledged,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub id: u64,
    pub kind: u8,
    pub state: State,
    pub updated: u64,
    pub result: Option<i32>,
}

pub fn encode_status(s: &Status) -> Vec<u8> {
    let mut p = s.id.to_be_bytes().to_vec();
    p.push(s.kind);
    p.push(s.state as u8);
    p.extend_from_slice(&s.updated.to_be_bytes());
    match s.result {
        Some(n) => {
            p.push(1);
            p.extend_from_slice(&n.to_be_bytes());
        }
        None => p.push(0),
    }
    p
}

pub fn decode_status(p: &[u8]) -> Option<Status> {
    if !matches!(p.len(), 19 | 23) || (p[18] == 0 && p.len() != 19) || (p[18] == 1 && p.len() != 23)
    {
        return None;
    }
    let result = if p[18] == 1 {
        Some(i32::from_be_bytes(p[19..23].try_into().ok()?))
    } else {
        None
    };
    Some(Status {
        id: u64::from_be_bytes(p[..8].try_into().ok()?),
        kind: p[8],
        state: State::parse(p[9])?,
        updated: u64::from_be_bytes(p[10..18].try_into().ok()?),
        result,
    })
}
