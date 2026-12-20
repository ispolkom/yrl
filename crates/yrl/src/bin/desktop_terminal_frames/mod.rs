//! Candidate framing for the Linux worker's private pipes, not the YRL wire.
//! Compile-tested offline; not linked into the installed worker yet.
use std::io::{self, Write};

pub const COMMAND_HEADER: usize = 3;
pub const MAX_INPUT: usize = 4096;
pub const MAX_OUTPUT: usize = 16384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameError;

pub enum Command<'a> {
    Open { rows: u16, cols: u16 },
    Input(&'a [u8]),
    Resize { rows: u16, cols: u16 },
    Close,
}

pub enum Event<'a> {
    Output(&'a [u8]),
    Exit(i32),
    Failed,
    Lost,
}

/// Validate direction and length before a caller reads the payload.
pub struct CommandHeader {
    kind: u8,
    len: usize,
}

impl CommandHeader {
    pub fn parse([kind, hi, lo]: [u8; COMMAND_HEADER]) -> Result<Self, FrameError> {
        let len = u16::from_be_bytes([hi, lo]) as usize;
        let allowed = match kind {
            1 | 3 => len == 4,
            2 => (1..=MAX_INPUT).contains(&len),
            4 => len == 0,
            _ => false,
        };
        allowed.then_some(Self { kind, len }).ok_or(FrameError)
    }

    pub fn payload_len(&self) -> usize {
        self.len
    }

    pub fn decode(self, payload: &[u8]) -> Result<Command<'_>, FrameError> {
        if payload.len() != self.len {
            return Err(FrameError);
        }
        match (self.kind, payload) {
            (1 | 3, &[rh, rl, ch, cl]) => {
                let rows = u16::from_be_bytes([rh, rl]);
                let cols = u16::from_be_bytes([ch, cl]);
                if !(1..=1000).contains(&rows) || !(1..=1000).contains(&cols) {
                    return Err(FrameError);
                }
                Ok(if self.kind == 1 {
                    Command::Open { rows, cols }
                } else {
                    Command::Resize { rows, cols }
                })
            }
            (2, bytes) => Ok(Command::Input(bytes)),
            (4, []) => Ok(Command::Close),
            _ => Err(FrameError),
        }
    }
}

impl Event<'_> {
    pub fn parts<'a>(
        &'a self,
        status_bytes: &'a mut [u8; 4],
    ) -> Result<(u8, &'a [u8]), FrameError> {
        match self {
            Event::Output(bytes) if (1..=MAX_OUTPUT).contains(&bytes.len()) => Ok((17, bytes)),
            Event::Output(_) => Err(FrameError),
            Event::Exit(status) => {
                *status_bytes = status.to_be_bytes();
                Ok((18, status_bytes))
            }
            Event::Failed => Ok((19, &[])),
            Event::Lost => Ok((20, &[])),
        }
    }
}

/// Blocking fixture entry point, not used in the production worker.
#[allow(dead_code)]
pub fn write_event(out: &mut impl Write, event: Event<'_>) -> io::Result<()> {
    let mut status_bytes = [0; 4];
    let (kind, data) = event.parts(&mut status_bytes).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid terminal frame length")
    })?;
    let [hi, lo] = (data.len() as u16).to_be_bytes();
    out.write_all(&[kind, hi, lo])?;
    out.write_all(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_bound_payload_before_io() {
        for command in [
            [0, 0, 0],
            [17, 0, 1],
            [1, 0, 3],
            [3, 0, 5],
            [2, 0, 0],
            [2, 16, 1],
            [4, 0, 1],
        ] {
            assert!(CommandHeader::parse(command).is_err());
        }
        for (command, len) in [
            ([1, 0, 4], 4),
            ([2, 16, 0], MAX_INPUT),
            ([3, 0, 4], 4),
            ([4, 0, 0], 0),
        ] {
            assert_eq!(CommandHeader::parse(command).unwrap().payload_len(), len);
        }
    }

    #[test]
    fn geometry_and_payload_must_match() {
        assert!(matches!(
            CommandHeader::parse([1, 0, 4])
                .unwrap()
                .decode(&[0, 24, 0, 80]),
            Ok(Command::Open { rows: 24, cols: 80 })
        ));
        assert!(matches!(
            CommandHeader::parse([3, 0, 4])
                .unwrap()
                .decode(&[3, 232, 0, 1]),
            Ok(Command::Resize {
                rows: 1000,
                cols: 1
            })
        ));
        for data in [[0, 0, 0, 1], [0, 1, 3, 233]] {
            assert!(CommandHeader::parse([1, 0, 4])
                .unwrap()
                .decode(&data)
                .is_err());
        }
        assert!(CommandHeader::parse([2, 0, 1])
            .unwrap()
            .decode(&[])
            .is_err());
        assert!(CommandHeader::parse([4, 0, 0])
            .unwrap()
            .decode(&[0])
            .is_err());
        assert!(matches!(
            CommandHeader::parse([2, 0, 2]).unwrap().decode(b"\x03A"),
            Ok(Command::Input(b"\x03A"))
        ));
        assert!(matches!(
            CommandHeader::parse([4, 0, 0]).unwrap().decode(&[]),
            Ok(Command::Close)
        ));
    }

    #[test]
    fn event_output_is_bounded_and_only_outer_kind_has_meaning() {
        let mut bytes = vec![];
        write_event(&mut bytes, Event::Output(b"\x14\0\0signed in\n")).unwrap();
        write_event(&mut bytes, Event::Exit(-7)).unwrap();
        write_event(&mut bytes, Event::Failed).unwrap();
        write_event(&mut bytes, Event::Lost).unwrap();
        assert_eq!(
            bytes,
            b"\x11\0\x0d\x14\0\0signed in\n\x12\0\x04\xff\xff\xff\xf9\x13\0\0\x14\0\0"
        );
        let before = bytes.len();
        for rejected in [0, MAX_OUTPUT + 1] {
            assert!(write_event(&mut bytes, Event::Output(&vec![0; rejected])).is_err());
            assert_eq!(bytes.len(), before);
        }
        write_event(&mut bytes, Event::Output(&[b'x'; MAX_OUTPUT])).unwrap();
        assert_eq!(&bytes[before..before + 3], &[17, 64, 0]);
    }
}
