//! Version-2 Linux desktop pipe additions. These are not YRL wire frames.
//! Do not advertise HELLO until the worker can honor download cancellation.
pub const HELLO: [u8; 8] = *b"YRLF\0\x02\0\0";
pub const FILES_V3: [u8; 8] = *b"YRLF\0\x03\0\0";
pub const UPLOAD_START: u8 = 8;
pub const UPLOAD_SUPPORT: u8 = 29;
pub const TRANSPORT_STATE: u8 = 30;
pub const START: u8 = 6;
pub const CANCEL: u8 = 7;
pub const PROGRESS: u8 = 27;
pub const RESULT: u8 = 28;
pub const MAX_PATH: usize = 4096;
pub const MAX_REQUEST: usize = 2 + 2 * MAX_PATH;
pub const MAX_DOWNLOAD: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidFrame;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadCommand<'a> {
    Start { remote: &'a [u8], local: &'a [u8] },
    Cancel,
}

fn path_ok(path: &[u8], local: bool) -> bool {
    if path.len() > MAX_PATH || path.first() != Some(&b'/') {
        return false;
    }
    path[1..].split(|b| *b == b'/').all(|segment| {
        !segment.is_empty()
            && segment != b"."
            && segment != b".."
            && !segment.contains(&0)
            && (!local || segment.len() <= 255)
    })
}

/// Check the cap before reading or allocating a payload.
pub fn command_length_ok(kind: u8, size: usize) -> bool {
    match kind {
        START => (6..=MAX_REQUEST).contains(&size),
        CANCEL => size == 0,
        _ => false,
    }
}

pub fn decode_command(kind: u8, data: &[u8]) -> Result<DownloadCommand<'_>, InvalidFrame> {
    if !command_length_ok(kind, data.len()) {
        return Err(InvalidFrame);
    }
    if kind == CANCEL {
        return Ok(DownloadCommand::Cancel);
    }
    let split = 2 + usize::from(u16::from_be_bytes([data[0], data[1]]));
    if split > data.len() {
        return Err(InvalidFrame);
    }
    let (remote, local) = (&data[2..split], &data[split..]);
    if !path_ok(remote, false) || !path_ok(local, true) {
        return Err(InvalidFrame);
    }
    Ok(DownloadCommand::Start { remote, local })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DownloadResult {
    Saved = 1,
    SavedSyncUnconfirmed = 2,
    DestinationExists = 3,
    Cancelled = 4,
    Failed = 5,
    Limit = 6,
}

pub fn progress_payload(done: u64, total: u64) -> Result<[u8; 16], InvalidFrame> {
    if done > total || total > MAX_DOWNLOAD {
        return Err(InvalidFrame);
    }
    let mut payload = [0; 16];
    payload[..8].copy_from_slice(&done.to_be_bytes());
    payload[8..].copy_from_slice(&total.to_be_bytes());
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_paths_with_non_utf8_match_python() {
        const BODY: &[u8] = b"\0\x03/a\xff/tmp/x";
        assert_eq!(
            decode_command(START, BODY).unwrap(),
            DownloadCommand::Start {
                remote: b"/a\xff",
                local: b"/tmp/x"
            }
        );
        assert_eq!(
            decode_command(CANCEL, &[]).unwrap(),
            DownloadCommand::Cancel
        );
        assert!(decode_command(CANCEL, BODY).is_err());
        assert_eq!(&HELLO, b"YRLF\0\x02\0\0");
    }

    #[test]
    fn rejects_truncated_or_ambiguous_path_and_unknown_type() {
        for data in [
            &b"\0\x08/a/tmp"[..],
            b"\0\x02/a/tmp/../x",
            b"\0\x02/a/tmp/\0x",
            b"\0\x03/../tmp",
            b"\0\x02/a//tmp",
            b"\0\x02/a/tmp/",
            b"\0\x02/aout",
        ] {
            assert!(decode_command(START, data).is_err());
        }
        assert!(!command_length_ok(START, MAX_REQUEST + 1));
        assert!(decode_command(9, &[]).is_err());
        let long_name = [b"a".as_slice(); 256].concat();
        assert!(decode_command(START, &[b"\0\x02/a/".as_slice(), &long_name].concat()).is_err());
    }

    #[test]
    fn progress_counts_are_bounded_and_do_not_imply_success() {
        assert_eq!(progress_payload(0, 0).unwrap(), [0; 16]);
        assert_eq!(
            progress_payload(3, 5).unwrap(),
            [0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 5]
        );
        assert!(progress_payload(3, 2).is_err());
        assert!(progress_payload(0, MAX_DOWNLOAD + 1).is_err());
        assert_eq!(DownloadResult::SavedSyncUnconfirmed as u8, 2);
    }
}
