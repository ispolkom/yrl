//! Local desktop directory envelope only. This is not a YRL wire frame.
use crate::fswire::{DirEntry, Kind};
use crate::client::{Client, DirectoryLimitExceeded};
use std::time::Duration;

pub const MAX_ROWS: usize = 512;
pub const MAX_RESULT: usize = 256 * 1024;
pub const MAX_PATH: usize = 4096;
const MAX_NAME: usize = 1024;
const ENTRY_HEADER: usize = 1 + 8 + 8 + 2 + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryError {
    Invalid,
    Limit,
}

pub fn path_input_ok(path: &[u8]) -> bool {
    !path.is_empty() && path.len() <= MAX_PATH && !path.contains(&0)
}
fn leaf_ok(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.contains(&b'/')
        && !name.contains(&0)
        && name != b"."
        && name != b".."
}

pub fn encode(canonical: &[u8], rows: &[DirEntry]) -> Result<Vec<u8>, DirectoryError> {
    if !path_input_ok(canonical) || canonical.first() != Some(&b'/') {
        return Err(DirectoryError::Invalid);
    }
    if rows.len() > MAX_ROWS {
        return Err(DirectoryError::Limit);
    }
    let mut size = 8 + canonical.len();
    for row in rows {
        if !leaf_ok(&row.name) {
            return Err(DirectoryError::Invalid);
        }
        size += ENTRY_HEADER + row.name.len();
        if size > MAX_RESULT {
            return Err(DirectoryError::Limit);
        }
    }

    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(b"YDL1");
    out.extend_from_slice(&(canonical.len() as u16).to_le_bytes());
    out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
    out.extend_from_slice(canonical);
    for row in rows {
        out.push(match row.kind {
            Kind::File => 0,
            Kind::Dir => 1,
            Kind::Symlink => 2,
            Kind::Other => 3,
        });
        out.extend_from_slice(&row.size.to_le_bytes());
        out.extend_from_slice(&row.mtime.to_le_bytes());
        out.extend_from_slice(&row.mode.to_le_bytes());
        out.extend_from_slice(&(row.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&row.name);
    }
    Ok(out)
}

/// Read a complete snapshot through the already authenticated client and
/// existing server authorization. No path strings or underlying errors are
/// returned to the frontend. The caller owns concurrency and publication.
pub async fn read(client: &Client, path: &[u8], wait: Duration) -> Result<Vec<u8>, DirectoryError> {
    if !path_input_ok(path) {
        return Err(DirectoryError::Invalid);
    }
    let canonical = client.fs_real(path, wait).await.map_err(|_| DirectoryError::Invalid)?;
    if !path_input_ok(&canonical) || canonical.first() != Some(&b'/') {
        return Err(DirectoryError::Invalid);
    }
    let entries = client.fs_list_limited(&canonical, wait, MAX_ROWS).await.map_err(|e| {
        if e.is::<DirectoryLimitExceeded>() { DirectoryError::Limit } else { DirectoryError::Invalid }
    })?;
    encode(&canonical, &entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(name: &[u8]) -> DirEntry {
        DirEntry {
            name: name.to_vec(),
            kind: Kind::File,
            size: 7,
            mtime: -2,
            mode: 0o600,
        }
    }
    #[test]
    fn exact_bytes_round_trip_without_unicode_loss() {
        let path = b"/home/\xf0";
        let result = encode(path, &[row(b"a\xff"), row(b"a\xfe")]).unwrap();
        assert_eq!(&result[..4], b"YDL1");
        assert_eq!(&result[4..8], &[path.len() as u8, 0, 2, 0]);
        assert_eq!(&result[8..8 + path.len()], path);
        let start = 8 + path.len();
        assert_eq!(&result[start + 1..start + 9], &7u64.to_le_bytes());
        assert_eq!(&result[start + 9..start + 17], &(-2i64).to_le_bytes());
        assert_eq!(&result[start + ENTRY_HEADER..start + ENTRY_HEADER + 2], b"a\xff");
        assert_eq!(&result[result.len() - 2..], b"a\xfe");
    }
    #[test]
    fn rejects_non_leaf_names_and_non_absolute_return_path() {
        for name in [b"".as_slice(), b".", b"..", b"a/b", b"a\0b"] {
            assert_eq!(encode(b"/", &[row(name)]), Err(DirectoryError::Invalid));
        }
        for path in [b"".as_slice(), b".", b"home", b"/home\0"] {
            assert_eq!(encode(path, &[]), Err(DirectoryError::Invalid));
        }
        assert!(path_input_ok(b"."));
        assert!(!path_input_ok(&vec![b'a'; MAX_PATH + 1]));
        assert!(encode(b"/", &[]).is_ok());
    }
    #[test]
    fn both_bounds_reject_the_whole_snapshot() {
        assert!(encode(b"/", &vec![row(b"a"); MAX_ROWS]).is_ok());
        assert_eq!(encode(b"/", &vec![row(b"a"); MAX_ROWS + 1]), Err(DirectoryError::Limit));
        let long = row(&vec![b'a'; MAX_NAME]);
        let n = (MAX_RESULT - 9) / (ENTRY_HEADER + MAX_NAME);
        assert!(encode(b"/", &vec![long.clone(); n]).is_ok());
        assert_eq!(encode(b"/", &vec![long; n + 1]), Err(DirectoryError::Limit));
    }
}
