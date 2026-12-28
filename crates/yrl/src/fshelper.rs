//! The file side of a transfer runs in a small helper process that has been given the identity of the account (the same `prepare` as for commands),
//! so the operating system, not our code, decides what may be read or written. `yrld fs-helper` is that process; it talks to the server over its pipes:
//!   in : `PUT <mode octal> <size> <hex blake3> <reservation token> <hex path>\n` then exactly (size - offset) bytes
//!        out: `OFFSET <n>\n` ... `OK\n` | `ERR <code>\n`
//!   in : `GET <offset> <hex path>\n`                                                                 out: `SIZE <n>\n` + (n - offset) bytes + `HASH <hex>\n` | `ERR <code>\n`
//! The final file appears only by a no-replace rename of `<path>.yrl-part` after the hash of the whole part file matched; the part file is opened without following symbolic links.
use crate::filewire::{CHUNK, E_IO, E_NO_SPACE, E_OFFSET, E_OPEN, E_REQUEST, E_TOO_BIG, E_VERIFY};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

pub const MAX_FILE_SIZE: u64 = 1 << 40;

fn hex_path(h: &str) -> Option<PathBuf> {
    let b = hex::decode(h).ok()?;
    if b.is_empty() || b.len() > crate::filewire::MAX_PATH || b.contains(&0) {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsString::from_vec(b)))
}

fn part_of(p: &PathBuf) -> PathBuf {
    let mut s = p.clone().into_os_string();
    s.push(".yrl-part");
    PathBuf::from(s)
}

fn hash_prefix(f: &mut (impl Read + Seek), len: u64, h: &mut blake3::Hasher) -> std::io::Result<()> {
    f.seek(SeekFrom::Start(0))?;
    let mut left = len;
    let mut buf = vec![0u8; 1 << 20];
    while left > 0 {
        let want = (buf.len() as u64).min(left) as usize;
        let n = match f.read(&mut buf[..want]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(())
}

pub fn main() -> i32 {
    let stdin = std::io::stdin();
    let mut input = std::io::BufReader::with_capacity(1 << 20, stdin.lock());
    let mut line = String::new();
    if input.read_line(&mut line).unwrap_or(0) == 0 || line.len() > 10_000 {
        return 2;
    }
    let f: Vec<&str> = line.trim_end().split(' ').collect();
    let mut out = std::io::stdout().lock();
    let code = match (f.first().copied(), f.len()) {
        (Some("PUT" | "CREATE"), 6) => put(&f, &mut input, &mut out),
        (Some("GET"), 3) => get(&f, &mut out),
        (Some("LS" | "STAT" | "RM" | "REAL"), 2) | (Some("MKDIR" | "MV"), 3) => crate::fsops::helper_command(&f, &mut out),
        _ => Err(E_REQUEST),
    };
    if let Err(c) = code {
        let _ = writeln!(out, "ERR {c}");
    }
    let _ = out.flush();
    0
}

fn put(f: &[&str], input: &mut impl Read, out: &mut impl Write) -> Result<(), u16> {
    let mode = u32::from_str_radix(f[1], 8).map_err(|_| E_REQUEST)? & 0o777; // no setuid, setgid or sticky bit from the network
    let size: u64 = f[2].parse().map_err(|_| E_REQUEST)?;
    let want: [u8; 32] = hex::decode(f[3]).ok().and_then(|v| v.try_into().ok()).ok_or(E_REQUEST)?;
    let token: [u8; 16] = hex::decode(f[4]).ok().and_then(|v| v.try_into().ok()).ok_or(E_REQUEST)?;
    let path = hex_path(f[5]).ok_or(E_REQUEST)?;
    if size > MAX_FILE_SIZE {
        return Err(E_TOO_BIG);
    }
    // Fast refusal avoids allocating a partial for a known conflict.
    // The final atomic no-replace operation is still required below.
    match fs::symlink_metadata(&path) {
        Ok(_) => return Err(crate::fswire::E_EXISTS),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(io_code(&e)),
    }
    let part = part_of(&path);
    let (mut file, fresh) = match OpenOptions::new().read(true).write(true).create_new(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600).open(&part) {
        Ok(f) => (f, true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&part).map_err(|_| E_OPEN)?, false),
        Err(e) => return Err(io_code(&e)),
    };
    let meta = file.metadata().map_err(|_| E_IO)?;
    // A private reservation tag prevents pathname aliases from sharing one quota. Requiring one
    // link also prevents a hard link from turning cleanup/truncation into a write to another name.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.nlink() != 1 {
        return Err(E_OPEN);
    }
    if fresh {
        if let Err(e) = set_tag(&file, &token) {
            drop(file);
            let _ = fs::remove_file(&part); // the file was just created exclusively and contains no user bytes
            return Err(io_code(&e));
        }
    }
    else if get_tag(&file).as_deref() != Some(token.as_slice()) { return Err(E_OPEN) }
    let have = if meta.len() > size { 0 } else { meta.len() };
    if have == 0 {
        file.set_len(0).map_err(|e| io_code(&e))?;
    }
    file.seek(SeekFrom::Start(have)).map_err(|_| E_IO)?;
    writeln!(out, "OFFSET {have}").and_then(|_| out.flush()).map_err(|_| E_IO)?;
    let mut left = size - have;
    let mut buf = vec![0u8; CHUNK];
    while left > 0 {
        let n = input.read(&mut buf[..(CHUNK as u64).min(left) as usize]).map_err(|_| E_IO)?;
        if n == 0 {
            return Err(E_VERIFY); // the sender went away: what arrived stays for a resume
        }
        file.write_all(&buf[..n]).map_err(|e| io_code(&e))?;
        left -= n as u64;
    }
    let mut h = blake3::Hasher::new();
    hash_prefix(&mut file, size, &mut h).map_err(|_| E_IO)?;
    if *h.finalize().as_bytes() != want {
        let _ = fs::remove_file(&part);
        return Err(E_VERIFY);
    }
    // REV-002: successful upload acknowledgement requires durable
    // file contents, metadata and destination directory publication.
    let parent = path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));

    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|e| io_code(&e))?;

    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| io_code(&e))?;

    file.sync_all().map_err(|e| io_code(&e))?;

    crate::fsops::rename_noreplace_for(&part, &path, io_code)?;

    remove_tag(&file).map_err(|e| io_code(&e))?;

    // Removing the reservation tag changes inode metadata.
    file.sync_all().map_err(|e| io_code(&e))?;

    // A successful rename alone is not a durability guarantee.
    directory.sync_all().map_err(|e| io_code(&e))?;

    writeln!(out, "OK").map_err(|_| E_IO)
}

const TAG: &[u8] = b"user.yrl.partial\0";

fn io_code(e: &std::io::Error) -> u16 {
    match e.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => E_NO_SPACE,
        Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::EPERM) => E_OPEN,
        _ => E_IO,
    }
}

fn set_tag(file: &File, token: &[u8; 16]) -> std::io::Result<()> {
    let r = unsafe { libc::fsetxattr(file.as_raw_fd(), TAG.as_ptr().cast(), token.as_ptr().cast(), token.len(), 0) };
    if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn get_tag(file: &File) -> Option<Vec<u8>> {
    let mut b = [0u8; 64];
    let n = unsafe { libc::fgetxattr(file.as_raw_fd(), TAG.as_ptr().cast(), b.as_mut_ptr().cast(), b.len()) };
    (n >= 0).then(|| b[..n as usize].to_vec())
}

fn remove_tag(file: &File) -> std::io::Result<()> {
    let r = unsafe { libc::fremovexattr(file.as_raw_fd(), TAG.as_ptr().cast()) };
    if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn get(f: &[&str], out: &mut impl Write) -> Result<(), u16> {
    let offset: u64 = f[1].parse().map_err(|_| E_REQUEST)?;
    let path = hex_path(f[2]).ok_or(E_REQUEST)?;
    let mut file = File::open(&path).map_err(|_| E_OPEN)?;
    let meta = file.metadata().map_err(|_| E_IO)?;
    if !meta.is_file() {
        return Err(E_OPEN);
    }
    let size = meta.len();
    if offset > size {
        return Err(E_OFFSET);
    }
    writeln!(out, "SIZE {size}").map_err(|_| E_IO)?;
    let mut h = blake3::Hasher::new();
    hash_prefix(&mut file, offset, &mut h).map_err(|_| E_IO)?;
    let mut left = size - offset;
    let mut buf = vec![0u8; 1 << 20];
    while left > 0 {
        let want = (buf.len() as u64).min(left) as usize;
        let n = file.read(&mut buf[..want]).map_err(|_| E_IO)?;
        if n == 0 {
            return Err(E_IO); // the file got shorter while it was being read
        }
        h.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(|_| E_IO)?;
        left -= n as u64;
    }
    writeln!(out, "HASH {}", hex::encode(h.finalize().as_bytes())).map_err(|_| E_IO)
}

#[cfg(test)]
mod upload_create_only_tests {
    use super::*;
    use std::{io::Cursor, os::unix::ffi::OsStrExt, path::Path};

    fn put_fixture(path: &Path, bytes: &[u8], token: &str, input: &mut impl Read, out: &mut Vec<u8>) -> Result<(), u16> {
        put(&["PUT", "600", &bytes.len().to_string(), &hex::encode(blake3::hash(bytes).as_bytes()),
            token, &hex::encode(path.as_os_str().as_bytes())], input, out)
    }

    #[test]
    fn upload_returns_conflict_before_receiving_data_for_an_existing_name() {
        let temp = tempfile::tempdir().unwrap();
        let final_name = temp.path().join("existing");
        fs::write(&final_name, b"preserve").unwrap();
        let first = fs::symlink_metadata(&final_name).unwrap();
        let mut reply = Vec::new();
        let mut input = Cursor::new(b"new test data");
        let token = hex::encode([17; 16]);
        assert_eq!(put_fixture(&final_name, b"new test data", &token, &mut input, &mut reply),
            Err(crate::fswire::E_EXISTS));
        assert_eq!(input.position(), 0);
        assert!(reply.is_empty());
        assert!(!part_of(&final_name).exists());
        assert_eq!(fs::read(&final_name).unwrap(), b"preserve");
        assert_eq!(fs::symlink_metadata(&final_name).unwrap().ino(), first.ino());

        let held = temp.path().join("a dangling link");
        std::os::unix::fs::symlink("does not exist", &held).unwrap();
        assert_eq!(put_fixture(&held, b"new test data", &token, &mut input, &mut reply),
            Err(crate::fswire::E_EXISTS));
        assert_eq!(fs::read_link(&held).unwrap(), std::path::Path::new("does not exist"));
        assert!(!part_of(&held).exists());
    }

    #[test]
    fn upload_never_replaces_a_file_created_during_transfer() {
        let temp = tempfile::tempdir().unwrap();
        let final_name = temp.path().join("destination");
        let payload = b"valid transfer bytes";
        let target = crate::identity::Target {
            pw: crate::identity::Pw {
                name: "fixture".into(), uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() }, home: temp.path().to_str().unwrap().into(),
                shell: String::new(),
            },
            switch: false,
        };
        let disk = std::sync::Arc::new(crate::disk::DiskManager::open(
            temp.path().join("ledger"), crate::disk::DiskLimits::default()).unwrap());
        let reservation = disk.reserve(b"fixture-key", "fixture", &target,
            final_name.as_os_str().as_bytes(), payload.len() as u64).unwrap();
        let token = reservation.token_hex();
        let mut source = Cursor::new(payload);
        let mut inode = None;
        // Local fixture creates an ordinary concurrent output at the
        // moment the transfer requests bytes, after accepting OFFSET.
        struct WhileReading<F>(F);
        impl<F: FnMut(&mut [u8]) -> std::io::Result<usize>> Read for WhileReading<F> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> { (self.0)(out) }
        }
        let mut pipe = WhileReading(|out: &mut [u8]| {
            if inode.is_none() {
                fs::write(&final_name, b"concurrent bytes")?;
                inode = Some(fs::metadata(&final_name)?.ino());
            }
            source.read(out)
        });
        let mut reply = Vec::new();
        assert_eq!(put_fixture(&final_name, payload, &token, &mut pipe, &mut reply), Err(crate::fswire::E_EXISTS));
        assert_eq!(reply, b"OFFSET 0
");
        assert_eq!(fs::read(&final_name).unwrap(), b"concurrent bytes");
        assert_eq!(Some(fs::metadata(&final_name).unwrap().ino()), inode);
        let partial = part_of(&final_name);
        assert!(partial.is_file());
        drop(reservation); // same cleanup path as put's failed acknowledgement
        assert!(!partial.exists());
        assert_eq!(fs::read(&final_name).unwrap(), b"concurrent bytes");
        assert_eq!(Some(fs::metadata(&final_name).unwrap().ino()), inode);
        let free = temp.path().join("free");
        let mut positive = Cursor::new(payload);
        assert_eq!(put_fixture(&free, payload, &token, &mut positive, &mut reply), Ok(()));
        assert_eq!(fs::read(&free).unwrap(), payload);
        assert!(!part_of(&free).exists());
    }
}

#[cfg(test)]
mod hash_prefix_local_tests {
    use super::*;
    use std::{fs, path::PathBuf};
    use std::io::{self, Cursor, ErrorKind, Write};

    struct FixtureReader {
        data: Cursor<Vec<u8>>,
        read_calls: usize,
        max_read: usize,
        faults: Vec<(usize, ErrorKind)>,
    }
    impl FixtureReader {
        fn new(data: &[u8], faults: Vec<(usize, ErrorKind)>) -> Self {
            Self { data: Cursor::new(data.to_vec()), read_calls: 0, max_read: 3, faults }
        }
    }
    impl Read for FixtureReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_calls += 1;
            if let Some((_, kind)) = self.faults.iter().find(|(call, _)| *call == self.read_calls) {
                return Err((*kind).into());
            }
            let cap = self.max_read.min(buf.len());
            self.data.read(&mut buf[..cap])
        }
    }
    impl Seek for FixtureReader {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.data.seek(pos)
        }
    }
    #[test]
    fn finite_interruptions_and_short_reads_preserve_exact_prefix_and_seek() {
        let data = b"abcdefghijEXCLUDED";
        let mut f = FixtureReader::new(data, vec![(1, ErrorKind::Interrupted), (3, ErrorKind::Interrupted)]);
        f.seek(SeekFrom::Start(4)).unwrap();
        let mut h = blake3::Hasher::new();
        hash_prefix(&mut f, 10, &mut h).expect("finite Interrupted reads must not abort hashing");
        assert_eq!(h.finalize(), blake3::hash(b"abcdefghij"));
        assert_eq!(f.data.position(), 10);
        assert_eq!(f.read_calls, 6);
    }
    #[test]
    fn premature_eof_remains_error() {
        let mut f = FixtureReader::new(b"abc", vec![]);
        let mut h = blake3::Hasher::new();
        let result = hash_prefix(&mut f, 4, &mut h);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
        assert_eq!(f.read_calls, 2);
    }
    #[test]
    fn ordinary_error_is_not_retried() {
        let mut f = FixtureReader::new(b"abcdefgh", vec![(2, ErrorKind::Other)]);
        let mut h = blake3::Hasher::new();
        let result = hash_prefix(&mut f, 8, &mut h);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Other);
        assert_eq!(f.read_calls, 2);
    }
    #[test]
    fn real_synthetic_file_and_empty_prefix() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
        let dir = std::env::current_dir().unwrap().join(format!("synthetic-file-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let _cleanup = Cleanup(dir.clone());
        let path = dir.join("fixture");
        let mut out = fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
        out.write_all(b"known prefix and trailing data").unwrap();
        drop(out);
        let mut f = fs::File::open(&path).unwrap();
        f.seek(SeekFrom::Start(3)).unwrap();
        let mut h = blake3::Hasher::new();
        hash_prefix(&mut f, 12, &mut h).unwrap();
        assert_eq!(h.finalize(), blake3::hash(b"known prefix"));
        assert_eq!(f.stream_position().unwrap(), 12);
        let mut empty = blake3::Hasher::new();
        hash_prefix(&mut f, 0, &mut empty).unwrap();
        assert_eq!(empty.finalize(), blake3::hash(b""));
        assert_eq!(f.stream_position().unwrap(), 0);
        assert_eq!(fs::read(path).unwrap(), b"known prefix and trailing data");
    }
}
