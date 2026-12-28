//! Linux directory operations run under the account's identity in a helper process.
use crate::exec::prepare;
use crate::filewire::{E_IO, E_OPEN, E_REQUEST, E_TOO_BIG};
use crate::fswire::{path_ok, MAX_NAME};
use crate::identity::Target;
use crate::wire::{self, with_id, Frame};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

pub use crate::fswire::*;

// ---------------------------------------------------------------- helper side (runs as the account's system user)

fn io_code(e: &std::io::Error) -> u16 {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound | PermissionDenied | NotADirectory | IsADirectory => E_OPEN,
        AlreadyExists => E_EXISTS,
        DirectoryNotEmpty => E_NOTEMPTY,
        _ => E_IO,
    }
}

fn entry_line(name: &std::ffi::OsStr, m: &std::fs::Metadata) -> String {
    let ft = m.file_type();
    let kind = if ft.is_symlink() {
        'l'
    } else if ft.is_dir() {
        'd'
    } else if ft.is_file() {
        'f'
    } else {
        'o'
    };
    format!("E {kind} {} {} {:o} {}", m.len(), m.mtime(), m.permissions().mode() & 0o7777, hex::encode(name.as_bytes()))
}

fn hex_path(h: &str) -> Option<std::path::PathBuf> {
    let b = hex::decode(h).ok()?;
    if !path_ok(&b) {
        return None;
    }
    Some(std::path::PathBuf::from(std::ffi::OsString::from_vec(b)))
}

/// `LS <hex path>` / `STAT <hex path>` / `MKDIR <mode> <hex path>` / `RM <hex path>` / `MV <hex from> <hex to>`
pub fn helper_command(f: &[&str], out: &mut impl Write) -> Result<(), u16> {
    match (f[0], f.len()) {
        ("LS", 2) => {
            let dir = hex_path(f[1]).ok_or(E_REQUEST)?;
            let rd = std::fs::read_dir(&dir).map_err(|e| io_code(&e))?;
            let mut n = 0usize;
            for item in rd {
                let item = item.map_err(|e| io_code(&e))?;
                let Ok(m) = std::fs::symlink_metadata(item.path()) else { continue }; // vanished meanwhile
                n += 1;
                if n > MAX_ENTRIES {
                    return Err(E_TOO_BIG);
                }
                writeln!(out, "{}", entry_line(&item.file_name(), &m)).map_err(|_| E_IO)?;
            }
            writeln!(out, "END").map_err(|_| E_IO)
        }
        ("STAT", 2) => {
            let p = hex_path(f[1]).ok_or(E_REQUEST)?;
            let m = std::fs::symlink_metadata(&p).map_err(|e| io_code(&e))?;
            let name = p.file_name().map(|n| n.to_os_string()).unwrap_or_else(|| p.clone().into_os_string());
            writeln!(out, "{}", entry_line(&name, &m)).map_err(|_| E_IO)?;
            writeln!(out, "END").map_err(|_| E_IO)
        }
        ("MKDIR", 3) => {
            let mode = u32::from_str_radix(f[1], 8).map_err(|_| E_REQUEST)? & 0o777;
            let p = hex_path(f[2]).ok_or(E_REQUEST)?;
            std::fs::create_dir(&p).map_err(|e| io_code(&e))?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).map_err(|e| io_code(&e))?;
            writeln!(out, "END").map_err(|_| E_IO)
        }
        ("REAL", 2) => {
            let p = hex_path(f[1]).ok_or(E_REQUEST)?;
            let canon = std::fs::canonicalize(&p).map_err(|e| io_code(&e))?;
            if canon.as_os_str().len() > MAX_NAME {
                return Err(E_TOO_BIG);
            }
            let m = std::fs::metadata(&canon).map_err(|e| io_code(&e))?;
            writeln!(out, "{}", entry_line(canon.as_os_str(), &m)).map_err(|_| E_IO)?;
            writeln!(out, "END").map_err(|_| E_IO)
        }
        ("RM", 2) => {
            let p = hex_path(f[1]).ok_or(E_REQUEST)?;
            let m = std::fs::symlink_metadata(&p).map_err(|e| io_code(&e))?;
            // a link is removed itself, never followed; a directory only when empty
            if m.file_type().is_dir() { std::fs::remove_dir(&p) } else { std::fs::remove_file(&p) }.map_err(|e| io_code(&e))?;
            writeln!(out, "END").map_err(|_| E_IO)
        }
        ("MV", 3) => {
            let (from, to) = (hex_path(f[1]).ok_or(E_REQUEST)?, hex_path(f[2]).ok_or(E_REQUEST)?);
            rename_noreplace(&from, &to)?;
            writeln!(out, "END").map_err(|_| E_IO)
        }
        _ => Err(E_REQUEST),
    }
}

/// The new name must not exist. Fall closed if the atomic operation is
/// unsupported; a separate existence check cannot preserve this guarantee.
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), u16> {
    rename_noreplace_for(from, to, io_code)
}

pub(crate) fn rename_noreplace_for(from: &Path, to: &Path,
    other_error: impl FnOnce(&std::io::Error) -> u16) -> Result<(), u16> {
    rename_noreplace_with(from, to, |from, to| {
        let r = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                1u32, // RENAME_NOREPLACE
            )
        };
        if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }, other_error)
}

fn rename_noreplace_with(
    from: &Path,
    to: &Path,
    rename: impl FnOnce(&std::ffi::CStr, &std::ffi::CStr) -> std::io::Result<()>,
    other_error: impl FnOnce(&std::io::Error) -> u16,
) -> Result<(), u16> {
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| E_REQUEST);
    let (a, b) = (c(from)?, c(to)?);
    rename(&a, &b).map_err(|e| match e.raw_os_error() {
        Some(libc::EEXIST) | Some(libc::ENOTEMPTY) => E_EXISTS,
        _ => other_error(&e),
    })
}

#[cfg(test)]
mod no_replace_tests {
    use super::*;
    use std::{fs, io};

    #[test]
    fn move_to_free_name_and_refuse_collision_without_changing_either_file() {
        let temp = tempfile::tempdir().unwrap();
        let from = temp.path().join("source");
        let taken = temp.path().join("taken");
        let free = temp.path().join("free");
        fs::write(&from, b"source").unwrap();
        fs::write(&taken, b"target").unwrap();
        assert_eq!(rename_noreplace(&from, &taken), Err(E_EXISTS));
        assert_eq!(fs::read(&from).unwrap(), b"source");
        assert_eq!(fs::read(&taken).unwrap(), b"target");
        assert_eq!(rename_noreplace(&from, &free), Ok(()));
        assert!(!from.exists());
        assert_eq!(fs::read(&free).unwrap(), b"source");
        assert_eq!(fs::read(&taken).unwrap(), b"target");
    }

    #[test]
    fn unavailable_atomic_move_returns_error_and_never_uses_another_move() {
        for errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EINVAL] {
            let temp = tempfile::tempdir().unwrap();
            let from = temp.path().join("source");
            let to = temp.path().join("absent");
            fs::write(&from, b"source").unwrap();
            let result = rename_noreplace_with(&from, &to, |_, _| {
                Err(io::Error::from_raw_os_error(errno))
            }, io_code);
            assert_eq!(result, Err(E_IO));
            assert_eq!(fs::read(&from).unwrap(), b"source");
            assert!(!to.exists());
        }
    }
}

// ---------------------------------------------------------------- server side

fn err(id: u64, code: u16, text: &str) -> Frame {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(text.as_bytes());
    Frame::new(wire::ERROR, 0, with_id(id, &p))
}

fn code_text(code: u16) -> &'static str {
    match code {
        E_OPEN => "cannot open (missing, not a directory, or not allowed)",
        E_EXISTS => "that name already exists",
        E_NOTEMPTY => "the directory is not empty",
        E_TOO_BIG => "too many entries",
        E_REQUEST => "bad request",
        _ => "input/output error",
    }
}

fn parse_entry(line: &str) -> Option<DirEntry> {
    let f: Vec<&str> = line.strip_prefix("E ")?.split(' ').collect();
    if f.len() != 5 {
        return None;
    }
    let kind = match f[0] {
        "f" => Kind::File,
        "d" => Kind::Dir,
        "l" => Kind::Symlink,
        "o" => Kind::Other,
        _ => return None,
    };
    let name = hex::decode(f[4]).ok()?;
    if name.len() > MAX_NAME {
        return None;
    }
    Some(DirEntry { name, kind, size: f[1].parse().ok()?, mtime: f[2].parse().ok()?, mode: (u32::from_str_radix(f[3], 8).ok()? & 0o7777) as u16 })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EffectOutcome {
    // No command was passed to the account helper.
    NotStarted,
    // After attempting a pipe write, lack of a reply is not proof of no effect.
    Unconfirmed,
    // The helper reported an error; a preceding side effect is still possible.
    HelperError(u16),
    // A successful helper response, not an fsync or an Audit ACK.
    HelperConfirmed,
}

pub async fn run(req: FsReq, target: Target, helper: std::path::PathBuf, tx: mpsc::Sender<Frame>, cgroup: Option<crate::cgroup::Attachment>) {
    let mut effect = EffectOutcome::NotStarted;
    run_observed(req, target, helper, tx, cgroup, &mut effect).await;
}

pub(crate) async fn run_observed(
    req: FsReq,
    target: Target,
    helper: std::path::PathBuf,
    tx: mpsc::Sender<Frame>,
    cgroup: Option<crate::cgroup::Attachment>,
    effect: &mut EffectOutcome,
) {
    let id = req.id;
    let hx = |b: &[u8]| hex::encode(b);
    let head = match req.op {
        OP_LS => format!("LS {}\n", hx(&req.a)),
        OP_STAT => format!("STAT {}\n", hx(&req.a)),
        OP_REAL => format!("REAL {}\n", hx(&req.a)),
        OP_MKDIR => format!("MKDIR {} {}\n", String::from_utf8_lossy(&req.b).chars().filter(|c| c.is_digit(8)).take(4).collect::<String>(), hx(&req.a)),
        OP_RM => format!("RM {}\n", hx(&req.a)),
        OP_MV => format!("MV {} {}\n", hx(&req.a), hx(&req.b)),
        _ => {
            let _ = tx.send(err(id, E_REQUEST, code_text(E_REQUEST))).await;
            return;
        }
    };
    let mut cmd = Command::new(&helper);
    cmd.arg("fs-helper").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    if let Some(cg) = &cgroup { crate::cgroup::SessionCgroup::attach(&mut cmd, cg); }
    prepare(&mut cmd, &target);
    let Ok(mut child) = cmd.spawn() else {
        let _ = tx.send(err(id, E_IO, code_text(E_IO))).await;
        return;
    };
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else { return };
    *effect = EffectOutcome::Unconfirmed;
    if stdin.write_all(head.as_bytes()).await.is_err() {
        let _ = tx.send(err(id, E_IO, code_text(E_IO))).await;
        return;
    }
    drop(stdin);
    let mut rd = BufReader::new(stdout);
    let mut batch: Vec<DirEntry> = vec![];
    let mut batch_bytes = 0usize;
    let mut total = 0usize;
    loop {
        let mut line = String::new();
        // a line is short (a name is at most 1024 bytes, hex-encoded); a longer one is not ours
        let n = (&mut rd).take(4096).read_line(&mut line).await.unwrap_or(0);
        let complete_end = line == "END\n";
        let line = line.trim_end();
        if n == 0 || (!line.is_empty() && !line.starts_with("E ") && line != "END" && !line.starts_with("ERR ")) {
            let _ = tx.send(err(id, E_IO, code_text(E_IO))).await;
            return;
        }
        if let Some(code) = line.strip_prefix("ERR ") {
            let c = code.parse().unwrap_or(E_IO);
            *effect = EffectOutcome::HelperError(c);
            let _ = tx.send(err(id, c, code_text(c))).await;
            return;
        }
        if line == "END" {
            if complete_end && total == 0 {
                *effect = EffectOutcome::HelperConfirmed;
            }
            break;
        }
        let Some(e) = parse_entry(line) else {
            let _ = tx.send(err(id, E_IO, code_text(E_IO))).await;
            return;
        };
        total += 1;
        if total > MAX_ENTRIES {
            let _ = tx.send(err(id, E_TOO_BIG, code_text(E_TOO_BIG))).await;
            return;
        }
        batch_bytes += 21 + e.name.len();
        batch.push(e);
        if batch.len() >= 500 || batch_bytes > 40_000 {
            if tx.send(Frame::new(FS_RESP, 0, encode_entries(id, &batch))).await.is_err() {
                return;
            }
            batch.clear();
            batch_bytes = 0;
        }
    }
    if !batch.is_empty() && tx.send(Frame::new(FS_RESP, 0, encode_entries(id, &batch))).await.is_err() {
        return;
    }
    let _ = tx.send(Frame::new(FS_DONE, 0, with_id(id, &[]))).await;
}
