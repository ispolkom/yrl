//! The local channel between the gatekeeper (network side, no privileges) and the executor (does things on the machine).
//! A Unix socket, Noise IK on top, then the same frames the client speaks. See src/executor.rs for the four checks on who may connect.
use crate::keys::{self, KeyPair};
use crate::wire::{Frame, WireError};
use anyhow::{bail, Context, Result};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// gatekeeper -> executor: `[key public 32][account_len u8][account][rights_len u16][rights, comma separated]`, exact
pub const IPC_OPEN: u8 = 60;
/// executor -> gatekeeper: the session exists; the frames of the session follow in both directions
pub const IPC_OK: u8 = 61;
/// executor -> gatekeeper: no (the reason is deliberately not told)
pub const IPC_REFUSED: u8 = 62;
/// Open an opaque byte tunnel. On the executor door this is the only session-opening request:
/// client identity, login, rights, SEQ and ACK remain inside the tunneled Client <-> Executor Noise channel.
pub const IPC_TUNNEL: u8 = 63;
pub const IPC_TUNNEL_OK: u8 = 64;
pub const IPC_TUNNEL_DATA: u8 = 65;

pub const MAX_ACCOUNT: usize = 64;
pub const MAX_RIGHTS: usize = 1024;
const TUNNEL_CHUNK: usize = 32 * 1024;
const TUNNEL_BUFFER: usize = 256 * 1024;

/// Turns an authenticated Noise connection into a bounded opaque byte stream. The framing is visible
/// to the carrier, but the bytes are the independent Client <-> Executor Noise protocol.
pub fn secure_tunnel<R, W>(
    mut rd: R,
    mut wr: W,
    sec: std::sync::Arc<crate::session::Secure>,
) -> tokio::io::DuplexStream
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (user, pump) = tokio::io::duplex(TUNNEL_BUFFER);
    let (mut from_user, mut to_user) = tokio::io::split(pump);
    let sec_out = sec.clone();
    tokio::spawn(async move {
        let outgoing = async {
            let mut buf = vec![0u8; TUNNEL_CHUNK];
            loop {
                let n = from_user.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<(), std::io::Error>(());
                }
                let frame = Frame::new(IPC_TUNNEL_DATA, 0, buf[..n].to_vec());
                let msg = sec_out.seal(&frame).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "cannot seal tunnel data")
                })?;
                crate::session::write_msg(&mut wr, &msg).await?;
            }
        };
        let incoming = async {
            loop {
                let msg = crate::session::read_msg(&mut rd).await?;
                let frame = sec.open(&msg).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "bad tunnel data")
                })?;
                if frame.kind != IPC_TUNNEL_DATA {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected tunnel frame",
                    ));
                }
                to_user.write_all(&frame.payload).await?;
            }
        };
        let _ = tokio::select! { r = outgoing => r, r = incoming => r };
    });
    user
}

pub fn encode_open(key: &[u8], account: &str, rights: &[String]) -> Result<Vec<u8>, WireError> {
    let r = rights.join(",");
    if key.len() != 32 || account.is_empty() || account.len() > MAX_ACCOUNT || r.len() > MAX_RIGHTS
    {
        return Err(WireError::TooLarge);
    }
    let mut v = key.to_vec();
    v.push(account.len() as u8);
    v.extend_from_slice(account.as_bytes());
    v.extend_from_slice(&(r.len() as u16).to_be_bytes());
    v.extend_from_slice(r.as_bytes());
    Ok(v)
}

pub fn decode_open(b: &[u8]) -> Result<(Vec<u8>, String, Vec<String>), WireError> {
    if b.len() < 36 {
        return Err(WireError::Short);
    }
    let n = b[32] as usize;
    if n == 0 || n > MAX_ACCOUNT {
        return Err(WireError::TooLarge);
    }
    if b.len() < 33 + n + 2 {
        return Err(WireError::Short);
    }
    let account = std::str::from_utf8(&b[33..33 + n])
        .map_err(|_| WireError::Malformed)?
        .to_string();
    let m = u16::from_be_bytes([b[33 + n], b[34 + n]]) as usize;
    if m > MAX_RIGHTS {
        return Err(WireError::TooLarge);
    }
    if b.len() != 35 + n + m {
        return Err(WireError::Malformed);
    }
    let rights = std::str::from_utf8(&b[35 + n..]).map_err(|_| WireError::Malformed)?;
    let rights: Vec<String> = rights
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if rights.iter().any(|r| {
        !r.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    }) {
        return Err(WireError::Malformed);
    }
    Ok((b[..32].to_vec(), account, rights))
}

/// how the executor decides who may connect
#[derive(Clone)]
pub struct ExecutorIpc {
    pub socket: PathBuf,
    pub key: KeyPair,
    pub gatekeeper_public: Vec<u8>,
    /// the operating-system user the gatekeeper runs as (None = any user the socket's permissions let in; tests and single-user setups)
    pub expected_uid: Option<u32>,
    /// the file the gatekeeper process was started from (None = not checked)
    pub expected_exe: Option<PathBuf>,
}

#[derive(Clone)]
pub struct GatekeeperIpc {
    pub socket: PathBuf,
    pub key: KeyPair,
    pub executor_public: Vec<u8>,
}

/// what the kernel says about the process on the other end of the socket
pub struct Peer {
    pub uid: u32,
    pub pid: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PeerVerdict {
    Ok,
    WrongUser,
    WrongProgram,
    Unknown,
}

pub fn judge_peer(
    ipc: &ExecutorIpc,
    peer: &Peer,
    exe_of_pid: impl Fn(i32) -> Option<PathBuf>,
) -> PeerVerdict {
    if let Some(u) = ipc.expected_uid {
        if peer.uid != u {
            return PeerVerdict::WrongUser;
        }
    }
    if let Some(want) = &ipc.expected_exe {
        let Some(pid) = peer.pid else {
            return PeerVerdict::Unknown;
        };
        let Some(got) = exe_of_pid(pid) else {
            return PeerVerdict::Unknown;
        };
        if &got != want {
            return PeerVerdict::WrongProgram;
        }
    }
    PeerVerdict::Ok
}

pub fn exe_of_pid(pid: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Where a door's socket lives. An installation with separate system users sets `YRL_RUN` (e.g. /run/yrl) and every door gets a directory of its own there,
/// owned by the user that listens; otherwise the sockets sit next to the other files (one user, as in the tests and in the single-user setup).
pub fn sock_path(dir: &Path, door: &str, name: &str) -> PathBuf {
    match std::env::var_os("YRL_RUN") {
        Some(r) if !r.is_empty() => PathBuf::from(r).join(door).join(name),
        _ => dir.join(name),
    }
}

/// The directory a part writes its own state into: `<dir>/<role>` if the installation made one (owned by that part alone), else `<dir>` itself.
pub fn state_dir(dir: &Path, role: &str) -> PathBuf {
    let p = dir.join(role);
    if p.is_dir() {
        p
    } else {
        dir.to_path_buf()
    }
}

/// a user given as a number or by name
pub fn uid_arg(s: &str) -> Result<u32> {
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n);
    }
    crate::identity::lookup_name(s)
        .map(|p| p.uid)
        .ok_or_else(|| anyhow::anyhow!("no such system user: {s}"))
}

pub fn gid_of_group(name: &str) -> Result<u32> {
    if let Ok(n) = name.parse::<u32>() {
        return Ok(n);
    }
    let c = std::ffi::CString::new(name)?;
    let mut buf = vec![0u8; 4096];
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut res: *mut libc::group = std::ptr::null_mut();
    let rc = unsafe {
        libc::getgrnam_r(
            c.as_ptr(),
            &mut grp,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut res,
        )
    };
    if rc != 0 || res.is_null() {
        bail!("no such group: {name}");
    }
    Ok(grp.gr_gid)
}

/// a socket that others can use is not a private channel
pub fn socket_mode_ok(mode: u32) -> bool {
    mode & 0o007 == 0
}

/// the directory the socket lives in must not be writable by group or others (they could replace the socket)
pub fn dir_ok(path: &Path) -> bool {
    path.parent()
        .and_then(|d| std::fs::metadata(d).ok())
        .is_some_and(|m| m.mode() & 0o022 == 0)
}

pub fn bind_socket(path: &Path) -> Result<tokio::net::UnixListener> {
    if !dir_ok(path) {
        bail!("the directory of the socket is writable by others");
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) {
            let _ = std::fs::remove_file(path); // a stale socket of an earlier run
        } else {
            bail!("something that is not a socket is in the way");
        }
    }
    let l = tokio::net::UnixListener::bind(path).context("cannot create the socket")?;
    // one user: only that user. With `YRL_SOCKET_GROUP` the members of that one group may connect (the door's other side runs as another system user);
    // the door still demands the peer's user id and the pre-shared key. If the group cannot be set the socket is not left behind half-open.
    match std::env::var("YRL_SOCKET_GROUP") {
        Ok(g) if !g.is_empty() => {
            let done = gid_of_group(&g).and_then(|gid| {
                let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
                if unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } != 0 {
                    bail!(
                        "cannot give the socket to group {g}: {}",
                        std::io::Error::last_os_error()
                    );
                }
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
                Ok(())
            });
            if let Err(e) = done {
                let _ = std::fs::remove_file(path);
                return Err(e);
            }
        }
        _ => std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?,
    }
    Ok(l)
}

const IPC_SIDES: [&str; 7] = [
    "executor",
    "gatekeeper",
    "broker",
    "audit",
    "owner",
    "firewall",
    "firewall-door",
];

fn lock_init(base: &Path) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(base.join(".identity.lock"))?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!("unsafe IPC identity lock");
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("IPC identity initialization is already running");
    }
    Ok(lock)
}

fn publish_public(path: &Path, public: &[u8]) -> Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    // A stale temporary from a killed process is never trusted or removed.
    // A fresh random name permits recovery even if the OS reuses that PID.
    let (temporary, mut file) = {
        let mut chosen = None;
        for _ in 0..8 {
            let mut nonce = [0u8; 16];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            let candidate = path.with_extension(format!(
                "pub.tmp-{}-{}",
                std::process::id(),
                hex::encode(nonce)
            ));
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&candidate)
            {
                Ok(file) => {
                    chosen = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        chosen.context("cannot reserve unique IPC public-key temporary file")?
    };
    file.write_all(hex::encode(public).as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)?;
    std::fs::File::open(path.parent().context("IPC public key has no parent")?)?.sync_all()?;
    Ok(())
}

/// Create the seven IPC identities once. A partial installation requires the
/// explicit repair command before any service may start.
pub fn init_keys(dir: &Path) -> Result<()> {
    let base = dir.join("ipc");
    std::fs::create_dir_all(&base)?;
    let metadata = std::fs::symlink_metadata(&base)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o022 != 0
    {
        bail!("unsafe IPC identity directory");
    }
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755))?;
    std::fs::File::open(dir)?.sync_all()?;
    let _lock = lock_init(&base)?;
    if IPC_SIDES.iter().any(|side| {
        std::fs::symlink_metadata(base.join(side)).is_ok()
            || std::fs::symlink_metadata(base.join(format!("{side}.pub"))).is_ok()
    }) {
        bail!("IPC identities already exist; use explicit public-key repair");
    }
    for side in IPC_SIDES {
        let key = keys::init(&base.join(side))?;
        std::fs::File::open(base.join(side))?.sync_all()?;
        std::fs::File::open(&base)?.sync_all()?;
        publish_public(&base.join(format!("{side}.pub")), &key.public)?;
    }
    Ok(())
}

fn read_trusted_inventory(path: &Path) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.len() > 1024
        || metadata.permissions().mode() & 0o022 != 0
    {
        bail!("unsafe trusted IPC inventory");
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let mut result = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let side = fields.next().context("missing IPC inventory side")?;
        let public = fields.next().context("missing IPC inventory key")?;
        if fields.next().is_some() || !IPC_SIDES.contains(&side) {
            bail!("invalid IPC inventory entry");
        }
        let key = hex::decode(public)?;
        if key.len() != 32 || result.insert(side.to_owned(), key).is_some() {
            bail!("invalid or repeated IPC inventory key");
        }
    }
    if result.len() != IPC_SIDES.len() {
        bail!("incomplete IPC inventory");
    }
    Ok(result)
}

/// Repair missing or truncated public halves from intact private identities.
/// Any nonempty mismatch is refused, so an existing identity is never replaced.
pub fn repair_public_keys(dir: &Path, trusted: &Path) -> Result<()> {
    let state = std::fs::canonicalize(dir)?;
    if !std::fs::symlink_metadata(trusted)?.is_file() {
        bail!("trusted IPC inventory must be a regular file");
    }
    let inventory = std::fs::canonicalize(trusted)?;
    if inventory.starts_with(&state) {
        bail!("trusted IPC inventory must be held outside the state directory");
    }
    let trusted_keys = read_trusted_inventory(trusted)?;
    let base = dir.join("ipc");
    let metadata = std::fs::symlink_metadata(&base)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o022 != 0
    {
        bail!("unsafe IPC identity directory");
    }
    let _lock = lock_init(&base)?;
    let mut missing = Vec::new();
    for side in IPC_SIDES {
        let key = keys::load_private_for_public_repair(&base.join(side))?;
        if key.public != trusted_keys[side] {
            bail!("IPC identity differs from independently trusted inventory");
        }
        let public = base.join(format!("{side}.pub"));
        match std::fs::symlink_metadata(&public) {
            Ok(meta) => {
                if !meta.is_file() || meta.nlink() != 1 {
                    bail!("unsafe IPC public key");
                }
                use std::io::Read;
                use std::os::unix::fs::OpenOptionsExt;
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&public)?;
                let checked = file.metadata()?;
                if !checked.is_file()
                    || checked.nlink() != 1
                    || checked.uid() != metadata.uid()
                    || checked.len() > 128
                    || checked.permissions().mode() & 0o022 != 0
                {
                    bail!("unsafe IPC public key");
                }
                let mut existing = Vec::new();
                file.read_to_end(&mut existing)?;
                if existing.is_empty() {
                    missing.push((public, key.public));
                } else if decode_public(&existing)? != key.public {
                    bail!("IPC public and private identities disagree");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push((public, key.public))
            }
            Err(e) => return Err(e.into()),
        }
    }
    for (path, public) in missing {
        publish_public(&path, &public)?;
    }
    Ok(())
}

fn decode_public(bytes: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(bytes)?;
    let value = hex::decode(text.trim())?;
    if value.len() != 32 {
        bail!("invalid IPC public key");
    }
    Ok(value)
}

fn read_pub(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = std::fs::symlink_metadata(path.parent().context("IPC public key has no parent")?)?;
    if !parent.is_dir() || parent.permissions().mode() & 0o022 != 0 {
        bail!("unsafe IPC public key directory");
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != parent.uid()
        || metadata.len() > 128
        || metadata.permissions().mode() & 0o022 != 0
    {
        bail!("unsafe IPC public key");
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    decode_public(&bytes)
}

/// Load a persistent IPC identity only when its published half is present,
/// protected by the IPC directory owner, and matches the private half.
pub fn load_identity(dir: &Path, side: &str) -> Result<KeyPair> {
    if !IPC_SIDES.contains(&side) {
        bail!("unknown IPC identity");
    }
    let key = keys::load_private_for_public_repair(&dir.join("ipc").join(side))?;
    if read_pub(&dir.join("ipc").join(format!("{side}.pub")))? != key.public {
        bail!("IPC public identity disagrees with private key");
    }
    Ok(key)
}

pub fn load_executor(
    dir: &Path,
    expected_uid: Option<u32>,
    expected_exe: Option<PathBuf>,
) -> Result<ExecutorIpc> {
    Ok(ExecutorIpc {
        socket: sock_path(dir, "exec", "ipc.sock"),
        key: load_identity(dir, "executor")?,
        gatekeeper_public: read_pub(&dir.join("ipc/gatekeeper.pub"))?,
        expected_uid,
        expected_exe,
    })
}

pub fn load_gatekeeper(dir: &Path) -> Result<GatekeeperIpc> {
    Ok(GatekeeperIpc {
        socket: sock_path(dir, "exec", "ipc.sock"),
        key: load_identity(dir, "gatekeeper")?,
        executor_public: read_pub(&dir.join("ipc/executor.pub"))?,
    })
}

/// both sides in one process (the single-process mode): fresh keys that exist only in memory
pub fn ephemeral(socket: PathBuf, executor_key: Option<KeyPair>) -> (ExecutorIpc, GatekeeperIpc) {
    let (e, g) = (
        executor_key.unwrap_or_else(keys::generate),
        keys::generate(),
    );
    (
        ExecutorIpc {
            socket: socket.clone(),
            key: e.clone(),
            gatekeeper_public: g.public.clone(),
            expected_uid: Some(unsafe { libc::geteuid() }),
            expected_exe: std::env::current_exe()
                .ok()
                .and_then(|p| std::fs::canonicalize(p).ok()),
        },
        GatekeeperIpc {
            socket,
            key: g,
            executor_public: e.public.clone(),
        },
    )
}

pub fn open_frame(key: &[u8], account: &str, rights: &[String]) -> Result<Frame, WireError> {
    Ok(Frame::new(IPC_OPEN, 0, encode_open(key, account, rights)?))
}

/// the broker's side and the executor's side of the door between them: the executor is the broker's only client
pub fn ephemeral_pair(
    socket: PathBuf,
    broker_key: Option<KeyPair>,
    executor_key: KeyPair,
) -> (ExecutorIpc, GatekeeperIpc) {
    let b = broker_key.unwrap_or_else(keys::generate);
    (
        ExecutorIpc {
            socket: socket.clone(),
            key: b.clone(),
            gatekeeper_public: executor_key.public.clone(),
            expected_uid: Some(unsafe { libc::geteuid() }),
            expected_exe: std::env::current_exe()
                .ok()
                .and_then(|p| std::fs::canonicalize(p).ok()),
        },
        GatekeeperIpc {
            socket,
            key: executor_key,
            executor_public: b.public.clone(),
        },
    )
}

/// the broker's configuration: its client is the executor
pub fn load_broker(
    dir: &Path,
    expected_uid: Option<u32>,
    expected_exe: Option<PathBuf>,
) -> Result<ExecutorIpc> {
    Ok(ExecutorIpc {
        socket: sock_path(dir, "broker", "broker.sock"),
        key: load_identity(dir, "broker")?,
        gatekeeper_public: read_pub(&dir.join("ipc/executor.pub"))?,
        expected_uid,
        expected_exe,
    })
}

/// the executor's way to the broker
pub fn load_executor_to_broker(dir: &Path) -> Result<GatekeeperIpc> {
    Ok(GatekeeperIpc {
        socket: sock_path(dir, "broker", "broker.sock"),
        key: load_identity(dir, "executor")?,
        executor_public: read_pub(&dir.join("ipc/broker.pub"))?,
    })
}

/// the audit process's door: its key and the keys of the parts that may report
pub fn load_audit(dir: &Path, expected_uid: Option<u32>) -> Result<crate::audit::AuditIpc> {
    use crate::auditlog::Source::*;
    let mut sources = vec![];
    for (s, f) in [
        (Gatekeeper, "gatekeeper"),
        (Executor, "executor"),
        (Broker, "broker"),
        (Owner, "owner"),
        (Firewall, "firewall"),
    ] {
        sources.push((s, read_pub(&dir.join(format!("ipc/{f}.pub")))?));
    }
    let key = load_identity(dir, "audit")?;
    Ok(crate::audit::AuditIpc {
        socket: sock_path(dir, "audit", "audit.sock"),
        key,
        sources,
        expected_uid,
        expected_exe: None,
    })
}

/// No installed IPC tree is an explicit optional configuration, even if an
/// in-process Audit journal exists. Once IPC exists, damaged identities err.
pub fn audit_client(dir: &Path, side: &str) -> Result<Option<std::sync::Arc<crate::audit::AuditClient>>> {
    if !["gatekeeper", "executor", "broker", "owner", "firewall"].contains(&side) {
        bail!("unknown Audit source");
    }
    let installed = match std::fs::symlink_metadata(dir.join("ipc")) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    if !installed {
        return Ok(None);
    }
    let key = load_identity(dir, side)?;
    let audit_pub = read_pub(&dir.join("ipc/audit.pub"))?;
    Ok(Some(crate::audit::AuditClient::new(
        sock_path(dir, "audit", "audit.sock"),
        key,
        audit_pub,
    )))
}

/// the firewall program's door: its client is the gatekeeper (the key `firewall-door` is the firewall's own identity at that door; `firewall` is the key it reports to the audit with)
pub fn load_firewall(
    dir: &Path,
    expected_uid: Option<u32>,
    expected_exe: Option<PathBuf>,
) -> Result<ExecutorIpc> {
    Ok(ExecutorIpc {
        socket: sock_path(dir, "fw", "firewall.sock"),
        key: load_identity(dir, "firewall-door")?,
        gatekeeper_public: read_pub(&dir.join("ipc/gatekeeper.pub"))?,
        expected_uid,
        expected_exe,
    })
}

pub fn load_gatekeeper_to_firewall(dir: &Path) -> Result<GatekeeperIpc> {
    Ok(GatekeeperIpc {
        socket: sock_path(dir, "fw", "firewall.sock"),
        key: load_identity(dir, "gatekeeper")?,
        executor_public: read_pub(&dir.join("ipc/firewall-door.pub"))?,
    })
}
