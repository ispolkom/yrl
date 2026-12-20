//! Narrow native bridge for the Windows GUI. All network protocol work remains in yrl.
#![cfg(windows)]

use yrl::local_directory as directory_snapshot;
mod windows_handles;
mod windows_save;
mod windows_save_path;
mod windows_download;

use windows_handles::Handles;
use std::ffi::{c_char, CStr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use yrl::client::{Client, ClientOptions, Knock, OwnedPty, PtyEvent, TransferControl};
use yrl::key_types::{self, KeyPair};
use zeroize::{Zeroize, Zeroizing};

/// Copies UTF-8 JSON from the linked Rust core. Returns required bytes including NUL,
/// or -1 for a null/short output buffer. No secrets or runtime policy are exposed.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_build_capabilities(out: *mut c_char, capacity: usize) -> i32 {
    let data = yrl::build_capabilities::json(yrl::build_capabilities::ComponentRole::WindowsClient);
    let required = data.len() + 1;
    if out.is_null() || capacity < required || required > i32::MAX as usize { return -1; }
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), out.cast::<u8>(), data.len());
        *out.add(data.len()) = 0;
    }
    required as i32
}

const MAX_SESSIONS: usize = 4;
const MAX_IO: usize = 64 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(1);
static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
type Terminal = Arc<tokio::sync::Mutex<OwnedPty>>;
type WindowsHandles = Handles<Arc<Client>, Terminal, TransferControl>;
static HANDLES: OnceLock<Mutex<WindowsHandles>> = OnceLock::new();

fn handles() -> &'static Mutex<WindowsHandles> {
    HANDLES.get_or_init(|| Mutex::new(Handles::new()))
}
fn get_terminal(handle: i64) -> Option<Terminal> {
    handles().lock().ok()?.terminals.get(&(handle as u64)).map(|(_, terminal)| terminal.clone())
}

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().ok()).as_ref()
}
// Every pointer supplied by the caller must remain valid until the call returns.
// The GUI calls blocking operations from a worker thread and clears password memory afterwards.
unsafe fn text<'a>(p: *const c_char, max: usize) -> Option<&'a str> {
    if p.is_null() { return None }
    let b = unsafe { CStr::from_ptr(p) }.to_bytes();
    if b.is_empty() || b.len() > max { return None }
    std::str::from_utf8(b).ok()
}
unsafe fn bytes32(p: *const u8) -> Option<[u8; 32]> {
    if p.is_null() { return None }
    Some(unsafe { std::slice::from_raw_parts(p, 32) }.try_into().ok()?)
}

/// Writes 32-byte private and public keys to caller-owned buffers; returns 0 on success.
/// The GUI must immediately wrap the private key with user-scoped DPAPI.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_generate_identity(private_out: *mut u8, public_out: *mut u8) -> i32 {
    if private_out.is_null() || public_out.is_null() { return -1 }
    let pair = key_types::generate();
    unsafe {
        std::ptr::copy_nonoverlapping(pair.private.as_ptr(), private_out, 32);
        std::ptr::copy_nonoverlapping(pair.public.as_ptr(), public_out, 32);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn yrl_win_public_identity(private: *const u8, public_out: *mut u8) -> i32 {
    if public_out.is_null() { return -1 }
    let Some(mut secret) = (unsafe { bytes32(private) }) else { return -1 };
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
    secret.zeroize();
    unsafe { std::ptr::copy_nonoverlapping(public.as_ptr(), public_out, 32); }
    0
}

/// Checks one explicitly configured route using SPA and pinned Gatekeeper
/// Noise. Executor identity is only checked after login, so this is not a
/// complete server or account health check.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_probe(
    host: *const c_char, tcp_port: u16, udp_port: u16, spa_port: u16,
    gate: *const u8, private: *const u8,
    profile_store: *const c_char,
) -> i32 {
    let (Some(host), Some(store), Some(gate), Some(mut secret), Some(rt)) = (
        unsafe { text(host, 253) }, unsafe { text(profile_store, 4096) },
        unsafe { bytes32(gate) }, unsafe { bytes32(private) }, runtime(),
    ) else { return -1 };
    if tcp_port == 0 { secret.zeroize(); return -1 }
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
    let me = KeyPair { private: Zeroizing::new(secret.to_vec()), public: public.to_vec() };
    secret.zeroize();
    let address = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() };
    let mut opts = ClientOptions::default();
    opts.crypto_profile_store = Some(PathBuf::from(store));
    if udp_port != 0 { opts.udp = Some(format!("{address}:{udp_port}")); }
    if spa_port != 0 { opts.knock = Some(Knock { udp: format!("{address}:{spa_port}"), settle: Duration::from_millis(150) }); }
    let tcp = format!("{address}:{tcp_port}");
    rt.block_on(async {
        match Client::connect_opts(&tcp, &me, &gate, opts).await {
            Ok(client) => { client.close().await; 0 },
            Err(_) => -2,
        }
    })
}

/// Connects with independent Gatekeeper/Executor pins, SPA and existing login.
/// Returns a positive handle, -1 for invalid input, -2 for transport/Noise failure,
/// -3 for authentication failure, -4 for local capacity/runtime failure.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_connect(
    host: *const c_char, tcp_port: u16, udp_port: u16, spa_port: u16,
    gate: *const u8, executor: *const u8, private: *const u8,
    account: *const c_char, password: *const u8, password_len: usize,
    profile_store: *const c_char,
) -> i64 {
    let (Some(host), Some(account), Some(store), Some(gate), Some(executor), Some(mut secret), Some(rt)) = (
        (unsafe { text(host, 253) }), (unsafe { text(account, 64) }),
        (unsafe { text(profile_store, 4096) }), (unsafe { bytes32(gate) }),
        (unsafe { bytes32(executor) }), (unsafe { bytes32(private) }), runtime(),
    ) else { return -1 };
    if tcp_port == 0 || password_len > 1024 || (password_len != 0 && password.is_null()) { secret.zeroize(); return -1 }
    let mut pass = Zeroizing::new(if password_len == 0 { Vec::new() } else { unsafe { std::slice::from_raw_parts(password, password_len) }.to_vec() });
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
    let me = KeyPair { private: Zeroizing::new(secret.to_vec()), public: public.to_vec() };
    secret.zeroize();
    let address = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() };
    let mut opts = ClientOptions::default();
    opts.executor_public = Some(executor.to_vec());
    opts.crypto_profile_store = Some(PathBuf::from(store));
    if udp_port != 0 { opts.udp = Some(format!("{address}:{udp_port}")); }
    if spa_port != 0 { opts.knock = Some(Knock { udp: format!("{address}:{spa_port}"), settle: Duration::from_millis(150) }); }
    let tcp = format!("{address}:{tcp_port}");
    let connected = rt.block_on(async {
        let client = Client::connect_opts(&tcp, &me, &gate, opts).await.map_err(|_| -2)?;
        if client.login(account, &pass, Duration::from_secs(10)).await.is_err() {
            client.close().await;
            return Err(-3);
        }
        Ok::<_, i64>(Arc::new(client))
    });
    pass.zeroize();
    let Ok(client) = connected else { return connected.err().unwrap_or(-4) };
    let Ok(mut registry) = handles().lock() else { rt.block_on(client.close()); return -4 };
    if registry.sessions.len() >= MAX_SESSIONS { drop(registry); rt.block_on(client.close()); return -4 }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    registry.sessions.insert(id, client);
    id as i64
}

#[no_mangle]
pub extern "C" fn yrl_win_disconnect(handle: i64) {
    if handle <= 0 { return }
    let client = handles().lock().ok().and_then(|mut registry| {
        let owner = handle as u64;
        if let Some(job) = registry.downloads.detach(owner) {
            if job.lifecycle.cancel() { job.control.cancel(); }
        }
        registry.detach(owner)
    });
    if let (Some(rt), Some(client)) = (runtime(), client) { rt.block_on(client.close()); }
}

#[no_mangle]
pub extern "C" fn yrl_win_terminal_open(handle: i64, rows: u16, cols: u16) -> i64 {
    if handle <= 0 || !(1..=500).contains(&rows) || !(1..=500).contains(&cols) { return -1 }
    let client = handles().lock().ok().and_then(|registry| registry.sessions.get(&(handle as u64)).cloned());
    let (Some(client), Some(rt)) = (client, runtime()) else { return -1 };
    let Ok(pty) = rt.block_on(client.pty_open_owned(rows, cols, "xterm-256color")) else { return -2 };
    let terminal = Arc::new(tokio::sync::Mutex::new(pty));
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let admission = match handles().lock() {
        Ok(mut registry) => registry.admit_terminal(id, handle as u64, terminal),
        Err(_) => Err(terminal),
    };
    if let Err(rejected) = admission {
        let _ = rt.block_on(async { rejected.lock().await.close().await });
        return -3;
    }
    id as i64
}

/// Returns bytes read, 0 on a 250 ms timeout, -1 for closed, -2 for invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_terminal_read(handle: i64, out: *mut u8, capacity: usize) -> i32 {
    // Every PTY_OUT frame is smaller than 64 KiB. Requiring that buffer size
    // prevents a short caller buffer from consuming and discarding an event.
    if handle <= 0 || out.is_null() || capacity != MAX_IO { return -2 }
    let pty = get_terminal(handle);
    let (Some(pty), Some(rt)) = (pty, runtime()) else { return -1 };
    match rt.block_on(async { tokio::time::timeout(Duration::from_millis(250), pty.lock().await.next()).await }) {
        Ok(PtyEvent::Output(data)) if data.len() <= capacity => { unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) }; data.len() as i32 }
        Ok(PtyEvent::Output(_)) => -2,
        Ok(_) => -1,
        Err(_) => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yrl_win_terminal_write(handle: i64, data: *const u8, len: usize) -> i32 {
    if handle <= 0 || data.is_null() || len > MAX_IO { return -1 }
    let pty = get_terminal(handle);
    let (Some(pty), Some(rt)) = (pty, runtime()) else { return -1 };
    let input = unsafe { std::slice::from_raw_parts(data, len) };
    rt.block_on(async { pty.lock().await.write(input).await }).map(|_| 0).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn yrl_win_terminal_resize(handle: i64, rows: u16, cols: u16) -> i32 {
    if handle <= 0 || !(1..=500).contains(&rows) || !(1..=500).contains(&cols) { return -1 }
    let pty = get_terminal(handle);
    let (Some(pty), Some(rt)) = (pty, runtime()) else { return -1 };
    rt.block_on(async { pty.lock().await.resize(rows, cols).await }).map(|_| 0).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn yrl_win_terminal_close(handle: i64) {
    let pty = handles().lock().ok().and_then(|mut registry| registry.terminals.remove(&(handle as u64)).map(|(_, p)| p));
    if let (Some(pty), Some(rt)) = (pty, runtime()) { let _ = rt.block_on(async { pty.lock().await.close().await }); }
}

struct DirectoryReadSlot(u64);
impl Drop for DirectoryReadSlot {
    fn drop(&mut self) {
        if let Ok(mut registry) = handles().lock() {
            registry.end_directory_read(self.0);
        }
    }
}

/// Returns one complete directory snapshot; caller supplies a 256 KiB output
/// buffer. No remote text is included in diagnostic error returns.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_directory_read(
    handle: i64,
    dir: *const u8,
    dir_len: usize,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    use directory_snapshot::{DirectoryError, MAX_PATH, MAX_RESULT, MAX_ROWS};
    if handle <= 0 || dir.is_null() || out.is_null()
        || dir_len == 0 || dir_len > MAX_PATH || capacity != MAX_RESULT
    {
        return -1;
    }
    // Own input before making the blocking call or touching the output buffer.
    let path = unsafe { std::slice::from_raw_parts(dir, dir_len) }.to_vec();
    if !directory_snapshot::path_input_ok(&path) {
        return -1;
    }
    let (client, _slot) = {
        let Ok(mut registry) = handles().lock() else { return -2 };
        let Some(client) = registry.sessions.get(&(handle as u64)).cloned() else { return -2 };
        if !registry.begin_directory_read(handle as u64) { return -5; }
        (client, DirectoryReadSlot(handle as u64))
    };
    let Some(rt) = runtime() else { return -2 };
    let wait = Duration::from_secs(8);
    let response = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(16), async {
            let canonical = client.fs_real(&path, wait).await.map_err(|_| -3)?;
            if !directory_snapshot::path_input_ok(&canonical)
                || canonical.first() != Some(&b'/')
            {
                return Err(-3);
            }
            let rows = client.fs_list_limited(&canonical, wait, MAX_ROWS).await.map_err(|e| {
                if e.is::<yrl::client::DirectoryLimitExceeded>() { -4 } else { -3 }
            })?;
            directory_snapshot::encode(&canonical, &rows).map_err(|error| {
                match error {
                    DirectoryError::Invalid => -3,
                    DirectoryError::Limit => -4,
                }
            })
        }).await
    });
    let bytes = match response {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(code)) => return code,
        Err(_) => return -3,
    };
    // Detach and output publication are mutually exclusive. No I/O while
    // locked, and the managed caller must also reject stale UI completions.
    let Ok(registry) = handles().lock() else { return -2 };
    if !registry.sessions.get(&(handle as u64)).is_some_and(|live| Arc::ptr_eq(live, &client)) {
        return -2;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len() as i32
}
