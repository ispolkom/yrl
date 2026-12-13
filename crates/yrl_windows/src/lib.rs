//! Narrow native bridge for the Windows GUI. All network protocol work remains in yrl.
#![cfg(windows)]

use std::collections::HashMap;
use std::ffi::{c_char, CStr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use yrl::client::{Client, ClientOptions, Knock, OwnedPty, PtyEvent};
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
const MAX_TERMINALS: usize = 8;
const MAX_IO: usize = 64 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(1);
static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
static SESSIONS: OnceLock<Mutex<HashMap<u64, Arc<Client>>>> = OnceLock::new();
static TERMINALS: OnceLock<Mutex<HashMap<u64, (u64, Arc<tokio::sync::Mutex<OwnedPty>>)>>> = OnceLock::new();

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().ok()).as_ref()
}
fn sessions() -> &'static Mutex<HashMap<u64, Arc<Client>>> { SESSIONS.get_or_init(|| Mutex::new(HashMap::new())) }
fn terminals() -> &'static Mutex<HashMap<u64, (u64, Arc<tokio::sync::Mutex<OwnedPty>>)>> { TERMINALS.get_or_init(|| Mutex::new(HashMap::new())) }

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
    let Ok(mut map) = sessions().lock() else { rt.block_on(client.close()); return -4 };
    if map.len() >= MAX_SESSIONS { drop(map); rt.block_on(client.close()); return -4 }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    map.insert(id, client);
    id as i64
}

#[no_mangle]
pub extern "C" fn yrl_win_disconnect(handle: i64) {
    if handle <= 0 { return }
    if let Ok(mut map) = terminals().lock() { map.retain(|_, (owner, _)| *owner != handle as u64); }
    let client = sessions().lock().ok().and_then(|mut map| map.remove(&(handle as u64)));
    if let (Some(rt), Some(client)) = (runtime(), client) { rt.block_on(client.close()); }
}

#[no_mangle]
pub extern "C" fn yrl_win_terminal_open(handle: i64, rows: u16, cols: u16) -> i64 {
    if handle <= 0 || !(1..=500).contains(&rows) || !(1..=500).contains(&cols) { return -1 }
    let client = sessions().lock().ok().and_then(|m| m.get(&(handle as u64)).cloned());
    let (Some(client), Some(rt)) = (client, runtime()) else { return -1 };
    let Ok(pty) = rt.block_on(client.pty_open_owned(rows, cols, "xterm-256color")) else { return -2 };
    let Ok(mut map) = terminals().lock() else { return -3 };
    if map.len() >= MAX_TERMINALS { return -3 }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    map.insert(id, (handle as u64, Arc::new(tokio::sync::Mutex::new(pty))));
    id as i64
}

/// Returns bytes read, 0 on a 250 ms timeout, -1 for closed, -2 for invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yrl_win_terminal_read(handle: i64, out: *mut u8, capacity: usize) -> i32 {
    // Every PTY_OUT frame is smaller than 64 KiB. Requiring that buffer size
    // prevents a short caller buffer from consuming and discarding an event.
    if handle <= 0 || out.is_null() || capacity != MAX_IO { return -2 }
    let pty = terminals().lock().ok().and_then(|m| m.get(&(handle as u64)).map(|(_, p)| p.clone()));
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
    let pty = terminals().lock().ok().and_then(|m| m.get(&(handle as u64)).map(|(_, p)| p.clone()));
    let (Some(pty), Some(rt)) = (pty, runtime()) else { return -1 };
    let input = unsafe { std::slice::from_raw_parts(data, len) };
    rt.block_on(async { pty.lock().await.write(input).await }).map(|_| 0).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn yrl_win_terminal_resize(handle: i64, rows: u16, cols: u16) -> i32 {
    if handle <= 0 || !(1..=500).contains(&rows) || !(1..=500).contains(&cols) { return -1 }
    let pty = terminals().lock().ok().and_then(|m| m.get(&(handle as u64)).map(|(_, p)| p.clone()));
    let (Some(pty), Some(rt)) = (pty, runtime()) else { return -1 };
    rt.block_on(async { pty.lock().await.resize(rows, cols).await }).map(|_| 0).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn yrl_win_terminal_close(handle: i64) {
    let pty = terminals().lock().ok().and_then(|mut m| m.remove(&(handle as u64)).map(|(_, p)| p));
    if let (Some(pty), Some(rt)) = (pty, runtime()) { let _ = rt.block_on(async { pty.lock().await.close().await }); }
}
