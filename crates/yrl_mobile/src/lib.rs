//! Coarse JNI boundary around the existing YRL client. No wire protocol lives here.
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jlongArray, jstring};
use jni::JNIEnv;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use yrl::client::{Client, ClientOptions, DirectoryLimitExceeded, Knock, PtyEvent, ServerError, TransferControl};
use yrl::fsops::Kind;
use yrl::keys::KeyPair;
use zeroize::Zeroizing;

const MAX_SESSIONS: usize = 4;
const MAX_INPUT: usize = 32 * 1024;
const MAX_TRANSFERS: usize = 2;
const MAX_STAGED_FILE: u64 = 512 * 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(1);
static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static SESSIONS: OnceLock<Mutex<HashMap<u64, Arc<Client>>>> = OnceLock::new();

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("Tokio runtime")
    })
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_buildCapabilities(
    mut env: JNIEnv, _: JClass,
) -> jstring {
    text(&mut env, &yrl::build_capabilities::json(yrl::build_capabilities::ComponentRole::AndroidClient))
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_loadedModulePath(
    mut env: JNIEnv, _: JClass,
) -> jstring {
    use std::ffi::{c_char, c_int, c_void, CStr};
    #[repr(C)]
    struct DlInfo {
        fname: *const c_char,
        fbase: *mut c_void,
        sname: *const c_char,
        saddr: *mut c_void,
    }
    #[link(name = "dl")]
    unsafe extern "C" {
        fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
    }
    let mut info = DlInfo { fname: std::ptr::null(), fbase: std::ptr::null_mut(),
                            sname: std::ptr::null(), saddr: std::ptr::null_mut() };
    let address = Java_org_yrl_android_NativeBridge_buildCapabilities as *const c_void;
    let path = unsafe {
        if dladdr(address, &mut info) == 0 || info.fname.is_null() { None }
        else { CStr::from_ptr(info.fname).to_str().ok() }
    };
    text(&mut env, path.unwrap_or(""))
}
fn sessions() -> &'static Mutex<HashMap<u64, Arc<Client>>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn client(handle: jlong) -> Option<Arc<Client>> {
    sessions().lock().ok()?.get(&(handle as u64)).cloned()
}
fn bytes(env: &mut JNIEnv, value: &[u8]) -> jbyteArray {
    env.byte_array_from_slice(value)
        .map_or(std::ptr::null_mut(), |a| a.into_raw())
}
fn text(env: &mut JNIEnv, value: &str) -> jstring {
    env.new_string(value)
        .map_or(std::ptr::null_mut(), |s| s.into_raw())
}
fn read_text(env: &mut JNIEnv, s: JString) -> Option<String> {
    env.get_string(&s).ok().map(|v| v.into())
}
fn keypair(secret: &[u8]) -> Option<KeyPair> {
    let sk: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(secret.try_into().ok()?);
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*sk));
    Some(KeyPair {
        private: Zeroizing::new(secret.to_vec()),
        public: public.as_bytes().to_vec(),
    })
}
fn pin(s: &str) -> Option<Vec<u8>> {
    let p = hex::decode(s).ok()?;
    (p.len() == 32).then_some(p)
}
fn path_bytes(env: &mut JNIEnv, path: JByteArray) -> Option<Vec<u8>> {
    let bytes = env.convert_byte_array(path).ok()?;
    (!bytes.is_empty() && bytes.len() <= 4096 && !bytes.contains(&0)).then_some(bytes)
}
fn fs_result(result: anyhow::Result<()>) -> jint {
    match result {
        Ok(()) => 0,
        Err(e) => e.downcast_ref::<ServerError>().map_or(-1, |s| -100 - s.0 as jint),
    }
}

/// Returns a 32-byte device secret for immediate Keystore wrapping. The Java array must be cleared.
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_generateIdentity(
    mut env: JNIEnv,
    _: JClass,
) -> jbyteArray {
    let key = yrl::keys::generate();
    bytes(&mut env, &key.private)
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_publicKey(
    mut env: JNIEnv,
    _: JClass,
    secret: JByteArray,
) -> jbyteArray {
    let Ok(mut raw) = env.convert_byte_array(secret) else {
        return std::ptr::null_mut();
    };
    let result = keypair(&raw)
        .map(|k| bytes(&mut env, &k.public))
        .unwrap_or(std::ptr::null_mut());
    zeroize::Zeroize::zeroize(&mut raw);
    result
}

/// Returns zero on invalid configuration or failed authentication. The password is never included in errors.
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_connect(
    mut env: JNIEnv,
    _: JClass,
    host: JString,
    tcp_port: jint,
    udp_port: jint,
    spa_port: jint,
    gate_hex: JString,
    executor_hex: JString,
    secret: JByteArray,
    account: JString,
    password: JByteArray,
    profile_store: JString,
) -> jlong {
    let Some(host) = read_text(&mut env, host) else {
        return 0;
    };
    let Some(account) = read_text(&mut env, account) else {
        return 0;
    };
    let Some(gate) = read_text(&mut env, gate_hex).and_then(|s| pin(&s)) else {
        return 0;
    };
    let Some(executor) = read_text(&mut env, executor_hex).and_then(|s| pin(&s)) else {
        return 0;
    };
    let Some(store) = read_text(&mut env, profile_store) else {
        return 0;
    };
    if host.is_empty()
        || host.len() > 253
        || account.is_empty()
        || account.len() > 64
        || !(1..=65535).contains(&tcp_port)
        || !(0..=65535).contains(&udp_port)
        || !(0..=65535).contains(&spa_port)
        || store.is_empty()
    {
        return 0;
    }
    let Ok(mut raw) = env.convert_byte_array(secret) else {
        return 0;
    };
    let Ok(mut pass) = env.convert_byte_array(password) else {
        zeroize::Zeroize::zeroize(&mut raw);
        return 0;
    };
    if raw.len() != 32 || pass.len() > 1024 {
        zeroize::Zeroize::zeroize(&mut raw);
        zeroize::Zeroize::zeroize(&mut pass);
        return 0;
    }
    let Some(me) = keypair(&raw) else {
        zeroize::Zeroize::zeroize(&mut raw);
        zeroize::Zeroize::zeroize(&mut pass);
        return 0;
    };
    zeroize::Zeroize::zeroize(&mut raw);
    let address = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let tcp = format!("{address}:{tcp_port}");
    let mut opts = ClientOptions::default();
    opts.executor_public = Some(executor);
    opts.crypto_profile_store = Some(store.into());
    if udp_port != 0 {
        opts.udp = Some(format!("{address}:{udp_port}"));
    }
    if spa_port != 0 {
        opts.knock = Some(Knock {
            udp: format!("{address}:{spa_port}"),
            settle: Duration::from_millis(150),
        });
    }
    let result = runtime().block_on(async {
        let c = Client::connect_opts(&tcp, &me, &gate, opts)
            .await
            .map_err(|_| -2i64)?;
        c.login(&account, &pass, Duration::from_secs(10))
            .await
            .map_err(|_| -3i64)?;
        Ok::<_, i64>(Arc::new(c))
    });
    zeroize::Zeroize::zeroize(&mut pass);
    let c = match result {
        Ok(c) => c,
        Err(code) => return code,
    };
    let Ok(mut map) = sessions().lock() else {
        return -4;
    };
    if map.len() >= MAX_SESSIONS {
        drop(map);
        runtime().block_on(c.close());
        return -4;
    }
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    map.insert(handle, c);
    handle as jlong
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_disconnect(
    _: JNIEnv,
    _: JClass,
    handle: jlong,
) {
    let c = sessions()
        .lock()
        .ok()
        .and_then(|mut s| s.remove(&(handle as u64)));
    if let Ok(ops) = transfers().lock() {
        for op in ops.values().filter(|op| op.owner == handle as u64) {
            op.control.cancel();
        }
    }
    let owner = handle as u64;
    runtime().spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        if let Ok(mut ops) = transfers().lock() { ops.retain(|_, op| op.owner != owner); }
    });
    if let Ok(mut terms) = terminals().lock() {
        terms.retain(|_, term| term.owner != handle as u64);
    }
    if let Some(c) = c {
        runtime().block_on(c.close());
    }
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_terminalOpen(
    _: JNIEnv,
    _: JClass,
    handle: jlong,
    rows: jint,
    cols: jint,
) -> jlong {
    let Some(c) = client(handle) else { return 0 };
    if !(1..=500).contains(&rows) || !(1..=500).contains(&cols) {
        return 0;
    }
    // Owned terminal subscriptions are supplied by the shared client layer.
    runtime()
        .block_on(c.pty_open_owned(rows as u16, cols as u16, "xterm-256color"))
        .map(|p| {
            terminals()
                .lock()
                .map(|mut m| {
                    let id = NEXT.fetch_add(1, Ordering::Relaxed);
                    m.insert(
                        id,
                        TerminalEntry {
                            owner: handle as u64,
                            pty: Mutex::new(p),
                        },
                    );
                    id as jlong
                })
                .unwrap_or(0)
        })
        .unwrap_or(0)
}
struct TerminalEntry {
    owner: u64,
    pty: Mutex<yrl::client::OwnedPty>,
}
static TERMINALS: OnceLock<Mutex<HashMap<u64, TerminalEntry>>> = OnceLock::new();
fn terminals() -> &'static Mutex<HashMap<u64, TerminalEntry>> {
    TERMINALS.get_or_init(|| Mutex::new(HashMap::new()))
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_terminalRead(
    mut env: JNIEnv,
    _: JClass,
    terminal: jlong,
) -> jbyteArray {
    let Ok(map) = terminals().lock() else {
        return std::ptr::null_mut();
    };
    let Some(p) = map.get(&(terminal as u64)) else {
        return std::ptr::null_mut();
    };
    let Ok(mut p) = p.pty.lock() else {
        return std::ptr::null_mut();
    };
    match runtime()
        .block_on(async { tokio::time::timeout(Duration::from_millis(250), p.next()).await })
    {
        Ok(PtyEvent::Output(v)) => bytes(&mut env, &v),
        Ok(
            PtyEvent::Exit(_) | PtyEvent::Error(_, _) | PtyEvent::Closed | PtyEvent::SessionLost,
        ) => bytes(&mut env, &[]),
        _ => std::ptr::null_mut(),
    }
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_terminalWrite(
    env: JNIEnv,
    _: JClass,
    terminal: jlong,
    input: JByteArray,
) -> jint {
    let Ok(data) = env.convert_byte_array(input) else {
        return -1;
    };
    if data.len() > MAX_INPUT {
        return -1;
    }
    let Ok(map) = terminals().lock() else {
        return -1;
    };
    let Some(p) = map.get(&(terminal as u64)) else {
        return -1;
    };
    let Ok(p) = p.pty.lock() else { return -1 };
    runtime().block_on(p.write(&data)).map(|_| 0).unwrap_or(-1)
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_terminalResize(
    _: JNIEnv,
    _: JClass,
    terminal: jlong,
    rows: jint,
    cols: jint,
) -> jint {
    if !(1..=500).contains(&rows) || !(1..=500).contains(&cols) {
        return -1;
    }
    let Ok(map) = terminals().lock() else {
        return -1;
    };
    let Some(p) = map.get(&(terminal as u64)) else {
        return -1;
    };
    let Ok(p) = p.pty.lock() else { return -1 };
    runtime()
        .block_on(p.resize(rows as u16, cols as u16))
        .map(|_| 0)
        .unwrap_or(-1)
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_terminalClose(
    _: JNIEnv,
    _: JClass,
    terminal: jlong,
) {
    let p = terminals()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(&(terminal as u64)));
    if let Some(p) = p {
        if let Ok(p) = p.pty.lock() {
            let _ = runtime().block_on(p.close());
        }
    }
}

/// SAF documents are staged by Kotlin in app-private storage; Rust retains the existing hash and resume rules.
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_putFile(
    mut env: JNIEnv,
    _: JClass,
    handle: jlong,
    local: JString,
    remote: JString,
) -> jlong {
    let Some(c) = client(handle) else { return -1 };
    let Some(path) = read_text(&mut env, local) else {
        return -1;
    };
    let Some(remote) = read_text(&mut env, remote) else {
        return -1;
    };
    if path.is_empty() || remote.is_empty() || remote.len() > 4096 {
        return -1;
    }
    runtime()
        .block_on(async {
            if !c.supports_create_only(Duration::from_secs(2)).await {
                return Err(anyhow::anyhow!("create-only upload unavailable"));
            }
            c.put_file_create_controlled(std::path::Path::new(&path), remote.as_bytes(),
                Duration::from_secs(60), &TransferControl::new(Some(MAX_STAGED_FILE))).await
        })
        .map(|result| result.bytes as jlong)
        .unwrap_or_else(|e| e.downcast_ref::<ServerError>().map_or(-1, |s| -100 - s.0 as jlong))
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_getFile(
    mut env: JNIEnv,
    _: JClass,
    handle: jlong,
    remote: JString,
    local: JString,
) -> jlong {
    let Some(c) = client(handle) else { return -1 };
    let Some(path) = read_text(&mut env, local) else {
        return -1;
    };
    let Some(remote) = read_text(&mut env, remote) else {
        return -1;
    };
    if path.is_empty() || remote.is_empty() || remote.len() > 4096 {
        return -1;
    }
    runtime()
        .block_on(c.get_file(
            remote.as_bytes(),
            std::path::Path::new(&path),
            Duration::from_secs(60),
        ))
        .map(|result| result.bytes as jlong)
        .unwrap_or_else(|e| e.downcast_ref::<ServerError>().map_or(-1, |s| -100 - s.0 as jlong))
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_createSupport(
    _: JNIEnv, _: JClass, handle: jlong,
) -> jboolean {
    client(handle).is_some_and(|c| runtime().block_on(
        c.supports_create_only(Duration::from_secs(2)))) as jboolean
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_transportState(
    _: JNIEnv, _: JClass, handle: jlong,
) -> jint {
    client(handle).map_or(0, |c| {
        if c.session_lost() { 0 }
        else if c.connection_diagnostics().current.is_some() { 2 }
        else { 1 }
    })
}

/// Returns only bounded counters and transport kind; no peer address, account or payload.
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_diagnostics(
    mut env: JNIEnv,
    _: JClass,
    handle: jlong,
) -> jstring {
    let Some(c) = client(handle) else {
        return text(&mut env, "No active session");
    };
    let d = c.connection_diagnostics();
    text(&mut env, &format!("Transport: {:?}; route attempts UDP/TCP/relay: {}/{}/{}; failures: {}; disconnects: {}; RESUME: {}; switches: {}; session lost: {}",
        d.current, d.attempts_udp, d.attempts_tcp, d.attempts_relay, d.failures, d.disconnects, d.resumes, d.switches, c.session_lost()))
}

struct TransferOperation {
    owner: u64,
    control: Arc<TransferControl>,
    state: Arc<std::sync::atomic::AtomicI64>,
    error_code: Arc<std::sync::atomic::AtomicI64>,
    started: std::time::Instant,
}

// The worker publishes state once, after its final counter/error writes.
// If completion races this sample, return POLL and let the next poll observe
// the complete receipt. Never attach a new terminal state to old counters.
fn transfer_snapshot(
    state: &std::sync::atomic::AtomicI64,
    counters: impl FnOnce() -> (u64, u64),
) -> (i64, u64, u64) {
    let observed = state.load(Ordering::SeqCst);
    let (done, total) = counters();
    (observed, done, total)
}

#[test]
fn completion_during_counter_read_waits_for_next_poll() {
    let state = std::sync::atomic::AtomicI64::new(0);
    let first = transfer_snapshot(&state, || {
        state.store(1, Ordering::SeqCst);
        (0, 42)
    });
    assert_eq!(first, (0, 0, 42));
    assert_eq!(transfer_snapshot(&state, || (42, 42)), (1, 42, 42));
}

static TRANSFERS: OnceLock<Mutex<HashMap<u64, TransferOperation>>> = OnceLock::new();
fn transfers() -> &'static Mutex<HashMap<u64, TransferOperation>> {
    TRANSFERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn start_transfer(
    mut env: JNIEnv,
    handle: jlong,
    local: JString,
    remote: JString,
    upload: bool,
) -> jlong {
    let Some(path) = read_text(&mut env, local) else {
        return 0;
    };
    let Some(peer) = read_text(&mut env, remote) else {
        return 0;
    };
    start_transfer_inner(handle, path, peer.into_bytes(), upload)
}

fn start_transfer_inner(handle: jlong, path: String, peer: Vec<u8>, upload: bool) -> jlong {
    let Some(c) = client(handle) else { return 0 };
    if path.is_empty() || path.len() > 4096 || path.contains('\0') || peer.is_empty() || peer.len() > 4096 || peer.contains(&0) {
        return 0;
    }
    let Ok(mut registry) = transfers().lock() else {
        return 0;
    };
    if registry.len() >= MAX_TRANSFERS {
        return 0;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let control = Arc::new(TransferControl::new(Some(MAX_STAGED_FILE)));
    let state = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let error_code = Arc::new(std::sync::atomic::AtomicI64::new(0));
    registry.insert(
        id,
        TransferOperation {
            owner: handle as u64,
            control: control.clone(),
            state: state.clone(),
            error_code: error_code.clone(),
            started: std::time::Instant::now(),
        },
    );
    drop(registry);
    runtime().spawn(async move {
        let result = if upload {
            if c.supports_create_only(Duration::from_secs(2)).await {
                c.put_file_create_controlled(
                    std::path::Path::new(&path), &peer, Duration::from_secs(60), &control,
                ).await
            } else {
                Err(anyhow::anyhow!("create-only upload unavailable"))
            }
        } else {
            c.get_file_controlled(
                &peer,
                std::path::Path::new(&path),
                Duration::from_secs(60),
                &control,
            )
            .await
        };
        let status = if result.is_ok() {
            1
        } else if control.cancelled() {
            -2
        } else {
            error_code.store(result.as_ref().err().and_then(|e| e.downcast_ref::<ServerError>()).map_or(0, |s| s.0 as i64), Ordering::SeqCst);
            -1
        };
        state.store(status, Ordering::SeqCst);
    });
    id as jlong
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_startPutFile(
    env: JNIEnv,
    _: JClass,
    handle: jlong,
    local: JString,
    remote: JString,
) -> jlong {
    start_transfer(env, handle, local, remote, true)
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_startGetFile(
    env: JNIEnv,
    _: JClass,
    handle: jlong,
    remote: JString,
    local: JString,
) -> jlong {
    start_transfer(env, handle, local, remote, false)
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_startPutFileRaw(mut env: JNIEnv, _: JClass, handle: jlong, local: JString, remote: JByteArray) -> jlong {
    let Some(path) = read_text(&mut env, local) else { return 0 };
    let Some(peer) = path_bytes(&mut env, remote) else { return 0 };
    start_transfer_inner(handle, path, peer, true)
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_startGetFileRaw(mut env: JNIEnv, _: JClass, handle: jlong, remote: JByteArray, local: JString) -> jlong {
    let Some(peer) = path_bytes(&mut env, remote) else { return 0 };
    let Some(path) = read_text(&mut env, local) else { return 0 };
    start_transfer_inner(handle, path, peer, false)
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_transferStatus(
    env: JNIEnv,
    _: JClass,
    id: jlong,
) -> jlongArray {
    let Ok(map) = transfers().lock() else {
        return std::ptr::null_mut();
    };
    let Some(op) = map.get(&(id as u64)) else {
        return std::ptr::null_mut();
    };
    let (state, done, total) = transfer_snapshot(&op.state, || op.control.snapshot());
    let values = [
        state,
        done as i64,
        total as i64,
        op.started.elapsed().as_millis().min(i64::MAX as u128) as i64,
        op.error_code.load(Ordering::SeqCst),
    ];
    let Ok(array) = env.new_long_array(5) else {
        return std::ptr::null_mut();
    };
    if env.set_long_array_region(&array, 0, &values).is_err() {
        return std::ptr::null_mut();
    }
    array.into_raw()
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_cancelTransfer(
    _: JNIEnv,
    _: JClass,
    id: jlong,
) -> jboolean {
    let Ok(map) = transfers().lock() else {
        return 0;
    };
    let Some(op) = map.get(&(id as u64)) else {
        return 0;
    };
    op.control.cancel();
    1
}
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_finishTransfer(
    _: JNIEnv,
    _: JClass,
    id: jlong,
) -> jboolean {
    let Ok(mut map) = transfers().lock() else {
        return 0;
    };
    if map
        .get(&(id as u64))
        .is_some_and(|op| op.state.load(Ordering::SeqCst) != 0)
    {
        map.remove(&(id as u64));
        1
    } else {
        0
    }
}

/// Bounded remote directory listing. Names are hex encoded to preserve non-UTF-8 bytes.
#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_fsList(mut env: JNIEnv, _: JClass, handle: jlong, path: JByteArray) -> jstring {
    let Some(c) = client(handle) else { return std::ptr::null_mut() };
    let Some(path) = path_bytes(&mut env, path) else { return std::ptr::null_mut() };
    let mut entries = match runtime().block_on(c.fs_list_limited(&path, Duration::from_secs(15), 512)) {
        Ok(entries) => entries,
        Err(e) if e.downcast_ref::<DirectoryLimitExceeded>().is_some() => return text(&mut env, "!LIMIT"),
        Err(_) => return std::ptr::null_mut(),
    };
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::new();
    for entry in entries {
        let kind = match entry.kind { Kind::File => 'f', Kind::Dir => 'd', Kind::Symlink => 'l', Kind::Other => 'o' };
        let line = format!("{kind}\t{}\t{}\t{}\t{}\n", hex::encode(entry.name), entry.size, entry.mtime, entry.mode);
        if out.len() + line.len() > 512 * 1024 { return std::ptr::null_mut() }
        out.push_str(&line);
    }
    text(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_fsReal(mut env: JNIEnv, _: JClass, handle: jlong, path: JByteArray) -> jbyteArray {
    let Some(c) = client(handle) else { return std::ptr::null_mut() };
    let Some(path) = path_bytes(&mut env, path) else { return std::ptr::null_mut() };
    match runtime().block_on(c.fs_real(&path, Duration::from_secs(15))) {
        Ok(real) if real.len() <= 4096 => bytes(&mut env, &real),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_fsMkdir(mut env: JNIEnv, _: JClass, handle: jlong, path: JByteArray) -> jint {
    let Some(c) = client(handle) else { return -1 };
    let Some(path) = path_bytes(&mut env, path) else { return -1 };
    fs_result(runtime().block_on(c.fs_mkdir(&path, 0o700, Duration::from_secs(15))))
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_fsRemove(mut env: JNIEnv, _: JClass, handle: jlong, path: JByteArray) -> jint {
    let Some(c) = client(handle) else { return -1 };
    let Some(path) = path_bytes(&mut env, path) else { return -1 };
    fs_result(runtime().block_on(c.fs_remove(&path, Duration::from_secs(15))))
}

#[no_mangle]
pub extern "system" fn Java_org_yrl_android_NativeBridge_fsRename(mut env: JNIEnv, _: JClass, handle: jlong, from: JByteArray, to: JByteArray) -> jint {
    let Some(c) = client(handle) else { return -1 };
    let Some(from) = path_bytes(&mut env, from) else { return -1 };
    let Some(to) = path_bytes(&mut env, to) else { return -1 };
    fs_result(runtime().block_on(c.fs_rename(&from, &to, Duration::from_secs(15))))
}
