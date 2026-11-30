//! Coarse JNI boundary around the existing YRL client. No wire protocol lives here.
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jint, jlong, jstring};
use jni::JNIEnv;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use yrl::client::{Client, ClientOptions, Knock, PtyEvent};
use yrl::keys::KeyPair;
use zeroize::Zeroizing;

const MAX_SESSIONS: usize = 4;
const MAX_INPUT: usize = 32 * 1024;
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
                    m.insert(id, Mutex::new(p));
                    id as jlong
                })
                .unwrap_or(0)
        })
        .unwrap_or(0)
}
static TERMINALS: OnceLock<Mutex<HashMap<u64, Mutex<yrl::client::OwnedPty>>>> = OnceLock::new();
fn terminals() -> &'static Mutex<HashMap<u64, Mutex<yrl::client::OwnedPty>>> {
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
    let Ok(mut p) = p.lock() else {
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
    let Ok(p) = p.lock() else { return -1 };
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
    let Ok(p) = p.lock() else { return -1 };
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
        if let Ok(p) = p.lock() {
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
        .block_on(c.put_file(
            std::path::Path::new(&path),
            remote.as_bytes(),
            0o600,
            Duration::from_secs(60),
        ))
        .map(|result| result.bytes as jlong)
        .unwrap_or(-1)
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
        .unwrap_or(-1)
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
