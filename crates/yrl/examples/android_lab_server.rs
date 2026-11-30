//! Disposable Android emulator fixture. Never use this with a production state directory.
use anyhow::{bail, Result};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use tokio::net::TcpListener;
use yrl::{firewall, gatenet, ipc, keys, server, spa, users};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 && args.len() != 8 { bail!("usage: android_lab_server NEW_STATE_DIR CLIENT_PUBLIC_HEX PORT YRLD_HELPER_PATH [--spa SPA_PORT TTL_SECONDS]") }
    let spa_port: Option<u16> = if args.len() == 8 {
        if args[5] != "--spa" { bail!("expected --spa") }
        Some(args[6].parse()?)
    } else { None };
    let spa_ttl: Option<u32> = if args.len() == 8 { Some(args[7].parse()?) } else { None };
    let dir = PathBuf::from(&args[1]);
    if dir.exists() { bail!("state directory already exists; refusing to reuse it") }
    let client = hex::decode(&args[2])?;
    if client.len() != 32 { bail!("client public key must be 32 bytes") }
    let port: u16 = args[3].parse()?;
    let helper = PathBuf::from(&args[4]).canonicalize()?;
    if !helper.is_file() { bail!("yrld helper is missing") }
    let gate = keys::init(&dir)?;
    let executor = keys::generate();
    // A root-mapped user namespace has only uid 0 mapped. The isolated fixture
    // must explicitly grant and map that test identity; production policy is untouched.
    let namespaced_root = unsafe { libc::geteuid() } == 0;
    let rights = if namespaced_root { "exec,shell,files,root" } else { "exec,shell,files" };
    keys::authorize(&dir.join("authorized_keys"), &args[2], "android-lab", rights)?;
    let password = hex::encode(&keys::generate().private[..16]);
    users::set_user_os(&dir.join("users"), "android-lab", rights, if namespaced_root { Some("root") } else { None }, password.as_bytes())?;
    let oversized = dir.join("oversized");
    std::fs::create_dir(&oversized)?;
    for i in 0..513 { std::fs::write(oversized.join(format!("entry-{i:04}")), [])?; }
    let raw_name = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
    std::fs::write(dir.join(&raw_name), b"raw-name")?;
    let config = serde_json::json!({
        "host":"10.0.2.2", "port":port, "gate":hex::encode(&gate.public),
        "executor":hex::encode(&executor.public), "account":"android-lab", "password":password,
        "remote":dir.join("remote-test.bin").to_string_lossy(),
        "oversized":oversized.to_string_lossy(), "raw_name_hex":"fffe",
        "spa":spa_port.unwrap_or(0), "spa_ttl":spa_ttl.unwrap_or(0)
    });
    let config_path = dir.join("lab-config.json");
    std::fs::write(&config_path, config.to_string())?;
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))?;
    let mut cfg = server::ServerConfig::new(dir.clone());
    cfg.exec_identity = Some(executor);
    cfg.helper = helper;
    if let (Some(spa_port), Some(ttl)) = (spa_port, spa_ttl) {
        if ttl == 0 || ttl > 120 { bail!("SPA TTL must be 1..120 seconds") }
        let mut backend = firewall::NftBackend { runner: firewall::RealRunner };
        backend.install(&[port])?;
        let service = firewall::FirewallService::start(
            Box::new(backend),
            firewall::Policy { work_ports: vec![port], allow_loopback: true, max_ttl_secs: 120, ..Default::default() },
            Box::new(gatenet::now_secs), None,
        )?;
        let firewall_key = keys::generate();
        let socket = dir.join("android-lab-firewall.sock");
        let listener = ipc::bind_socket(&socket)?;
        let server_ipc = ipc::ExecutorIpc { socket: socket.clone(), key: firewall_key.clone(), gatekeeper_public: gate.public.clone(), expected_uid: Some(unsafe { libc::geteuid() }), expected_exe: None };
        tokio::spawn(firewall::serve_ipc(listener, service, server_ipc, Arc::new(|_| {})));
        let client_ipc = ipc::GatekeeperIpc { socket, key: gate.clone(), executor_public: firewall_key.public.clone() };
        let verifier = Arc::new(spa::SpaVerifier::new(gate.clone(), dir.clone(), spa::SpaConfig::default()));
        let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, spa_port)).await?;
        tokio::spawn(gatenet::spa_listen(udp, verifier, firewall::FirewallClient::new(client_ipc), port, ttl, cfg.clone()));
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    println!("isolated Android lab server ready; test configuration: {}", config_path.display());
    server::serve(listener, gate, cfg).await;
    Ok(())
}
