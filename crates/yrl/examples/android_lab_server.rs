//! Disposable Android emulator fixture. Never use this with a production state directory.
use anyhow::{bail, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::net::TcpListener;
use yrl::{keys, server, users};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 { bail!("usage: android_lab_server NEW_STATE_DIR CLIENT_PUBLIC_HEX PORT YRLD_HELPER_PATH") }
    let dir = PathBuf::from(&args[1]);
    if dir.exists() { bail!("state directory already exists; refusing to reuse it") }
    let client = hex::decode(&args[2])?;
    if client.len() != 32 { bail!("client public key must be 32 bytes") }
    let port: u16 = args[3].parse()?;
    let helper = PathBuf::from(&args[4]).canonicalize()?;
    if !helper.is_file() { bail!("yrld helper is missing") }
    let gate = keys::init(&dir)?;
    let executor = keys::generate();
    keys::authorize(&dir.join("authorized_keys"), &args[2], "android-lab", "exec,shell,files")?;
    let password = hex::encode(&keys::generate().private[..16]);
    users::set_user(&dir.join("users"), "android-lab", "exec,shell,files", password.as_bytes())?;
    let config = serde_json::json!({
        "host":"10.0.2.2", "port":port, "gate":hex::encode(&gate.public),
        "executor":hex::encode(&executor.public), "account":"android-lab", "password":password,
        "remote":dir.join("remote-test.bin").to_string_lossy()
    });
    let config_path = dir.join("lab-config.json");
    std::fs::write(&config_path, config.to_string())?;
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))?;
    let mut cfg = server::ServerConfig::new(dir.clone());
    cfg.exec_identity = Some(executor);
    cfg.helper = helper;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    println!("isolated Android lab server ready; test configuration: {}", config_path.display());
    server::serve(listener, gate, cfg).await;
    Ok(())
}
