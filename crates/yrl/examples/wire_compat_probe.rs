//! Manual cross-build handshake probe for Stage 8 acceptance.
//! Run two separately compiled copies against each other on a lab loopback.
use anyhow::{Context as _, Result};
use std::{path::Path, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use yrl::{crypto_profile::{Context, Policy}, keys, session};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("build-capabilities") {
        println!("{}", yrl::build_capabilities::json(yrl::build_capabilities::ComponentRole::HandshakeProbe));
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("keygen") && args.len() == 3 {
        println!("{}", hex::encode(keys::init(Path::new(&args[2]))?.public));
        return Ok(());
    }
    let run = async { match args.as_slice() {
        [_, mode, address, key_dir, authorized_peer] if mode == "server" => {
            let keys = keys::load(Path::new(key_dir))?;
            let authorized = vec![yrl::keys::Authorized { public: hex::decode(authorized_peer)?, label: "probe".into(), rights: vec![] }];
            let listener = TcpListener::bind(address).await?;
            println!("READY");
            let (mut stream, _) = listener.accept().await?;
            session::server_handshake_open_context(
                &mut stream, &keys, &authorized, session::REKEY_EVERY, false,
                Context::Gatekeeper, Policy::from_env()?,
            ).await.map(|(secure, _)| secure.profile()).map_err(|_| anyhow::anyhow!("server rejected handshake"))
        }
        [_, mode, address, key_dir, peer] if mode == "client" => {
            let keys = keys::load(Path::new(key_dir))?;
            let peer = hex::decode(peer)?;
            let mut stream = TcpStream::connect(address).await?;
            session::client_handshake_context(
                &mut stream, &keys, &peer, session::REKEY_EVERY,
                Context::Gatekeeper, Policy::from_env()?,
            ).await.map(|secure| secure.profile())
        }
        _ => anyhow::bail!("usage: wire_compat_probe server <address> <server-key-dir> <authorized-client-public-hex> | client <address> <client-key-dir> <server-public-hex>"),
    }};
    let profile = tokio::time::timeout(Duration::from_secs(5), run)
        .await.context("handshake timeout")??;
    println!("OK {profile:#010x}");
    Ok(())
}
