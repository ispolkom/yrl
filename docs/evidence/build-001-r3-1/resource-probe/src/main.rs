use std::{path::PathBuf, time::{Duration, Instant}};
use yrl::{client::{Client, ClientOptions, Knock}, keys};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 8 { return Err("usage: probe KEYDIR HOST GATE_HEX EXECUTOR_HEX ACCOUNT PASSWORD_FILE KNOCK".into()); }
    let keydir = PathBuf::from(&args[1]);
    let me = keys::load(&keydir)?;
    let gate = hex::decode(&args[3])?;
    let executor = hex::decode(&args[4])?;
    let mut password = std::fs::read(&args[6])?;
    while password.last().is_some_and(|b| *b == b'\n' || *b == b'\r') { password.pop(); }
    println!("sample,connect_ms,login_ms,exec_ms,exit");
    for i in 0..5 {
        let opts = ClientOptions {
            executor_public: Some(executor.clone()),
            crypto_profile_store: Some(keydir.join("crypto-profiles")),
            connect_timeout: Duration::from_secs(15),
            knock: Some(Knock { udp: args[7].clone(), settle: Duration::from_millis(300) }),
            ..Default::default()
        };
        let t = Instant::now();
        let client = Client::connect_opts(&args[2], &me, &gate, opts).await?;
        let connect_ms = t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now();
        client.login(&args[5], &password, Duration::from_secs(10)).await?;
        let login_ms = t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now();
        let result = client.exec(&[b"/usr/bin/true"], 60_000, Duration::from_secs(70)).await?;
        let exec_ms = t.elapsed().as_secs_f64() * 1000.0;
        client.close().await;
        println!("{i},{connect_ms:.3},{login_ms:.3},{exec_ms:.3},{}", result.code);
        if result.code != 0 { return Err("operation failed".into()); }
    }
    Ok(())
}
