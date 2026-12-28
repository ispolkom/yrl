use anyhow::{bail, Context, Result};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
#[path = "yrl_update/maintenance_inspect.rs"]
mod maintenance_inspect;
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("build-capabilities") {
        println!("{}", yrl::build_capabilities::json(yrl::build_capabilities::ComponentRole::UpdateTool));
        return;
    }
    if let Err(e) = run(&std::env::args().collect::<Vec<_>>()).await {
        eprintln!("error: {e}");
        std::process::exit(1)
    }
}
async fn run(a: &[String]) -> Result<()> {
    match a.get(1).map(String::as_str){
Some("inspect-activation-source") if a.len() == 5 => {
    let source = yrl::update::inspect_activation_source(
        &PathBuf::from(&a[2]), &PathBuf::from(&a[3]), &PathBuf::from(&a[4]), now()
    )?;
    println!("signed source generation {source} verified; read-only preflight, no activation");
    Ok(())
},
Some("inspect-activation-candidate") if a.len() == 6 => {
    let candidate = yrl::update::observe_activation_upgrade(
        &PathBuf::from(&a[2]), &PathBuf::from(&a[3]),
        &PathBuf::from(&a[4]), &PathBuf::from(&a[5]), now(),
    )?;
    let (source, source_manifest) = candidate.source().release_identity();
    let (target, target_manifest) = candidate.target_identity();
    println!("signed source generation {source}, manifest SHA-256 {}", hex::encode(source_manifest));
    println!("signed candidate generation {target}, manifest SHA-256 {}", hex::encode(target_manifest));
    println!("read-only preflight; no staging, activation or service admission");
    Ok(())
},
#[cfg(target_os = "linux")]
Some("inspect-bootstrap-maintenance") if a.len() == 9 => {
    maintenance_inspect::run(&a[2..], now())
},
Some("apply") if a.len()==7=>{let state=PathBuf::from(&a[6]);let audit=yrl::ipc::audit_client(&state,"owner")?.context("Audit owner IPC is required for updates")?;yrl::update::apply(&PathBuf::from(&a[2]),&PathBuf::from(&a[3]),&PathBuf::from(&a[4]),&PathBuf::from(&a[5]),&state,now(),&audit).await},
Some("recover") if a.len()==6=>{let state=PathBuf::from(&a[5]);let audit=yrl::ipc::audit_client(&state,"owner")?.context("Audit owner IPC is required for updates")?;yrl::update::recover(&PathBuf::from(&a[2]),&PathBuf::from(&a[3]),&PathBuf::from(&a[4]),&state,now(),&audit).await},
Some("rollback") if a.len()==6=>{let state=PathBuf::from(&a[5]);let audit=yrl::ipc::audit_client(&state,"owner")?.context("Audit owner IPC is required for updates")?;yrl::update::rollback(&PathBuf::from(&a[2]),&PathBuf::from(&a[3]),&PathBuf::from(&a[4]),&state,&audit).await},
_=>bail!("usage: yrl-update apply BUNDLE TRUST INSTALL_ROOT LEDGER YRL_STATE | recover TRUST INSTALL_ROOT LEDGER YRL_STATE | rollback TRUST INSTALL_ROOT LEDGER YRL_STATE | inspect-activation-source TRUST INSTALL_ROOT LEDGER | inspect-activation-candidate BUNDLE TRUST INSTALL_ROOT LEDGER | inspect-bootstrap-maintenance TRUST INSTALL_VIEW LEDGER_VIEW COORDINATOR_BUNDLE ACTIVATION_VIEW ORIGINAL_OPEN RECOVERY_PINS (Linux)")}
}
