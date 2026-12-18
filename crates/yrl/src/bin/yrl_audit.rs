use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use yrl::auditexport::Outcome;

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("build-capabilities") {
        println!("{}", yrl::build_capabilities::json(yrl::build_capabilities::ComponentRole::Audit));
        return;
    }
    let args: Vec<String> = std::env::args().collect();
    let result = run(&args).await;
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(64);
        }
    }
}

async fn run(a: &[String]) -> Result<i32> {
    match a.get(1).map(String::as_str) {
        Some("verify") if a.len() == 3 || a.len() == 4 => {
            let dir = PathBuf::from(&a[2]);
            if dir.join("manifest.txt").exists() {
                if let Err(e) = yrl::auditexport::verify_export(&dir) {
                    println!("damaged export: {e}");
                    return Ok(3);
                }
            }
            let anchor = match a.get(3) { Some(p) => Some(yrl::auditsegments::TrustAnchor::decode(&std::fs::read(p)?, None)?), None => None };
            let (outcome, detail) = yrl::auditexport::verify(&dir, anchor.as_ref());
            println!("{detail}");
            Ok(match outcome { Outcome::Full => 0, Outcome::Partial => 2, Outcome::Damaged => 3, Outcome::Unverifiable => 4 })
        }
        Some("export") if a.len() == 4 => {
            let source = PathBuf::from(&a[2]);
            let client = yrl::ipc::audit_client(&source, "owner")?.context("Audit owner IPC is not configured")?;
            yrl::auditexport::export(&source, &PathBuf::from(&a[3]), &client).await?;
            println!("authenticated Audit export created"); Ok(0)
        }
        #[cfg(target_os = "linux")]
        Some("copy-sealed") if a.len() == 5 => {
            use yrl::auditsign::{Public, Purpose};
            // Required, independently obtained public signer pin. Nothing
            // in the source package may supply a default key.
            let supplied = &a[4];
            if supplied.len() < 64 || supplied.len() > 16384 {
                bail!("invalid trusted Audit public signer pin length");
            }
            let bytes = hex::decode(supplied).context("invalid trusted Audit public signer hex")?;
            let trusted = Public::decode(&bytes, Purpose::Journal, None)
                .context("invalid trusted Audit public signer")?;
            yrl::auditexport::copy_sealed_pinned(
                &PathBuf::from(&a[2]), &PathBuf::from(&a[3]), &trusted,
            )?;
            println!("previously signed Audit package copied without a new signature");
            Ok(0)
        }
        _ => bail!("usage: yrl-audit verify <state-or-export-dir> [trusted-anchor] | export <state-dir> <new-export-dir> | copy-sealed <signed-export-dir> <new-export-dir> <trusted-audit-signer-hex> (Linux)"),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod sealed_cli_tests {
    use super::*;
    #[tokio::test]
    async fn sealed_cli_requires_an_explicit_well_formed_pin_before_opening_paths() {
        let args = ["yrl-audit", "copy-sealed", "/nonexistent-synthetic-input",
            "/nonexistent-synthetic-output"].map(str::to_owned);
        assert!(run(&args).await.unwrap_err().to_string().contains("usage:"));
        let mut args = args.to_vec();
        args.push("z".repeat(64));
        assert_eq!(run(&args).await.unwrap_err().to_string(), "invalid trusted Audit public signer hex");
    }
}
