use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, process::Command};

fn output(program: &str, args: &[&str], dir: &PathBuf) -> Option<String> {
    let result = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).trim().to_owned())
}
fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let lock =
        fs::read(root.join("Cargo.lock")).expect("Cargo.lock required for build capabilities");
    let lock_hash = Sha256::digest(lock)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let commit = output("git", &["rev-parse", "HEAD"], &root).unwrap_or_else(|| "unknown".into());
    let clean = output("git", &["--no-optional-locks", "status", "--porcelain"], &root)
        .map(|s| s.is_empty())
        .unwrap_or(false);
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let compiler = output(&rustc, &["--version"], &root).unwrap_or_else(|| "unknown".into());
    let mut features: Vec<String> = env::vars()
        .filter_map(|(name, _)| {
            name.strip_prefix("CARGO_FEATURE_")
                .map(|feature| feature.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    for (name, value) in [
        ("YRL_BUILD_COMMIT", commit),
        ("YRL_BUILD_CLEAN", clean.to_string()),
        ("YRL_BUILD_LOCK_SHA256", lock_hash),
        ("YRL_BUILD_RUSTC", compiler),
        ("YRL_BUILD_TARGET", env::var("TARGET").unwrap()),
        ("YRL_BUILD_FEATURES", features.join(",")),
    ] {
        println!("cargo:rustc-env={name}={value}");
    }
    println!(
        "cargo:rerun-if-changed={}",
        root.join("Cargo.lock").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/index").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        root.join(".git/HEAD").display()
    );
    if let Some(branch) = output("git", &["symbolic-ref", "-q", "HEAD"], &root) {
        if let Some(path) = output("git", &["rev-parse", "--git-path", &branch], &root) {
            let path = PathBuf::from(path);
            println!("cargo:rerun-if-changed={}", if path.is_absolute() { path } else { root.join(path) }.display());
        }
    }
}
