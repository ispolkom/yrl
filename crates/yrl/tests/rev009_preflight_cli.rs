use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn signed_candidate_cli_observes_one_snapshot_without_staging_or_running() {
    use sha2::{Digest, Sha256};
    use yrl::release::*;
    let d = tempfile::tempdir().unwrap();
    let base = d.path();
    let root = base.join("install");
    let ledger = base.join("ledger");
    let trust = base.join("trust");
    let bundle = base.join("bundle");
    let installed = root.join("releases/00000000000000000001");
    let installed_metadata = installed.join("metadata");
    let (rk, rp) = (base.join("root.key"), base.join("root.pub"));
    let (dk, dp) = (base.join("delegate.key"), base.join("delegate.pub"));
    generate_key(&rk, &rp).unwrap();
    init_trust(&rp, &trust).unwrap();
    generate_key(&dk, &dp).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let floor = now - 60;
    let expiry = now + 3600;
    let source_expiry = now + 1800;
    let write_release = |files: &Path, meta: &Path, number, expires| {
        let artifacts = files.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir_all(meta).unwrap();
        for name in ["yrld", "yrl-update"] {
            let path = artifacts.join(name);
            // Signed synthetic bytes, not a runnable daemon.
            fs::write(&path, format!("fixture release {number} {name}")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let delegation = meta.join("delegation.txt");
        let manifest = meta.join("manifest.txt");
        delegate(&trust, &rk, &dp, 1, floor, expiry, 1, 2, &delegation).unwrap();
        create_manifest(&artifacts, number, "1", std::env::consts::OS,
            std::env::consts::ARCH, 1, 1, 1, floor, expires, 1, &manifest).unwrap();
        sign_manifest(&manifest, &delegation, &dk, &meta.join("manifest.sig"), &trust).unwrap();
        hex::encode(Sha256::digest(fs::read(&manifest).unwrap()))
    };
    let source_hash = write_release(&installed, &installed_metadata, 1, source_expiry);
    let target_hash = write_release(&bundle, &bundle, 2, expiry);
    let pointer = Path::new("releases/00000000000000000001/artifacts");
    symlink(pointer, root.join("current")).unwrap();
    fs::create_dir(&ledger).unwrap();
    let expected_state = format!("YRL-UPDATE-STATE-1 1 1 - {floor} 1 {source_expiry}\n");
    fs::write(ledger.join("state"), &expected_state).unwrap();
    fs::write(ledger.join("lock"), b"").unwrap();
    for path in [ledger.join("state"), ledger.join("lock")] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let before = fs::symlink_metadata(root.join("current")).unwrap().ino();
    let state_inode = fs::metadata(ledger.join("state")).unwrap().ino();
    let lock_inode = fs::metadata(ledger.join("lock")).unwrap().ino();
    let invoke = || Command::new(env!("CARGO_BIN_EXE_yrl-update"))
        .arg("inspect-activation-candidate")
        .args([&bundle, &trust, &root, &ledger]).output().unwrap();
    let output = invoke();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains(&format!("signed source generation 1, manifest SHA-256 {source_hash}")));
    assert!(out.contains(&format!("signed candidate generation 2, manifest SHA-256 {target_hash}")));
    assert!(out.contains("no staging, activation or service admission"));

    let lock = fs::File::open(ledger.join("lock")).unwrap();
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let busy = invoke();
    assert!(!busy.status.success());
    assert!(busy.stdout.is_empty());
    assert!(String::from_utf8_lossy(&busy.stderr).contains("update ledger is not quiescent"));
    drop(lock);

    // Check an ordinary integrity refusal using the same synthetic package.
    fs::write(bundle.join("artifacts/yrld"), b"not the signed fixture").unwrap();
    let changed = invoke();
    assert!(!changed.status.success());
    assert!(changed.stdout.is_empty());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("artifact mismatch"));
    assert_eq!(fs::read_link(root.join("current")).unwrap(), pointer);
    assert_eq!(fs::symlink_metadata(root.join("current")).unwrap().ino(), before);
    assert_eq!(fs::metadata(ledger.join("state")).unwrap().ino(), state_inode);
    assert_eq!(fs::metadata(ledger.join("lock")).unwrap().ino(), lock_inode);
    assert_eq!(fs::read_to_string(ledger.join("state")).unwrap(), expected_state);
    assert_eq!(fs::read_dir(&ledger).unwrap().count(), 2);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    assert_eq!(fs::read_dir(root.join("releases")).unwrap().count(), 1);
}
