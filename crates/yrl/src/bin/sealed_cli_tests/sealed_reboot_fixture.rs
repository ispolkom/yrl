use super::check_packaged_cli;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub(super) fn case() -> Option<(PathBuf, bool)> {
    match (std::env::var("YRL_TEST_CP4_REBOOT_PHASE"), std::env::var_os("YRL_TEST_CP4_REBOOT_ROOT")) {
        (Err(std::env::VarError::NotPresent), None) => None,
        (Ok(phase), Some(root)) => {
            assert!(std::env::var_os("YRL_TEST_PACKAGED_AUDIT").is_some());
            let root = PathBuf::from(root);
            assert_eq!(root.parent(), Some(Path::new("/var/tmp")));
            let leaf = root.file_name().unwrap().to_str().unwrap();
            assert!(leaf.strip_prefix("bsi-cp4-reboot.").is_some_and(|s|
                s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric())));
            let meta = fs::symlink_metadata(&root).unwrap();
            assert!(meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700);
            assert_eq!(fs::read(root.join("owned")).unwrap(), b"CP4_SEALED_REBOOT_FIXTURE\n");
            assert!(matches!(phase.as_str(), "before" | "after"));
            Some((root, phase == "after"))
        }
        _ => panic!("incomplete disconnected CP4 reboot fixture"),
    }
}

pub(super) fn boot_id() -> [u8; 16] {
    yrl::activation_lock::observe_boot_id(&fs::File::open("/proc").unwrap()).unwrap()
}

pub(super) fn check_after(root: &Path) {
    let data = root.join("inputs");
    let historical: [u8; 16] = fs::read(data.join("boot.id")).unwrap().try_into().unwrap();
    assert_ne!(historical, boot_id(), "the offline guest must really reboot");
    let digest = fs::read_to_string(data.join("export.sha256")).unwrap();
    let scratch = tempfile::tempdir_in(root).unwrap();
    let run = |cmd: &str, name: &str, status: i32, message: &str| {
        let args = ["yrl-audit".to_owned(), cmd.to_owned(), data.join("sealed").display().to_string(),
            data.join("anchor").display().to_string(), data.join(format!("{name}.input")).display().to_string(),
            data.join(format!("{name}.pins")).display().to_string(), scratch.path().display().to_string(), digest.clone()];
        check_packaged_cli(&args, status, message);
        assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
        assert!(!data.join("sealed/audit/lock").exists());
    };
    run("reconcile-update-sealed", "update", 0, "observed updater activation Audit event: segment=0");
    run("reconcile-ordinary-sealed", "earlier", 0, "observed ordinary Audit event: segment=0");
    run("reconcile-ordinary-sealed", "later", 0, "observed ordinary Audit event: segment=1");
    run("reconcile-ordinary-sealed", "absent", 4, "ordinary Audit event not proven by this retained interval");
    run("reconcile-ordinary-sealed", "inconsistent", 5, "ordinary Audit event ambiguous in this retained interval");
    println!("CP4_EXACT_SEALED_RESULTS_ON_NEW_BOOT 5/5");
}
