use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use yrl::activation_lock::{
    inspect_initial_bootstrap_maintenance_recovery, BootstrapMaintenanceReadbackPhase,
    BootstrapMaintenanceRecoveryPins, ExistingActivationLayout, FileIdentity,
    RetainedBootstrapMaintenanceIntent,
};
use yrl::update::{observe_activation_source, verify_stable_coordinator_release, StableCoordinatorReleasePin};

struct ReadbackPins {
    layout: ExistingActivationLayout,
    writer: FileIdentity,
    original_sha256: [u8; 32],
    intent: RetainedBootstrapMaintenanceIntent,
    boot: [u8; 16],
    transaction: [u8; 16],
    coordinator: StableCoordinatorReleasePin,
}

fn pinned_input(path: &Path, bound: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 || before.len() > bound
        || before.uid() != unsafe { libc::geteuid() } || before.mode() & 0o022 != 0
    { bail!("unsafe bootstrap recovery pin input"); }
    let mut bytes = Vec::new();
    (&file).take(bound + 1).read_to_end(&mut bytes)?;
    let meta = |m: &std::fs::Metadata| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    if bytes.len() as u64 != before.len() || meta(&before) != meta(&file.metadata()?) {
        bail!("bootstrap recovery input changed");
    }
    Ok(bytes)
}

fn parse_pins(input: &[u8]) -> Result<ReadbackPins> {
    fn number(s: &str) -> Result<u64> {
        let n: u64 = s.parse().context("invalid bootstrap recovery coordinate")?;
        if n.to_string() != s { bail!("noncanonical bootstrap recovery coordinate"); }
        Ok(n)
    }
    fn hex_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
        if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            bail!("invalid bootstrap recovery digest or identity");
        }
        let mut bytes = [0; N];
        hex::decode_to_slice(s, &mut bytes)?;
        if bytes == [0; N] { bail!("zero bootstrap recovery digest or identity"); }
        Ok(bytes)
    }
    fn id(s: &str) -> Result<FileIdentity> {
        let (device, inode) = s.split_once(':').context("missing bootstrap inode")?;
        let inode = number(inode)?;
        if inode == 0 { bail!("zero bootstrap inode"); }
        Ok(FileIdentity { device: number(device)?, inode })
    }
    fn fields<'a, const N: usize>(line: Option<&'a str>, name: &str) -> Result<[&'a str; N]> {
        let line = line.context("missing bootstrap recovery field")?;
        let (key, values) = line.split_once(' ').context("missing bootstrap recovery value")?;
        if key != name { bail!("unexpected bootstrap recovery field"); }
        let values = values.split(' ').collect::<Vec<_>>();
        if values.iter().any(|v| v.is_empty()) { bail!("noncanonical bootstrap recovery spacing"); }
        values.try_into().map_err(|_| anyhow::anyhow!("wrong bootstrap recovery field count"))
    }
    let text = std::str::from_utf8(input)?;
    if !text.ends_with('\n') || text.contains('\r') { bail!("noncanonical bootstrap recovery pins"); }
    let mut lines = text.lines();
    if lines.next() != Some("YRL-BOOTSTRAP-MAINTENANCE-READBACK-1") { bail!("unknown bootstrap recovery pins version"); }
    let [directory, lock, writer, gid] = fields(lines.next(), "layout")?;
    let [boot, transaction] = fields(lines.next(), "historical")?;
    let [intent, intent_sha] = fields(lines.next(), "intent")?;
    let [original_sha] = fields(lines.next(), "original-open-sha256")?;
    let [release, manifest, trust, minimum, time] = fields(lines.next(), "coordinator")?;
    if lines.next().is_some() { bail!("unexpected extra bootstrap recovery fields"); }
    Ok(ReadbackPins {
        layout: ExistingActivationLayout { directory: id(directory)?, lock: id(lock)?, serving_gid: number(gid)?.try_into()? },
        writer: id(writer)?, original_sha256: hex_fixed(original_sha)?,
        intent: RetainedBootstrapMaintenanceIntent { file: id(intent)?, sha256: hex_fixed(intent_sha)? },
        boot: hex_fixed(boot)?, transaction: hex_fixed(transaction)?,
        coordinator: StableCoordinatorReleasePin { number: number(release)?, manifest_sha256: hex_fixed(manifest)?,
            trust_policy_sha256: hex_fixed(trust)?, minimum_release: number(minimum)?, time_floor: number(time)? },
    })
}

pub(super) fn run(args: &[String], now: u64) -> Result<()> {
    let [trust, install, ledger, coordinator, activation, original, pins] = args else {
        bail!("bootstrap maintenance inspection requires all independently retained inputs");
    };
    let pins = parse_pins(&pinned_input(Path::new(pins), 8192)?)?;
    let original = pinned_input(Path::new(original), 32768)?;
    if <[u8; 32]>::from(Sha256::digest(&original)) != pins.original_sha256 {
        bail!("original OPEN fence differs from its independent pin");
    }
    let trust = Path::new(trust);
    let source = observe_activation_source(trust, Path::new(install), Path::new(ledger), now)?;
    let candidate = verify_stable_coordinator_release(Path::new(coordinator), trust, now, pins.coordinator)?;
    let directory = OpenOptions::new().read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(activation)?;
    let proc = File::open("/proc")?;
    let observation = inspect_initial_bootstrap_maintenance_recovery(&directory, pins.layout, &proc,
        BootstrapMaintenanceRecoveryPins { original_open: &original, intent: pins.intent,
            original_boot: pins.boot, transaction: pins.transaction, directory: pins.layout.directory,
            activation_lock: pins.layout.lock, writer_lock: pins.writer }, &candidate, &source)?;
    match observation.phase {
        BootstrapMaintenanceReadbackPhase::RetainedWithoutClose => println!("observed exact retained maintenance intent; original OPEN is unchanged"),
        BootstrapMaintenanceReadbackPhase::ExactClosedObserved => println!("observed exact retained CLOSED maintenance state"),
    }
    if observation.original_boot != observation.observed_boot {
        println!("current boot differs from the original maintenance boot");
    }
    println!("read-only inspection; no launch, durability confirmation or selector write");
    Ok(())
}

#[cfg(test)]
#[path = "maintenance_dual_fixture.rs"]
mod dual_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    fn pins() -> String {
        format!("YRL-BOOTSTRAP-MAINTENANCE-READBACK-1\nlayout 1:2 1:3 1:4 0\nhistorical {} {}\nintent 1:5 {}\noriginal-open-sha256 {}\ncoordinator 9 {} {} 8 21\n",
            "ab".repeat(16), "cd".repeat(16), "12".repeat(32), "23".repeat(32),
            "34".repeat(32), "45".repeat(32))
    }
    #[test]
    fn maintenance_inspection_pins_are_explicit_canonical_and_complete() {
        let baseline = pins();
        let p = parse_pins(baseline.as_bytes()).unwrap();
        assert_eq!(p.layout.directory.inode, 2);
        assert_eq!(p.writer.inode, 4);
        assert_eq!(p.coordinator.minimum_release, 8);
        for bad in [
            baseline.replace("1:2 1:3", "1:2  1:3"), baseline.replace("1:4", "1:0"),
            baseline.replace("coordinator 9 ", "coordinator 09 "),
            baseline.replace("historical ", "supplied-by-candidate "),
            baseline.replace(&"ab".repeat(16), &"00".repeat(16)),
            baseline.trim_end().to_owned(), format!("{baseline}extra\n"),
        ] { assert!(parse_pins(bad.as_bytes()).is_err()); }
    }
    #[test]
    #[ignore = "requires an approved offline Debian guest and private user/network views"]
    fn maintenance_inspection_cli_checks_real_signed_inputs_and_read_only_fence() {
        use serde_json::json;
        use std::{fs, os::unix::fs::{symlink, PermissionsExt}, process::Command};
        use yrl::{activation_lock::{observe_boot_id, ClosedFenceWriter}, release::*};

        // Create the temporary RO bind only inside the disposable
        // guest's private mount/network namespace; never mount on host.
        for (namespace, variable) in [("mnt", "CP2_INSPECT_OUTER_MNT"), ("net", "CP2_INSPECT_OUTER_NET")] {
            // The guest harness sampled PID 1's namespace before
            // dropping inspection privileges. The fixture itself
            // must not need permission to inspect PID 1.
            let outer = std::env::var(variable).expect("independent guest namespace observation");
            let own = fs::read_link(format!("/proc/self/ns/{namespace}")).unwrap();
            assert_ne!(own, Path::new(&outer));
        }
        assert_eq!(unsafe { libc::geteuid() }, 0);
        struct TemporaryMount(std::path::PathBuf);
        impl Drop for TemporaryMount {
            fn drop(&mut self) {
                let _ = Command::new("/usr/bin/umount").arg(&self.0).status();
            }
        }
        let images = dual_fixture::Images::from_fixture();
        let now = super::super::now();
        let expiry = now + 600;
        let persistence = match (std::env::var("CP2_DUAL_REBOOT_PHASE"), std::env::var_os("CP2_DUAL_REBOOT_BASE")) {
            (Err(std::env::VarError::NotPresent), None) => None,
            (Ok(phase), Some(root)) => {
                let root = std::path::PathBuf::from(root);
                assert_eq!(root.parent(), Some(Path::new("/var/tmp")));
                assert!(root.file_name().unwrap().to_string_lossy().starts_with("bsi-cp2-maint-recovery."));
                assert_eq!(pinned_input(&root.join("owned"), 80).unwrap(), b"CP2_MAINTENANCE_REBOOT_FIXTURE\n");
                let persist = root.join("data");
                if phase == "after" {
                    assert!(fs::symlink_metadata(&persist).unwrap().is_dir());
                    observe_two_images_after_reboot(&persist, now);
                    return;
                }
                assert_eq!(phase, "before");
                assert!(images.is_some());
                fs::DirBuilder::new().create(&persist).unwrap();
                Some(persist)
            }
            _ => panic!("incomplete disposable reboot fixture arguments"),
        };
        let d = tempfile::tempdir_in("/var/tmp").unwrap();
        // Artificial signing material stays outside the fixture view.
        let signing = tempfile::tempdir_in("/var/tmp").unwrap();
        let base = persistence.as_deref().unwrap_or(d.path());
        let dpath = |name| base.join(name);
        let write = |path: &Path, bytes: &[u8], mode| {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let hash = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let envelope = |magic, v: serde_json::Value| {
            let bytes = serde_json::to_vec(&v).unwrap();
            let header = format!("{magic}\n{}\n{}\n", bytes.len(), hash(&bytes));
            [header.as_bytes(), bytes.as_slice(), b"\n"].concat()
        };
        let trust = dpath("trust");
        let root_key = signing.path().join("root.key");
        let root_pub = signing.path().join("root.pub");
        let delegate_key = signing.path().join("delegate.key");
        let delegate_pub = signing.path().join("delegate.pub");
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &trust).unwrap();
        generate_key(&delegate_key, &delegate_pub).unwrap();
        let install = dpath("install");
        let ledger = dpath("ledger");
        let ordinary = install.join("releases/00000000000000000004");
        let coordinator = dpath("coordinator");
        let incumbent = dpath("incumbent");
        let policy = |bundle: &Path, metadata: &Path, release, names: &[&str], image: Option<&Path>| {
            let artifacts = bundle.join("artifacts");
            fs::create_dir_all(&artifacts).unwrap();
            fs::create_dir_all(metadata).unwrap();
            for name in names {
                if let Some(image) = image {
                    assert_eq!(*name, "yrl-activation-coordinator");
                    let bytes = fs::read(image).unwrap();
                    assert!(bytes.starts_with(b"\x7fELF") && bytes.len() <= 32 * 1024 * 1024);
                    write(&artifacts.join(name), &bytes, 0o755);
                } else {
                    write(&artifacts.join(name), format!("synthetic {name}").as_bytes(), 0o755);
                }
            }
            let cert = metadata.join("delegation.txt");
            let manifest = metadata.join("manifest.txt");
            let signature = metadata.join("manifest.sig");
            delegate(&trust, &root_key, &delegate_pub, 1, now-60, now+1200, 1, 11, &cert).unwrap();
            create_manifest(&artifacts, release, "1", std::env::consts::OS, std::env::consts::ARCH,
                1, 1, 1, now-30, expiry, 1, &manifest).unwrap();
            sign_manifest(&manifest, &cert, &delegate_key, &signature, &trust).unwrap();
            manifest
        };
        policy(&ordinary, &ordinary.join("metadata"), 4, &["yrld", "yrl-update"], None);
        let manifest = policy(&coordinator, &coordinator, 9, &["yrl-activation-coordinator"],
            images.as_ref().map(|img| img.next.as_path()));
        let incumbent_manifest = images.as_ref().map(|img|
            policy(&incumbent, &incumbent, 8, &["yrl-activation-coordinator"], Some(&img.old)));
        drop(signing);
        fs::create_dir(&ledger).unwrap();
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o700)).unwrap();
        write(&ledger.join("state"),
            format!("YRL-UPDATE-STATE-1 4 4 - {} 1 {expiry}\n", now - 10).as_bytes(), 0o600);
        write(&ledger.join("lock"), b"", 0o600);
        symlink("releases/00000000000000000004/artifacts", install.join("current")).unwrap();
        let source = observe_activation_source(&trust, &install, &ledger, now).unwrap();
        let expected = StableCoordinatorReleasePin { number: 9,
            manifest_sha256: Sha256::digest(fs::read(&manifest).unwrap()).into(),
            trust_policy_sha256: source.trust_policy_sha256(), minimum_release: 8, time_floor: now-10 };
        let candidate = verify_stable_coordinator_release(&coordinator, &trust, now, expected).unwrap();
        let old = incumbent_manifest.map(|path|
            verify_stable_coordinator_release(&incumbent, &trust, now, StableCoordinatorReleasePin {
                number: 8, manifest_sha256: Sha256::digest(fs::read(path).unwrap()).into(), ..expected
            }).unwrap());
        if let Some(ref old) = old {
            assert_ne!(old.artifact().1, candidate.artifact().1, "same image is not independent proof");
        }
        let (source_release, source_manifest) = source.release_identity();
        let (ledger_hash, max, time, expiry, format) = source.ledger_snapshot();
        let g = json!({"manifest_sha256":hex::encode(source_manifest),"number":source_release});
        let area = dpath("layout");
        let view = dpath("view");
        fs::create_dir(&area).unwrap(); fs::create_dir(&view).unwrap();
        fs::set_permissions(&area, fs::Permissions::from_mode(0o750)).unwrap();
        let dir_fd = File::open(&area).unwrap();
        let identity = |path: &Path| {
            let m = fs::symlink_metadata(path).unwrap();
            FileIdentity { device: m.dev(), inode: m.ino() }
        };
        write(&area.join("activation.lock"), b"", 0o640);
        write(&area.join("transaction.lock"), b"", 0o640);
        let layout = ExistingActivationLayout { directory: identity(&area),
            lock: identity(&area.join("activation.lock")), serving_gid: fs::metadata(&area).unwrap().gid() };
        let writer = identity(&area.join("transaction.lock"));
        for seq in [1, 2] {
            let state = json!({
                "ack":null,"allowed_start":g,"audit_floor_seq":0,"audit_floor_sha256":null,
                "data_format":format,"epoch":1,"ledger_sha256":hex::encode(ledger_hash),
                "max_release":max,"metadata_expiry":expiry,"outcome":"bootstrap","phase":"SERVING",
                "resume_phase":null,"rollback_closed_seq":null,"rollback_sha256":null,"seq":seq,
                "serving":g,"source":null,"target":null,"time_floor":time,"transaction_id":null,
                "trust_sha256":hex::encode(source.trust_policy_sha256()),
            });
            write(&area.join(if seq == 1 { "state.1" } else { "state.0" }),
                &envelope("YRL-ACTIVATION-3", state), 0o640);
        }
        let original = envelope("YRL-ADMISSION-FENCE-1", json!({
            "base_seq":2,"epoch":1,"generation":g,"mode":"OPEN","transaction_id":null,
        }));
        let original_path = dpath("original-open");
        write(&original_path, &original, 0o600);
        write(&area.join("fence"), &original, 0o640);
        let proc = File::open("/proc").unwrap();
        let boot = observe_boot_id(&proc).unwrap();
        let transaction = [0x57; 16];
        let mut guarded = ClosedFenceWriter::acquire(&dir_fd, layout, writer).unwrap();
        let yrl::activation_lock::BootstrapMaintenanceIntentRetention::Created(fresh) =
            guarded.retain_initial_bootstrap_maintenance_intent(&proc, boot, transaction,
                &candidate, &install, &ledger, &source).unwrap()
        else { panic!("no fresh test intent"); };
        let leaf = area.join("bootstrap-maintenance.intent");
        let intent = identity(&leaf);
        let token = |id: FileIdentity| format!("{}:{}", id.device, id.inode);
        let body = format!(
            "YRL-BOOTSTRAP-MAINTENANCE-READBACK-1\nlayout {} {} {} {}\nhistorical {} {}\nintent {} {}\noriginal-open-sha256 {}\ncoordinator {} {} {} {} {}\n",
            token(layout.directory), token(layout.lock), token(writer), layout.serving_gid,
            hex::encode(boot), hex::encode(transaction), token(intent), hash(&fs::read(&leaf).unwrap()),
            hash(&original), expected.number, hex::encode(expected.manifest_sha256),
            hex::encode(expected.trust_policy_sha256), expected.minimum_release, expected.time_floor,
        );
        let pins_path = dpath("retained-pins");
        write(&pins_path, body.as_bytes(), 0o600);
        let args = [&trust, &install, &ledger, &coordinator, &view, &original_path, &pins_path]
            .map(|p| p.to_str().unwrap().to_owned());
        drop(guarded);
        assert!(run(&args, now).is_err(), "writable/empty view is not admission evidence");
        assert!(Command::new("/usr/bin/mount").arg("--bind").arg(&area).arg(&view).status().unwrap().success());
        let _mount = TemporaryMount(view.clone());
        assert!(Command::new("/usr/bin/mount").args(["-o", "remount,bind,ro"]).arg(&view).status().unwrap().success());
        let protected = [
            area.join("fence"), area.join("state.0"), area.join("state.1"), leaf,
            ledger.join("state"), ledger.join("lock"), area.join("activation.lock"), area.join("transaction.lock"),
        ];
        let read_protected = || {
            protected.each_ref().map(|p| {
                let meta = fs::metadata(p).unwrap();
                (meta.dev(), meta.ino(), Sha256::digest(fs::read(p).unwrap()))
            })
        };
        let dry_run = |line: Option<&str>| {
            if let Some(ref old) = old {
                let before = read_protected();
                let pointer = fs::read_link(install.join("current")).unwrap();
                for (name, image) in [("incumbent", old), ("coordinator", &candidate)] {
                    let unlocked = ClosedFenceWriter::acquire(&dir_fd, layout, writer).unwrap();
                    drop(unlocked);
                    let (digest, _) = dual_fixture::observe(base, name, image, line, false);
                    assert_eq!(read_protected(), before);
                    assert_eq!(fs::read_link(install.join("current")).unwrap(), pointer);
                    println!("CP2_DUAL_OBSERVED {name} {} {}", hex::encode(digest), line.unwrap_or("MISMATCH_REFUSED"));
                }
            }
        };
        run(&args, now).unwrap();
        dry_run(Some("observed exact retained maintenance intent; original OPEN is unchanged"));
        let mut guarded = ClosedFenceWriter::acquire(&dir_fd, layout, writer).unwrap();
        let closed = guarded.close_for_initial_bootstrap_maintenance(fresh, &proc, boot, transaction,
            &candidate, &install, &ledger, &source).unwrap();
        assert!(matches!(closed, yrl::activation_lock::BootstrapMaintenanceClosure::Durable(_)));
        drop(guarded);
        let retained = read_protected();
        run(&args, now).unwrap();
        dry_run(Some("observed exact retained CLOSED maintenance state"));
        write(&original_path, b"different saved input", 0o600);
        assert!(run(&args, now).unwrap_err().to_string().contains("independent pin"));
        dry_run(None);
        assert_eq!(read_protected(), retained);
        if persistence.is_some() {
            write(&original_path, &original, 0o600);
            let held = old.as_ref().unwrap();
            write(&dpath("incumbent-manifest-pin"), &held.identity().1, 0o600);
            File::open(&original_path).unwrap().sync_all().unwrap();
            File::open(dpath("incumbent-manifest-pin")).unwrap().sync_all().unwrap();
            File::open(base).unwrap().sync_all().unwrap();
            println!("CP2_DUAL_RETAINED_FOR_REAL_REBOOT");
        }
    }

    fn observe_two_images_after_reboot(base: &Path, now: u64) {
        use yrl::activation_lock::observe_boot_id;
        let pins = parse_pins(&pinned_input(&base.join("retained-pins"), 8192).unwrap()).unwrap();
        let proc = File::open("/proc").unwrap();
        assert_ne!(observe_boot_id(&proc).unwrap(), pins.boot, "the guest must really reboot");
        let old_manifest: [u8; 32] = pinned_input(&base.join("incumbent-manifest-pin"), 32)
            .unwrap().try_into().unwrap();
        let trust = base.join("trust");
        let old = verify_stable_coordinator_release(&base.join("incumbent"), &trust, now,
            StableCoordinatorReleasePin { number: 8, manifest_sha256: old_manifest, ..pins.coordinator }).unwrap();
        let next = verify_stable_coordinator_release(&base.join("coordinator"), &trust, now, pins.coordinator).unwrap();
        assert_ne!(old.artifact().1, next.artifact().1);
        for (name, image) in [("incumbent", &old), ("coordinator", &next)] {
            let (digest, _) = dual_fixture::observe(base, name, image,
                Some("observed exact retained CLOSED maintenance state"), true);
            println!("CP2_DUAL_NEW_BOOT {name} {}", hex::encode(digest));
        }
    }
}
