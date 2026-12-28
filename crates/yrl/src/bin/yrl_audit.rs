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
        #[cfg(target_os = "linux")]
        Some("reconcile-ordinary") if a.len() == 6 => {
            reconcile_receipt(ReceiptQuery::Ordinary(None), std::path::Path::new(&a[2]), std::path::Path::new(&a[3]),
                std::path::Path::new(&a[4]), std::path::Path::new(&a[5]))
        }
        #[cfg(target_os = "linux")]
        Some("reconcile-ordinary-sealed") if a.len() == 8 => {
            use std::path::Path;
            let source = SealedInspection { scratch: Path::new(&a[6]), manifest_sha256: &a[7] };
            reconcile_receipt(ReceiptQuery::Ordinary(Some(source)), Path::new(&a[2]),
                Path::new(&a[3]), Path::new(&a[4]), Path::new(&a[5]))
        }
        #[cfg(target_os = "linux")]
        Some("reconcile-update-activation") if a.len() == 6 => {
            reconcile_receipt(ReceiptQuery::UpdateActivation, std::path::Path::new(&a[2]), std::path::Path::new(&a[3]),
                std::path::Path::new(&a[4]), std::path::Path::new(&a[5]))
        }
        #[cfg(target_os = "linux")]
        Some("reconcile-update-rollback") if a.len() == 6 => {
            reconcile_receipt(ReceiptQuery::UpdateRollback, std::path::Path::new(&a[2]), std::path::Path::new(&a[3]),
                std::path::Path::new(&a[4]), std::path::Path::new(&a[5]))
        }
        #[cfg(target_os = "linux")]
        Some("reconcile-update-sealed") if a.len() == 8 => {
            use std::path::Path;
            let source = SealedInspection { scratch: Path::new(&a[6]), manifest_sha256: &a[7] };
            reconcile_receipt(ReceiptQuery::UpdateSealed(source), Path::new(&a[2]),
                Path::new(&a[3]), Path::new(&a[4]), Path::new(&a[5]))
        }
        #[cfg(target_os = "linux")]
        Some("inspect-update-settlement") if a.len() == 10 => {
            use std::path::Path;
            let install = InstallationInspection {
                root: Path::new(&a[6]), ledger: Path::new(&a[7]),
                trust: Path::new(&a[8]), pins: Path::new(&a[9]),
            };
            reconcile_receipt(ReceiptQuery::UpdateSettlement(install), Path::new(&a[2]),
                Path::new(&a[3]), Path::new(&a[4]), Path::new(&a[5]))
        }
        _ => bail!("usage: yrl-audit verify <state-or-export-dir> [trusted-anchor] | export <state-dir> <new-export-dir> | copy-sealed <signed-export-dir> <new-export-dir> <trusted-audit-signer-hex> | reconcile-ordinary <state-dir> <anchor-file> <saved-event-file> <trusted-pins-file> | reconcile-ordinary-sealed SEALED_EXPORT ANCHOR SAVED_EVENT RECEIPT_PINS PRIVATE_SCRATCH MANIFEST_SHA256 | reconcile-update-activation <state-dir> <anchor-file> <saved-intent-file> <trusted-pins-file> | reconcile-update-rollback AUDIT_VIEW ANCHOR SAVED_INTENT RECEIPT_PINS | reconcile-update-sealed SEALED_EXPORT ANCHOR SAVED_INTENT RECEIPT_PINS PRIVATE_SCRATCH MANIFEST_SHA256 | inspect-update-settlement AUDIT_VIEW ANCHOR SAVED_INTENT RECEIPT_PINS INSTALL_VIEW LEDGER_VIEW RELEASE_TRUST INSTALL_PINS (Linux)"),
    }
}

#[cfg(target_os = "linux")]
fn bounded_receipt_input(path: &std::path::Path, max: usize) -> Result<Vec<u8>> {
    use std::{io::Read, os::unix::fs::{MetadataExt, OpenOptionsExt}};
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > max as u64 {
        bail!("invalid ordinary Audit receipt input file");
    }
    let mut bytes = Vec::new();
    file.take((max + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        bail!("ordinary Audit receipt input exceeds its limit");
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum ReceiptQuery<'a> {
    Ordinary(Option<SealedInspection<'a>>),
    UpdateActivation,
    UpdateRollback,
    UpdateSealed(SealedInspection<'a>),
    UpdateSettlement(InstallationInspection<'a>),
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct SealedInspection<'a> {
    scratch: &'a std::path::Path,
    manifest_sha256: &'a str,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct InstallationInspection<'a> {
    root: &'a std::path::Path,
    ledger: &'a std::path::Path,
    trust: &'a std::path::Path,
    pins: &'a std::path::Path,
}

#[cfg(target_os = "linux")]
fn reconcile_receipt(
    query: ReceiptQuery<'_>,
    state: &std::path::Path,
    anchor_file: &std::path::Path,
    saved_input: &std::path::Path,
    pins_file: &std::path::Path,
) -> Result<i32> {
    use sha2::{Digest, Sha256};
    use yrl::{auditlog::Source, auditsegments::{self, ActiveCheckpointPin, AuditReceiptWindow},
        auditsign::{Public, Purpose}};
    fn hash(s: &str) -> Result<[u8; 32]> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            bail!("invalid pinned Audit receipt digest");
        }
        let mut bytes = [0; 32];
        hex::decode_to_slice(s, &mut bytes).context("invalid Audit receipt digest")?;
        Ok(bytes)
    }
    fn number(s: &str) -> Result<u64> {
        let n = s.parse::<u64>().context("invalid Audit receipt coordinate")?;
        if n.to_string() != s {
            bail!("noncanonical Audit receipt coordinate");
        }
        Ok(n)
    }
    fn fields<'a, const N: usize>(line: Option<&'a str>, name: &str) -> Result<[&'a str; N]> {
        let line = line.context("missing Audit receipt pin")?;
        let (actual, values) = line.split_once(' ').context("invalid Audit receipt pin line")?;
        if actual != name {
            bail!("unexpected Audit receipt pin field");
        }
        let values = values.split(' ').collect::<Vec<_>>();
        if values.iter().any(|value| value.is_empty()) {
            bail!("invalid Audit receipt pin spacing");
        }
        values.try_into().map_err(|_| anyhow::anyhow!("invalid Audit receipt pin field count"))
    }
    let pins = bounded_receipt_input(pins_file, 20 * 1024)?;
    let pins = std::str::from_utf8(&pins).context("invalid UTF-8 Audit receipt pins")?;
    if !pins.ends_with('\n') || pins.contains('\r') {
        bail!("invalid Audit receipt pin text");
    }
    let mut lines = pins.lines();
    let (version, content_pin, label) = match query {
        ReceiptQuery::Ordinary(_) => ("YRL-ORDINARY-RECEIPT-QUERY-1", "event-sha256", "ordinary Audit event"),
        ReceiptQuery::UpdateRollback => ("YRL-UPDATE-ROLLBACK-RECEIPT-QUERY-1", "intent-sha256", "updater rollback Audit event"),
        ReceiptQuery::UpdateActivation | ReceiptQuery::UpdateSealed(_) | ReceiptQuery::UpdateSettlement(_) => ("YRL-UPDATE-ACTIVATION-RECEIPT-QUERY-1", "intent-sha256", "updater activation Audit event"),
    };
    if lines.next() != Some(version) {
        bail!("unknown Audit receipt input version");
    }
    let [source] = fields(lines.next(), "source")?;
    let source = (1..=6).filter_map(Source::from_code).find(|s| s.name() == source)
        .context("unknown expected Audit source")?;
    if !matches!(query, ReceiptQuery::Ordinary(_)) && source != Source::Owner {
        bail!("updater Audit receipt requires the Owner source");
    }
    let [signer] = fields(lines.next(), "signer")?;
    if !(64..=16384).contains(&signer.len()) {
        bail!("invalid Audit receipt signer pin length");
    }
    let key = Public::decode(&hex::decode(signer)?, Purpose::Journal, None)
        .context("invalid independently trusted Audit signer")?;
    let [anchor_hash] = fields(lines.next(), "anchor-sha256")?;
    let [start_gen, start_seq, start_hash] = fields(lines.next(), "start")?;
    let start_gen = number(start_gen)?;
    let start = if start_seq == "-" && start_hash == "-" { None }
        else { Some((number(start_seq)?, hash(start_hash)?)) };
    let [end_gen, active_sha, head_sha] = fields(lines.next(), "end")?;
    let end = ActiveCheckpointPin {
        generation: number(end_gen)?, active_sha256: hash(active_sha)?, head_sha256: hash(head_sha)?,
    };
    let [expected_digest] = fields(lines.next(), content_pin)?;
    let expected_digest = hash(expected_digest)?;
    if lines.next().is_some() {
        bail!("unexpected extra Audit receipt pins");
    }
    let anchor = bounded_receipt_input(anchor_file, 20 * 1024)?;
    let anchor_hash = hash(anchor_hash)?;
    let base = state.join("audit");
    let verdict = match query {
        ReceiptQuery::Ordinary(sealed) => {
            let checked = auditsegments::verify_ordinary_receipt_anchor(&anchor, &key, anchor_hash, start_gen, start)?;
            let event = bounded_receipt_input(saved_input, yrl::auditlog::MAX_RECORD)?;
            if <[u8; 32]>::from(Sha256::digest(&event)) != expected_digest {
                bail!("saved ordinary Audit event does not match the retained digest");
            }
            let expected = yrl::audit::decode_event(&event).context("invalid saved ordinary Audit event")?;
            if yrl::audit::encode_event(&expected)? != event {
                bail!("saved ordinary Audit event does not use its canonical encoding");
            }
            match sealed {
                None => auditsegments::observe_ordinary_receipt_window(&base, &checked, end, &key, source, &expected)?,
                Some(sealed) => yrl::auditexport::observe_ordinary_receipt_from_sealed_copy(
                    state, sealed.scratch, hash(sealed.manifest_sha256)?, &key, &checked, end, source, &expected,
                )?,
            }
        }
        ReceiptQuery::UpdateActivation => {
            let intent = bounded_receipt_input(saved_input, 4096)?;
            yrl::update::verify_activation_audit_intent(&intent, expected_digest)?
                .observe_security_interval(&base, &anchor, anchor_hash, start_gen, start, end, &key)?
        }
        ReceiptQuery::UpdateRollback => {
            let intent = bounded_receipt_input(saved_input, 4096)?;
            yrl::update::observe_rollback_audit_receipt(
                &intent, expected_digest, &base, &anchor, anchor_hash, start_gen, start, end, &key,
            )?
        }
        ReceiptQuery::UpdateSealed(sealed) => {
            let manifest_sha256 = hash(sealed.manifest_sha256)?;
            let intent = bounded_receipt_input(saved_input, 4096)?;
            let proof = yrl::update::verify_activation_audit_intent(&intent, expected_digest)?
                .observe_exact_security_receipt_from_sealed_copy(
                    state, sealed.scratch, manifest_sha256,
                    &anchor, anchor_hash, start_gen, start, end, &key,
                )?;
            let (generation, sequence, record_hash) = proof.location();
            println!("observed {label}: segment={generation} sequence={sequence} record_hash={}; no settlement or admission was performed", hex::encode(record_hash));
            return Ok(0);
        }
        ReceiptQuery::UpdateSettlement(install) => {
            let bytes = bounded_receipt_input(install.pins, 4096)?;
            let text = std::str::from_utf8(&bytes).context("invalid UTF-8 settlement pins")?;
            if !text.ends_with('\n') || text.contains('\r') { bail!("invalid settlement pin text"); }
            let mut input = text.lines();
            if input.next() != Some("YRL-UPDATE-SETTLEMENT-INSPECTION-1") { bail!("unknown settlement pin version"); }
            let [ledger] = fields(input.next(), "ledger-sha256")?;
            let [manifest] = fields(input.next(), "manifest-sha256")?;
            let [policy] = fields(input.next(), "release-policy-sha256")?;
            let [signer] = fields(input.next(), "audit-signer-sha256")?;
            if input.next().is_some() { bail!("unexpected extra settlement pins"); }
            let pin = yrl::update::ActivationAuditSettlementPin {
                ledger_state_sha256: hash(ledger)?, manifest_sha256: hash(manifest)?,
                trust_policy_sha256: hash(policy)?, audit_signer_sha256: hash(signer)?,
            };
            let intent = bounded_receipt_input(saved_input, 4096)?;
            let proof = yrl::update::verify_activation_audit_intent(&intent, expected_digest)?
                .observe_exact_security_receipt(&base, &anchor, anchor_hash, start_gen, start, end, &key)?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .context("invalid local inspection clock")?.as_secs();
            let observed = yrl::update::inspect_activation_audit_settlement(
                install.trust, install.root, install.ledger, now, pin, &proof,
            )?;
            let (generation, sequence, _) = observed.receipt;
            println!("observed matching signed release {} and Audit record at segment={generation} sequence={sequence}; no settlement or admission was performed", observed.target);
            return Ok(0);
        }
    };
    Ok(match verdict {
        AuditReceiptWindow::Observed { generation, sequence, hash, .. } => {
            println!("observed {label}: segment={generation} sequence={sequence} record_hash={}", hex::encode(hash));
            0
        }
        AuditReceiptWindow::Unproven => {
            println!("{label} not proven by this retained interval");
            4
        }
        AuditReceiptWindow::Ambiguous => {
            println!("{label} ambiguous in this retained interval");
            5
        }
    })
}

#[cfg(all(test, target_os = "linux"))]
mod sealed_cli_tests {
    use super::*;

    #[path = "sealed_reboot_fixture.rs"]
    mod sealed_reboot_fixture;

    // Opt-in detached guest driver only; the probe is not part of the
    // shipping CLI. The guest runner supplies the exact package ELF and
    // verifies its SHA separately before invoking this test.
    fn check_packaged_cli(args: &[String], code: i32, stdout_substring: &str) {
        let Some(executable) = std::env::var_os("YRL_TEST_PACKAGED_AUDIT") else { return };
        let executable = std::path::PathBuf::from(executable);
        assert!(executable.is_absolute() && executable.is_file());
        let child = std::process::Command::new("/usr/bin/timeout")
            .args(["--signal=KILL", "6s"]).arg(executable).args(&args[1..])
            .env_clear().stdin(std::process::Stdio::null()).output().unwrap();
        assert_eq!(child.status.code(), Some(code), "{child:?}");
        assert!(child.stderr.is_empty(), "{child:?}");
        assert!(child.stdout.len() <= 512);
        assert!(std::str::from_utf8(&child.stdout).unwrap().contains(stdout_substring), "{child:?}");
    }

    #[tokio::test]
    async fn updater_activation_receipt_cli_checks_exact_intent_before_and_after_rotation() {
        use sha2::{Digest, Sha256};
        use std::{fs, path::Path, os::unix::fs::{symlink, PermissionsExt}, time::{SystemTime, UNIX_EPOCH}};
        use yrl::{audit::AuditService, auditlog::{Event, Source, LEVEL_NONE, RESULT_OK},
            auditsegments::TrustAnchor, release::*};
        let reboot = sealed_reboot_fixture::case();
        if let Some((root, true)) = &reboot {
            sealed_reboot_fixture::check_after(root);
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("audit");
        let anchor_path = d.path().join("saved-anchor");
        let intent_path = d.path().join("saved-intent");
        let pins_path = d.path().join("independent-pins");
        let hash = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let digest = |path: &Path| hash(&fs::read(path).unwrap());
        let release_trust = d.path().join("release-trust");
        let install = d.path().join("install");
        let ledger = d.path().join("ledger");
        let build = install.join("releases/00000000000000000009");
        let artifacts = build.join("artifacts");
        let metadata = build.join("metadata");
        fs::create_dir_all(&artifacts).unwrap();
        fs::create_dir(&metadata).unwrap();
        fs::create_dir(&ledger).unwrap();
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o700)).unwrap();
        let write_private = |path: &Path, contents: &[u8]| {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        write_private(&ledger.join("lock"), b"");
        let root_key = d.path().join("root.key");
        let root_pub = d.path().join("root.pub");
        let delegate_key = d.path().join("delegate.key");
        let delegate_pub = d.path().join("delegate.pub");
        generate_key(&root_key, &root_pub).unwrap();
        init_trust(&root_pub, &release_trust).unwrap();
        generate_key(&delegate_key, &delegate_pub).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let expiry = now + 900;
        let cert = metadata.join("delegation.txt");
        let manifest = metadata.join("manifest.txt");
        let signature = metadata.join("manifest.sig");
        delegate(&release_trust, &root_key, &delegate_pub, 1, now-60, now+1800, 1, 9, &cert).unwrap();
        for name in ["yrld", "yrl-update"] {
            let path = artifacts.join(name);
            fs::write(&path, format!("synthetic {name}")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        create_manifest(&artifacts, 9, "9", std::env::consts::OS, std::env::consts::ARCH,
            1, 1, 1, now-30, expiry, 1, &manifest).unwrap();
        sign_manifest(&manifest, &cert, &delegate_key, &signature, &release_trust).unwrap();
        symlink("releases/00000000000000000009/artifacts", install.join("current")).unwrap();
        let state_path = ledger.join("state");
        let state = format!("YRL-UPDATE-STATE-1 9 9 2 {} 1 {expiry}\n", now-10);
        write_private(&state_path, state.as_bytes());
        let manifest_blake3 = blake3::hash(&fs::read(&manifest).unwrap()).to_hex();
        let intent = |manifest: &str| format!("YRL-UPDATE-ACTIVATION-AUDIT-2 9 2 {manifest} {}\n", "a".repeat(32));
        let exact = intent(manifest_blake3.as_str());
        fs::write(&intent_path, &exact).unwrap();
        // Pin the fixture policy against the signed package before
        // constructing the retained activation transaction.
        let policy = hex::encode(yrl::update::observe_activation_source(&release_trust, &install, &ledger, now)
            .unwrap().trust_policy_sha256());
        write_private(&ledger.join("transaction"), exact.as_bytes());
        let writer = AuditService::open(d.path(), 100).unwrap();
        let key = writer.verifying_key();
        let anchor = writer.trust_anchor().unwrap();
        fs::write(&anchor_path, &anchor).unwrap();
        let signed = TrustAnchor::decode(&anchor, Some(&key)).unwrap();
        let start = &signed.points[1];
        let (start_seq, start_hash) = start.seq.map(|n| (n.to_string(), hex::encode(start.hash)))
            .unwrap_or_else(|| ("-".into(), "-".into()));
        let pins = |segment, expected: &str, signer_source: &str, end_head: Option<&str>| {
            let hash_head = end_head.map(str::to_owned).unwrap_or_else(|| digest(&base.join("security.head")));
            fs::write(&pins_path, format!(
                "YRL-UPDATE-ACTIVATION-RECEIPT-QUERY-1\nsource {signer_source}\nsigner {}\nanchor-sha256 {}\nstart {} {start_seq} {start_hash}\nend {segment} {} {hash_head}\nintent-sha256 {}\n",
                hex::encode(key.to_bytes()), hash(&anchor), start.generation,
                digest(&base.join("security.active")), hash(expected.as_bytes()),
            )).unwrap();
        };
        let cli = ["yrl-audit", "reconcile-update-activation", d.path().to_str().unwrap(),
            anchor_path.to_str().unwrap(), intent_path.to_str().unwrap(), pins_path.to_str().unwrap()].map(str::to_owned);
        let activation = Event::new("update_activate", LEVEL_NONE, RESULT_OK).target("release=9")
            .session(&Sha256::digest(exact.as_bytes())).request(9);
        writer.append(Source::Owner, activation).unwrap();
        let ordinary_event = Event::new("exec", yrl::auditlog::LEVEL_USER, RESULT_OK)
            .target("ordinary synthetic command").session(b"synthetic-route").request(81);
        writer.append(Source::Executor, ordinary_event.clone()).unwrap();
        drop(writer);
        pins(0, &exact, "owner", None);
        assert_eq!(run(&cli).await.unwrap(), 4, "a written but uncovered event is not a receipt");

        let writer = AuditService::open(d.path(), 100).unwrap();
        writer.rotate_all().unwrap();
        writer.append(Source::Owner, Event::new("update_prepare", LEVEL_NONE, RESULT_OK).target("later fixture")).unwrap();
        let later_ordinary = ordinary_event.clone().request(83);
        writer.append(Source::Executor, later_ordinary.clone()).unwrap();
        writer.seal().unwrap();
        // Recreate the documented portable packaging format independently.
        // Only copy public metadata and the synthetic journals; never the
        // live lock or any private signer material.
        let sealed = d.path().join("sealed");
        let archive = sealed.join("audit");
        let scratch = d.path().join("scratch");
        fs::create_dir_all(&archive).unwrap();
        fs::create_dir(&scratch).unwrap();
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        let mut rows = Vec::new();
        for entry in fs::read_dir(&base).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let name = name.to_str().unwrap();
            if name == "keys" {
                fs::create_dir(archive.join("keys")).unwrap();
                for public in fs::read_dir(entry.path()).unwrap() {
                    let public = public.unwrap();
                    if public.path().extension().is_some_and(|ext| ext == "pub") {
                        let rel = PathBuf::from("keys").join(public.file_name());
                        let bytes = fs::read(public.path()).unwrap();
                        write_private(&archive.join(&rel), &bytes);
                        rows.push((format!("audit/{}", rel.display()), bytes));
                    }
                }
            } else if matches!(name, "sign.pub" | "root.pub" | "recovery.pub" | "key-transitions.log" | "key-revocations.log" | "deletions.log")
                || ((name.starts_with("security.") || name.starts_with("ordinary."))
                    && [".log", ".head", ".seal", ".active"].iter().any(|suffix| name.ends_with(suffix)))
            {
                let bytes = fs::read(entry.path()).unwrap();
                write_private(&archive.join(name), &bytes);
                rows.push((format!("audit/{name}"), bytes));
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let mut body = String::from("YRL-AUDIT-EXPORT-MANIFEST-1\n");
        for (rel, bytes) in &rows {
            body.push_str(&format!("{} {} {rel}\n", bytes.len(), blake3::hash(bytes).to_hex()));
        }
        let auth = writer.sign_export(blake3::hash(body.as_bytes()).as_bytes()).unwrap();
        write_private(&sealed.join("manifest.txt"), body.as_bytes());
        write_private(&sealed.join("manifest.auth"), &auth);
        drop(writer);
        let snapshot = || {
            let mut rows: Vec<_> = fs::read_dir(&base).unwrap().filter_map(|entry| {
                let entry = entry.unwrap();
                entry.file_name().to_string_lossy().starts_with("security")
                    .then(|| (entry.file_name(), fs::read(entry.path()).unwrap()))
            }).collect();
            rows.sort();
            rows
        };
        let before = snapshot();
        pins(1, &exact, "owner", None);
        assert_eq!(run(&cli).await.unwrap(), 0, "the archived intent is covered after rotation");
        let sealed_cli = ["yrl-audit", "reconcile-update-sealed", sealed.to_str().unwrap(),
            anchor_path.to_str().unwrap(), intent_path.to_str().unwrap(), pins_path.to_str().unwrap(),
            scratch.to_str().unwrap(), &hash(body.as_bytes())].map(str::to_owned);
        assert_eq!(run(&sealed_cli).await.unwrap(), 0, "a pinned portable copy proves the archived event");
        check_packaged_cli(&sealed_cli, 0, "observed updater activation Audit event: segment=0");
        let mut wrong_seal = sealed_cli.clone();
        wrong_seal[7] = "0".repeat(64);
        assert!(run(&wrong_seal).await.unwrap_err().to_string().contains("pinned manifest"));
        let mut unsafe_scratch = sealed_cli.clone();
        unsafe_scratch[6] = sealed.to_str().unwrap().into();
        assert!(run(&unsafe_scratch).await.is_err());
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
        assert!(!archive.join("lock").exists());
        assert_eq!(fs::read(sealed.join("manifest.txt")).unwrap(), body.as_bytes());
        assert_eq!(fs::read(sealed.join("manifest.auth")).unwrap(), auth);
        let ordinary_input = d.path().join("ordinary-input");
        let ordinary_pins = d.path().join("ordinary-pins");
        let ordinary_start = &signed.points[0];
        let (ordinary_seq, ordinary_hash) = ordinary_start.seq.map(|n| (n.to_string(), hex::encode(ordinary_start.hash)))
            .unwrap_or_else(|| ("-".into(), "-".into()));
        let write_ordinary = |event: &Event| {
            let bytes = yrl::audit::encode_event(event).unwrap();
            fs::write(&ordinary_input, &bytes).unwrap();
            fs::write(&ordinary_pins, format!(
                "YRL-ORDINARY-RECEIPT-QUERY-1\nsource executor\nsigner {}\nanchor-sha256 {}\nstart {} {ordinary_seq} {ordinary_hash}\nend 1 {} {}\nevent-sha256 {}\n",
                hex::encode(key.to_bytes()), hash(&anchor), ordinary_start.generation,
                digest(&archive.join("ordinary.active")), digest(&archive.join("ordinary.head")), hash(&bytes),
            )).unwrap();
        };
        let ordinary_cli = ["yrl-audit", "reconcile-ordinary-sealed", sealed.to_str().unwrap(),
            anchor_path.to_str().unwrap(), ordinary_input.to_str().unwrap(), ordinary_pins.to_str().unwrap(),
            scratch.to_str().unwrap(), &hash(body.as_bytes())].map(str::to_owned);
        write_ordinary(&ordinary_event);
        assert_eq!(run(&ordinary_cli).await.unwrap(), 0, "an independently retained ordinary event is proven after rotation");
        check_packaged_cli(&ordinary_cli, 0, "observed ordinary Audit event: segment=0");
        write_ordinary(&later_ordinary);
        assert_eq!(run(&ordinary_cli).await.unwrap(), 0, "the newer exact event is proven separately");
        check_packaged_cli(&ordinary_cli, 0, "observed ordinary Audit event: segment=1");
        let absent = ordinary_event.clone().request(82);
        write_ordinary(&absent);
        assert_eq!(run(&ordinary_cli).await.unwrap(), 4, "a missing exact event is not proven");
        check_packaged_cli(&ordinary_cli, 4, "ordinary Audit event not proven by this retained interval");
        let inconsistent = ordinary_event.clone().target("different synthetic contents");
        write_ordinary(&inconsistent);
        assert_eq!(run(&ordinary_cli).await.unwrap(), 5,
            "the same ordinary request identity does not prove different contents");
        check_packaged_cli(&ordinary_cli, 5, "ordinary Audit event ambiguous in this retained interval");
        assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
        assert!(!archive.join("lock").exists());
        for (rel, bytes) in &rows { assert_eq!(fs::read(sealed.join(rel)).unwrap(), *bytes); }
        if let Some((root, false)) = &reboot {
            let data = root.join("inputs");
            fs::create_dir(&data).unwrap();
            let copy = |path: &Path, rel: &str| {
                let destination = data.join(rel);
                fs::create_dir_all(destination.parent().unwrap()).unwrap();
                write_private(&destination, &fs::read(path).unwrap());
            };
            for (relative, _) in &rows {
                copy(&sealed.join(relative), &format!("sealed/{relative}"));
            }
            copy(&sealed.join("manifest.txt"), "sealed/manifest.txt");
            copy(&sealed.join("manifest.auth"), "sealed/manifest.auth");
            copy(&anchor_path, "anchor");
            copy(&intent_path, "update.input");
            copy(&pins_path, "update.pins");
            for (label, event) in [("earlier", &ordinary_event), ("later", &later_ordinary),
                ("absent", &absent), ("inconsistent", &inconsistent)] {
                write_ordinary(event);
                copy(&ordinary_input, &format!("{label}.input"));
                copy(&ordinary_pins, &format!("{label}.pins"));
            }
            write_private(&data.join("boot.id"), &sealed_reboot_fixture::boot_id());
            write_private(&data.join("export.sha256"), hash(body.as_bytes()).as_bytes());
            println!("CP4_SEALED_INPUTS_READY_FOR_REAL_REBOOT");
        }
        let install_pins = d.path().join("install-pins");

        let encode_install_pins = |state_hash| format!(
            "YRL-UPDATE-SETTLEMENT-INSPECTION-1\nledger-sha256 {state_hash}\nmanifest-sha256 {}\nrelease-policy-sha256 {policy}\naudit-signer-sha256 {}\n",
            digest(&manifest), hash(&key.to_bytes()),
        );
        fs::write(&install_pins, encode_install_pins(digest(&state_path))).unwrap();
        let inspect = ["yrl-audit", "inspect-update-settlement", d.path().to_str().unwrap(),
            anchor_path.to_str().unwrap(), intent_path.to_str().unwrap(), pins_path.to_str().unwrap(),
            install.to_str().unwrap(), ledger.to_str().unwrap(), release_trust.to_str().unwrap(),
            install_pins.to_str().unwrap()].map(str::to_owned);
        assert_eq!(run(&inspect).await.unwrap(), 0);
        fs::write(&install_pins, encode_install_pins("0".repeat(64))).unwrap();
        assert!(run(&inspect).await.unwrap_err().to_string().contains("retained state"));
        assert_eq!(fs::read_to_string(&state_path).unwrap(), state);
        assert_eq!(fs::read_to_string(ledger.join("transaction")).unwrap(), exact);
        assert_eq!(fs::read_link(install.join("current")).unwrap(), Path::new("releases/00000000000000000009/artifacts"));
        let other = intent(&"c".repeat(64)); // same release and nonce; different manifest still denotes a different event
        fs::write(&intent_path, &other).unwrap();
        assert!(run(&cli).await.unwrap_err().to_string().contains("retained digest"));
        pins(1, &other, "owner", None);
        assert_eq!(run(&cli).await.unwrap(), 4, "different full intent must not match");
        fs::write(&intent_path, &exact).unwrap();
        pins(1, &exact, "executor", None);
        assert!(run(&cli).await.unwrap_err().to_string().contains("requires the Owner source"));
        pins(1, &exact, "owner", Some(&"0".repeat(64)));
        assert!(run(&cli).await.is_err(), "a different endpoint must not match");
        assert_eq!(snapshot(), before, "the receipt command must leave all Security files unchanged");
    }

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

#[cfg(all(test, target_os = "linux"))]
mod rollback_receipt_tests {
    use super::*;
    use std::{fs, path::Path};
    use sha2::{Digest, Sha256};
    use yrl::{audit::AuditService, auditlog::{Event, Source, LEVEL_NONE, RESULT_OK}, auditsegments::TrustAnchor};

    fn sha(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
    fn digest(path: &Path) -> String { sha(&fs::read(path).unwrap()) }

    #[tokio::test]
    async fn rollback_receipt_cli_reads_one_exact_rotated_event_without_mutation() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("audit");
        let anchor_path = d.path().join("anchor");
        let intent_path = d.path().join("intent");
        let pins_path = d.path().join("pins");
        let intent = |tag: &str| format!("YRL-UPDATE-ROLLBACK-AUDIT-1 9 2 11 {} {tag}\n", "a".repeat(64));
        let exact = intent(&"b".repeat(32));
        let other = intent(&"c".repeat(32));
        fs::write(&intent_path, &exact).unwrap();
        let writer = AuditService::open(d.path(), 100).unwrap();
        let key = writer.verifying_key();
        let anchor = writer.trust_anchor().unwrap();
        let prior = TrustAnchor::decode(&anchor, Some(&key)).unwrap();
        let start = &prior.points[1];
        fs::write(&anchor_path, &anchor).unwrap();
        let (seq, floor) = start.seq.map(|n| (n.to_string(), hex::encode(start.hash)))
            .unwrap_or_else(|| ("-".into(), "-".into()));
        let pins = |segment, expected: &str, version: &str, source: &str| {
            fs::write(&pins_path, format!(
                "{version}\nsource {source}\nsigner {}\nanchor-sha256 {}\nstart {} {seq} {floor}\nend {segment} {} {}\nintent-sha256 {}\n",
                hex::encode(key.to_bytes()), sha(&anchor), start.generation,
                digest(&base.join("security.active")), digest(&base.join("security.head")), sha(expected.as_bytes()),
            )).unwrap();
        };
        let cli = |subcommand: &str| [
            "yrl-audit", subcommand, d.path().to_str().unwrap(), anchor_path.to_str().unwrap(),
            intent_path.to_str().unwrap(), pins_path.to_str().unwrap(),
        ].map(str::to_owned);
        let version = "YRL-UPDATE-ROLLBACK-RECEIPT-QUERY-1";
        let emit = |saved: &str| Event::new("update_rollback", LEVEL_NONE, RESULT_OK).target("release=2")
            .session(&Sha256::digest(saved.as_bytes())).request(2);
        writer.append(Source::Owner, emit(&exact)).unwrap();
        drop(writer);
        pins(0, &exact, version, "owner");
        assert_eq!(run(&cli("reconcile-update-rollback")).await.unwrap(), 4, "uncovered is unproven");

        let writer = AuditService::open(d.path(), 100).unwrap();
        writer.rotate_all().unwrap();
        writer.append(Source::Owner, emit(&other)).unwrap();
        writer.seal().unwrap();
        drop(writer);
        let snapshot = || {
            let mut rows = fs::read_dir(&base).unwrap().map(|x| x.unwrap().path())
                .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with("security."))
                .map(|path| (path.clone(), digest(&path))).collect::<Vec<_>>();
            rows.sort();
            rows
        };
        let before = snapshot();
        pins(1, &exact, version, "owner");
        assert_eq!(run(&cli("reconcile-update-rollback")).await.unwrap(), 0, "old exact event covered after rotation");
        assert!(run(&cli("reconcile-update-activation")).await.is_err());
        pins(1, &other, version, "owner");
        assert!(run(&cli("reconcile-update-rollback")).await.is_err(), "different retained intent digest");
        pins(1, &exact, version, "executor");
        assert!(run(&cli("reconcile-update-rollback")).await.is_err(), "wrong source pin");
        let absent = intent(&"d".repeat(32));
        fs::write(&intent_path, &absent).unwrap();
        pins(1, &absent, version, "owner");
        assert_eq!(run(&cli("reconcile-update-rollback")).await.unwrap(), 4, "matching release is not matching event");
        assert_eq!(snapshot(), before);
        assert_eq!(fs::read_to_string(&intent_path).unwrap(), absent);
    }
}
