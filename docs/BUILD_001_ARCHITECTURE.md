# BUILD-001 — build identity and compatibility boundary

R1 correction: [BUILD001_R1_ACCEPTANCE.md](BUILD001_R1_ACCEPTANCE.md) documents exact probe/DLL binding, strict two-sided handshake outcomes, and the later VM/Android environment. VM power states and SDK availability below describe the initial BUILD-001 session only.

R2 implementation and installed acceptance: [BUILD001_R2_ACCEPTANCE.md](BUILD001_R2_ACCEPTANCE.md) documents the canonical preview DEBs, the installed Linux/Android compatibility tests, and the PQ policy distribution correction. Earlier NOT RUN statements below are historical checkpoints.

R3 implementation and installed acceptance: [BUILD001_R3_ACCEPTANCE.md](BUILD001_R3_ACCEPTANCE.md) documents exact DEB identity, removal guards, persisted authentication requirements and corrupt-floor diagnostics. Earlier statements below about the absence of a canonical DEB package path are historical.

Status: preview implementation on `build-001/capabilities-matrix`. Baseline `main` is `9723c9530fbcbebe2031f1f4c5d53fe31430195a`. This stage does not change the wire format, authentication trust model, feature defaults, SPA, Audit or update activation. REV-009 remains **FAIL** and REV-009-R2 remains uncorrected. Rolling migration remains open.

## Inventory and actual coupling

The Cargo workspace uses resolver 2, `Cargo.lock`, and one `yrl` library for Linux, the Windows native DLL and Android JNI library. `yrl_windows` and `yrl_mobile` now explicitly disable dependency default features. Their GUI/JNI layers call the Rust client; neither contains an independent Noise/SPA implementation. Building several workspace members in one Cargo invocation still **unifies features for a shared `yrl` dependency**. `cargo tree -e features -i yrl` showed that selecting `yrl/crypto-profiles` while building `yrl_mobile` also enables that feature in its linked core. `--no-default-features` on the top-level package alone does not prevent dependency feature unification. Release scripts therefore build one declared profile at a time in separate target directories and check the linked core's feature closure afterward.

| Feature | Actual effect in code | Default activation |
| --- | --- | --- |
| none | Legacy Noise IK payload, classical profile `0x00010001` | Yes |
| `crypto-profiles` | Authenticated offer/selection in `session.rs`; changes handshake bytes | No |
| `pq-hybrid` | Implies `crypto-profiles`; adds bound ML-KEM-768 transport and profile `0x00020001` | Compiled only; runtime PQ requires explicit policy |
| `hybrid-signatures` | Implies PQ; profile `0x00030001` and separate provisioned signing keys | No |
| `opaque-rfc9807` | Adds OPAQUE login/registration paths | No |
| `fido2` | Adds FIDO authentication/step-up paths; native dependency | No |
| `tpm2` | Adds TPM key operations; native TSS dependency | No |

`Policy::default()` is classical only. `YRL_CRYPTO_ENABLE_EXPERIMENTAL_PQ`, `YRL_CRYPTO_MIN_PROFILE`, and configured hybrid keys can change runtime policy; the build manifest intentionally reports **no effective installed policy**. Client profile floor is read from the protected per-peer store before handshake; corruption refuses access. The Linux store and Windows DPAPI profile store implement different platform storage, while Android's Keystore wrapper remains a UI adapter and its active X25519 key remains exportable in process memory. `client.rs` checks the pinned Gatekeeper and separately pinned Executor. Device authorization, password/OPAQUE/FIDO requirements and installed Audit state must be measured from the running system separately.

The previous Windows preview and Android APK use default/legacy Rust features. The earlier `yrl-test-01` server used negotiated wire, causing the confirmed mixed-format handshake refusal. The exact installed DEB used in WINDOWS-001 and ANDROID-003 was legacy. The DEB packaging, APK Gradle packaging and Windows `dotnet publish` have historically been separate manual paths; older artifacts lack embedded BUILD-001 capabilities and cannot be retrospectively attested by this tool.

The Rust workspace package version is `0.0.1`; Android Gradle currently labels the app `0.1.0-dev`, and the Windows WPF project does not set an explicit product version. The manifest's `yrl_version` is deliberately the core's Cargo version, not a claim that those outer package labels match. A release must bind the outer package version separately.

## Manifest contract

`yrl::build_capabilities` obtains source commit, source-tree cleanliness, target, compiler, lock SHA-256 and the **Cargo-provided active feature closure** at compile time. It derives wire dialect from `cfg(feature = "crypto-profiles")`, profile IDs from the actual `crypto_profile::suite` implementation, and auth mechanisms from compiled features. The same JSON is available via `yrl build-capabilities`, the other Linux binaries, `yrl_win_build_capabilities` and `Native.BuildCapabilities()` in the Windows preview, and `NativeBridge.buildCapabilities()` via Android JNI. C#, Kotlin and shell contain no competing feature or wire tables.

`tools/build_manifest.py create` executes a probe linked to the exact Rust core, checks its Rust-reported component role and adds artifact name/SHA-256 and `build_class=preview`. `verify` re-executes the probe and compares all core fields, including role, and the artifact hash. The artifact contains only core capabilities; the SHA-256 is external, so there is no self-hash cycle. The manifest is neither a cryptographic signature nor an installed policy statement. The existing signed release model remains separate, and BUILD-001 does not claim that a preview is a stable release.

Schema 1 fields: `schema_version`, `git_commit`, `source_tree_clean`, `yrl_version`, `target`, `target_os`, `target_arch`, `rustc`, `cargo_lock_sha256`, `compiled` (`cargo_features`, `wire_format`, `crypto_profiles`, `authentication`, `key_storage`, `profile_floor_storage`), `defaults`, `effective_policy=null`, `component_role`, `artifact`, `build_class`. The `key_storage` field describes the exportable core key only; it does not certify a GUI wrapper or hardware backing. Sample output is in `docs/evidence/build-001/` after a tested build.

`component_role` names the artifact entry point. `yrld` is the multi-role server binary; whether a particular installed process runs Gatekeeper, Executor, Broker or Firewall is runtime configuration and is not asserted by the artifact manifest.

## Build discipline and gates

`deploy/build-release.sh NEW-DIR legacy|negotiated|pq` checks Rust 1.96.0, selects `x86_64-unknown-linux-gnu`, uses `--locked --no-default-features`, isolates `CARGO_TARGET_DIR`, copies only freshly built binaries, generates/verifies one manifest per copied binary, and writes `SHA256SUMS`. The output is a **preview input** to the existing signed release process. The script does not perform DEB packaging or signing. `android/build-native.sh legacy|negotiated|pq` makes the profile explicit, uses `--locked`, checks Rust/targets and stages all three ABI libraries before replacing Gradle inputs. Android Gradle itself still needs an exact SDK/NDK environment and a final APK hash. Windows CI selects the legacy set explicitly, uses a dedicated target directory, checks the DLL through the packaged GUI's Rust bridge, and hashes package files. The Linux compatibility CI uses only the already pinned checkout/upload actions.

The feature closure check is a gate against an accidentally unified or mislabeled build. It does not prove byte-for-byte reproducibility, signed provenance, runtime policy, or correct package installation. An executable with modified internals can forge its own description; a trusted signature and independent acceptance remain necessary. `cargo fmt` across the whole repository was already historically failing on unrelated files and is not treated as this stage's acceptance gate.

## Compatibility matrix boundary

`tools/build_001_matrix.py` first checks false manifests, then builds three isolated Rust probes with locked dependencies and runs legacy/negotiated/PQ cross-pairs over loopback. The server probe requires an explicitly authorized test device key, so unknown-key refusal is also checked. `docs/evidence/build-001/handshake-matrix.json` stores exact probe hashes and results. The floor and corruption cases run direct policy-store tests and carry `scope=policy-unit`. `tools/build_001_vm_probe.py` copies the already built probes to temporary directories on the existing Debian server/client VMs, verifies SHA-256 inside each guest and repeats three handshake pairs; see `vm-handshake-matrix.json`. These probes do not run SPA or installed systemd services; they are deliberately not substituted for the DEB/APK/Windows artifacts. Installed interoperability and per-platform runtime dependencies are separate acceptance rows in `BUILD_001_ACCEPTANCE.md`.

## Existing lab preserved

`qemu:///session` contains `yrl-test-01` (server, Debian 12, 8 GiB/4 CPU, `192.168.77.11`), `yrl-test-02` (client, 4 GiB/2 CPU, `.12`), and `yrl-relay-01` (relay, 2 GiB/1 CPU, `.13`) on `yrlbr0`; each has a user-mode management NIC and a bridge NIC. Live read-only guest checks confirmed those three addresses and that YRL services were inactive there. `yrl-win11-client-01` and `yrl-win001-server-01` were also running at the initial BUILD-001 survey; their documented previous test addresses were `.14` and `.15`, respectively, and the latter was used for WINDOWS-001 against the exact legacy DEB. `yrl-rev009-r2-repro` is shut off. No libvirt snapshots were listed; baseline QCOW2/XML and virtual TPM state exist under `/mnt/ssd480/virtual-machines/backups/baseline/`. The REV-009-R2 evidence directory contains 26 SHA-256-indexed files; its check passed in BUILD-001. An additional Windows disk remains under `/mnt/ssd480/virtual-machines/yrl-windows-01/`. Android AVD `~/.android/avd/yt.avd` and the prior APK exist. R1 found a usable SDK/NDK under `/tmp/yrl-android-sdk`; the new APK was packaged for three ABIs and exercised through JNI on API 27 x86_64 only. ARM runtime remains untested. No host network, physical server, existing VM service, persistent key or account was changed by BUILD-001. The VM probe used and removed only its own temporary guest directories and test keys.

## Remaining architecture work

The exact DEB packaging path is not a single checked-in build pipeline; `deploy/build-release.sh` produces binaries, while older DEBs were assembled in the external physical-test directory. A canonical package script and signed package-to-capabilities chain remain to be designed without weakening REV-009. Android and Windows need fresh target-runtime execution of their newly built bridge/JNI capability endpoints, plus independent ABI/runtime checks. A host-wide feature or policy upgrade must not be inferred from this local metadata. Rolling migration requires its own approved design and threat review.
