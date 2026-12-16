# BUILD-001 — acceptance and evidence journal

This is the initial BUILD-001 snapshot. The later [R1 acceptance](BUILD001_R1_ACCEPTANCE.md) corrects the probe-binding and refusal criteria, records the excluded keylife runs, and supersedes the earlier VM/Android availability statements.

The [R2 acceptance](BUILD001_R2_ACCEPTANCE.md) records canonical preview DEBs and installed Linux/Android, negotiated/PQ and profile-floor evidence. Its final statuses supersede this historical snapshot.

The [R3 acceptance](BUILD001_R3_ACCEPTANCE.md) records explicit corrupt-floor diagnostics, exact package identity/removal guards and installed mandatory OPAQUE behavior. Its measured statuses supersede corresponding earlier NOT RUN entries.

Status: **partial preview verification**. Main baseline `9723c9530fbcbebe2031f1f4c5d53fe31430195a`; work branch `build-001/capabilities-matrix`. No merge to main or stable release. Full REV-009 remains **FAIL** and REV-009-R2 is not corrected. The original rolling-migration functional FAIL remains: mixed legacy/negotiated pairs fail closed.

## Starting state and preserved lab

The initial worktree was clean, `HEAD=origin/main=9723c9530fbcbebe2031f1f4c5d53fe31430195a`. `bsi/security-review` and both backup tags matched origin. The three Debian 12 lab machines (`yrl-test-01` server `.11`, `yrl-test-02` client `.12`, `yrl-relay-01` relay `.13`) were running with their bridge/user NICs; YRL services on these three were inactive. Windows 11 client and separate Debian installed-package VM were running. No libvirt snapshots were listed; baseline QCOW2/XML and TPM state were retained. All 26 files indexed by `/mnt/ssd480/virtual-machines/rev009-r2-repro/evidence/EVIDENCE-SHA256SUMS` verified. No lab VM was reinstalled or reconfigured; only temporary probe files and test keys were created and removed in the existing Debian server/client guests. The physical host's YRL services were active, so its environment-conflicting `keylife` test was excluded; they were not stopped.

The previous exact DEB, APK and Windows preview are preserved. Their prior PASS records apply **only** to those historical bytes, not to the BUILD-001 binaries. In particular, the prior exact server DEB is SHA-256 `026cdc8b683a09a0ae2674e82b3de6080796290e3638f8d9bbec6be7400b31f6`, Android APK is `b4d33ae8ab2a77b4ecb43c77150dd5205e478f6b1c8850d16bb7a28032d4f017`, and Windows native DLL is `c0de1571ccdc1177082eeaf29a7591d4fefaf799f0ecc1238c9e099c3aa4a9fe`.

## Findings and implementation

1. `crypto-profiles` changes handshake bytes; `pq-hybrid` implies it. The earlier Windows/Android legacy clients cannot talk to the negotiated build on `yrl-test-01`. This is a safe refusal, not rolling compatibility.
2. Cargo unifies `yrl` features when several workspace packages are built together. `--no-default-features` on a wrapper alone does not freeze a shared dependency. The mobile/Windows dependencies now disable its default explicitly, isolated build directories select one profile, and the verifier checks the **full** linked feature closure. The initial PQ manifest check correctly rejected an incomplete declaration (`pq-hybrid` without implied `crypto-profiles`); the build script was corrected to expect the closure. This initial tool FAIL was a labeling error, not a protocol FAIL.
3. Before BUILD-001 no common, embedded, machine-readable capabilities interface existed; Windows/Android packages lacked an exact binary-to-profile check. `yrl::build_capabilities` now provides the core metadata to CLI, C ABI and JNI. The role is emitted by the Rust binary, then checked against the expected artifact name. External JSON binds the exact artifact hash without a cyclic self-hash. Compiled features, defaults and `effective_policy=null` are separate.
4. The old DEB was an experimental, manually assembled package outside a checked-in canonical packaging pipeline. `deploy/build-release.sh` now produces checked Linux preview binaries and manifests, while DEB packaging, signing and installed activation remain separate gates. The Windows preview CI checks the linked DLL through the packaged GUI. Android builds stage three ABI libraries and verify the APK's actual contents, subject to an available SDK/NDK/runtime.
5. Outer package version labels differ: Rust core `0.0.1`, Android Gradle `0.1.0-dev`, and no explicit Windows WPF product version. The capabilities manifest reports the Rust core version only. Future signed packaging must bind the outer version explicitly.

## Actual compatibility results

The [machine-readable matrix](evidence/build-001/handshake-matrix.json) records each test level and probe SHA-256. A PASS for a negative cell means the connection or false declaration was refused. The cross-build probes are source-built diagnostics over loopback; they do not include SPA or installed services. Floor tests exercise the local policy store. The additional source integration checks use the Rust client and server test rig.

A separate [existing-VM matrix](evidence/build-001/vm-handshake-matrix.json) repeated legacy/legacy and both mixed pairs between `yrl-test-02` and `yrl-test-01`: **3 PASS / 0 FAIL**, all at handshake level. Each guest copy matched its source probe SHA-256 before execution. SPA and installed services were not involved; no existing VM service, key or account was changed.

| Cell | Result | Level and limit |
| --- | --- | --- |
| Legacy → Legacy | PASS | Gatekeeper handshake probe |
| Negotiated classical → negotiated classical | PASS | Gatekeeper handshake probe |
| Legacy → negotiated; negotiated → legacy | PASS, safe refusal both ways | Gatekeeper handshake probes; rolling migration remains FAIL |
| Required PQ → compatible PQ | PASS | Gatekeeper handshake probe, profile `0x00020001` |
| Required PQ → classical-only | PASS, safe refusal | Gatekeeper handshake probe |
| Saved PQ floor → classical offer | PASS, safe refusal | Handshake policy unit; no installed connection claimed |
| Unknown device key; wrong Gatekeeper pin | PASS, safe refusal | Gatekeeper handshake probes with authorization enforced |
| Wrong Executor pin | PASS, safe refusal | Source integration at Executor handshake, before LOGIN |
| Wrong password | See machine matrix | LOGIN source integration |
| Damaged profile-floor store | PASS, safe refusal | Handshake policy unit; no network attempt claimed |
| Tampered manifest, wrong artifact SHA-256, forged/incorrect features | PASS, rejected | Local build gate; four negative checks |
| Incompatible required OPAQUE/FIDO method | NOT RUN | Fresh LOGIN incompatibility test missing |
| New artifact SPA / Linux CLI ↔ installed DEB / Windows GUI ↔ installed DEB / Android APK ↔ installed DEB | NOT RUN | No installed-system acceptance of the new artifacts |

The first wrong-Executor-pin test attempt **FAILED** because its assertion expected `connect_pinned` to succeed and refusal to occur at `login`. The client actually rejected the wrong pin during `connect_pinned` with `early eof`. The test assertion was corrected to require that earlier refusal; the isolated rerun passed. This is a test expectation correction, retained separately from the later PASS.

## Build artifact and test log ledger

An explicit `legacy` Linux release-profile preview build with Rust 1.96.0 and `x86_64-unknown-linux-gnu` completed. Each copied binary ran `build-capabilities`, and `tools/build_manifest.py verify` matched the core JSON and SHA-256. This build was made from a dirty working tree before the first BUILD-001 commit; `source_tree_clean=false` and baseline Git SHA in the [real yrld example manifest](evidence/build-001/legacy-yrld-manifest.json) honestly record that limit. The directory is `/mnt/ssd480/projects/yrl-build001-preview-legacy/` and its [six checksums](evidence/build-001/linux-preview-SHA256SUMS) were independently rechecked. This is an unsigned preview, not a DEB or release.

| Artifact | SHA-256 |
| --- | --- |
| `yrl` | `f8e1be331e7bf07a6bb5fe9668052395e529ccdbfa561c6aedac6571905c6503` |
| `yrld` | `5234eacb77d81b31ac146358c40fdbff2ee1adf5c213aa0ec56b5c6faf0a89b5` |
| `yrl-relay` | `08639b0532afd66ff352418f58e32006fb26725cf31747e09d7e666a9f73ce8b` |
| `yrl-audit` | `e6187a777cecfe03cacc31ec1234e8c2a54a3a6160e8a5d97bbebd673814fe9a` |
| `yrl-release` | `61d287e846c76bf945637b064ec67a3599bafea63571f96f0e4d880b1b18fbcf` |
| `yrl-update` | `50f6b98e0ce8623a5abadca1da874c7f8ababdd083d3e21dbd15e4d38853425e` |

The three isolated probe hashes, including their actual feature closures and dirty source status, are in the machine matrix. The matrix rejects a modified JSON wire field, a forged feature list, an incorrect expected feature set and a changed artifact byte stream. The build tool performs no cryptographic authentication and cannot establish installed policy or byte-for-byte reproducibility.

## Regression and CI ledger

| Check | Result | Evidence |
| --- | --- | --- |
| `cargo check --workspace --all-targets --locked` | PASS | Local 1.96.0 toolchain |
| Workspace default, serial | 589 PASS, 0 FAIL, 9 IGNORED, 1 filtered | [log](evidence/build-001/regressions/workspace-default.log); excluded `encrypted_recovery_rotation_revocation_and_legacy_migration` due active physical YRL services |
| New wrong Executor pin test | Initial assertion FAIL; corrected 1 PASS | [rerun log](evidence/build-001/regressions/wrong-executor-pin.log) |
| `crypto-profiles` workspace | PENDING | Separate log after run |
| `pq-hybrid` workspace | PENDING | Separate log after run |
| `hybrid-signatures` workspace | PENDING | Separate log after run |
| `opaque-rfc9807` workspace | PENDING | Separate log after run |
| `hybrid-signatures,fido2` workspace | PENDING | Separate log after run; software scope only |
| TPM2 | BLOCKED | No `tss2-esys` development library on this host; hardware acceptance remains separate |
| Linux BUILD-001 GitHub CI | PASS on `111cab3` | [BUILD-001 compatibility run](https://github.com/ispolkom/yrl/actions/runs/49066406157) |
| Windows preview build and manifest CI | PASS on `111cab3` | [Windows core run](https://github.com/ispolkom/yrl/actions/runs/49066406031); Windows runner, no DEB connection |

## Unchecked scenarios and next gate

The exact new Linux binaries have not been wrapped in a DEB or installed in a disposable guest. The current three-node BSI lab was used for temporary, non-installed handshake probes but was not reset or repurposed; the previous Windows Debian package VM did not respond to a read-only SSH attempt and its QEMU guest agent was disconnected, so no change was made to it. The new Windows package was tested as a runnable preview on the CI runner but has not been installed in the existing Windows 11 guest against the exact DEB. The old Windows preview required .NET 8 Desktop Runtime and VC++ v14 (`VCRUNTIME140.dll`) on a clean Windows 11 VM; the dependency set of the new package has not been retested there. At this initial checkpoint Android SDK/NDK/ADB were not located. R1 later found them under `/tmp/yrl-android-sdk`, built a new APK and exercised its x86_64 JNI capabilities; see the R1 record. Fresh SPA behavior, runtime policy and installed Audit state are NOT RUN for BUILD-001. Missing device/SDK access is recorded; cross-compilation is never counted as execution.

Next: add a canonical DEB packaging and signed artifact-to-manifest gate; run all three new packages against the exact DEB in disposable clones or carefully preserved lab state; verify Android ABI and Windows runtime imports/dependencies on target systems; test required authentication mismatches and SPA with installed services. Rolling migration and any independent floor anchor require separate owner/security decisions. Do not solve CI by changing wire, downgrade, pins, SPA, Audit or Firewall policy.
