# YRL development handoff

## REV-009-R2-CP0.3 handoff

CP0.3 reproduces rollback authorization loss after slot rotation and replacement of a historical Audit ACK digest. The V3 candidate retains rollback evidence, binds ACK to its original state and requires recovery to resume its recorded checkpoint. Independent review of the model and witness contract is pending. Actual storage, runtime and Audit integration belong to CP1–CP5. CP0 remains **INCOMPLETE**, CP1 has not started, and REV-009 remains **FAIL**. [CP0.3 review](docs/REV009_R2_CP0_3_CORRECTIVE_REVIEW.md).

## REV-009-R2-CP0.2 transaction continuity (2026-12-17)

Branch `build-001/capabilities-matrix`. [CP0.2 review](docs/REV009_R2_CP0_2_CORRECTIVE_REVIEW.md) and [new evidence](docs/evidence/rev009-r2-cp0-2/COMMANDS.md) independently reproduce F05/F06 false SERVING, F07 second-update failure, F08 ACK-loss omission and F09 vacuous lock test against unchanged CP0.1 sources. A new experimental `YRL-ACTIVATION-2` model separates monotonic Audit floor from transaction ACK, requires T/source continuity at commit and external witnesses for admission; 100 successive updates and 6/6 state tests passed in normal and optimized Python in a disposable Debian VM. SQLite crash/restart replay, a real resource-ownership model with six detected negative controls and a gate load guard passed in their limited experimental scope. Real YRL Audit, trusted witnesses, rollback attestation and integrated lock/admission paths remain NOT RUN. The VM was shut down. CP0 remains **INCOMPLETE**, full REV-009 **FAIL**; CP1/product work must not start from these results. Old evidence, physical services and backups were untouched.

## REV-009-R2-CP0.1 corrective review (2026-12-17)

Branch `build-001/capabilities-matrix`; see [corrective review](docs/REV009_R2_CP0_1_CORRECTIVE_REVIEW.md) and [new evidence](docs/evidence/rev009-r2-cp0-1/COMMANDS.md). The unchanged CP0 gate/state probes independently reproduced F01/F02, including three false `SERVING` verdicts. Separate bounded gate and strict-state probes passed their stated Debian VM cases (16 parser tests both normal and optimized Python). A closed-phase IPC bootstrap model removes the READY/OPEN wait cycle; Audit, process-image, signed-claim and coordinator-slot checks have only scoped model or temporary-process results. Actual YRL prepare IPC, Audit journal ACK/replay, root/unit/cgroup attestation, full signed claims and power-cut slot recovery remain NOT RUN. CP0 is **INCOMPLETE**, full REV-009 **FAIL**; CP1/product implementation is not authorized by these results. The disposable CP0.1 VM was shut down. Old CP0 evidence and physical services were untouched.

## REV-009-R2-CP0 isolated specification/prototypes (2026-12-17)

Read the [CP0 specification](docs/REV009_R2_CP0_SPECIFICATION.md), [complete admission inventory](docs/REV009_R2_CP0_ADMISSION_MATRIX.md), [prototype results](docs/REV009_R2_CP0_PROTOTYPE_RESULTS.md) and [checksummed evidence](docs/evidence/rev009-r2-cp0/SHA256SUMS). Source point `6d060d4bd2d3b08e419753205e6a056ac48faf39`; only CP0 docs and isolated prototypes were added. The review found that writer progress cannot be guaranteed from `flock` alone and that `fork`/`dup`/explicit `exec` FD inheritance can hold a permit after parent exit. CP0 therefore specifies a T/generation-bound durable pre-fence, preliminary check before SH, mandatory recheck under SH, bounded EX wait and CLOSED on timeout. A disposable Debian 12.15 overlay on `/mnt/backup` tested gate mechanics, cgroup cleanup, canonical state parsing, crash-state model, and YRL Noise IK binding across two UIDs. The VM was shut down. The real Audit handoff, integrated YRL admission coverage, root image attestation, signed compatibility claims and coordinator slots remain NOT RUN. Two overstrong assumptions were rejected; CP0 is **INCOMPLETE pending independent review**, CP1 and product implementation must not start yet. Full REV-009 remains **FAIL**. New build targets and guest overlay are on `/mnt/backup`; no existing evidence or physical services were changed.

## REV-009-R2 independent architecture review V2 (2026-12-17)

Read the [independent V2 architecture review](docs/REV009_R2_V2_INDEPENDENT_ARCHITECTURE_REVIEW.md) before changing updater, units, IPC, Audit or recovery. It rechecked the current code at `2f5f4ed88b7ffef1a15208396609403b5cce96ed` against the earlier R2 model and installed MIXED GENERATION reproduction. The selected direction is a short-lived pinned transaction coordinator with one durable serving decision and mandatory per-service, per-operation admission permits; systemd only starts and stops verified immutable releases. A permanent coordinator and pure systemd validator were rejected as standalone solutions. The review specifies state, lock order, Audit handoff, boot and repeated-crash recovery, in-flight operation policy, transition/test matrices and staged checkpoints. This is **architecture only**: product code, units, protocols, data formats and previous evidence were not changed or tested. Full implementation remains **INCOMPLETE** until the shared-permit/cgroup barrier, cross-UID IPC generation binding, signed compatibility claims, Audit reconciliation and pinned bootstrap pass independent prototype review. REV-009 remains **FAIL**. No VM or production update was started; no heavy build target was created.

## BUILD-001-R3.1 checkpoint (2026-12-17)

Read [R3.1 acceptance](docs/BUILD001_R3_1_ACCEPTANCE.md), [regression matrix](docs/evidence/build-001-r3-1/regression-summary.json), [artifact identity](docs/evidence/build-001-r3-1/artifacts.json), [reproducibility comparison](docs/evidence/build-001-r3-1/reproducibility.json) and [resource baseline](docs/evidence/build-001-r3-1/resource-baseline.json). Initial published commit was `5b317fb2f0468a12d13442f391636891c2efcb5f`; final product code point is `ec17f3fe4e23f8b47a9e0b318145e6e76f545e10` on `build-001/capabilities-matrix`. Explicit unsupported or conflicting OPAQUE/FIDO2 selection now fails locally before password input. DEB release validation is explicit under normal and optimized Python, package removal is limited to five owned units, and interrupted install recovery is documented in `deploy/INSTALL.md`.

Six full workspace feature configurations and six separate VM keylife runs passed from the clean final code point. Two independent local legacy release builds and Debian 12 CI produced byte-identical six binaries, manifests and DEB at the tested toolchain/lock/features; exact DEB SHA is `d71d088ec12f22a755647f3ce5ca238bb3503610964b94c7dff16a9f2d8ce0ab`. Final Linux CI 50001846824 and Windows CI 50001980599 succeeded. Installed OPAQUE preview removal, state preservation, resource baseline and laboratory signature checks passed in disposable environments. Intermediate timing-test, container ownership and probe failures remain recorded in R3.1 evidence. Windows GUI guest runtime, physical Android ARM and hardware FIDO2 remain BLOCKED. Full REV-009 remains **FAIL**; its mixed-generation process fix is a separate task. All laboratory VMs are shut off. New heavy build targets are on `/mnt/backup`; `/mnt/ssd480` had 29 GiB free at final code-test checkpoint. Do not merge to `main` or publish a stable release on the strength of this preview.

## BUILD-001-R3 checkpoint (2026-12-16)

Read [R3 acceptance](docs/BUILD001_R3_ACCEPTANCE.md), [installed matrix](docs/evidence/build-001-r3/installed-matrix-942e961.json) and [artifact hashes](docs/evidence/build-001-r3/artifacts-942e961.json). Product code point `942e961` is published on `build-001/capabilities-matrix`; its exact local legacy and OPAQUE preview DEBs were built in a separate clean worktree. The R3 disposable server overlay contains the installed OPAQUE package and preserved laboratory account state; all VMs are shut down. The R2 server overlay and REV-009-R2 reproduction VM were not changed. CI run 49890422639 passed; earlier FIDO dependency failures remain in R3 evidence. One full default workspace run and separate final keylife test passed. Windows GUI, physical Android ARM and real FIDO authentication are still unverified. Full REV-009 remains **FAIL**; do not merge without owner review.

## BUILD-001-R2 checkpoint (2026-12-15)

Read [R2 acceptance](docs/BUILD001_R2_ACCEPTANCE.md) and its [final structured matrix](docs/evidence/build-001-r2/installed-matrix-b127.json) before extending acceptance claims. Code checkpoints `22fe37e` and `b127dee` are published on `build-001/capabilities-matrix`; final preview DEBs and Android APK came from a separate clean checkout at `b127dee`. Existing Debian base disks and REV-009-R2 VM remain untouched. Two temporary overlay Debian VMs were used; the final legacy package remains installed in the shut-down server overlay after sequential legacy, negotiated and PQ trials. The initial installed PQ FAIL at `22fe37e` led to a five-service systemd crypto-policy correction at `b127dee`; preserve the red logs. Windows VM was shut down and its original diagnostic ISO restored after guest login could not be completed. The Windows preview ZIP and dedicated R2 ISO are preserved outside Git. Final regression logs for `b127dee` are under `docs/evidence/build-001-r2/h-final-*.log`; only logs with `exit_code=0` count as complete. Full REV-009 remains **FAIL**.

## BUILD-001-R1 review (2026-12-13)

Read [R1 acceptance](docs/BUILD001_R1_ACCEPTANCE.md) and its evidence first. The exact-probe and strict two-sided refusal changes are on `build-001/capabilities-matrix`; the prior seven regression logs have verified counts but no captured source SHA, and the keylife test passed separately in the existing Debian VM for all six configurations. The BSI VMs are shut off after use. Windows guest checks and installed new-build DEB interoperability remain open. The Android SDK is available under `/tmp/yrl-android-sdk` for this session; the x86_64 AVD runtime check is recorded in R1 evidence. REV-009 remains **FAIL**.

## Current entry point: BUILD-001 build identity (2026-12-13)

Baseline `main` is `9723c9530fbcbebe2031f1f4c5d53fe31430195a`. Work is on `build-001/capabilities-matrix`, with no merge into `main`. The Rust core now exposes compile-time capabilities to the Linux CLI, Windows native bridge and Android JNI. Explicit isolated feature builds and an external SHA-256 manifest verifier detect mislabeling; `tools/build_001_matrix.py` tests the cross-build handshake and false declarations. Read [architecture](docs/BUILD_001_ARCHITECTURE.md), [acceptance and test journal](docs/BUILD_001_ACCEPTANCE.md), and machine results under `docs/evidence/build-001/` before making an acceptance claim. This stage leaves wire and feature defaults unchanged; installed new-build DEB/APK/Windows interoperability and rolling migration remain open. Full REV-009 is **FAIL**; REV-009-R2 remains uncorrected. The BSI lab, physical server, and prior artifacts were preserved.

## Previous entry point: ANDROID-002 mobile debug client (2026-12-01)

ANDROID-002 continues the existing Kotlin/JNI/Rust app on `main`. The file
browser now uses existing FS protocol operations, byte-safe JNI paths and an
explicit error for more than 512 directory entries. The terminal has a Termux
renderer, scrollback, keyboard input and extra keys. An API 27 x86_64 emulator
connected through real SPA and nftables in a disposable user/network namespace.
Wrong pins, wrong password, SPA expiry and reconnect, PTY RESUME after a TCP cut,
and a 32 MiB file transfer cut with final SHA-256 passed. The full Linux
workspace passed 586 tests with one environment-conflicting `keylife` test
excluded; no running system service was stopped. See
`docs/ANDROID_002_ACCEPTANCE.md`, `docs/ANDROID_SERVER_ID.md` and `android/README.md`.
SAF upload and download through the visible emulator UI also passed. Physical
smartphone tests, exact installed-server DEB runtime compatibility and remaining
terminal controls are open. Full REV-009 is
still **FAIL**. Neither the physical server nor existing virtual polygon was
changed.

## Previous entry point: Android debug foundation (2026-11-30)

ANDROID-001 added a Rust/JNI/Kotlin Android debug client. The Android architecture,
roadmap, acceptance matrix and build/install instructions are in
`docs/ANDROID_ARCHITECTURE.md`, `docs/ANDROID_ROADMAP.md`,
`docs/ANDROID_ACCEPTANCE.md` and `android/README.md`. Three ABI Rust builds and
an API 27 APK launch/identity flow passed. A disposable localhost YRL server
and API 27 instrumentation verified wrong pins/password, Noise/LOGIN, PTY,
PUT/GET hash, async progress/cancel and RESUME after a controlled TCP cut.
SPA runtime, SAF UI, physical ABIs and security acceptance remain open; the
mobile client is not accepted or released. Full REV-009
remains FAIL, R2 remains paused and the physical host was not changed.

## Previous entry point: unified `main` and physical tests (2026-11-30)

Read this section first. Sections below `## Snapshot` are historical checkpoints;
their branch restrictions and “next work” instructions describe those earlier
states. `main` has fast-forwarded from `b4744da041d7be7ec0ae8bc78084a9f21de5d891`
through the full `bsi/security-review` history. The review branch is retained,
not used as a separate development line. Its final Firewall integration commit
is `c35763e437a0b5632c51a5b1d00b8b508611a911`. Backup tags
`backup/pre-consolidation-main-20261130` and
`backup/pre-consolidation-bsi-20261130` preserve both pre-merge tips.

**Security status is unchanged by the merge.** REV-001–004 were fixed in their
verified scopes, REV-005–008 conditionally accepted within stated limits, and
REV-009-R1 conditionally accepted for tested software-key IPC/Audit paths.
Full REV-009 remains **FAIL**. Installed mixed-generation service activation,
Release Root/revocation durability, independent rollback anchoring and full
installed restore remain open. See [security status](docs/SECURITY_STATUS.md),
[open issues](docs/SECURITY_OPEN_ISSUES.md), [review log](SECURITY_REVIEW.md)
and [the installed red experiment](docs/REV009_R2_MIXED_GENERATION_REPRO.md).
The R2 models are proposals; their implementation is paused. Do not treat
successful Stage 8 or R1 tests as acceptance of the whole updater.

The physical Firewall package patch was recorded verbatim at
`/home/iam/yrl-physical-debs-20261130/firewall-integration.patch` (SHA-256
`0c84e92a8d3bdb2483d4ef4a80c3b956b95fdc2f99894447eae14f335ccbd02a`)
and matches the committed diff. It marks only YRL-admitted work-port packets
with bit `0x40000000`; unknown work-port traffic still drops. The host's
existing INPUT chain must admit only this mark on the selected LAN ingress
and port. The mark must not collide with host policy routing or other rules.
The targeted SPA suite passed 16/16. Physical DEB build metadata, package
hashes, VM smoke results and commands are under
`/home/iam/yrl-physical-debs-20261130/` (`SHA256SUMS`, `PROVENANCE.txt`,
`TEST_REPORT.md`, `PHYSICAL_TEST_GUIDE.md`). Those experimental DEBs were
built from the review tip plus the archived patch before its commit; they
are not a stable release. No private keys or passwords are packaged.

Consolidation verification: `cargo check --locked --workspace --all-targets`
and `cargo build --release --locked -p yrl --bins` passed. The ordinary host
workspace run stopped at `keylife` because its offline backup test checks
that no YRL systemd service is active, while the physical test server's
Gatekeeper was running. No service was stopped for testing. That test passed
separately inside a mount namespace with an inactive-systemd test stub.
A full user-namespace attempt also failed four install-owner assertions
because root/service UIDs are not mapped there; do not count it as a product
regression or a passing full suite. The final ordinary-host workspace run,
excluding only that environment-conflicting `keylife` test, recorded
**586 PASS / 0 FAIL / 1 filtered / 9 IGNORED**; the excluded test separately
recorded **1 PASS**. Original failures and full logs remain under the same
evidence directory as `consolidation-*.log`.

**Physical server report, 2026-11-30:** an experimental server DEB installed
on Debian 12 amd64; all five services started. Gatekeeper listened on its
internal IP at TCP 2222 and SPA UDP 2223. Firewall created its own nftables
table with initially empty allowed-address sets. A local TCP attempt without
SPA timed out. Combined initial memory use of five services was about
12.4 MiB. An authenticated connection between the two physical devices is
**NOT RUN**. These results were reported by the physical test operator; the
current consolidation did not touch that machine, its services or firewall.
Confirm the second computer's architecture before installing the client DEB.

**Next planned product direction:** Android client with maximal reuse of the
Rust core. No mobile code or new server architecture was added in this
consolidation. Review the physical two-computer results and open security
issues before designing that client. Preserve all historical evidence and
FAIL records; do not enable automatic updater or treat the experimental
packages as a production release.

## Snapshot

- Stage 8 acceptance is in progress. The initial full test attempt failed before tests ran because the filesystem filled during linking; generated `target/` files were cleaned and a bounded-parallelism rerun was started. `cargo audit` could not refresh its advisory database. `cargo deny` reported multiple dependency advisories and license-policy failures; see `STAGE8_ACCEPTANCE.md`. No Stage 8 PASS claim follows from compilation alone.

- Project: **YRL — YANDI Remote Link**, a Linux-first Rust remote-access prototype.
- Repository: `https://github.com/ispolkom/yrl`, branch `main`.
- Implementation baseline: Stage 4 was published in **`f69e4b7`** (`Harden secret handling and add offline key recovery lifecycle`). Stage 5 — failure and overload resilience — is implemented through substages 5.1–5.6, with isolated runtime acceptance still open. Formal end-to-end deployment acceptance has not been recorded.
- Scope boundary: this repository is YRL. Do not modify the separate YANDI NODE source tree. Do not interpret the future desktop or other-OS design documents as implemented features.
- Stage 6 substages 6.1–6.6 are implemented: trusted segmented Audit, key lifecycle/export, offline-rooted releases and manual downgrade-safe transactional activation. Comprehensive and installed-host acceptance is intentionally deferred to Stage 8.
- Stage 7.1–7.6 are implemented behind default-off features. No Stage 7 profile is enabled in an installed production service before Stage 8 acceptance.
- This handoff records outcomes and verification at the baseline, not a development diary.

## Stage 8 progress (2026-11-27)

The current worktree contains Stage 8 regression fixes and `STAGE8_ACCEPTANCE.md`; no Stage 8 substage has been accepted yet. Default workspace testing found invalid test fixtures and stale protocol expectations, plus production defects in Audit repeat reporting, file completion ordering, interrupted-upload retention and file error classification. Focused tests for each fix pass; the serial default workspace suite passed 412 tests with one explicit cgroup test skip and two ignored tests; the cgroup runtime test is blocked by host `memory.max` permission. The default release build passed in 2m 38s. Fresh `cargo audit` could not fetch; cached audit and `cargo deny` report actionable dependency advisories. Hybrid-signature helpers have no callers in the claimed handshake/Audit/update paths; 7.4 integration is a recorded FAIL. Continue with feature-suite compatibility fixes and dependency triage, then isolated runtime, install and performance checks. Keep all Stage 7 features default-off.

Stage 8.2 focused transport suite: 91 tests passed across `routes`, `relay`, `resume`, `udp_session`, `link`, `files`, `terminal` and `tunnels` with serial test execution. Long-duration parallel unstable-network and installed-host scenarios remain NOT RUN; details in `STAGE8_ACCEPTANCE.md`. 8.1 findings were published as `e401e08`. Continue with 8.3 runtime isolation and remaining 8.2 duration/chaos checks when isolation is available.

Stage 8.3 focused authority suite: 88 tests passed across IPC, revocation, Broker, step-up, SPA, threats and unit-policy tests. Real nft outer tests skipped their kernel checks because `nft` is absent; installed units are disabled and no YRL service processes were available for `/proc` inspection. Runtime isolation remains BLOCKED. 8.2 was published as `f530686`. Continue with 8.4 overload/crash checks and isolated runtime checks when prerequisites are available.

Stage 8.4 focused tests: 35 passed in `resources`, `cli`, `audit_proc` and library tests, including disk ledger and operation-journal UNKNOWN cases. Kernel OOM, ENOSPC/EDQUOT, watchdog restart storms and neighbor isolation remain BLOCKED pending a disposable environment. 8.3 was published as `c304b7a`. Continue with 8.5 key/Audit/update lifecycle tests.

Stage 8.5 focused key/Audit/release suite: 43 tests passed across `keylife`, `audit_keys`, `audit_export`, `audit_integrity`, `audit_rotation`, `auditlog`, `release` and `audit_e2e`. Independent-host restore, external anchors and interrupted installed update remain NOT RUN. Local trust state cannot detect complete privileged rollback without an external anchor. 8.4 was published as `7fe9846`. Continue with 8.6 extended crypto, 8.7 measurements and 8.8 isolated install/report.

Stage 8.6 available four-feature focused tests: 10 profile tests and 29 library tests passed; OPAQUE context and hybrid-signature AND unit checks included. Full enabled-profile workspace suites remain FAIL due raw handshake fixtures; FIDO2/TPM builds blocked by absent native libraries and swtpm. Source review still shows hybrid-signature helpers unused by claimed handshake/Audit/update paths (FAIL). Physical device/PCR/NV acceptance remains BLOCKED and no real TPM state was changed. 8.5 was published as `0cde962`. Continue with 8.7 measured performance, 8.8 isolated install, and feature integration defects.

Stage 8.7 single debug-test-profile TCP loopback measurement: 64 MiB upload 67 MiB/s, download 63 MiB/s on i5-8500/Linux 6.1; child max RSS 124860 KiB, aggregate child CPU 3.201 s. UDP/Relay, EXEC/PTY latency, parallelism, overload, crypto cost, repeated breaks and release-profile measurements remain NOT RUN. 8.6 was published as `38413dd`. Continue with 8.8 isolated installation and final acceptance inventory.

Stage 8.8: default release artifacts build; host `systemd-analyze verify` cannot resolve the absent `/opt/yrl/current`, and a minimal temporary root lacks `sysinit.target`. No clean systemd installation was run. README, ROADMAP, HANDOFF and `STAGE8_ACCEPTANCE.md` carry the conditional verdict. Stage 8.7 was published as `6094bc7`. The next work point is to remediate dependency advisories and the Stage 7.4 hybrid-signature integration gap, then rerun feature suites and perform isolated installed-host, hardware and fault-injection acceptance. Do not enable new crypto defaults or create production release keys on the basis of this partial evidence.

Stage 8-R.1 remediation: advisory DB `c9f6c91a` fetched; lockfile audit now reports zero vulnerabilities, and `cargo deny check licenses advisories` passes with `deny.toml`. `rustls`, `rustls-webpki`, `url`, `webpki-roots`, `anyhow`, `tokio`, OPAQUE and P-256 were updated. `chrono`/`rustls-pemfile` were removed from copied `yrl_link`, whose 41 tests passed. `opaque-ke 5.0.0-pre.0` is pre-release, default-off, and historical record migration is not yet verified. The MIT license was published as `a7b9679`. Continue with 8-R.3 full feature suites and 8-R.2 hybrid integration.

## Architecture at the baseline

```text
Client
  │ configured UDP → direct TCP → TCP relay; fresh outer Noise IK on each route
  ▼
Gatekeeper ── SPA request ──► Firewall (nftables, CAP_NET_ADMIN)
  │ bounded opaque IPC carrier; no user-operation authority
  │ independent inner Noise IK, with Executor key pinned by Client
  ▼
Executor ── typed ROOT step-up ──► Broker
  │    password, key/account rights, RESUME, authoritative Link ACK/SEQ
  ├── account-identity commands and PTYs
  ├── file/directory helpers
  ├── restricted TCP tunnels
  └── per-session cgroup v2 with memory/process/CPU/I/O controls for child processes

Gatekeeper, Executor, Broker and Firewall ── authenticated local events ──► Audit
```

The network-facing Gatekeeper authenticates the outer device key for admission and carries an opaque tunnel. Client and Executor then authenticate independently with Noise IK. Executor verifies the account password and reads the authorized device key, account and rights from its own files. It owns the resumable session, Link numbering and authoritative ACKs; Gatekeeper cannot forge a command or advance delivery state. Broker permits only typed, one-operation ROOT step-up, with a separate pinned key and fresh proof. Audit records authenticated sources in hash-chained journals with Ed25519 checkpoints. Firewall alone can modify nftables. The relay forwards ciphertext and can still deny service or observe timing and volume.

Key code: `client.rs` (route manager), `link.rs` (SEQ/ACK, bounded buffers, priority), `session.rs` (Noise), `udp.rs` and `relay.rs` (transports), `server.rs` (outer admission), `ipc.rs` (local carrier), `executor.rs` (inner authorization and session operations), `broker.rs`, `audit.rs`, `firewall.rs`, `sandbox.rs`, `cgroup.rs`, `keys.rs` and `keylife.rs`. Deployment policy is in `deploy/systemd/` and `deploy/INSTALL.md`.

## Accepted implementation sequence and security invariants

| Stage | Outcome | Evidence and boundary |
|---|---|---|
| 0 — resilient transport | Implemented and accepted. Configured UDP, direct TCP and TCP relay are tried in order. An active server session survives route replacement through RESUME. | `tests/routes.rs`, `tests/link.rs`, `tests/resume.rs`. No multipath, route racing, hole punching or UDP relay. |
| 1 — Client ↔ Executor authority | Implemented and accepted. Independent pinned Noise channel protects login, operations and authoritative ACK/SEQ from a compromised Gatekeeper. | `tests/ipc.rs` G14/G15, `docs/THREATS.md`. A carrier can still deny service. |
| 2 — authority refresh and revocation | Implemented and accepted. Removing a device key, disabling an account or changing rights ends affected live sessions and prevents old RESUME. | `tests/revocation.rs`, `docs/STAGE2_ACCEPTANCE.md`. A new login is required for changed rights. |
| 3 — component and process isolation | Implemented. Seccomp uses TSYNC for existing and future threads; systemd sets separate users/capabilities and filesystem policy. User processes join a per-session cgroup before `exec`; close/revocation invokes `cgroup.kill`. | `tests/cgroup_session.rs`, `STAGE3_ACCEPTANCE.md`. A deliberately privileged host-root command can alter delegated cgroups; root authority is outside that isolation boundary. |
| 4 — key and secret lifecycle | Implemented in **`f69e4b7`**. Private-file checks, zeroizing buffers, separated role keys, offline encrypted recovery, Noise-key rotation, device revocation and migration. Services start without an interactive unlock. | `tests/keylife.rs`, `STAGE4_ACCEPTANCE.md`. Audit journal-signing-key rollover is not implemented. |
| 5 — failure and overload resilience | Implemented. Throughput/liveness correction and substages 5.1–5.6 are implemented: hierarchical budgets, containment, bounded IPC, network/disk admission and explicit crash/restart semantics. | Focused tests are prepared but intentionally not run. Final workspace and installed-host acceptance are pending. |
| 6 — trusted audit and software delivery | Implemented through 6.1–6.6: signed segment rotation/retention, rollback anchors, offline verification/export, Audit key generations, offline-rooted releases and transactional downgrade-safe activation. | Focused tests compile but were intentionally not run. Real signed publication, service activation/recovery and final integration acceptance remain Stage 8. |
| 7 — extended cryptographic protection | Substages 7.1–7.6 are implemented: profiles, hybrid transport/signatures, OPAQUE, FIDO2 and optional TPM2-TSS key protection. | All are default-off; focused tests are compile-only until Stage 8 hardware/interoperability acceptance. |

## Stage 7.1 cryptographic profiles

`crypto_profile.rs` defines bounded canonical offers and selections. The offer is authenticated as a Noise handshake payload, its exact BLAKE3 digest is returned in the authenticated selection, and a Gatekeeper/Executor/Broker/local-IPC context is included in both the payload and Noise prologue. Unknown, repeated, stripped, substituted and below-minimum selections fail closed. Direct UDP, TCP and Relay all use the same policy; changing a route cannot weaken it.

The production CLI stores separate monotonic high-water marks by pinned public key and role under its private key directory. Writes are private, atomic and directory-synced. `YRL_CRYPTO_MIN_PROFILE` can raise the local floor. Gatekeeper and Executor still negotiate independently and retain separate pinned identities. Embedded library callers must set `ClientOptions::crypto_profile_store` if they require persistent downgrade memory.

Only classical profile `0x00010001` is registered: Noise IK with X25519, ChaChaPoly and BLAKE2s. The new wire exchange is behind `crypto-profiles`, disabled by default, and has no automatic fallback to the old wire format. This is intentional until explicit migration and Stage 8 interoperability/performance acceptance. Prepared tests in `tests/crypto_profiles.rs` cover downgrade/stripping/substitution, context binding, feature-gated handshake and private persistent high-water state; they were not run.

## Stage 7.2 hybrid transport

Profile `0x00020001` is implemented behind `pq-hybrid`. Classical Noise IK authenticates and admits the peer first, then an encrypted Clatter Noise `pqNN` ML-KEM-768 exchange mixes the outer handshake hash into its key schedule. The resulting inner transport protects application frames. This is the documented Clatter dual-layer composition and preserves classical security rather than substituting it.

Both peers must explicitly set `YRL_CRYPTO_ENABLE_EXPERIMENTAL_PQ=1`; no error path downgrades. Gatekeeper and Executor upgrade independently with their own outer transcript. Clatter/RustCrypto dependencies are MIT/Apache-2.0-compatible. The feature remains production-disabled because Clatter lacks formal audit and Stage 8 must run FIPS vectors, malformed-message, interoperability, resource and performance tests.

## Stage 7.3 OPAQUE

RFC 9807 authentication is implemented behind default-off `opaque-rfc9807` using `opaque-ke` 4.0.1. The Executor supports bounded KE1/KE2/KE3, fake records for unknown accounts, existing login throttling and a context binding account + device key + Executor role + crypto profile + Noise transcript. Setup/records are private, bounded and atomically replaced. `yrld opaque-init` is explicit; services never regenerate missing setup.

An authenticated account can migrate with `yrl opaque-register`: the client performs Argon2id and sends only RFC registration messages. OPAQUE login requires explicit `YRL_AUTH_OPAQUE=1`; failure never retries Argon2 LOGIN. Prepared unit coverage exercises registration/login and matching keys; it was not run. `cargo check -p yrl --all-targets --features opaque-rfc9807` passes. Broker ROOT OPAQUE remains deliberately unavailable because it needs separate Broker secrets and operation-bound context; the existing independent step-up path remains in force.

## Stage 7.4 hybrid signatures

The default-off `hybrid-signatures` feature implements a single canonical Ed25519 + FIPS 204 ML-DSA-65 envelope with mandatory AND verification. Profile, purpose, generation, paired-key ID and exact message are signed by both algorithms. Purpose values separate identities, handshake proofs, Audit/checkpoints/deletions, release root/delegates, transitions and recovery. Truncation, member stripping, key substitution and cross-purpose use fail before acceptance.

Mutual handshake-proof helpers operate after Noise and bind pre-pinned hybrid keys to both X25519 identities, role, negotiated profile and transcript; no asymmetric signature is added per data frame. Key creation is explicit owner action; planned rotation requires old+new proof and emergency replacement requires a distinct Recovery key. Offline `yrl-release hybrid-keygen|hybrid-sign|hybrid-verify` commands use the same format for release and exported Audit artifacts. Existing historical formats stay classical rather than being relabelled. RustCrypto `ml-dsa` 0.1.2 is MIT/Apache-2.0 but explicitly unaudited, so the feature remains production-off pending Stage 8 vectors/review.

## Stage 7.5 FIDO2

The default-off `fido2` feature uses `fido2-rs` 0.6 and Yubico libfido2 for real CTAP2 device interaction. Registration produces a private artifact that an authorized administrator imports after Audit records the change; the first assertion proves token possession. Login and SUDO use Executor-owned records, while ROOT uses a separate Broker store and an operation-bound challenge. Multiple credentials, revocation, UP, optional mandatory UV/PIN, RP hash, ES256 signature, replay and counter checks are implemented. PINs stay in zeroizing client memory and never cross the wire.

The native RP model uses a stable DNS-style `YRL_FIDO2_RP_ID` and raw CTAP2 client data rather than claiming a browser origin. One-use challenge files bind account, device key and channel/operation context and are burned before verification. A configured FIDO credential forbids password/OPAQUE fallback for that account or step-up contour. Build verification used isolated Debian libfido2/libcbor development packages because the host has no system installation; no host configuration or token was changed. Real hardware interoperability, PIN/UV variants, loss/recovery and counter behavior remain Stage 8 acceptance.

## Stage 7.6 TPM 2.0

The default-off `tpm2` feature uses stable Apache-2.0 `tss-esapi` 7.7 over BSD-2-Clause TPM2-TSS. `YRL_TPM_TCTI` selects a device or swtpm TCTI. The backend seals a random XChaCha20-Poly1305 wrapping key and encrypts bounded software secrets with purpose/generation/PCR/blob binding; Noise key loading understands `static.key.tpm`. This protects at rest and binds the blob to its TPM, but unsealing exposes software key bytes to zeroizing process memory. A separate API creates and signs with native non-exportable P-256 ECDSA keys; current X25519/Ed25519/PQ protocol identities are not silently replaced.

`YRL_TPM_POLICY=required` requires a dedicated `YRL_TPM_NV_INDEX`; missing TPM/blob/PCR/counter fails startup with no plaintext fallback. `YRL_TPM_PCRS` optionally binds up to eight SHA-256 PCRs. `yrld tpm-provision-counter`, `tpm-seal-key`, `tpm-rotate-key`, `tpm-generation` and guarded `tpm-recovery-export` implement explicit lifecycle operations. Rotation writes and fsyncs a next-generation pending blob before incrementing NV and startup completes an interrupted rename. Allocate a distinct NV counter to each independently rotated key/service.

Because `yrld init` creates several independent service identities at once, it refuses required TPM policy: initialize with TPM policy off, make the encrypted Stage 4 recovery package, then provision and migrate each role under its own service environment and dedicated NV index. This prevents one role's rotation from invalidating every other role sharing a counter.

Compilation used TPM2-TSS 3.2 headers/libraries extracted into an isolated build sysroot; nothing was installed and no host TPM state was touched. The ignored swtpm round-trip/native-sign test and physical PCR/update/replacement exercises remain Stage 8. Before enabling PCR policy, retain a Stage 4 encrypted offline recovery copy. After firmware/OS changes, reseal from that recovery through an explicitly provisioned new generation; never reset the counter to make an old blob work.

The selected Rust/TSS licenses are compatible and the stable line includes the historical ESAPI session-nonce fix. A RustSec web lookup found no advisory for `tss-esapi`, `tss-esapi-sys` or RustCrypto `chacha20poly1305`; the local `cargo audit` attempt could not refresh its advisory Git repository because that fetch failed, so Stage 8 must rerun the complete lockfile audit rather than treating this as a clean-audit claim.

Stage 7.1–7.6 are now implemented but remain production-disabled pending Stage 8 acceptance. Prepared tests were not run.

Stage 0 guarantees apply only while the Executor's server session remains alive. After a server-process restart or session-grace expiry, RESUME cannot recover it. Link retransmits stored logical frames after a fresh Noise handshake, so connection-local nonces are not reused. Confirmed frames are not re-executed, and control/interactive traffic has priority over unsent bulk file data within the bounded Link window. Stage 2 rechecks authority during a live session and before RESUME. Stages 3 and 4 must preserve these properties.

## Stage 4 operating model

Private Noise key files are checked for regular-file type, one link, owner, mode, size and private/public consistency; key directories must be private. Audit signing and lockout secret reads have corresponding checks. The installed systemd units use separate service identities and `LimitCORE=0`. Private key material, password and step-up phrase buffers use upstream `zeroize`; LOGIN payloads and their temporary Noise plaintext encodings are cleared on both sides, and failed Noise opens clear their output buffer. A step-up phrase travels inside Noise XK, so the ordinary `STEPUP_PROOF` payload is ciphertext; Executor or Broker clears the decrypted phrase after denial or verifier use. GnuPG performs backup encryption. There is no project-specific cryptographic primitive. Live key files remain on the host for unattended startup: use OS disk encryption and physical protection for at-rest confidentiality.

`yrld keys backup <state-dir> <encrypted-output> <recipient-fingerprint>` streams a bounded, fixed-scope archive to GnuPG without a plaintext temporary archive. `keys restore <encrypted-input> <new-state-dir>` checks the decrypted content, key pairs and Audit journal, then publishes a new private directory; the service-account layout must be checked before startup. `keys rotate <state-dir> <server|role> <encrypted-backup> <recipient>` first makes a recovery copy and replaces one Noise identity while services are stopped. `keys migrate` preserves existing public identities; `keys revoke-device` removes a device key atomically while services may be active. Running services hold shared locks; offline backup, migration and rotation require an exclusive lock. Changed server/Executor/Broker public keys must be re-pinned over a trusted channel. Keep the GnuPG decryption key and trusted public fingerprints outside the server. Encryption to a public recipient does not authenticate the archive's creator.

The Audit journal signing key is distinct from the Audit IPC Noise key. Preserve `audit/sign.key`, its public key and signed journals together. In-place signing-key rotation would invalidate old journal verification and requires a separately designed signed rollover. See `STAGE4_ACCEPTANCE.md` for exact commands and deployment checks.

## Verification recorded for the Stage 4 implementation

The following passed during Stage 4 work:

- `cargo test -p yrl --test keylife` — encrypted backup/restore, damaged ciphertext rejection, role-key rotation and mismatch refusal, migration, device revocation, private-file refusal and offline locking (1 test).
- `cargo test -p yrl --test audit_proc p1_four_programs_one_journal_and_the_owners_commands_in_it` — separate services still authenticate and write Audit events (1 test).
- `cargo test -p yrl --test login` — 23 tests; `cargo test -p yrl --test stepup` — 17 tests. Focused L14 and U13 checks also passed after file-read hardening.
- `cargo test -p yrl --test ipc g14_gatekeeper_impersonation_without_the_client_private_key_or_password_is_refused` and `g15_gatekeeper_impersonation_cannot_inject_an_exec_operation` — both passed.
- `cargo test -p yrl --test install i5_the_unit_files_agree_with_the_table`, `cargo check -p yrl --all-targets`, and `systemd-analyze verify deploy/systemd/yrl-*.service` — passed.

Earlier, the Stage 3 delegated-systemd-scope regression in `tests/cgroup_session.rs` passed: a `setsid` descendant died with its own closed session after RESUME while a neighboring session remained usable. An exploratory workspace run after `f69e4b7` exposed the Stage 5 issues below, but a complete successful post-correction `cargo test --workspace --all-targets` run has not been recorded. Stage 0 route switching, real nftables, and a root/separate-service-user deployment must also be repeated at the final gate before reporting them as passing at the current baseline. `STAGE3_ACCEPTANCE.md`, `STAGE4_ACCEPTANCE.md` and `docs/STAGE2_ACCEPTANCE.md` contain the extended acceptance scenarios.

## Stage 5 initial corrective work

The Stage 4 `Zeroizing` wrapper around every encoded Noise plaintext caused an unoptimized build to wipe every 60 KiB bulk frame with expensive volatile writes. Loopback file performance fell from the Stage 3 comparison of 68 MiB/s upload and 64 MiB/s download to 5.9 MiB/s in both directions. Link retains bulk payloads until their authoritative ACK, so clearing the additional encoded copy did not shorten their actual lifetime. Stage 5 limits that extra wipe to LOGIN, retains full output-buffer clearing after failed Noise authentication, and leaves all key, password, verifier and step-up phrase cleanup intact.

On the same host, the unchanged `f13_throughput_on_the_loopback_is_reported_and_sane` threshold measured 70 MiB/s upload and 62 MiB/s download after the correction. The unchanged 48 MiB `r2_a_big_upload_through_a_constantly_cutting_network_arrives_intact` scenario completed in about 1.7 seconds through repeated cuts with its existing 15-second final-confirmation deadline. The earlier missing FILE_END confirmation was a consequence of the throughput regression; no ACK/SEQ, integrity or duplicate-delivery defect was found.

Focused post-change verification passed: all 20 `auditlog`, 15 `files`, 23 `login`, 17 `stepup` and the `keylife` tests; the original resume R2 case; G14 and G15; and `cargo check -p yrl --all-targets`. The unsafe Audit signing-key test continues to reject mode 0644 but no longer depends on the obsolete pre-Stage-4 error text. Per owner direction, the comprehensive workspace rerun, deployed services, real nftables and recovery on a separate host remain for final acceptance.

## Stage 5.1–5.6 resilience and containment

Stage 5.1 introduced one Executor-wide resource manager. Link accounts for retained encoded bytes against global, device-key and account pools while preserving backpressure and a protected interactive reserve. Active EXEC, PTY, transfer, tunnel and filesystem work additionally holds global, session, key, account and operation-type permits. Default Link ceilings are 256 MiB globally and 64 MiB per principal; operation defaults are documented in `resources.rs`. Permits release on ACK/completion, error, cancellation, session close and revocation. There is no byte-rate limiter.

Stage 5.2 extends the existing per-session cgroup rather than adding another lifecycle. The cgroup is created once with the authenticated Executor session and therefore survives transport loss and RESUME. Defaults are `memory.high=1 GiB`, `memory.max=2 GiB`, `pids.max=512`, unlimited `cpu.max`, neutral CPU/I/O weights and no `io.max`; all are typed and configurable through `SessionLimits` and the installed environment file. `memory.oom.group=1` confines a session OOM to that session's children. Executor observes memory/process-limit counters, audits overload, returns specific spawn/OOM errors where the operation protocol permits, and continues serving neighboring sessions. Close, grace expiry and authority revocation still invoke `cgroup.kill` before removal.

The five systemd services have memory/task ceilings, accounting and CPU/I/O weights. Executor has a larger 4 GiB soft / 8 GiB hard envelope, contains delegated session children, and uses `OOMPolicy=continue`; the other single-purpose services use smaller budgets and `OOMPolicy=stop`. Five starts per 60 seconds stops crash loops. These limits do not add CPU quotas or I/O bandwidth caps. Focused tests cover typed cgroup controls/events, systemd policy, cgroup retention across RESUME and neighbor isolation; per owner direction they were compiled but not executed in this substage. Real delegated controllers, OOM behavior and service restart policy still require final installed-host acceptance.

Stage 5.3 adds a shared two-level RAII admission mechanism to the Audit, Broker and Firewall Unix/Noise doors. Pre-authentication handshakes are limited globally and per kernel UID; authenticated connections are limited globally and by Noise public key. Audit defaults are 16 handshakes (4 per UID) and 32 active connections (8 per reporting source); Broker uses 16/8 and 256 active Executor pipes; Firewall uses 16/8 and 64 one-request connections. These ceilings bound task and connection memory within the Stage 5.2 service envelopes and do not rate-limit file data or change Executor session/operation accounting.

Handshake, read/idle and write waits are bounded. Audit's 60-second idle expiry is transparently retried by reporters. Broker uses a 15-minute idle interval appropriate to a quiet session-scoped step-up pipe; the coordinated client pump drops both halves on EOF, Executor preserves the user session, and a later ROOT begin reconnects while an unavailable Broker is denied. Firewall closes after its single typed request; every transport failure remains fail-closed for opening a rule. The Audit ordinary backlog is capped at 256 and reports overflow through `audit_degraded`; mandatory `record_critical` operations have a separate connection lane and cannot be accepted without a journal ACK. Blocking journal append work is itself behind connection admission. Focused RAII/fairness and Audit backlog/critical-lane tests were added but intentionally not run.

Stage 5.4 paces reliable UDP across 16 slices of the measured RTT after the initial congestion-window burst. Slice size follows the effective `cwnd` and peer window, so packet loss slows emission through the existing congestion response rather than through an unrelated fixed rate. SACK/RTO retransmission, Noise, Link ACK/SEQ, RESUME and route switching are unchanged. Batching bounds bursts without relying on one sub-millisecond timer per 1100-byte packet.

On the authenticated side, attached transports now have configurable global/device/account ceilings of 256/32/32. Principal ceilings are twice the default 16-session share so a replacement route can attach before its superseded transport releases capacity. A work-conserving scheduler rotates 16 KiB quanta between session flows and gives control/interactive work a protected, bounded-burst lane. It has no byte-per-second setting: an uncontended flow proceeds immediately. `FILE_DATA` is bulk while file setup/final confirmation/abort remain control. Both outbound writes and admitted inbound frame work participate, and the connection permit releases on disconnect, cancellation, route replacement or error without destroying the resumable session. Overrides are `YRL_NETWORK_CONNECTIONS_TOTAL`, `YRL_NETWORK_CONNECTIONS_PER_KEY`, `YRL_NETWORK_CONNECTIONS_PER_ACCOUNT` and `YRL_NETWORK_QUANTUM_BYTES`.

Relay does not authenticate clients and therefore does not treat a rendezvous ID as identity. It limits joined pairs globally (4096) and per observed endpoint IP (64), reserves two 32 KiB buffers per pair from a 256 MiB global pool, and fairly rotates opaque 16 KiB chunks between pairs. Existing connection/waiting limits and the optional per-pair lifetime byte cap remain. `YRL_RELAY_ACTIVE_PAIRS`, `YRL_RELAY_ACTIVE_PAIRS_PER_IP`, `YRL_RELAY_BUFFER_BYTES_TOTAL`, `YRL_RELAY_BUFFER_BYTES_PER_DIRECTION`, `YRL_RELAY_QUANTUM_BYTES` and `YRL_RELAY_MAX_BYTES_PER_PAIR` are validated startup overrides. All pair/IP/buffer capacity is RAII-released. Focused tests are compiled but intentionally not run.

Stage 5.5 adds an Executor-only persistent ledger for managed `FILE_PUT` reservations. Admission reserves the complete announced size atomically against 64 GiB global and 16 GiB per-device/per-account defaults before the target-user helper can write. The same serialized decision retains a 1 GiB default free-space floor, preventing parallel uploads from overcommitting currently available space. Overrides are `YRL_DISK_BYTES_TOTAL`, `YRL_DISK_BYTES_PER_KEY`, `YRL_DISK_BYTES_PER_ACCOUNT`, `YRL_DISK_FREE_RESERVE` and `YRL_PARTIAL_TTL_SECS`; none is an I/O rate limiter.

Managed partials carry a random xattr tied to the ledger. Helper open/resume requires `O_NOFOLLOW`, a regular file owned by the target uid, exactly one hard link and the matching token. The ledger is atomic and survives restart; the exact principal/path/size resumes the existing charge rather than acquiring a second one. Untagged legacy/user files and mismatched tags are refused, not cleaned. Active reservations are excluded from TTL cleanup; inactive tagged partials default to seven days and are revalidated before deletion. RAII releases reservations exactly once on completion, abort, error, revocation or session termination. A transport loss does not end the transfer task, so RESUME keeps its cgroup, partial and reservation. ENOSPC/EDQUOT has a distinct result. BLAKE3 verification and atomic final rename are unchanged.

The disk budgets are reservations for YRL-managed uploads, not filesystem usage accounting for arbitrary programs. EXEC and PTY processes use the account's OS identity and can write anywhere that identity is already allowed; cgroup I/O controls limit load, not capacity. Enforce filesystem user/project quotas or a dedicated volume when those writes must share a hard storage quota. This is also the trust boundary for name manipulation by the same OS identity; the FILE_PUT helper itself refuses symlink, hardlink and token aliasing. Audit journal rotation is implemented separately in Stage 6. Focused disk tests are compiled but were not run.

Stage 5.6 adds an Executor-local persistent operation journal without distributed consensus. EXEC and typed ROOT write `ACCEPTED` durably before execution/client confirmation, then `RUNNING`; terminal state remains queryable until client acknowledgement. Identity is `(device key, account, request id)` plus operation kind and request digest. Acknowledgement removes the retained result but leaves an anti-replay tombstone. The journal defaults to 100,000 records and fails new admission closed at its bound rather than making an expired identifier executable again. `YRL_OPERATION_RECORDS` configures the ceiling.

An Executor crash converts persisted incomplete operations to `UNKNOWN` at restart and never re-executes them. Its sessions are lost, its service cgroup kills remaining children, and every pending client waiter receives `SESSION_LOST`; callers needing later status use a stable request id and query after reauthentication with the same key/account. No claim is made that a destroyed PTY can be restored or that an external EXEC side effect can be proved absent. Gatekeeper restart is different: Executor remains alive and continues to own the session, cgroup, Link state and RESUME window.

Broker EOF after proof submission produces `UNKNOWN`; failure before execution is definite. Audit still verifies its chained journal on open and refuses service on damage. Firewall installs its closed baseline before readiness. Executor process-local permits vanish with the dead process, while the persistent managed-upload ledger reloads reservations and tagged partials. All services use systemd `Type=notify`, a 30-second watchdog and the existing bounded restart policy. Recoverable dependencies are `Wants`, allowing independent restart without weakening fail-closed authorization, Audit or Firewall decisions. Focused journal/session-loss/watchdog/unit tests were prepared but intentionally not run; compilation passed.

## Stage 6 trusted audit and delivery

Audit retains its original canonical record chain but rotates into signed, monotonically numbered segments. Signed active state, start/end boundaries, deletion witnesses and crash completion prevent silent gaps; storage exhaustion closes mandatory recording fail-closed. Portable anchors can be retained independently and the separate `yrl-audit` tool classifies complete, partial, damaged and unverifiable history without a private key or running service. Authenticated export snapshots never include `sign.key` or user plaintext payloads.

Audit signing keys now form cross-signed Ed25519 generations rooted at `audit/root.pub`. Planned rotation requires an encrypted Stage 4 backup and proof by old/new keys. Emergency rotation requires a pretrusted offline recovery key, preserves the unverifiable old tail as orphan evidence and marks the affected history partial. Revocation does not retroactively claim that a compromised key's historical signatures prove truth. A complete local rollback still requires an independently retained anchor to detect.

`yrl-release` uses a separate offline root and bounded delegated keys. Its signed canonical manifest covers release number, platform/architecture, validity, persistent-format compatibility and the exact artifact set. `yrl-update` accepts only a separately trusted root chain, persists release/time high-water marks, stages and health-checks a complete release, switches one directory pointer atomically and retains a crash transaction. Rollback is limited to the prior ledger entry and never lowers the maximum. Update Audit events are mandatory. The updater has no downloader, generic command field, timer or automatic enablement; services are restarted separately by the administrator.

The current persistent data format is 1. Releases targeting another format fail closed until a reviewed built-in transactional migration exists; package-supplied migration scripts are not executed. Time expiry depends on the host clock, and root can roll back both trust and update ledgers unless their fingerprints/state are retained independently. A real production root/delegation, reproducibility comparison, signed publication, offline installation, interrupted activation/recovery and coordinated installed-service restart remain acceptance work, not claims of this implementation pass.

## Remaining limits and pending checks

1. Run the complete workspace suite and the cross-stage route/revocation scenarios at a final integration gate. Test the installed units with real Linux service users, seccomp/capability and mount inspection, delegated cgroup v2 controllers, per-session OOM/pids exhaustion, systemd service budgets/restart storms and nftables. This development environment did not establish those deployment-wide properties.
2. Test offline recovery on a separate host: GnuPG key availability, trusted origin and public fingerprints, ownership remapping, large journals, interrupted rotation, and service restart. Backup encryption does not supply sender authentication. Audit journal-signing-key rollover and a signed chain between journal eras remain open.
3. Host-root operations deliberately retain broad host authority and can escape delegated cgroup containment. A compromised Gatekeeper or relay can deny service and expose metadata. The seccomp policy is a denylist. Gatekeeper restart preserves an Executor session only within its existing RESUME window; Executor restart always means `SESSION_LOST`. Incomplete accepted operations become `UNKNOWN`, never automatic retries. Managed partial reservations survive and can be resumed only by a new authorized session with the same key/account/path/size.
4. OS-level disk encryption or a hardware-backed key store is needed to resist physical disk theft while keeping unattended service startup. The default-off TPM2 backend provides sealed software-key storage and native P-256 signing, but not TPM-native X25519, Ed25519 or PQ execution. Physical-device acceptance and second-device approval remain open.
5. UDP still has no path-MTU discovery; NAT hole punching, UDP relay, multipath, route racing and adaptive route scoring are absent. Broker operations are deliberately limited to typed primitives. Desktop and additional-OS support remain unimplemented. Product proposals in `docs/DESIGN.md` and `docs/DESKTOP.md` must not be treated as delivered features or started as incidental work.

## How to continue

Continue Stage 8 acceptance sequentially, recording observed results in STAGE8_ACCEPTANCE.md. Keep Stage 7 features default-off. Do not touch YANDI NODE, Private Discovery, multipath or route racing.

## Stage 8-R.3 follow-up

The isolated feature runs now execute with correct Gatekeeper/Executor handshake contexts and real native libraries. All six individual suites and the initial combined suite passed within the exclusions in `STAGE8_ACCEPTANCE.md`. The parallel SPA fixture now sends a new knock on reconnect and passed twelve repetitions. TPM runtime exposed transient handle exhaustion and PCR read failures. The backend now releases handles after each operation and exercises PCR change rejection. The three ignored checks passed locally on swtpm and through `/dev/tpmrm0` on the Debian 12 lab server. Physical FIDO2/TPM, the full post-remediation suite and Stage 8-R.2 hybrid signature wiring remain open.

## Stage 8-R lab rerun

The feature and TPM corrections are in `11ea428`. The prepared Debian 12 server, client and relay passed the installed checks in LAB-01 through LAB-08. The stock Executor entry point now moves its process into a child cgroup and enables the delegated controllers before checking limits or accepting sessions. This fixes a reproducible systemd startup failure. The installer start command also propagates failed service status. On the lab, release binaries ran TCP, UDP and Relay EXEC and byte-identical files. Real nftables SPA expiry, PTY continuity after Gatekeeper restart, and SESSION_LOST after Executor SIGKILL were observed. The nonpurge removal completed and test state remains available. The next work is Stage 8-R.2 and the unresolved installed checks listed in `STAGE8_ACCEPTANCE.md`. The virtual TPM state includes the NV/PCR changes from LAB device testing. Use a fresh dedicated index or fresh virtual TPM state if rerunning provisioning. A full restore cannot prove NV anti-rollback.

## Stage 8-R.2 handshake and release increment

The `hybrid-signatures` build now supports profile `0x00030001` on the Client–Gatekeeper and Client–Executor handshakes. Configure `YRL_HYBRID_GATE_KEYS` and `YRL_HYBRID_EXECUTOR_KEYS` independently on the corresponding clients and services. Each variable names an absolute per-role directory containing `local/<local-x25519-hex>.key` and `local/<local-x25519-hex>.pub` and `peers/<peer-x25519-hex>.pub`. Generate paired signing keys explicitly with `yrl-release hybrid-keygen handshake GENERATION PRIVATE PUBLIC`. Provision only the service's private keys for its role. Activating a role requires that profile there, with no negotiation fallback. A selected profile validates both proofs before returning authenticated transport. Static X25519 trust remains independently required. Run `cargo test -p yrl --features hybrid-signatures --test hybrid_handshake --test release --test crypto_profiles`.

Release signing, delegated verification, planned root rotation and delegate revocation now use the profile of the pinned root. The updater verifies the staged bytes before its executable health check. Hybrid Audit, emergency key recovery, installed signed update tests and final resource/regression checks remain open. See the acceptance matrix for precise scope.

The next 8-R.2 increment wires hybrid signatures into Audit checkpoints, segment metadata, deletion witnesses, anchors and exports. Existing Audit key lifecycle paths now load both formats and endorse transitions using the configured profile. The Debian guest writer and standalone export verifier accepted a hybrid export against its independently captured anchor. Unit and integration checks also covered release emergency-root recovery and negative handshake proof members on both endpoints. Production profiles remain opt-in. Broker XK, full installed hybrid recovery and physical hardware checks are outside the evidence of these passes.

Installed signed updates passed LAB-UPD-01 through LAB-UPD-04. The unit points at the actual Audit socket, creates the protected update ledger directory, and runs a full preflight with the installed binary. The verified candidate runs the accessible part of the health check under the updater's capability-free sandbox. Applied signed test bundles, checked persistent hashes, exercised rollback and replay rejection, and recovered after SIGKILL during staging and after switching the active pointer. The Debian server's test install and signed bundles are retained for resource acceptance. Hardware tests for physical TPM and FIDO2 remain BLOCKED.

The Debian guest resource run passed LAB-RES-01 through LAB-RES-04. The original CLI exited before flushing CLOSE, so ordinary one-shot commands could leave retained sessions until RESUME grace. EXEC, PTY, ping and file commands now explicitly close their sessions on exit. The CLI integration regression verifies timely release. Pids, memory OOM isolation, upload quotas and connection admission were exercised with bounded limits. The guest delegated cgroup fixture and three simultaneous 180-second PTYs passed. Restore guest overrides after any follow-up tests. Kernel ENOSPC/EDQUOT, longer soak and controlled saturation remain open.

The ext4 guest filesystem fault run verified both ENOSPC and EDQUOT. EDQUOT initially reported the right error but lost the reservation for the partially written file. The uploader now retains the tagged, quota-charged partial after a confirmed filesystem space error. On the signed lab build, retry after lifting the quota resumed at byte 520192, committed a byte-identical target and removed the partial. See LAB-RES-05.

Hybrid password step-up is now wired into the installed Executor and Broker. The legacy decoder keeps its 400-byte limit. Only a pending hybrid proof can use the larger frame. The CLI keeps the ROOT authority pin separate from the Executor login pin. Release 9 of the lab fixture passed installed SUDO and Broker ROOT, rejected classical ROOT, and refused stale account authorization. Broker receives only a root-owned account-rights projection and independently checks the device rights. The login verifier file remains private. Use the updated Broker unit and run `install.sh fix` to refresh this policy after manual account maintenance. See LAB-CRYPTO-01 through LAB-CRYPTO-03.

## Final 8-R checkpoint

The workspace now lives at `/mnt/ssd480/projects/yrl` with the original path kept as a symlink. Final tested code is `8cc926f` (Broker and XK step-up) following `5929bf3` (filesystem space-error retry). Final workspace runs at the code revision passed 415 tests with default features and 428 with all features. The host-only cgroup exclusion has independent Debian guest evidence. All six individual feature smoke/regression selections passed. Signed lab release 9 passed SUDO and ROOT, with the real Broker service UID and separate account-rights policy. After the tests the temporary guest overrides were retired, the test account's original rights restored, and the test services stopped. The accepted 8/8 platform and 3/3 virtual TPM results were retained. Physical TPM and FIDO2 are BLOCKED. See the final acceptance section for remaining limitations. No production keys or release were created.

## Stage 8 continuation: protocol compatibility

The cross-build Noise probe ran on the Debian lab server with independently compiled default and `crypto-profiles` copies. Both same-build pairs completed classical profile `0x00010001`; both mixed-build directions failed closed. Evidence is retained outside Git at `/mnt/ssd480/projects/yrl-stage8-evidence/protocol/probe-results.txt`. This validates the intentional lack of downgrade fallback but exposes a rolling migration gap: mixed deployed versions cannot interoperate. `STAGE8_ACCEPTANCE.md` records this as LAB-PROTO-03 FAIL. Do not claim seamless migration or full Stage 8 acceptance. The remaining technical checks are controlled long-duration faults, guest power loss and recovery against an independent anchor; physical TPM and FIDO2 remain BLOCKED.

## Stage 8 continuation: independent recovery

The installed server state was encrypted to a lab-only GnuPG recipient whose private key stayed on the separate client guest. `yrld keys restore` on that guest passed and its 1034-record Audit history verified against a checkpoint retained there before backup. Complete key-file hashes for server, Gatekeeper, Executor and Broker and the Audit public files matched the source. A later source anchor covered 1036 records; verification of the earlier restore against it failed as expected, detecting whole-state rollback. Evidence, encrypted backup and both anchors are under `/mnt/ssd480/projects/yrl-stage8-evidence/`, outside Git. The recovered directory was not installed as running services, and no TPM blob migration was attempted. Continue with controlled long-duration network faults and guest power-loss durability. Physical TPM and FIDO2 remain BLOCKED.

## Stage 8 continuation: controlled network faults

The installed TCP, UDP and Relay paths completed a concurrent ten-minute run with 1800 ordered PTY markers and twelve 24-MiB file round trips, all byte-identical. The client guest's lab interface had 70±15 ms delay, 1.5% then 0.2% loss, and a 12-second complete outage; the original qdisc was restored. An additional coordinated Gatekeeper restart preserved three 90-second PTYs and their PIDs across all routes. Audit `resume` entries rose from 20 to 25; Audit verified and zero session cgroups remained. Evidence archives are under `/mnt/ssd480/projects/yrl-stage8-evidence/`. The temporary lab password is backed up at `/tmp/yrl-stage8-credentials/` on the server; restore `users` and `broker-accounts` from there after the remaining power-loss checks. Remove `/etc/systemd/system/yrl-gatekeeper.service.d/stage8-soak.conf` and stop the lab Relay process afterward. Power-loss durability remains next; physical hardware remains BLOCKED.

## Stage 8 continuation: power loss during upload

The server guest was forcibly powered off during a rate-limited 128-MiB upload. The client received `SESSION_LOST`; after reboot the tagged partial had fallen from 23,470,080 to 6,082,560 bytes, while the final target remained absent. Audit verified against an externally saved pre-cut anchor; release 9 pointer and ledger were unchanged. Retry resumed at byte 6,082,560 and the final SHA-256 matched the input. The partial and session cgroups were removed. Evidence is in `/mnt/ssd480/projects/yrl-stage8-evidence/power-upload-*.txt`. The YRL units are disabled on boot by the lab setup and were started manually. Next run the prepared signed bundle 10 through a guest power cut during staging; the lab-only bundle lives at `/var/lib/yrl-8r2-acceptance/bundle10` on the server. Restore the temporary account and Gatekeeper override afterward.

## Final Stage 8 continuation handoff

Two more actual guest power cuts covered the signed updater. Bundle 10 was interrupted after durable transaction creation and staging-directory creation. On boot, release 9 remained active; recovery quarantined the incomplete stage and cleared its transaction, then explicit signed retry activated 10. Bundle 11 was interrupted immediately after the `current` symlink rename, using a lab-only `LD_PRELOAD` hook to stop at that observed point. On boot, pointer 11 and ledger 10 were reconciled by `recover`; the release signature, external Audit anchor, persistent-file hashes, service startup and replay refusal passed. Details and limits are in `STAGE8_ACCEPTANCE.md`; evidence is outside Git under `/mnt/ssd480/projects/yrl-stage8-evidence/`.

The temporary lab account was restored from the independently held backup; `users` matches its original SHA-256. Broker policy was regenerated for its new file revision and contains no password hashes. `yrld install check` and final Audit verification passed (1359 active records). The client qdisc is `fq_codel`, the temporary Gatekeeper override and Relay process are gone, and the YRL services are stopped. The server retains lab-only signed release 11, its ledger, signed bundles, quarantine and test data. The client retains the encrypted recovery material and anchors. No backup or test-result artifact was deleted. SSD480 had 79 GiB free.

Stage 8 remains conditional. The mixed legacy/negotiated wire combination is a verified fail-closed interoperability **FAIL** for rolling migration; addressing it requires a reviewed protocol change outside this no-new-functionality acceptance. Physical TPM and FIDO2 remain **BLOCKED**. Complete service activation from the restored second-host state, longer/WAN soaks and independent architecture/security review are **NOT RUN**. Do not claim unconditional acceptance or a production release.

## Independent BSI review: REV-007

The independent review branch `bsi/security-review` contains the previously
published REV-001 through REV-006 work and the REV-007 crypto-policy changes.
The VM TCP blocker was the empty `allowed4` nftables set on the server guest;
the review added a two-hour, client-only port-2222 entry. Bidirectional SSH
TCP and YRL PING/PONG then passed. The unmodified `yrld serve` reproduced an
Executor pin failure. The repaired CLI loads and checks the identities from
`yrld init`; a focused regression covers restart and missing, damaged or
mismatched role keys. The 4×4 build matrix and PQ minimum/high-water checks
are in `SECURITY_REVIEW.md`. The original 24 build artifacts and their patch
remain under `/home/iam/yrl-review-builds/REV007-20261128-060834`; repaired
`yrld` artifacts and matrix results are under
`/home/iam/yrl-review-builds/REV007-fixed-20261128`.
The default workspace, crypto-profiles and PQ full regressions passed. The
first hybrid full run observed one slow-link reconnect assertion failure; an
isolated retry and a second full hybrid run passed. `SECURITY_REVIEW.md`
records the counts and limits. The guest test `yrld` was stopped; the narrow
guest nftables entry expires automatically two hours after insertion.

The review sequence continues with Key Root recovery (REV-008), update and
restore rollback safety (REV-009), installed isolation (REV-010), long-duration
load/network tests (REV-011), performance (REV-012) and final security
acceptance (REV-013). The known rolling-migration incompatibility remains open.

## Independent BSI review: REV-008

The Key Root state and recovery model is in `docs/REV008_KEY_ROOT_MODEL.md`;
current defects, fixes and gate results are in `SECURITY_REVIEW.md`. The
pending-only REV-006 path has been replaced in production operations by a
forward-only journal and generation manifest. Missing active state with key
material, damaged staging, unsafe links and ambiguous generations close the
store. Existing unmanifested directories require explicit adoption against an
independently trusted inventory digest. Staging cleanup is crash resumable.

The default, `crypto-profiles`, `pq-hybrid` and `hybrid-signatures,fido2` full
suites passed during REV-008, as did default-off OPAQUE. TPM
compilation is blocked on the host by missing `tss2-sys` development files.
A Client VM `virsh destroy` after
the first setup file publication left a durable pending + partial state;
recovery after boot completed forward and both root wrappers opened. Keep the
original parallel Key Root failure and `resume::r14` result in the record.
The final default workspace passed 566/0/8; Key Root passed 79/0/2 in five
consecutive parallel runs, and all default workspace targets compiled.
REV-008 is conditionally accepted within the copied Key Root library scope;
the remaining trust-anchor, installed-service, physical-power and TPM limits
are in `SECURITY_REVIEW.md`. Evidence lives at
`/home/iam/yrl-review-builds/REV008-20261128-043558/`. At that historical
checkpoint REV-009 awaited review; the later REV-009 and R1 work is recorded
above. At that checkpoint `main` remained unchanged; the 2026-11-30
consolidation is recorded at the top of this file.

One post-change default workspace attempt also exposed a pre-existing
`login::l7` test error: it timed a LOGIN rejected by the outer Gatekeeper,
not the Executor password path. That test failed 2/20 isolated old runs.
After switching it to the established inner-channel fixture, 20/20 isolated
runs and the final full workspace passed. The original FAIL is retained in
the review evidence.

## REV-009 update review

REV-009 remains **FAIL** for acceptance. Local ledger and manual
rollback fixes are scoped to the updater. The
[REV-009 model](docs/REV009_UPDATE_SECURITY_MODEL.md) records the installed
startup, apply recovery, Release Root, Audit and anchor gaps.
Keep the historical Stage 8 and REV-008 results as evidence for their
original builds and scopes.

## REV-009-R1 IPC and Audit initialization

R1 is conditionally accepted for tested software-key installed IPC/Audit paths;
full REV-009 remains FAIL. The final regression is 2,469 PASS, 0 FAIL,
0 SKIP, 37 IGNORED across five configurations, with all-targets check PASS.
The model and exact per-configuration counts are in
[the R1 model](docs/REV009_R1_IPC_AUDIT_MODEL.md); evidence is in
`/home/iam/yrl-review-builds/REV009-R1-20261129/`. The original fresh-guest
failure with the old binary, both initial feature-suite failures, reviewed
guest trials, and installed separate-user results are retained. Public-key
repair requires an independently trusted seven-key inventory; a partial
private key cannot be rebuilt automatically. The independent follow-up
also closed strict public-key parsing, stale PID temporary collision,
installed Audit fail-open and the missing Owner `device_revoke` allowlist
entry. The intermediate `enroll::n9` FAIL is preserved with its fix.
The final guest cut, installed service checks and Audit-dependent updater
recovery passed with the final binaries. TPM remains BLOCKED; full-state
rollback without an independent anchor remains outside R1. The R2 model now
awaits independent review before implementation.

## Windows graphical client preview (2026-12-01)

See [Windows architecture](docs/WINDOWS_ARCHITECTURE.md) and [preview instructions](windows/README.md). The shared Rust library compiles with MSVC on a Windows Server 2022 runner. Its user-scoped DPAPI cryptographic-profile store passed persistence, exclusive-lock and corruption tests on that runner. `crates/yrl_windows` builds a C ABI DLL around the existing SPA/Noise/login and PTY client operations; `windows/Yrl.Client` is a WPF GUI for identity, pinned Gatekeeper check, login and disconnect. Linux `cargo check --workspace --locked` and the YRL library unit tests passed (81 PASS, 3 IGNORED). The first WPF build failed due to a missing `System.IO` import; the corrected run passed. The unsigned preview package and process-level identity smoke test passed on the Windows runner.

The GUI has no terminal renderer, file management or stored server-profile screen. There is no Windows server, server administration GUI, installed test or accepted release. “Scan” currently means authenticated reachability of one configured, pinned Gatekeeper; full Executor verification requires login. Unknown-server discovery remains undefined and must not silently trust network-supplied keys. The physical Debian server and its Firewall were not changed during this Windows work. REV-009 remains FAIL.

Run [46650996526](https://github.com/ispolkom/yrl/actions/runs/46650996526) passed the WPF and release-DLL builds and a packaged `.exe` process smoke test that reopened the DPAPI identity. The unsigned CI artifact was downloaded into ignored `dist/windows-client-preview`; all seven `SHA256SUMS` entries passed. The `.exe` is 151,552 bytes (SHA-256 `77add6e58a188a4d44daa015671cba62864eabfb0a92ec65c3c3788ba7f74923`) and the native DLL is 1,714,688 bytes (SHA-256 `c0de1571ccdc1177082eeaf29a7591d4fefaf799f0ecc1238c9e099c3aa4a9fe`).

WINDOWS-001 subsequently ran the same package in Windows 11 and verified the visible GUI, DPAPI behavior, SPA/nftables, pinned Gatekeeper and Executor, password refusal, LOGIN, disconnect and reconnect against a separate Debian 12 VM with the exact installed server DEB. The old lab server's different crypto feature set was incompatible. The clean Windows guest also required Microsoft VC++ v14 Redistributable for `VCRUNTIME140.dll`. See [WINDOWS-001 acceptance](docs/WINDOWS_001_ACCEPTANCE.md) and its evidence. This does not close REV-009 or turn the preview into a stable release.
