# Independent YRL security review

Baseline: b4744da.
Branch: bsi/security-review.

This is the detailed historical review record. For the current branch-scoped
verdicts and evidence index see [SECURITY_STATUS.md](docs/SECURITY_STATUS.md);
for unresolved gates see [SECURITY_OPEN_ISSUES.md](docs/SECURITY_OPEN_ISSUES.md).
The [R2 generation model](docs/REV009_R2_GENERATION_MODEL.md) is a proposal
only. None of these branch findings is an acceptance claim for `main`.

## REV-001: Concurrent cryptographic profile persistence

Priority: HIGH.

### Defect

Independently opened ProfileStore instances retained stale
snapshots and replaced the complete persistent profile map.

This permitted lost peer entries and overwriting a stronger
previously recorded profile with a weaker profile.

### Remediation

- Stable dedicated lock file.
- Exclusive flock during profile publication.
- Reload current persistent state under the lock.
- Reject profile regression against current state.
- Preserve entries belonging to other peers.
- Reject symbolic links and insecure lock files.
- Preserve atomic replacement and directory synchronization.

No wire-format or cryptographic algorithm changes.

### Verification

Before remediation:
- 10 PASS, 2 FAIL.
- Both lost-update and downgrade defects reproduced.

After remediation:
- Default and PQ feature regressions passed.
- Extended crypto_profiles: 16 PASS, 0 FAIL.
- Hybrid handshake: 1 PASS, 0 FAIL.
- Concurrent test: 32 independent writers.
- Repeated concurrency test: 20/20 PASS.
- Symlink and insecure lock rejection: PASS.
- Stable lock inode: PASS.

Status: FIXED within the verified regression scope.

Limits:
- Concurrent independent file descriptors were tested using threads.
- Separate-process stress and power-loss durability were not tested.
- Full workspace regression remains pending.

## REV-002: Durable upload publication

Priority: HIGH.

### Defect

The upload helper acknowledged success after rename and
reservation-tag removal without synchronizing the destination
directory and final inode metadata.

Atomic visibility did not imply crash durability.

### Remediation

- Synchronize file contents and permissions before rename.
- Remove the reservation tag after publication.
- Synchronize final inode metadata.
- Synchronize the destination directory.
- Acknowledge success only after all synchronization succeeds.
- Support absolute and relative destination paths.
- Propagate synchronization errors to the caller.

### Verification

Default configuration:
- File transfers: 15/15 PASS.
- Filesystem operations: 10/10 PASS.
- Resource limits: 5/5 PASS.

Hybrid-signatures configuration:
- File transfers: 15/15 PASS.
- Filesystem operations: 10/10 PASS.
- Resource limits: 5/5 PASS.

Direct helper syscall inspection with strace 6.1:
- Absolute destination: PASS.
- Relative destination: PASS.
- First file fsync EIO injection: PASS.
- Second file fsync EIO injection: PASS.
- Directory fsync EIO injection: PASS.

All injected synchronization failures returned ERR 13.
No injected failure produced an OK acknowledgement.
Successful publication preserved the requested permissions
and removed the partial-file reservation tag.

Status: FIXED within the verified regression scope.

Limits:
- Physical power-loss durability was not tested.
- Direct syscall fault tests used empty files.
- Errors after rename may leave a published target without
  a success acknowledgement.
- Write-only destination directories may require additional
  compatibility handling.
- End-to-end reservation recovery after injected fsync
  failures remains unverified.

## REV-003: Durable operation journal and exclusive ownership

Priority: HIGH.

### Defects

Directory synchronization failures were ignored during
operation journal publication.

Independent journal instances could retain separate snapshots
and overwrite persistent replay protection records.

Failed persistence could leave temporary files behind.

### Remediation

- Propagate directory synchronization errors.
- Enter a fail-closed journal state after persistence failure.
- Refuse further admission and state transitions while faulted.
- Do not report unconfirmed operation status.
- Do not assume rollback after uncertain publication.
- Require successful journal recovery before restoring service.
- Hold an exclusive flock for the journal lifetime.
- Retain ownership while outstanding operation guards exist.
- Reject symbolic links and insecure lock files.
- Remove temporary files after failed persistence.
- Preserve existing replay tombstones and journal format.

### Verification

Before remediation:
- 3 PASS, 4 FAIL.
- ACCEPTED, RUNNING, COMPLETED and ACKNOWLEDGED
  durability defects reproduced.

Initial remediation:
- Journal and integration regressions: 121 PASS, 0 FAIL.

Exclusive ownership remediation:
- Default journal: 15/15 PASS.
- Hybrid journal: 15/15 PASS.
- Hybrid integration: 44/44 PASS.

Real separate-process crash regression:
- Default configuration: PASS.
- Hybrid configuration: PASS.
- Repeated SIGKILL recovery: 20/20 PASS.
- Concurrent journal ownership refused.
- Kernel released ownership after SIGKILL.
- RUNNING recovered as UNKNOWN.
- Duplicate operation refused.
- Conflicting operation refused.
- Unrelated operation accepted after recovery.
- Persistent history preserved across reopen.

The ignored child test is a subprocess entry point invoked
explicitly by the parent crash test.

Status: FIXED within the verified regression scope.

Limits:
- Physical power-loss durability remains untested.
- Real process crash tests exercise the journal directly,
  not a complete installed Executor service.
- Already dispatched operations are not automatically
  terminated when the journal becomes faulted.
- Exclusive ownership assumes a trusted state directory.
- Full workspace and installed-system regression pending.

## REV-004: Durable disk reservations and exclusive ledger ownership

Priority: HIGH.

### Defects

Directory synchronization failures were ignored after
atomic ledger publication.

New reservations and resumed uploads could be admitted
without confirmed durable persistence.

Uncertain reservation release could enable further admission.

Independent DiskManager instances could overwrite each
other's persistent reservation records.

### Remediation

- Require successful directory synchronization.
- Establish a durable ledger baseline during startup.
- Hold exclusive flock for the DiskManager lifetime.
- Retain ownership while outstanding reservations exist.
- Enter fail-closed state after persistence failure.
- Refuse new reservations and resume while faulted.
- Conservatively retain uncertain reservation charges.
- Disable further destructive cleanup while faulted.
- Reject symbolic links and insecure lock files.
- Remove temporary files after failed publication.
- Preserve existing ledger format and reservation tokens.

### Verification

Before remediation:
- 7 PASS, 4 FAIL.
- All four targeted defects reproduced.

Initial remediation:
- Default disk tests: 11/11 PASS.
- Hybrid disk tests: 11/11 PASS.
- File transfers: 15/15 PASS.
- Filesystem operations: 10/10 PASS.
- Resource limits: 5/5 PASS.
- RESUME: 19/19 PASS.
- Total: 71 PASS, 0 FAIL.

Extended regression:
- Default disk tests: 18/18 PASS.
- Hybrid disk tests: 18/18 PASS.
- Conservative accounting after failed admission: PASS.
- Conservative accounting after failed release: PASS.
- Activity update failure: PASS.
- Partial preservation while faulted: PASS.
- Original reservation token after recovery: PASS.
- Exclusive ownership through reservation lifetime: PASS.
- Unsafe lock rejection: PASS.
- Temporary file cleanup: PASS.

Real separate-process crash regression:
- Default configuration: PASS.
- Hybrid configuration: PASS.
- Repeated SIGKILL recovery: 20/20 PASS.
- Concurrent ledger ownership refused.
- Partial contents and reservation xattr preserved.
- Original token preserved.
- Global quota enforced after recovery.
- Different principal refused access to reservation.
- Resume without double charging: PASS.
- Cancellation releases reservation and tagged partial.
- Full quota available after completed cleanup.

The ignored child test is a subprocess entry point
explicitly invoked by the parent crash test.

Status: FIXED within the verified regression scope.

Limits:
- Physical power-loss durability remains untested.
- Crash tests exercise DiskManager directly.
- Installed Executor fault recovery remains unverified.
- Existing transfers are not automatically terminated
  when the ledger becomes faulted.
- Cleanup performed before a persistence failure cannot
  be rolled back.
- Exclusive ownership assumes a trusted state directory.
- Full workspace and installed-system regression pending.

## REV-005: Durable privileged lockout state

Priority: HIGH.

### Remediation

- Require durable persistence before privileged approval.
- Propagate file and directory synchronization errors.
- Refuse approval when persistent lockout state is faulted.
- Serialize independent persistent store instances.
- Preserve a stable exclusive transaction lock inode.
- Reject unsafe transaction lock files.
- Publish a durable pending marker before state mutation.
- Preserve fail-closed behavior across process restart.
- Apply persistence checks to password and FIDO2 approval.

### Recovery contract

Ordinary administrative unlocking remains effective
without restarting a healthy running instance.

A detected integrity or persistence fault remains latched
in the affected instance. Local administrative repair
followed by service restart is required.

The persistent lock file is an intentional store artifact
and must not be removed during ordinary operation.

### Verification

- Default workspace regression: PASS.
- Hybrid-signatures and FIDO2 regression: PASS.
- Lockstore integration: 12/12 PASS in both configurations.
- Step-up integration: 17/17 PASS in hybrid configuration.
- Separate-process serialization: PASS.
- SIGKILL transaction recovery: PASS.
- Targeted persistence fault injection: PASS.
- Administrative repair and fresh-instance recovery: PASS.

Status: CONDITIONALLY ACCEPTED.

Limits:
- Physical power-loss durability remains untested.
- Combined storage failures can prevent durable
  publication of the refusal marker.
- The marker protects state mutation, not the entire
  credential verification interval.
- Direct proof-path persistence fault testing remains
  incomplete.
- Installed-service restart after integrity repair
  remains unverified.

## REV-006: Durable key-root storage transactions

Priority: HIGH.

### Remediation

- Require directory synchronization after publication.
- Preserve published files after uncertain persistence.
- Publish new files without replacing existing targets.
- Use renameat2 with RENAME_NOREPLACE.
- Preserve existing backup files during concurrent creation.
- Report incomplete rollback explicitly.
- Serialize high-level key-store mutations.
- Reject unsafe transaction lock files.
- Publish a durable pending transaction marker.
- Refuse normal root loading while a transaction is pending.
- Preserve key material after uncertain initial setup.
- Verify successful setup through both root wrappers.

### Verification

- Key Root: 47 PASS, 0 FAIL, 1 helper ignored.
- Default workspace regression: PASS.
- Hybrid-signatures and FIDO2 regression: PASS.
- All-target compilation: PASS.
- Concurrent publication and backup stress: PASS.
- Targeted setup persistence faults: PASS.
- Transaction completion persistence fault: PASS.
- Separate-process SIGKILL regression: PASS.
- Repeated crash regression: 20/20 PASS.
- Legacy-to-Root-V2 migration: PASS.
- Identity preservation during migration: PASS.
- Recovery using a different machine identifier
  without the original device key: PASS.

Status: CONDITIONALLY ACCEPTED.

Limits:
- A pending marker detects interrupted transactions;
  it is not a complete recovery journal.
- Verified recovery of interrupted transactions
  remains to be implemented.
- SIGKILL tests exercised storage transaction primitives,
  not interruption inside a complete migration.
- Not all low-level readers and writers participate
  in the transaction protocol.
- Marker recreation after uncertain removal is best effort.
- Physical power loss and recovery on a separate
  physical computer remain untested.
- Installed-system acceptance remains pending.

## REV-007: Cross-build cryptographic policy and CLI role identity

Priority: HIGH.

### Defects

The handshake ignored an invalid local cryptographic policy in builds without
`crypto-profiles`. A negotiated build rejected an offer containing a known,
optional profile that the local build did not implement. This prevented a
permitted common profile from being selected. Separately, `yrld init` published
persistent Executor and Broker keys, but `yrld serve` supplied neither key to
`ServerConfig`; the single-process runtime generated temporary identities.
Clients pinning the published Executor key could not authenticate.

### Remediation

- Validate local policy before handshake traffic in every build.
- Decode known profile identifiers independently of local implementation.
- Select only a locally implemented, mutually offered profile at or above both
  minimums. Preserve the existing high-water mark and no-fallback rules.
- Load the persistent Executor and Broker identities in `yrld serve`, verify
  their published public keys, and refuse startup if either is absent or
  inconsistent.

### Verification

- Initial REV-007 matrix: 60 PASS. Post-decoding matrix: 90 PASS.
- Focused invariant checks before CLI repair: 42 PASS, 0 FAIL.
- The old `yrld serve` with a valid published Executor pin: FAIL (`early eof`).
- The repaired Default → Default connection: PING/PONG PASS; repeat after
  service restart with the same pin: PASS.
- Missing and damaged persistent Executor keys: startup refused. Regression
  tests also cover missing, damaged and mismatched published keys for both
  Executor and Broker.
- VM cross-build matrix: 10/10 compatible negotiated or legacy pairs passed
  PING/PONG. All 6/6 legacy/negotiated mixed pairs failed closed with `early
  eof`; this remains the documented rolling-migration interoperability FAIL.
- Optional PQ: PQ ↔ PQ selected `0x00020001`; a classical-only client and a
  PQ-capable client with a server lacking PQ selected `0x00010001` when policy
  permitted. A mandatory PQ minimum refused a classical-only peer.
- The client's persisted `0x00020001` marks for Gatekeeper and Executor
  survived process and server restarts and prevented automatic downgrade.
- An unsupported minimum in a default build was refused.
- Full default workspace regression with one test thread: 534 PASS, 0 FAIL,
  7 ignored. An initial parallel run had one Key Root lock-contention FAIL;
  the isolated retry and complete sequential run passed. The first failure is
  retained as a test-concurrency observation, not attributed to REV-007.
- Full `crypto-profiles` regression: 447 PASS, 0 FAIL, 6 ignored.
- Full `pq-hybrid` regression: 448 PASS, 0 FAIL, 6 ignored.
- The first full `hybrid-signatures,fido2` run had one FAIL in the pre-existing
  slow-network `resume::r14` assertion: authenticated EXEC and upload worked,
  but the client reconnected once under the fixture's 40 ms per-block delay
  and 900 ms dead-link threshold. An isolated retry passed. A second full
  `hybrid-signatures,fido2` run passed: 456 PASS, 0 FAIL, 6 ignored. The
  first failure remains recorded and warrants follow-up in REV-011.
- The final `serve_identity` regression after test timeout hardening passed
  2/2 in the default build. The hybrid-signature proof integration also passed
  within the full hybrid suite.

The VM network blocker was the server guest's nftables `allowed4` set: it was
empty and port 2222 had an explicit drop. TCP/22 worked between both guests.
A temporary entry permitting only `192.168.77.12 . 2222` for two hours restored
YRL traffic. The host bridge had three forwarding TAP ports, VLAN filtering
off and bridge iptables hooks off; the host nftables service was active, but
reading its live rules required unavailable host sudo privileges. A network
timeout was not used as cryptographic evidence.

Status: CONDITIONALLY ACCEPTED within the tested scope.

Limits:
- The matrix used `yrld serve`, which does not establish installed
  separation of system users. Installed isolation acceptance remains REV-010.
- Hybrid-signature profile activation with provisioned signing keys was not
  part of this cross-build matrix; its existing focused suite is a separate
  check.
- The legacy/negotiated wire incompatibility remains a functional migration
  failure even though mixed connections fail closed.
- Physical hardware and power-loss behavior of REV-007 were not tested.

## REV-008: Key Root interrupted-transaction recovery

Scope: the copied `crates/key_root` library. Its directory and stable
`.key-root.lock` are distinct from `crates/yrl/src/keylife.rs`'s state-directory
`service_guard`/`offline_guard`; no installed YRL role service uses this new
Key Root transaction journal. The transaction states, write order, trust
boundary and allowed recovery actions are specified in
`docs/REV008_KEY_ROOT_MODEL.md`.

### Reproduced defects and corrections

- **CRITICAL:** `keydir.rs`'s REV-006 pending marker contained no transaction
  identity, generation or phase, so it could only refuse startup. A durable
  journal, private staged copies, manifest generations and verified forward
  completion now cover setup, legacy migration, device recovery, login reset,
  recovery-code change and identity creation/upgrade.
- **CRITICAL:** Removing the active state manifest left existing keys accepted
  as an unanchored baseline (red regression reproduced). Key material without
  a manifest now fails closed. Explicit adoption requires an independently
  trusted inventory digest; computing the digest from the same live directory
  is not an authentication step.
- **HIGH:** `load_identity`, login verification, status and direct device-key
  loading could read across a pending multi-file transaction; three focused
  reader regressions failed before the lock/manifest checks. The public raw
  `FileDeviceKey::create/replace` paths now refuse unjournaled writes.
- **HIGH:** Staging copies, including superseded device keys, survived normal
  completion. Cleanup now follows durable activation and journal removal;
  orphan staging closes readers until verified cleanup completes. Recovery
  never restores a revoked device-key hash.
- **HIGH:** A process killed inside `write_all` left a secret-bearing temp file
  outside the old cleanup path. The new regression failed before the temp-file
  correction and passed for all ten setup write sites after it. Recognized
  partial temps now close readers and are removed after active-state checks.
  A separate red/green test covered the previously omitted login-reset backup
  temp name.
- **HIGH:** A symbolic staging *directory* was checked only during cleanup.
  The red test showed target `auth.json` was published before refusal. The
  staging inode, owner and mode are now checked before any recovery read or
  publication. The focused green test passes without revealing key bytes.
- **HIGH:** `atomic::write_atomic` read its prepared temp through a following
  path. The red test replaced that temp by a symlink and showed it could be
  published. Read-back now uses the private no-follow descriptor check; the
  same test passes and the original destination remains intact.
- **HIGH:** `load_or_initialize` could publish a v3 identity for a supplied
  root without a local auth/device wrapper; its later semantic check failed
  and stranded a pending transaction. The red test reproduced publication
  before refusal. Creation and plaintext upgrade now verify that the local
  wrapper opens the supplied root before any new identity file is staged.
- **HIGH:** A directory containing only an old `auth.json` backup was treated
  as empty and permitted a new root setup. The red test reproduced this;
  unanchored backup artifacts now close the store and the sole recovery copy
  remains untouched.
- **HIGH:** The old backup reader accepted a hard-linked key source. The
  private-file reader now validates the opened descriptor and unique inode;
  a hard-link regression failed before and passed after the correction.
- **TEST INFRASTRUCTURE:** A forked test subprocess inherited an open `flock`
  description and briefly retained it after its parent exited. This explains
  the prior parallel Key Root lock failure: it was reproduced in parallel and
  disappeared when subprocess tests were excluded. A dedicated fork/SIGKILL
  regression and bounded test-only reacquisition cover the race. Production
  lock acquisition remains nonblocking and fail-closed.
- The first new parallel Key Root run after adding recovery tests had 72 PASS,
  2 FAIL (2 ignored), and a later run had 73 PASS, 1 FAIL (2 ignored); these
  were transient lock acquisition immediately after other test subprocesses
  forked. A subsequent run was interrupted by the newly added red identity
  regression. All initial FAIL logs are retained. The final Key Root suite
  passed 79/79 sequentially and in five consecutive 8-thread runs, with
  2 ignored helper tests in each run.

No automatic rollback to old `auth.json` or device keys is performed. The
REV-006 backup files are retained outside the active inventory and cannot
serve as an automatic recovery source. Full directory rollback by a privileged
owner remains beyond local manifest protection without an independent anchor.

### Verification and acceptance limits

- Before correction: 3/3 direct-reader regressions and the hard-linked backup
  regression failed as intended; missing-manifest acceptance was reproduced.
- Real operation subprocesses were killed at setup, migration, device-recovery
  and cleanup phases. Repeated SIGKILL during recovery passed. Simulated
  ENOSPC, EDQUOT, EIO, file/directory fsync and rename failures passed the
  setup recovery matrix. A separate `virsh destroy` of the Client guest after
  publishing `device.key` preserved pending + partial state across boot;
  forward recovery, staging cleanup and opening by device and recovery secret
  passed. This is a QEMU guest power cut, not physical host power loss.
- The final default workspace: **566 PASS, 0 FAIL, 8 IGNORED, 0 SKIP** across
  58 test groups. `cargo check --workspace --all-targets`: PASS. An earlier
  default workspace passed 555/0/8 before the additional REV-008 regressions.
  Full `crypto-profiles`:
  447 PASS, 0 FAIL, 6 IGNORED. Full `pq-hybrid`: 448 PASS, 0 FAIL,
  6 IGNORED. Full `hybrid-signatures,fido2`: 456 PASS, 0 FAIL,
  6 IGNORED. Full default-off `opaque-rfc9807`: 447 PASS, 0 FAIL,
  6 IGNORED. TPM compilation is **BLOCKED** on the review host: the
  `tss-esapi-sys` build cannot find the `tss2-sys >= 2.4.6` pkg-config
  development library. This is an environment limit, not a TPM runtime PASS.
  The corrected `login::l7` also passed one focused run in each of the four
  feature configurations.
- An intermediate default workspace attempt stopped at `login::l7` after 364 PASS,
  1 FAIL and 5 IGNORED in completed groups: known 421 µs versus unknown
  146 µs exceeded the test's twofold timing bound. This unrelated timing
  observation was reproduced in 2/20 isolated runs. Source inspection showed
  `l7` sent LOGIN on the outer Gatekeeper channel, which rejects it before
  Executor account lookup; the microsecond ratio measured an unrelated
  rejection path. The test now uses the existing authenticated inner Executor
  fixture, asserts LOGIN_FAIL, and passed 20/20 isolated runs. The initial
  full-workspace FAIL remains in the record and is not counted as a Key Root
  cryptographic failure.
- Red and green test logs, complete suite logs, QEMU pre-cut/post-boot records,
  guest recovery and verification logs, and build provenance are preserved
  under `/home/iam/yrl-review-builds/REV008-20261128-043558/`.
- Optional `cargo fmt --all -- --check`: **FAIL** on 117 files, including
  untouched baseline files outside REV-008. No repository-wide reformat was
  made in this security change; `git diff --check` passed. This formatting
  result is separate from the functional regression counts.
- Current profile IDs order classical `0x00010001`, PQ hybrid `0x00020001`,
  hybrid plus mutual signatures `0x00030001`; the numeric rank matches these
  three definitions, but future suites need explicit security properties and
  permitted transitions rather than an assumed total order. No wire change
  is included in REV-008.
- The default-off `opaque-ke 5.0.0-pre.0` remains a pre-release dependency
  requiring a separate evaluation before final acceptance; it was not
  updated. The legacy/negotiated rolling migration remains FAIL. The original
  `resume::r14` impaired-network FAIL remains open for REV-011 despite its
  successful repeat.
- `docs/WIRE.md` describes the hybrid-signature proof but omits the explicit
  `0x00030001` profile ID now recognized by `crypto_profile.rs`. This
  documentation gap is registered for a crypto-profile documentation review;
  no wire-format change belongs in REV-008.

The QEMU power cut covered one ext4/QCOW2 point after the first setup file,
not physical host power failure or every storage-controller write-cache mode.
ENOSPC, EDQUOT, EIO and syscall errors were injected in the test binary; no
real exhausted quota or defective disk was used. Physical TPM/FIDO2 devices
and the installed multi-user YRL architecture remain outside this Key Root
result. Pre-REV-008 directories require explicit adoption from an independent
inventory digest; no automatic trusted legacy enrollment is provided. The
local manifest cannot prevent wholesale rollback by a privileged owner
without an external anchor. Historical backup copies are retained but never
chosen automatically as an active generation.

Status: **CONDITIONALLY ACCEPTED** for the copied Key Root library and the
listed local, process and QEMU tests. REV-009 remains pending review of these
results; this status does not accept `keylife` backup/restore or installed
component isolation.

## REV-009 — Update and rollback safety

Full acceptance remains **FAIL**. The updater rejects ambiguous ledger
initialization and checks the active pointer against the ledger on clean
entry. Manual rollback journals the authorized source, target, maximum
and manifest digest before switching. Recovery re-verifies the target
and preserves the maximum and freshness floors.

The unresolved apply, installed startup, release trust, Audit and anchor
boundaries are recorded in [the REV-009 model](docs/REV009_UPDATE_SECURITY_MODEL.md).
Evidence directory: `/home/iam/yrl-review-builds/REV009-20261128/`.

Verified guest boundaries include incomplete staging, apply pointer rename,
and rollback pointer rename. A separate fresh-state power-cut trial failed
because Audit could not load its IPC identity. Real ENOSPC and four injected
I/O failures preserved the active release. Default workspace passed on
repeat, and three full feature suites passed. The original default
`nft_stack` and parallel `pq-hybrid` install failures remain in the evidence.
The serial install rerun and remaining `pq-hybrid` integration targets passed.

## REV-009-R1 — IPC identity and Audit initialization

R1 reproduced three CRITICAL defects: `ipc::init_keys` did not durably publish
the seven public identities, `ipc::load_audit` silently omitted missing
mandatory source keys, and IPC readers accepted a public file owned by a
service account able to modify its trusted contents. On a fresh guest, the
prior binary left all seven public files empty after QEMU guest power cut
without global `sync`.
The reviewed binary synchronizes private and public publication, refuses
partial reinitialization, and offers explicit offline public-key repair only
against an independently retained seven-key inventory. IPC readers require
public files to have the protected directory's owner. `keylife::restore`
and CLI `serve` use the same complete identity check. Installed Audit now
refuses each of five mandatory sources separately when absent or malformed.
Twenty-one initialization SIGKILL boundaries, seven repair SIGKILL
boundaries, repeat interruption, concurrent initialization, guest cuts,
installed separate-user startup and Audit-backed updater recovery passed.

Independent R1 review reproduced three additional defects: repair accepted
an internally spaced public key that services rejected; PID-based temporary
names blocked recovery after a stale-file collision; and an installed Owner
operation proceeded after loss of `audit.pub`. Repair now uses the same
strict HEX parser as service loading, and publication reserves unpredictable
`create_new` names while leaving stale files untouched. `audit_client`
returns an error for damaged installed IPC state, while configurations
without installed IPC retain their optional path. Installed Executor,
Gatekeeper, Broker and Firewall require Audit credentials at startup;
updater operations continue to require acknowledged Audit events. An
additional red test found `device_revoke` missing from the Owner Audit event
allowlist; the allowlist and security-journal classification were corrected.
The root-only Cargo test that previously returned without checking ownership
for nonroot runners was removed; ownership is evidenced by the installed VM
test. The initial red tests, the intermediate `enroll::n9` regression and
its fix, and the setup-limited health-check failure are retained in the
R1 evidence directory. The exact caller boundaries and remaining gaps are
in [the R1 model](docs/REV009_R1_IPC_AUDIT_MODEL.md).

The previous source revision had 2,429 PASS / 0 FAIL / 37 IGNORED; it is
retained as historical evidence. The final R1 source has **2,469 PASS /
0 FAIL / 0 SKIP / 37 IGNORED**: default workspace 587/0/9;
crypto-profiles 468/0/7; pq-hybrid 469/0/7;
hybrid-signatures,fido2 477/0/7; opaque-rfc9807 468/0/7.
`cargo check --workspace --all-targets` passed. The initial feature runs
retain an unexplained intermittent `broker::b7` EOF and a `files::f13`
throughput-threshold FAIL; isolated and complete repeats passed. R1 is
**CONDITIONALLY ACCEPTED** for the tested software-key and installed IPC
paths. It does not prove physical host power-loss durability, replacement
of a partial private key without trusted backup, TPM-backed identity
recovery, or a root-held inventory against full host rollback. Full
REV-009 acceptance remains **FAIL**.
See [the R1 model](docs/REV009_R1_IPC_AUDIT_MODEL.md) and evidence in
`/home/iam/yrl-review-builds/REV009-R1-20261129/`.
