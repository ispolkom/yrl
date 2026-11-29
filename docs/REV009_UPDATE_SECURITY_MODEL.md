# REV-009 update security model

Status: **FAIL** for full acceptance. The local rollback journal and ledger
checks cover a subset of the required transaction boundaries.
The later R1 IPC/Audit corrections are documented separately in
[REV009_R1_IPC_AUDIT_MODEL.md](REV009_R1_IPC_AUDIT_MODEL.md); the original
fresh-guest FAIL below remains historical evidence. The proposed installed
generation protocol is in [REV009_R2_GENERATION_MODEL.md](REV009_R2_GENERATION_MODEL.md)
and is not implemented.

## Trust and execution paths

The owner provisions release zero from a trusted local build using
`deploy/install.sh prepare`. The owner provisions Release Root independently
in `/etc/yrl/release-trust`. The bundle carries artifacts, a manifest, its
signature and a delegation. Neither the network client nor server handshake
authenticates updates. `yrl-release verify` and `yrl-update` share
`release::verify_release`.

The root authorizes a delegate for a generation, release-number interval and
time window. The delegate signs the manifest bytes, including the claimed
target, data format, and exact artifact names, sizes and BLAKE3 hashes. Hybrid
trust requires both Ed25519 and ML-DSA-65 and checks purpose and generation.
Planned rotation cross-signs successive roots and retains historical
delegations. Hybrid emergency recovery requires the enrolled recovery key and
replacement root, and raises the minimum accepted root generation. Explicit
revocations apply to verification, including rollback.

The unit checks the installed layout, then invokes the updater with a local
bundle and authenticated owner Audit IPC. The updater checks the signed
package, updates freshness floors, records preparation, writes the update
marker, copies and syncs the candidate and verifies the copy again. The signed
candidate runs a fixed layout check. The updater renames the candidate to its
release directory and syncs both parent directories. It replaces the current
symlink, syncs its parent, saves the ledger, runs another layout check and
writes Audit before removing the update marker. The owner restarts services
separately. The layout check confirms neither a service restart nor the
health of the running service set. It checks the installed path, owner and
mode layout. It does not compare the release's supported crypto profiles
with persisted peer minima or evaluate whether operator configuration will
remain usable across an authorized binary rollback.

## Local state transitions

| State | Evidence and permitted transition |
| --- | --- |
| Bootstrap | Absent ledger, absent or bootstrap pointer, no signed release directories or staging. Apply can initialize the ledger. |
| Clean | Pointer agrees with ledger. Apply rejects a candidate at or below the maximum. Rollback requires the immediate previous signed release. |
| Pending apply | Legacy apply marker records candidate number, source and manifest digest. Recovery checks pointer and ledger against those releases and verifies candidate bytes. |
| Authorized rollback | Audit acknowledges the intent. The private rollback marker binds source, target, maximum and verified manifest digest before pointer publication. |
| Rollback pointer published | Pointer may already name the target while ledger still names source. Recovery verifies the same target under current trust and repeats the switch and ledger write. |
| Rollback ledger saved | Target and pointer agree, previous is consumed, and maximum and freshness fields are preserved. Recovery verifies the target and clears the marker. |
| Ambiguous | Missing ledger with existing release evidence, inconsistent pointer, unsafe metadata, or unverifiable target. Updater refuses the transition. |

The updater uses a stable file lock in the ledger directory. All three
operations must use the same configured root and ledger. The Key Root library
uses its own lock and `keylife` locks the service state directory inode.
The updater does not import backups, mutate keys, or hold either lifecycle
lock. While Audit is running it holds the shared `keylife` lock, which
excludes cooperating offline operations. That lock belongs to Audit and
does not couple updater commit with key state. Restore verifies the archive
and its Audit history with no independent anchor, then publishes to a new
directory. It neither changes release state nor binds restored identities
to it. The static unit mounts service state read-only for its main command.

## Unresolved acceptance checks

- **FAIL:** Services resolve the mutable current pointer at their own start.
  The update lock does not coordinate the running generation across services.
- **FAIL:** Apply and recovery can expose a new pointer before final Audit and
  do not durably distinguish every activation failure from an interrupted
  successful update. The installed startup path does not enforce the ledger.
- **FAIL:** Standalone verification validates the exact signed inventory,
  but no separate installed component inventory or signed executable-mode
  policy is enforced. Platform and architecture fields are signed but not
  compared against the updater host. Runtime dependencies outside the bundle
  are outside this signature.
- **FAIL:** Release Root history writes and revocation writes lack a common
  transaction and lock. Revocation creation syncs the file without syncing
  its parent directory. Release trust is independently provisioned and the
  updater has no persisted independent trust checkpoint.
- **FAIL:** Audit signed history can be checked against an externally retained
  Audit anchor. Update events identify releases rather than transactions.
  A rollback Audit event authorizes publication and does not attest its
  completion. The external anchor is not an automatic updater input.
- **FAIL:** A matching full local snapshot can roll back the release pointer,
  ledger, root trust, revocations, configuration, identities and Audit
  together. The current TPM NV counter belongs to the sealed role key
  protocol. It does not anchor releases. Owner-held Audit and trust records
  can support offline verification but no enforced updater anchor exists.
- **FAIL:** The first QEMU staging test began immediately after service
  initialization. On boot Audit refused its IPC identity because
  `service/ipc/audit.pub` was empty while the private key file survived.
  `ipc::init_keys` writes these public files without a file sync or a
  transaction binding the public and private portions. The updater could
  not perform Audit-dependent recovery in this trial.
- **NOT RUN:** Automatic activation of restored service state, apply and
  Release Root filesystem error matrix, and guest power cuts during trust
  publication or during recovery itself. Historical Stage 8 evidence
  covers its original build.

## Evidence from this review

| Check | PASS | FAIL | IGNORED | Scope |
| --- | ---: | ---: | ---: | --- |
| Initial updater tests | 0 | 2 | 0 | Missing state returned defaults. The rollback test modeled the old switch order. |
| Final focused updater, default | 7 | 0 | 1 | Signed rollback target, two process interruptions after pointer sync, then recovery. The ignored test is the subprocess entry point actually run by its parent. |
| Focused updater, each of four requested feature configurations | 7 | 0 | 1 | Scoped tests only. |
| First default workspace attempt | 370 | 1 | 7 | Stopped at `nft_stack`. The inner client timed out after SPA. |
| Repeated default workspace | 569 | 0 | 9 | Includes rollback interruption. The final relative path change was tested separately in release suites. |
| Full `crypto-profiles` YRL suite | 451 | 0 | 7 | Includes the final relative path change. |
| `pq-hybrid`, initial parallel | 230 | 1 | 4 | Stopped in install suite. |
| `pq-hybrid`, serial install rerun | 16 | 0 | 0 | Repeats the entire install target. |
| `pq-hybrid`, remaining integration targets | 221 | 0 | 3 | Completes the integration targets beyond install. |
| Full `hybrid-signatures,fido2` YRL suite | 460 | 0 | 7 | No hardware acceptance. |
| Full `opaque-rfc9807` YRL suite | 451 | 0 | 7 | Software verification. |
| Release relative path test before repair | 0 | 1 | 0 | The documented key generation command returned ENOENT after the private file rename. |
| Final release, default | 3 | 0 | 0 | Includes relative path CLI test. |
| Final release, hybrid signatures and FIDO2 | 4 | 0 | 0 | Includes both signature members, revocation and emergency recovery. |

`cargo check --locked --workspace --all-targets` passed on the final code. The standalone CLI smoke test passed two signed applies, signed
rollback, repeat release refusal and verification of six active Audit
records. Its signed synthetic artifact was `/bin/true`, so the smoke test
covered updater and Audit IPC, with service health outside its scope.
The host TPM build is **BLOCKED** by the missing TPM2-TSS development
package. Physical TPM and FIDO2 ceremony tests are **NOT RUN**. The
hybrid feature suite covers software verification.
The first guest trial retained release 1 and the pending release 2
transaction. Audit refused startup, so the first recovery attempt remains
**FAIL**. The repeat used a separate copy and synchronized initialization
before starting release 2. The updater was stopped after creating
staging and before copying metadata. After `virsh destroy` and normal
guest boot, the updater quarantined incomplete staging, retained release
1 and accepted an explicit signed retry of release 2. Eight Audit
records verified. This narrowly scoped guest staging trial is **PASS**.
A second cut placed after the update's pointer rename preserved the
release 3 pointer and the release 2 ledger. Recovery verified release
3, updated the ledger and refused replay. An analogous cut during
manual rollback recovered release 2 with trusted maximum 3 and refused
replay. The hook selected the interruption point only. All three
cases used QEMU guest cuts and signed synthetic executable fixtures.

Real ENOSPC during artifact copy on a 128 KiB tmpfs left release 1
active. Injected EDQUOT on an artifact write and EIO on artifact fsync,
release directory rename and directory fsync also left release 1 active.
A new updater process accepted a signed retry or reconciled the pending
transaction. These tests cover syscall error handling without establishing
power-loss durability after a failed fsync.

Six CLI rejection cases covered damaged manifest and signature, a missing
or changed artifact, and symlink and hardlink artifacts. None switched
the active pointer or created a transaction. Two competing CLI processes
(apply and recover) were refused by the ledger lock while a primary apply
was stopped after its pointer rename. The first concurrency attempt
stopped before the test because Audit did not report readiness within
the wait window. The retry exercised the lock. The first post-cut pointer
recovery command could not find its recently uploaded test script.
Re-uploading the script let the existing pending update recover.


Logs are stored in
`/home/iam/yrl-review-builds/REV009-20261128/`. The successful default
repeat does not explain the original `nft_stack` failure. The parallel
`pq-hybrid` install failure read `YRL_SOCKET_GROUP=no-such-group-yrl`
from the environment while a test in the same executable changed that
variable. Serial success does not remove the test isolation defect.
