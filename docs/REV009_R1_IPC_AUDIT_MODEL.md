# REV-009-R1 IPC and Audit initialization

Scope and status: **CONDITIONALLY ACCEPTED** for tested software-key installed
IPC/Audit paths on `bsi/security-review`. Full REV-009 remains **FAIL**.
The [security status map](SECURITY_STATUS.md) indexes the remaining gates;
the [R2 proposal](REV009_R2_GENERATION_MODEL.md) is not an R1 guarantee.

The installed configuration has seven persistent IPC Noise identities. Audit
accepts reports from five required sources: Gatekeeper, Executor, Broker,
Owner and Firewall. Firewall Door authenticates the Gatekeeper to Firewall
and is not an Audit source. The installed layout requires every public file.
The single-process `serve` path constructs ephemeral IPC pairs separately;
it does not call `ipc::load_audit` and is outside this installed-source rule.

`yrld init` publishes each private key before its public key. The private
file and directory are synchronized before the public file is written. A
private, single-link lock serializes initialization. Each public file is
written to a new file, synchronized, renamed and followed by synchronization
of the IPC directory. Restarting `init` after any partial write refuses to
generate another identity. Services reject a missing or malformed public key.

`yrld ipc-repair-public STATE TRUSTED_INVENTORY` is an explicit offline
operation. The inventory is a separate owner-controlled file outside the
state directory with exactly seven lines of `side hex-public-key`. Obtain it
from an independently verified backup or earlier trusted record. A digest
calculated from the damaged live directory cannot authenticate identity.
The command holds the exclusive `keylife` state-directory lock and the stable
IPC initialization lock. It loads each existing private identity with no
symlink or hardlink, compares the derived public half to the inventory, and
refuses a mismatch before writing anything. It only publishes missing or
empty public halves and never creates private keys. The operation is
repeatable after process termination. Nonempty mismatches and unsafe files
require manual investigation.
Both repair and service loading decode nonempty public files as UTF-8 HEX
after trimming only leading and trailing whitespace. Internal whitespace,
invalid HEX, wrong lengths and mismatched identities are refused. Recovery
never normalizes a nonempty malformed file into a trusted one. Publication
uses an unpredictable temporary filename with `create_new` and `O_NOFOLLOW`;
stale temporaries remain untouched and cannot block later publication even
after PID reuse. Only the live private identity and the independent inventory
authorize recovery; a temporary file never does.

The installed service accounts retain their existing private-key owners and
0600 modes. Public keys are root-owned and 0644. The review exercised the
repair command as root on a copy of the installed key tree preserving those
owners. The seven identities were also checked after a QEMU guest power cut.
Readers require each public file to have the same owner as the protected IPC
directory. This prevents a service account from editing its own trusted
public identity after receiving ownership of an otherwise mode-0644 file.
The common `ipc::load_identity` check is used by installed IPC doors,
single-process `serve` for its persistent Executor and Broker identities,
and `keylife::restore` before accepting an encrypted backup. A restored
backup missing any of the seven published identities is refused.
Offline `keylife::rotate` and `keylife::migrate` also preflight the current
published identity before making a recovery backup or changing files.
Rotation synchronizes the IPC directory after publishing its new public
half, before replacing the private half. A process interruption between
those two replacements remains fail-closed and requires controlled recovery
from the encrypted pre-rotation copy; R1 does not claim automatic rotation
recovery.

The current model does not authenticate an inventory kept on the same
compromised host against an actor able to replace both it and the state.
That requires an independent owner-held anchor. Interruption before a
private key finishes writing may leave an unusable partial identity; startup
and repair fail closed. Replacing that identity requires an explicit trusted
recovery source, not automatic generation.

For software keys, `keys::parse_key_bytes` derives the X25519 public half
from the 32-byte private half and rejects mismatch, malformed lengths and
extra lines. File loading requires a regular single-link file with the
expected owner, private mode, and bounded size; `O_NOFOLLOW` rejects the
final symlink, and `O_NONBLOCK` prevents a FIFO from hanging before type
inspection. Loading does not create a missing key directory or identity.
IPC loading additionally checks the protected parent directory and the
published public file. The installed path's ancestor ownership and modes
must be maintained by the installation; an adversary controlling the full
state parent can replace the directory and is outside the local-file trust
boundary. A replacement private half with the old embedded public half is
rejected, while a fully replaced pair is detected by the independently held
inventory during explicit repair.

TPM-backed IPC identities are **BLOCKED/NOT RUN**: `tss2-sys` is absent on
this host and no hardware proof was obtained. In particular, the TPM blob
reader and root-led repair of service-owned TPM blobs have not been
validated by R1. No software-key result is extended to that path.

## Installed Audit boundary

`ipc::audit_client` distinguishes an intentionally absent installed IPC tree
(`Ok(None)`) from a damaged installed tree (`Err`). Executor, Gatekeeper,
Broker and Firewall CLI services require the client at startup. Owner CLI
operations that use `owner_note` reject damaged installed Audit identities;
critical operations additionally require an acknowledged, durable Audit
record before mutation. `yrl-update apply`, `recover` and `rollback` require
the Owner Audit client and propagate recording failures. FIDO credential
import and revocation likewise require a critical Audit acknowledgment.
The installed Audit daemon itself requires all five source public keys.

Single-process `serve` creates an in-process Audit door when enabled and
does not use the installed `audit_client` path. The library permits explicit
configurations with `audit_enabled = false`; a legacy state without the
installed IPC tree retains the optional Owner CLI path even if an in-process
Audit journal directory exists. Removing the entire local IPC tree is
indistinguishable from restoring a pre-IPC state without an
independent anchor; R1 cannot defend that whole-state rollback. Ordinary
asynchronous events and the existing noncritical Owner paths may report loss
instead of blocking when the Audit process is unavailable. They are not
claimed as mandatory records. Full Audit policy coverage remains in R4.

An additional defect in `Source::Owner::may_report` rejected the existing
critical `device_revoke` event. The authorized event list and security
journal classification now include it. The same review found FIDO credential
import/revocation events absent from the Executor/Broker allowlists; those
documented critical events were added without broadening arbitrary sources.

## Reproduction and fault evidence

The original `load_audit` accepted a missing `firewall.pub`; the red
`rev009_r1_audit_requires_every_installed_source` test failed as expected.
The second failure in that red log came from a test that attempted a normal
key load after deliberately truncating its public file; the test was fixed
before interpreting it as a product defect. On a fresh QEMU client state,
the old binary left all seven `.pub` files zero length after guest power cut
without a preceding global `sync`. The size listing is in
`guest-old-seven-zero-length.log`.

The reviewed implementation passed 21 process SIGKILL cases: private-file
sync, temporary-public sync, and public rename for each of seven sides.
Each retry refused to regenerate a private identity. Seven explicit-repair
SIGKILL cases and one twice-interrupted repair preserved all seven trusted
public identities. See `kill-matrix.log`, `repair-kill-matrix.log`, and
`repair-repeat.log`. A separate concurrent-process trial stopped one
initializer after Executor private sync; the second process was blocked by
the stable lock, and a later initializer refused to rotate the partial
identity (`concurrent-init.log`).

On the client VM, a fresh reviewed initialization survived QEMU guest power
cut with all seven pairs intact. A separate cut after Audit-backed updater
staging preserved the pairs; Audit started, `recover` quarantined incomplete
staging, and a newly signed retry activated with eight verified Audit
records. The previously staged signed bundle was damaged by the cut and was
correctly rejected. An explicit public-key repair was killed after
`audit.pub` rename and the guest was then destroyed. After restart, repair
with the host-retained inventory kept all seven original identities and
Audit started. See `guest-fresh-*`, `guest-update-*`, and `guest-repair-*`.
These are guest power-cut trials; they do not model loss of host storage
power.
An earlier reviewed default binary (`yrld-r1-final-default`, SHA-256
`edaf94ad93091e908cd88569a9540fdc7d2b4b36160f1485c34c6742d91c0d7d`)
was also initialized on a new client-VM state and followed immediately by
`virsh destroy` without global `sync`. After reboot all seven pairs and
0600/0644 modes survived, and Audit reached ready (`final-guest-*`). The
binary itself was synchronized separately before initialization so that
the trial measured key publication rather than loss of the test executable.

On the server VM, all five installed services ran under their configured
separate users with the reviewed binary. The seven private key files retained
service owners and mode 0600; public files retained root ownership and mode
0644. Offline repair on an ownership-preserving copy kept these properties.
Running Audit as `yrl-audit` against that copy failed for each of the five
mandatory source keys when separately removed and when malformed (10/10),
and started after restoration. See `installed-owners.log`,
`installed-services-patched.log`, `installed-repair.log`,
`installed-audit-sources-final.log`, and `installed-audit-valid-v2.log`.
An additional red installed test changed `firewall.pub` ownership to
`yrl-audit`; the preceding implementation reached `audit ready`
(`installed-owner-red.log`). After the owner check, the same test refused
startup with `unsafe IPC public key` (`installed-owner-green.log`). The
five-service and ten-source trials were repeated with this final binary in
`installed-services-owner-fix.log` and
`installed-audit-sources-owner-fix.log`.
That reviewed binary again passed these installed service, source and
repair checks in `installed-services-reviewed.log`,
`installed-audit-sources-reviewed.log` and `installed-repair-reviewed.log`.

The independent R1 review produced three further red tests:
`r1-review-red-format.log` (repair accepted an internally spaced public key
rejected by loading), `r1-review-red-collision.log` (a stale PID-named
temporary prevented recovery), and `r1-review-red-owner-audit-valid.log`
(Owner revoked a device after `audit.pub` was removed). An initially failing
test setup using a mode-0755 temporary root is retained separately and is
not counted as a product defect. The follow-up Owner test also exposed an
Audit allowlist defect: with Audit restored, it rejected `device_revoke`
(`r1-review-owner-audit-recovery.log`). The final test confirmed refusal
while Audit identity is damaged or its process is down, then success after
repair and startup (`r1-review-owner-audit-recovery-green.log`).

The revised binary passed 21 initialization SIGKILL boundaries, seven
repair post-rename SIGKILL boundaries, and 14 temporary-file fsync cuts
(two per identity); after each pair of cuts explicit repair retained the
original private identity and left both stale temporaries untouched.
The stable IPC lock was checked with two independent processes and SIGKILL
(`r1-review-init-kill.log`, `r1-review-repair-rename-kill.log`,
`r1-review-repair-temp-kill.log`, `r1-review-repair-repeat.log`,
`r1-review-concurrent-init.log`).

On a fresh Client VM state using the revised binary, a guest power cut
without global `sync` retained all seven public values exactly as recorded
outside the guest before the cut; private/public pairs and modes matched
after boot, and Audit reached ready (`r1-review-power-*`). This is a guest
power cut, not physical host power loss. A real updater process was SIGKILLed
during staging. Recovery with missing `audit.pub` refused without changing
the transaction ledger or active release. Restoring the saved public key
allowed quarantine of incomplete staging; a signed retry activated release
2 and Audit verified seven security records
(`r1-review-update-recovery-v2.log`). The first attempt with a YRL binary
as a package artifact failed its installed layout health check because that
test state was not a complete installation; the failure remains in
`r1-review-update-recovery.log` and is not counted as an updater defect.

The conditional root-only Cargo test for public-key ownership was removed:
it previously returned immediately and counted as PASS for nonroot runners.
The ownership assertion is evidenced instead by the installed VM's
`installed-owner-red.log`, `installed-owner-green.log`, and
`r1-review-installed-owner.log`. No new R1 test silently skips a security
assertion based on effective UID.
An initial full default run after the Audit-client change failed
`enroll::n9`: an in-process Audit journal without installed IPC was
incorrectly classified as an installed Audit identity. The failure is in
`r1-review-final-default.log`; after narrowing the marker to the IPC tree,
the targeted enrollment and optional-configuration tests passed in
`r1-review-enroll-n9-green.log` and `r1-review-ipc-green-final.log`.

The five-source requirement applies to installed `load_audit` only.
Single-process `serve` uses ephemeral IPC identities and retains its
documented configuration for its internal doors, while loading its pinned
Executor and Broker identities from persistent keys. Neither path permits
creating an IPC identity merely because an existing public or private file
is damaged.

## Regression status

The source revision preceding the independent findings completed 2,429
PASS, 0 FAIL and 37 IGNORED across five configurations (default 579/0/9;
crypto-profiles 460/0/7; pq-hybrid 461/0/7;
hybrid-signatures,fido2 469/0/7; opaque-rfc9807 460/0/7).
Those numbers are historical and do not validate the subsequent repairs.
The final revised source completed **2,469 PASS, 0 FAIL, 0 SKIP and
37 IGNORED**: default workspace 587/0/9, crypto-profiles 468/0/7,
pq-hybrid 469/0/7, hybrid-signatures,fido2 477/0/7 and
opaque-rfc9807 468/0/7 (`r1-accept-*.log`).
`cargo check --locked --workspace --all-targets` passed
(`r1-accept-check.log`). The first crypto-profiles run stopped at
`broker::b7` with `early eof`; the first
pq-hybrid run stopped at the `files::f13` throughput threshold (19.1 MiB/s
download). Both isolated repeats and both complete subsequent suites
passed. The original failures remain in `final-crypto-profiles.log` and
`final-pq-hybrid.log`; their intermittent causes are not established.
`cargo fmt --all -- --check` fails on pre-existing broad formatting drift
across 115 files; no mass formatting was applied within this review.
TPM feature compilation is BLOCKED in this host environment because
`tss-esapi-sys` cannot find the system `tss2-sys` pkg-config library; no
TPM hardware behavior is claimed (`tpm2-all-targets.log`).

The final default binary SHA-256 is
`e6f095d457c3f891e7df74a1c02d5da4175090cd001ca6aa2023f5e4294c0f36`.
Its installed VM service/source/repair results are in `r1-accept-installed-*`.
The final updater recovery result is in `r1-accept-update-recovery.log`; the
guest power-cut result and externally retained pre/post public-key lists are
in `r1-accept-power-*`. No physical host power-loss or real TPM/FIDO2
hardware test is claimed. The original `resume::r14`, `nft_stack`,
`broker::b7` and `files::f13` instability records remain open for their
respective later review stages.

**R1 status: CONDITIONALLY ACCEPTED** for the tested software-key and
installed IPC/Audit paths. The TPM-backed path, full-state rollback without
an independent anchor, physical host power loss and the wider REV-009
update trust/activation work are outside this acceptance. Full REV-009
remains **FAIL**. R2 awaits independent review of these results.
