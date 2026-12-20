# CP2: inspect the installed source before any migration

This is a read-only diagnostic, not activation. Use an already installed
quiescent, root-controlled tree or stable snapshot and the trust directory
pinned by the operator. Run it as the existing update-ledger owner:

```text
yrl-update inspect-activation-source TRUST INSTALL_ROOT LEDGER
```

It takes a nonblocking shared lock on the **existing legacy update lock**
(no file is created), refuses a pending update, checks a canonical ledger
and matching active pointer, rejects clock regression, and uses the existing
signed-release verifier for the exact nonzero source and its installed data
format. A successful result says only that the signed source verifies now
under the supplied trust. A recovery in progress, missing metadata, expired
release, mismatched data format, or missing signature must not be used to
bootstrap CP2. Do not repair an interrupted transaction with this command.

The command does not touch Audit, initialize CP2, move `current`, set a floor,
start or stop any service, or publish a fence. It cannot certify quiescence
against an outside writer, prove a process or cgroup has stopped, bind
the running service image to the release, or choose an authoritative pinned
bootstrap. It is not a substitute for the coordinator's recheck during the
real migration.

## Where the installed pieces must meet

| Existing installation entry point | CP2 integration boundary (not wired here) |
| --- | --- |
| [DEB postinst](../deploy/deb/postinst) and [manual prepare](../deploy/install.sh) | The package check compares managed bytes, then sets `current` to the local release-zero directory on a fresh install. Release zero is not a signed generation and cannot be relabelled as source G. Establish and verify a signed nonzero G via the approved release path before migration. Existing legacy upgrade restrictions stay in place. |
| [Layout and runtime directories](../crates/yrl/src/install.rs) | Keep the persistent activation directory a separate deployment boundary. The runtime-directory generator is not its owner. Do not add `activation.lock` to generic repair, tmpfiles, reinstall or uninstall; only the planned, explicit first bootstrap may establish the lock. A missing or replaced existing lock must not be silently recreated. |
| [Executor](../deploy/systemd/yrl-executor.service) and the other four service units | A dedicated group grants readers metadata access, not authority to write. Executor runs as UID 0 to switch users; group bits by themselves do not give it a read-only view. Validate the actual read-only mount and lack of an inherited writable FD under installed units. |
| [Legacy updater](../deploy/systemd/yrl-update.service) | It runs via the mutable `current` pointer and has two existing write roots. Do not enlarge its service just to make `/var/lib/yrl-activation` writable there. The proposed independent, pinned coordinator is the sole writer under its own narrow mount namespace; that writer/bootstrap is not furnished by this patch. |

For a later installed acceptance, freeze the five old services and confirm
their cgroups are empty; verify the signed source, trusted floors, and exact
identity of the stable lock; then let the pinned coordinator verify the
inputs again and establish CLOSED. Only then test gate-aware startup and
the real Audit handoff. CP2 and CP4 remain open; REV-009 remains RED.

## Opening an already established CP2 lock

The Linux product module [activation_lock](../crates/yrl/src/activation_lock.rs)
is a descriptor-level reader. The caller must pass the directory descriptor
from the trusted bootstrap, and independent expected identities
(device/inode and serving group). Do not obtain the expected identities
from the same current path that this operation is meant to check.
A mount or device change that makes those identities unavailable is a refusal,
not a reason to learn a replacement on first read.

It validates the root-owned 0750 directory and root-owned 0640 lock, with the
dedicated group and one link. It opens only the fixed leaf relative to the
trusted directory descriptor, with no follow, close-on-exec and no create.
Each call takes a separate nonblocking SH lock and reopens the leaf to check
the expected identity before returning. Release is the guard's lifetime,
not an explicit unlock against a sharing descriptor. Missing, mismatched,
or busy lock means no guard. The established inode is never repaired here.

This read-only file descriptor does **not** make a root service's directory
view read-only. The installed Executor still needs a verified read-only
mount and no inherited writable descriptor. The returned guard is not a
service permit: a future caller must check the actual fence, both slots,
trusted evidence and process identity under it, and keep it through the
dependent action. Close-on-exec is not a proof of safety across fork.
The old update lock and the new activation lock are separate. No
coordinator, initial provisioning, service, or installer calls this module
in this patch.

The product module was also exercised in a disconnected Debian 12 lab guest.
A transient root unit and a transient non-root Gatekeeper UID, both using a
read-only bind and a stand-in read group, each acquired two independent
shared guards over the same synthetic lock. The inode, ownership and mode
were unchanged. The executable was separate from the noexec data mount;
no mount flags were relaxed. The installed YRL services remained off.
This verifies the descriptor, ownership and namespace mechanism, not the
actual installed service units, bootstrap or admission.

## Bounded raw snapshot held under the existing lock

The returned shared guard can read the fixed names `fence`, `state.0` and
`state.1` through the same pinned directory descriptor. Every read validates
root/group ownership, mode and single link on the opened object and is
bounded to 4,200 bytes. Both slots must be present. The reader rechecks
lock identity and reads the fence both before and after the slots: a
normal concurrent publication of CLOSED is not allowed to produce a
mixed snapshot. It creates no missing file and tolerates no oversized
record.

The result is raw, not a decoded state. In particular a returned CLOSED
record is **not** a permit to serve. A compliant writer still has to wait
for the EX barrier before changing slots; a caller must apply the canonical
parser, external evidence and final admission discipline before acting.
The Linux namespace test above tested the lock acquisition base; the
snapshot follow-up is covered by targeted offline Rust tests.

## Canonical fence observation

The product [activation codec](../crates/yrl/src/activation_codec.rs) now
decodes the fence from a bounded snapshot. It uses the CP0.3 envelope's
fixed magic, exact length, SHA-256 checksum and byte-for-byte canonical
JSON, then checks the exact field set and the positive integers and
lowercase hex values. A valid CLOSED marker requires a transaction ID.
The returned OPEN tuple is a **claim**, not an admission decision:
the two slots' semantics and adjacency, the correspondence to the newest
SERVING slot, and independent ledger, Audit and peer evidence still have
to be checked. The checksum only checks consistency; it is not a trusted
signature. Nothing uses the parser to allow service or mutate state.

## Individual CP0.3 slots

The same bounded envelope now decodes each slot with the exact
`YRL-ACTIVATION-3` magic, canonical bytes and fixed schema. The reader
checks the record-local consistency of phase, generation, checkpoint,
Audit floor and ACK references, and rollback references. A structural
SERVING claim is not permission. Neither adjacency, parity and fence
binding nor the independent history, witness, ledger or peers are
verified by `individual_slot_records`. The two results are in file order;
a caller must not choose one valid record and discard the other error.

## Local fence and slot relationship

A separate `observe_structure` path requires both individually valid
records for OPEN, checks file order by seq parity, checks adjacency and
the CP0.3 transition rules, and compares every OPEN field with the newer
SERVING claim. It refuses to use an older valid record as a fallback.
CLOSED is always a refusal, not validation of a recovery path. Even a
locally bound OPEN claim is only a claim: authority, freshness, trusted
Audit history, rollback witnesses, ledger and peer bindings are all still
outside this API. No service is wired to use it as an authorization check.

## Comparison with a separately verified legacy bootstrap source

For an offline diagnostic, the legacy source inspector can return the
release number and SHA-256 of exactly the manifest bytes verified by the
existing signature verifier, plus the digest and fields of the current
canonical legacy ledger. It does not reopen the manifest to compute that
digest. The ledger is local state, not itself signed by the release key.

The comparison requires two locally consistent bootstrap records and
checks the release identity and both ledger references and floors against
that separately observed source. It explicitly refuses a nonzero Audit
floor or a non-bootstrap outcome; current legacy state is not a history
of prior ledger, Audit or rollback decisions. A match does not bind the
CP2 trust digest, authenticate live peers, attest service state or grant
admission. Run this only as a diagnostic against trusted, stable inputs;
the synchronous source verifier is not a service-gate callback.
