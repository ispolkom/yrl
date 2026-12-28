# Safe YRL updates

Automatic installation is disabled. `yrl-update.service` is a static, network-isolated oneshot unit with no `[Install]` section or timer. The owner must place a complete offline bundle locally and explicitly invoke the update.

A bundle contains `artifacts/`, `manifest.txt`, `manifest.sig`, and `delegation.txt`. Install the root trust store independently at `/etc/yrl/release-trust`; never take its initial key from the same untrusted server or bundle being verified. Configure only the local bundle path in root-owned `/etc/yrl/update.env`:

```text
YRL_UPDATE_BUNDLE=/path/to/offline/bundle
```

Then run `systemctl start yrl-update.service`. The updater:

1. verifies the root/delegation chain, validity windows, exact component set, sizes and hashes before copying anything;
2. rejects a release number at or below the persistent maximum and rejects metadata whose expiry regresses;
3. detects a backward system-clock jump relative to its persisted time floor (a correct trusted clock is still required to enforce expiry; an attacker who can freeze both network delivery and system time cannot be detected without an independent time/update source);
4. stages one complete release, fsyncs it, and runs the signed `yrld install check` with fixed arguments;
   staged executables and directories use the release's documented modes, not the updater's inherited umask;
5. atomically replaces `/opt/yrl/current`, never individual component files;
6. retains a crash transaction; for the supported unambiguous recovery cases use `yrl-update recover TRUST /opt/yrl /var/lib/yrl-update /var/lib/yrl`;
7. records prepare/activate/failure/rollback over the authenticated owner Audit channel and retains a separate activation intent before sending the activation event. A legacy Audit acknowledgment is not independent checkpoint proof.

The updater never downloads code and has no generic command or ROOT-EXEC field. It executes only the verified `yrld` binary with the fixed health-check command. Persistent YRL state, keys, configuration, Audit journals, upload ledger and operation crash journal remain under `/var/lib/yrl` and are never copied into a release directory.

The manifest declares the compatible data-format interval and target. The current implementation has data format 1 and refuses any release requiring another format. Future migrations must be built into and reviewed with the updater, use a crash-safe transaction and preserve a rollback-compatible snapshot; signed package scripts are deliberately unsupported.

Post-activation health failure or a proven failure before dispatch of the activation Audit event restores the previous pointer. If the event could have reached Audit and the response is unconfirmed, the updater instead retains the actual pointer, ledger floor and pending activation intent. It reports failure rather than automatically rolling back or sending the same event again. This restriction is for the preview updater and does not fence any running legacy service.

For an unresolved activation Audit result, do not restart services as though the update succeeded. Do not remove the transaction marker or retry the update or rollback to clear the error. Preserve the journal and the pending intent. With separately retained signed Security anchor, endpoint and intent pins, `yrl-audit reconcile-update-activation STATE ANCHOR SAVED_INTENT TRUSTED_PINS` can observe the exact checkpointed event without writing or completing the update. A missing proof is not proof of no write. This preview has no automatic permission to clear an unresolved intent.

The reconciliation pins are an independently retained ASCII file with exactly these lines:

```text
YRL-UPDATE-ACTIVATION-RECEIPT-QUERY-1
source owner
signer <public Audit signer hex>
anchor-sha256 <saved signed anchor SHA-256>
start <Security segment> <checkpoint sequence or -> <checkpoint record hash or ->
end <Security active segment> <active descriptor SHA-256> <signed head SHA-256>
intent-sha256 <saved intent SHA-256>
```

The angle-bracketed fields are placeholders. The two dashes together mean a pinned empty generation-0 start, not an unrestricted search. After rotation, use an earlier retained nonempty checkpoint or wait for a checkpoint in the new segment. A signed empty post-rotation point does not contain its predecessor or a checkpoint hash. The command needs a quiescent or frozen trusted Audit view; the running writer may hold the exclusive lock. Exit 0 observes one exact checkpoint-covered event; 4 is not proven and 5 is ambiguous. Other errors must also be treated as unresolved. Do not copy real signing keys or supply them to this command.

Manual `rollback` is limited to the ledger's previous pre-authorized release and requires a verifiable signed target. The updater records the authorization in Audit and journals the transition before switching the pointer. On an interrupted ordinary rollback, `recover` re-verifies the recorded target against current release trust and completes the ledger update. The maximum trusted release number and freshness floor never decrease. Revoked release delegations remain rejected. Host root can destroy or roll back the local updater ledger and trust store; independently retain their fingerprints/state and Audit checkpoints.

The service does not restart running YRL components automatically. Existing processes continue with their mapped executable; the administrator performs the normal coordinated service restart after successful activation and observes health. This avoids an updater becoming a remote service-control or arbitrary execution channel.

The installed update unit checks the complete layout with the currently installed binary before it runs the updater. The candidate then checks the accessible layout as a capability-free process after its staged contents have been verified again. The privileged preflight covers service private-key files inside directories the candidate cannot traverse. A locked ledger serializes apply, recover and rollback.

The ledger is required once the installation contains signed releases or a staging directory. An inconsistent pointer and ledger require investigation. See the [REV-009 security model](REV009_UPDATE_SECURITY_MODEL.md) for acceptance limits, including installed service starts and full local snapshot rollback.

For independently acquired, quiescent evidence copies, the stricter
preview inspection can also compare the observed event with the
installed signed release, current pointer and pending ledger:

```text
yrl-audit inspect-update-settlement AUDIT_VIEW ANCHOR SAVED_INTENT RECEIPT_PINS INSTALL_VIEW LEDGER_VIEW RELEASE_TRUST INSTALL_PINS
```

This is an inspection, not a way to finish an update. Do not grant the
updater access to the Audit service's private directory, or grant Audit
new access to the live updater ledger. Use an independently made
review copy and public trust information. An existing canonical lock
must be preserved in the ledger view; the command never creates it.

`INSTALL_PINS` must be separately retained and contain exactly:

```text
YRL-UPDATE-SETTLEMENT-INSPECTION-1
ledger-sha256 <existing canonical ledger state SHA-256>
manifest-sha256 <installed signed manifest SHA-256>
release-policy-sha256 <trusted effective release policy SHA-256>
audit-signer-sha256 <independently trusted Audit public signer SHA-256>
```

A positive result does not clear a marker, authorize a restart, or
open admission. An unresolved transaction still requires a separate
trusted coordinator decision.

## Observe an updater event in a previously signed portable export

```text
yrl-audit reconcile-update-sealed SEALED_EXPORT ANCHOR SAVED_INTENT RECEIPT_PINS PRIVATE_SCRATCH MANIFEST_SHA256
```

This Linux preview command uses the same independently retained receipt
pins as `reconcile-update-activation`, including the pinned public Audit
signer, plus a separately retained SHA-256 of the export manifest. Use an
existing private scratch directory on the same filesystem and outside the
export. It stages at most 256 MiB privately and verifies one exact event;
the diagnostic copy is removed on success and ordinary error. An
abruptly killed process may leave a private directory for manual cleanup.
The sealed source is never used as scratch and is never changed. No
signer, service connection, updated head or settlement is performed.
Exit 0 means an exact observation; any other exit is unresolved.

For an ordinary event rather than an updater activation, use the
same portable source, scratch requirements and manifest pin with an
ordinary receipt query file and the exact saved ordinary event:

```text
yrl-audit reconcile-ordinary-sealed SEALED_EXPORT ANCHOR SAVED_EVENT RECEIPT_PINS PRIVATE_SCRATCH MANIFEST_SHA256
```

With a valid pinned interval, 0 means one exact observed ordinary
event, 4 means unproven, and 5 means ambiguous. These results never
prove absence outside the interval and never authorize a retry.

## Inspect a retained coordinator maintenance window

For isolated review, the Linux updater can inspect an independently
retained OPEN fence and a pinned read-only activation snapshot:

```text
yrl-update inspect-bootstrap-maintenance TRUST INSTALL_VIEW LEDGER_VIEW COORDINATOR_BUNDLE ACTIVATION_VIEW ORIGINAL_OPEN RECOVERY_PINS
```

It verifies the stored ordinary release and separate signed coordinator
bundle. It reports either unchanged original OPEN with a retained
intent, or the exact retained CLOSED state. Neither result confirms
earlier durability, grants startup, nor authorizes a selector write.
If the current boot differs, the historical observation is not a
grant for this boot.

Use independently retained exact pins, not values learned from the
installation being inspected. The bounded pin file uses this field
order (`DEV:INO` denotes a device and nonzero inode):

```text
YRL-BOOTSTRAP-MAINTENANCE-READBACK-1
layout DIRECTORY_DEV:INO ACTIVATION_LOCK_DEV:INO WRITER_LOCK_DEV:INO READER_GID
historical ORIGINAL_BOOT_HEX TRANSACTION_HEX
intent INTENT_DEV:INO INTENT_SHA256
original-open-sha256 ORIGINAL_OPEN_SHA256
coordinator RELEASE MANIFEST_SHA256 RELEASE_POLICY_SHA256 MINIMUM_RELEASE TIME_FLOOR
```

For ordinary rollback, an unresolved `YRL-UPDATE-ROLLBACK-AUDIT-1` intent
means the Audit outcome is not known. The updater does not resend it or
switch releases, and `recover` does not promote it to a confirmed rollback.
Preserve the marker and journal for independent reconciliation; do not
delete it to retry. An ordinary numeric ACK retains the legacy rollback
behavior; it is not an independently verified checkpoint and cannot
authorize managed generation admission. Installed reconciliation of this
new intent format is not yet available.

On Linux, `yrl-audit reconcile-update-rollback AUDIT_VIEW ANCHOR SAVED_INTENT RECEIPT_PINS`
offers independent, read-only diagnosis for a quiescent Audit view. Use
the same receipt pins as activation, but with
`YRL-UPDATE-ROLLBACK-RECEIPT-QUERY-1` and the digest of the independently
retained rollback intent. One observed record is evidence of that
specific Audit event, not permission to clear the marker, retry, or
switch releases. An incomplete/ambiguous interval remains unresolved.
No live writer is contacted and no new checkpoint is created.

The Linux library can also correlate an exact observed rollback Audit
receipt with a quiescent installation view under its existing updater
lock. It independently checks the retained intent, ledger, source
pointer, signed rollback target and locally required executable modes.
This is a diagnostic read of evidence, not proof of running role images,
nor a command to settle or activate a release; it acquires no future
lease or managed admission.
