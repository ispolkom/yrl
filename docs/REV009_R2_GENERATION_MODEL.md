# REV-009-R2: installed generation activation proposal

**Status: design draft for independent review. No R2 code or acceptance tests are included.** Full REV-009 remains FAIL. This proposal addresses the installed five-service generation gap identified in [REV-009](REV009_UPDATE_SECURITY_MODEL.md). It does not grant Release Root durability, independent rollback protection or installed restore acceptance.

## Existing boundaries, checked against code

`release::verify_release` authenticates the manifest and exact artifact bytes under the provisioned Release Root/delegation. `update::apply` locks `/var/lib/yrl-update`, checks signed release/data format/freshness, writes the transaction marker, stages and re-verifies bytes, runs a bounded candidate **layout** check, publishes `/opt/yrl/releases/<n>`, atomically changes `/opt/yrl/current`, commits the ledger, runs another layout check, records a critical Audit `update_activate`, then removes the marker. `recover` reconciles staged/published bytes and pointer/ledger; `rollback` journals the pre-authorized previous release and preserves the local maximum. These operations do not restart or query live services. `yrl-update.service` runs a current-binary preflight and the updater under root after Audit; `docs/UPDATES.md` leaves restart to an administrator.

The five units `yrl-{audit,broker,executor,firewall,gatekeeper}.service` each use `/opt/yrl/current/yrld` at their own start. Their `After=`/`Wants=` relationships establish startup ordering, not an atomic generation fence. `Restart=on-failure` can reload one service after `current` changes while peers retain old mapped binaries. `yrl.target` lists all five but does not itself pin a release. `update::health` runs `yrld install check --restricted-update-health` against the staged/release directory; it checks layout, not service readiness, protocol compatibility among running components, or persisted crypto profile floors. A signed manifest carries platform/architecture and data format; current activation checks data format 1 but does not compare all signed host and configuration claims. The update lock, `keylife` state-directory lock and Key Root lock protect different resources and do not jointly gate service traffic.

## Possible interruption states today

| Boundary | Durable local view | Service risk |
| --- | --- | --- |
| Before marker or during staging | Old pointer/ledger; possible staging or marker | Old services may run; recovery needs to classify stage. |
| After verified release publication, before pointer | Old pointer/ledger, new release directory and marker | Old services remain; candidate not active. |
| After `current` switch, before ledger commit | New pointer, old ledger and marker | New isolated restart may start amid old peers. |
| After ledger commit, before Audit/marker removal | New pointer/ledger, marker | Existing processes may still be old; failed Audit may switch pointer back while one process has started new. |
| After marker removal or during later manual restart | New pointer/ledger; no activation marker | Mixed processes remain possible; layout PASS is insufficient. |
| Rollback pointer switch before ledger or later restart | Target pointer, source or target ledger with rollback marker | Same mixed-generation risk in reverse. |

These are reachable *design states*, not claims that each was reproduced as an exploit. The existing ledger can detect some pointer disagreement for updater operations, but ordinary systemd service starts do not consult it.

## Proposed invariants

1. A service may accept user operations only when its immutable executable release ID matches the one approved by an activation coordinator and all required peers are ready for that same ID. Audit is part of the required set.
2. The intended release, manifest digest, source, target and activation phase have one durable transaction identity. The coordinator alone advances the serving generation. The mutable pointer is never sufficient authority for a service start.
3. A failed or interrupted activation leaves either the old verified generation serving as a complete set, or all user-facing entry points closed pending recovery. Never expose an incompatible mixed set.
4. The previous verified release stays available until the new set passes real readiness and Audit confirms completion. Rollback cannot lower the maximum accepted release, revive a revoked signer, lower persisted crypto minima or select an incompatible data format.
5. Every new start and automatic restart derives its immutable release path and approved generation from the same durable, validated activation state. A mismatch or absent coordinator/Audit state fails closed.
6. State and pointer publication have explicit file fsync and directory sync ordering. Recovery re-verifies signed bytes and current trust; it is idempotent and survives another SIGKILL.

## Candidate state machine and activation order

`SERVING(G)` → `PREPARED(T,G→H)` → `QUIESCED(T,G→H)` → `STARTING(T,H)` → `READY(T,H)` → `SERVING(H)` → `CLEANUP(T,H)`. `RECOVERY_REQUIRED(T)` is the fail-closed state for ambiguity. A rollback follows the same states with an authorized previous H and unchanged high-water marks. The active pointer/ledger and a new activation record must be reconciled before any service receives traffic. This is a proposed extension of the updater transaction; the exact file schema and systemd integration require review.

Before `PREPARED`, verify signed contents, host/platform, exact required component inventory, executable policy, data format, configured algorithms and persisted crypto floors, plus Audit availability. Record transaction ID, source/target and digest durably. Quiesce Gatekeeper ingress and drain/stop dependent operations; confirm old service set no longer accepts new work. Keep Audit available for records until safe handoff. Pin target paths to immutable release directories, not `current`, and start services in dependency order (Audit, Broker/Firewall, Executor, Gatekeeper) with generation-specific startup attestation. Only after every required service reports readiness, peer compatibility and target ID may Gatekeeper admit traffic. Record critical Audit activation completion and durably mark `SERVING(H)`, then retire old resources. Audit unavailable at a required boundary leaves ingress closed and recovery pending; no unaudited activation is declared successful. The specific point at which Audit itself upgrades requires a reviewed handoff that preserves the trusted log chain.

On SIGKILL or reboot, a single recovery entry point reads the transaction and ledger under the update lock, checks trust and hashes, stops/quiesces any partially started set, then chooses a deterministic forward completion or authorized rollback to a fully verified prior set. Ambiguous disk state or incompatible old target stays closed for operator recovery. A service that restarts independently before recovery must not resolve `current` into a serving process. An old process that survived the pointer switch is not proof of a consistent generation.

This draft does not specify atomic cross-process commit, systemd command mechanism, new on-disk schema or health protocol. Those need an explicit threat review, red regression tests and proof that no activation deadlock arises from Audit/keylife locks. Do not add package-supplied scripts or auto-downgrade as shortcuts.

## Future test matrix (NOT RUN for R2)

| Scenario | Required observation |
| --- | --- |
| Apply/rollback with all five installed users | One generation in every running process, ledger and approved serving state; real authenticated operation succeeds. |
| Restart each service during pointer change; automatic single-unit restart | No mixed set serves users; service starts only for approved immutable release. |
| SIGKILL before/after prepare, quiesce, each service start, readiness, pointer/ledger/Audit commit and cleanup | Restart recovers deterministically or closes ingress; previous working version retained. |
| Repeated SIGKILL during recovery and reboot from each phase | Idempotent reconciliation, no double activation or unlogged success. |
| Audit absence/failure at every critical boundary | No user-serving mixed state or false completed event; recovered log remains verifiable. |
| Signed but wrong platform/component/executable mode, incompatible data format/config/crypto minimum | Reject before quiescing or launching target. |
| Concurrent apply/recover/rollback and keylife offline operation | Stable locks, no deadlock, no partial key/version combination. |
| Revoked or older signed target; full local snapshot rollback | Reject with present trust; independently anchored whole-state protection remains R4 and must stay FAIL until implemented. |
| QEMU guest power cut during activation | Verify post-reboot under documented guest/storage limits; do not equate with physical host power loss. |

Preserve the original REV-009 and R1 failures and control artifacts. Initial R2 work should reproduce mixed generations with real units, then write failing regressions before changing code. Independent approval of this model is required before implementation.
