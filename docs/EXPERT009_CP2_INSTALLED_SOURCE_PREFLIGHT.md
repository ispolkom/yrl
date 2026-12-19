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
