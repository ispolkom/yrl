# Installing YRL with separate system users

## Recovering an interrupted preview DEB configuration

Keep `/var/lib/yrl`, `/etc/yrl`, `/opt/yrl` and the package payload intact. Check `dpkg --audit`, `dpkg-query -W yrl-server`, `readlink /opt/yrl/current`, `systemctl show yrl-{audit,broker,executor,firewall,gatekeeper,update}.service -p MainPID`, and the existence of `/var/lib/yrl/.deb-managed`. Stop the YRL units before retrying configuration; inspect and resolve any process that did not stop. If `current` points to another generation, a bootstrap binary differs from `/usr/lib/yrl/bootstrap`, or a managed unit differs from `/usr/share/yrl/systemd`, stop and investigate that discrepancy before touching files. Do not run `--purge` as a recovery shortcut.

When the active pointer is the package bootstrap and the existing files match this exact package, run `sudo dpkg --configure -a`. The `postinst` verifies package checksums, repeats the guarded preparation, checks the six installed binaries and writes the managed marker last. Re-run `sudo /usr/share/yrl/verify-managed.sh` after a successful configuration. If configuration still fails, preserve `dpkg` output and the unit journal, then restore from a known good backup or obtain a reviewed recovery procedure. Never remove executable files while a YRL service is running.

This is preparation only. It **starts nothing** and **does not change firewall rules** until you explicitly run `start`.

## Resulting layout

| component | runs as | responsibility |
|---|---|---|
| gatekeeper `yrl-gatekeeper` | `yrl-gate` (unprivileged) | the only process that listens on the network |
| firewall `yrl-firewall` | `yrl-fw` | the only process that changes `nft` rules (`CAP_NET_ADMIN`) |
| audit `yrl-audit` | `yrl-audit` | writes the audit log and trusts no other component |
| broker `yrl-broker` | `yrl-broker` | performs typed ROOT-level operations |
| executor `yrl-executor` | `root`, but only with permission to assume another user | acts on behalf of the authenticated user |

The doors between components are sockets under `/run/yrl/<door>/`, each with its own group (`yrl-to-…`). State lives in `/var/lib/yrl`; ownership and permissions follow the table embedded in the program.

## Steps

1. Build the bootstrap binaries: `cargo build --release --locked -p yrl --bins`.
2. Prepare them: `sudo ./deploy/install.sh prepare target/release`. The script first prints what it will do and asks for `y`. This locally built release 0 is the bootstrap trust boundary; subsequent updates must use the signed-release workflow in `docs/RELEASES.md` and `docs/UPDATES.md`.
3. Add your device and account.
4. Run `sudo ./deploy/install.sh fix` to restore the intended owners and permissions after those commands.
5. Run `sudo ./deploy/install.sh start`, then `sudo ./deploy/install.sh status`.

Remove the installation with `sudo ./deploy/install.sh remove` (data and keys remain) or `remove --purge`.

Unsigned `install.sh update` replacement is disabled. After bootstrap, install `/etc/yrl/release-trust` from an independently authenticated root, copy `deploy/update.env.example` to root-owned `/etc/yrl/update.env`, set its local offline bundle path, and follow `docs/UPDATES.md`. No update service is enabled automatically.

## Existing INPUT chain with policy DROP

YRL's own `inet yrl` input hook runs at priority `-10`. An `accept` there does
not override a later operator-owned INPUT chain with policy `drop`. The
Firewall marks only its admitted work-port packets with bit `0x40000000`;
unknown packets still hit its explicit drop. Before using this integration,
inspect the host's nftables rules and `ip rule` policy routing to ensure the
bit is not already used. For an initial LAN-only test with Gatekeeper bound to
`192.168.100.1`, the *existing* base INPUT chain needs rules equivalent to:

```nft
iifname "enp3s0" ip saddr 192.168.100.0/24 udp dport 2223 accept
iifname "enp3s0" ip saddr 192.168.100.0/24 tcp dport 2222 meta mark & 0x40000000 == 0x40000000 accept
```

Insert these at the appropriate position in the real base chain; its table
and chain names are host-specific. Do not add an unmarked TCP 2222 accept, do
not flush the ruleset, and keep NAT/FORWARD rules intact. If `inet yrl` is
absent, new packets cannot receive its mark and the base policy drops the
transport port. The SPA listener silently discards invalid knocks; passing
SPA UDP to it is not authorization. This integration was tested in a Debian
VM with a separate INPUT `drop` chain; it has not been validated against an
arbitrary physical host ruleset.

## Verified on a real machine (2026-10-05, systemd, separate users)

- All five services start under their own users. Effective process privileges match the design: audit, broker, and gatekeeper have none; the executor can only switch users (`CapEff=c0`); the firewall has only `CAP_NET_ADMIN` (`1000`).
- Without a knock, real `nft` rules close port 2222. After a knock, the address appears in a timed set; an established session outlives that permission.
- Key-and-password login, command execution under a dedicated test account (with all of that account's groups), a terminal in its home directory, byte-identical file upload/download, and full audit-log verification all work.
- The gatekeeper cannot read other components' keys or see the audit directory.
- A remote terminal cannot elevate through `sudo`/`su` because `no_new_privs` is inherited. Elevation is possible only through the broker's separate step-up path.

## Not yet verified

- Real-machine SUDO and ROOT step-up (phrases and broker). The broker currently supports only test operations; real privileged operations require separate design and implementation.
- A second clean installation from scratch; the script has been exercised once.
- UDP, TCP and Relay are implemented, but their current installed-host Stage 8 acceptance is pending (`STAGE8_ACCEPTANCE.md`).

### Broker account policy

The installed Broker uses a root-owned `broker-accounts` file containing account names and rights. The login verifier file `users` remains private to Executor. The Broker checks the account policy revision against the filesystem metadata of `users` and separately checks the device's rights. Run `install.sh fix` when deploying the updated Broker unit or after a manual edit of `users`. The `yrld passwd` command refreshes an existing policy. A missing or stale policy denies Broker requests until the owner publishes the current revision.

### Map interactive logins to an operating-system account

The installed Executor uses privileged setup to switch to the chosen OS
identity and then run the remote workload without those privileges. When
Executor is running as root, a YRL login without a system-user mapping is
refused even if the device key and password were accepted. Set the mapping
with the last argument to `yrld passwd <state-dir> <login> <rights> <system-user>`.
For a shell-only account, use an existing dedicated non-root OS user with
an approved executable login shell. Do not grant the `root` right merely
to get past an admission error.

The client intentionally receives a generic login refusal. On a
managed server the operator can check the Executor service log for the
admission reason. Do not place passwords or private keys in diagnostics.

### Repair a canonical layout

Use the real state and runtime paths, not symbolic aliases. Their
parent directories must already exist. Stop the lab services before
running a layout repair. The installer validates
directory components, rejects a symbolic or multiply linked managed
file, and applies ownership and modes through the already opened
object. A missing required file is reported rather than invented.
If an object changes during the pass, treat the result as incomplete:
this is not an atomic rollback of earlier changes. Inspect the
reported path before running any further repair. The checks do not
establish generation admission or authorize starting a service.
