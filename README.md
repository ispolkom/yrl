<div align="center">

# YRL

### YANDI Remote Link

**Secure, resilient remote access for machines you control.**<br>
Structured commands, real terminals, resumable file transfers, restricted tunnels, untrusted relays, and explicit privilege boundaries — without relying on a central service.

[![Language](https://img.shields.io/badge/language-Rust-dea584)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Linux-1793d1)](#honest-status)
[![Protocol](https://img.shields.io/badge/transport-Noise%20IK-6f42c1)](docs/WIRE.md)
[![Status](https://img.shields.io/badge/status-working%20prototype-orange)](#honest-status)
[![Tests](https://img.shields.io/badge/tests-150%2B%20integration-2ea043)](#verification)

[**Quick start**](#quick-start) · [Features](#features) · [How it works](#how-it-works) · [Security model](#security-model) · [Honest status](#honest-status) · [Documentation](#documentation)

</div>

---

BUILD-001-R3 preview evidence: [R3 acceptance report](docs/BUILD001_R3_ACCEPTANCE.md) and [R2 baseline](docs/BUILD001_R2_ACCEPTANCE.md). An installed OPAQUE DEB reached an authorized operation and Audit; corrupt profile floor now has an explicit local error, and DEB identity/removal plus persisted authentication requirements have package guards. Windows runtime, Android ARM and physical FIDO remain open. REV-009 remains FAIL.

> [!WARNING]
> **YRL is a working research prototype, not an independently audited security product.** Its security properties are extensively tested, but it should not yet protect systems where a failure could endanger people or irreplaceable data.

## Why YRL?

YRL stands for **YANDI Remote Link**. It is an SSH-like remote access system designed around three priorities:

1. **Security** — a device key and account password are both required; permissions are the intersection of the key and account grants.
2. **Reachability** — sessions survive network outages and can reach a server behind NAT through an untrusted relay.
3. **Performance** — interactive work stays responsive while commands, files, terminals, and tunnels share one encrypted session.

The relay and network-facing process are deliberately not trusted with machine privileges.

## Features

| Feature | State |
|---|---|
| **Key + password login** with Argon2id and bounded lockouts by device key and address | works |
| **Structured execution** through `yrl exec`, without invoking a host shell | works |
| **Interactive shell** on a real PTY, including resize, Ctrl-C, and disconnect cleanup | works |
| **Resumable file transfer** with BLAKE3 verification and atomic final placement | works |
| **Directory operations** and a mouse-enabled terminal file browser (`yrl visual`) | works |
| **Restricted forwarding and SOCKS5**, denied by default unless allowed by server policy | works |
| **Resumable sessions** across repeated TCP disconnects without loss or duplication | works |
| **Automatic route failover** from configured UDP to direct TCP to TCP relay, preserving the live session | works |
| **Reliable ordered stream over UDP** with loss recovery, congestion windows, and silence for strangers | works; see [limits](docs/UDP.md#not-implemented) |
| **Server behind NAT through `yrl-relay`**; relay sees ciphertext and metadata only | works |
| **Privilege separation** between gatekeeper, executor, broker, firewall, and audit processes | works in tested deployments |
| **One-operation SUDO/ROOT step-up** with separately pinned executor/broker keys | prototype; privileged operations are intentionally limited |
| **Hash-chained audit logs** with signed checkpoints and source authentication | works |
| **Single-packet authorization (SPA)** in front of the working port | works in tests and an isolated real nft network |
| **Remote desktop** | designed, not implemented; see [DESKTOP.md](docs/DESKTOP.md) |
| Android | debug client with SPA, terminal and graphical file browsing tested on an isolated API 27 emulator; physical-device acceptance pending; see [ANDROID-002 acceptance](docs/ANDROID_002_ACCEPTANCE.md) |
| Windows, macOS | not implemented |

## How it works

```text
 client
   │  Noise IK + key authorization + account password
   ▼
 gatekeeper ─────► audit
   │               append-only, hash-chained events
   │ authenticated local IPC
   ▼
 executor ───────► broker
   │               typed ROOT operations only
   ├── command / PTY
   ├── file helper
   └── restricted tunnel
```

- The **gatekeeper** is the only component exposed to the network. It authenticates, owns session transport, and runs behind `no_new_privs` + seccomp, but cannot execute commands or access privileged broker operations directly.
- The **executor** rechecks account and key permissions, selects the OS identity, and performs user-level work.
- The **broker** accepts only typed ROOT-level requests from the executor. It cannot run arbitrary shell commands.
- The **audit process** authenticates every local source and writes separate ordinary and security logs with a BLAKE3 chain and Ed25519 checkpoints.
- The optional **firewall process** is the only component with `CAP_NET_ADMIN`; it opens a short-lived nftables path only after a valid SPA knock has been recorded.
- An optional **relay** joins two byte streams. End-to-end Noise encryption remains between the client and server.

The session layer sits above TCP, UDP, or relay transport. The client selects configured routes in that order and moves to the next one when liveness fails. Numbered frames, cumulative acknowledgements, bounded retransmission buffers, and RESUME allow a live terminal, file transfer, or tunnel to continue after a connection is replaced. Control and interactive frames are scheduled ahead of unsent bulk file data.

## Quick start

Requires Linux and Rust 1.96.0 for the BUILD-001 preview builds.

BUILD-001 preview builds can report their linked Rust capabilities with `yrl build-capabilities` or `yrld build-capabilities`. The explicit Linux build profiles and per-binary SHA-256 manifests are described in [BUILD-001 architecture](docs/BUILD_001_ARCHITECTURE.md) and [acceptance](docs/BUILD_001_ACCEPTANCE.md). These local manifests do not replace signed releases or installed policy checks.

```bash
# build all binaries
cargo build --release --locked -p yrl

# create server and client identities
./target/release/yrld init srv
./target/release/yrl keygen cli

# authorize the printed client key and create an account
./target/release/yrld authorize srv <CLIENT_PUBLIC_KEY> laptop exec,shell,files,tunnel
./target/release/yrld passwd srv anna exec,shell,files,tunnel

# development mode: all server components in one process
./target/release/yrld serve srv 0.0.0.0:2222

# connect from another terminal or machine
./target/release/yrl shell cli host:2222 <SERVER_PUBLIC_KEY> anna --executor <EXECUTOR_PUBLIC_KEY>
```

For a server behind NAT:

```bash
yrl-relay 0.0.0.0:7000
yrld serve srv - --relay relay.example:7000
yrl shell cli ignored:0 <SERVER_PUBLIC_KEY> anna --executor <EXECUTOR_PUBLIC_KEY> --relay relay.example:7000
```

Production-style installation uses separate system users and systemd units. Read [deploy/INSTALL.md](deploy/INSTALL.md) before running `sudo ./deploy/install.sh prepare …`; preparation does not start services or touch firewall rules.

## Security model

YRL follows a closed-by-default chain:

```text
device identity → authorized key → account password → intersected rights → typed action
```

Important properties:

- unknown client keys receive no response bytes;
- the client pins the server key, and step-up separately pins executor/broker keys;
- permissions are recomputed from server-owned files and cannot be supplied by the client or gatekeeper;
- malformed or replayed protocol messages fail closed;
- secrets, typed passwords, raw paths, and destination addresses are excluded from audit schemas;
- lockout stores are authenticated on disk and fail closed when damaged;
- privileged actions do not proceed when the security audit cannot record them;
- the relay is allowed to observe timing and volume and to deny service, but not to decrypt or modify traffic undetected.

The complete threat-to-test traceability matrix is in [docs/THREATS.md](docs/THREATS.md).

Private keys are owner-only files under separate service accounts. The services start unattended; protect the host's disk with operating-system encryption. For offline encrypted backups, recovery, Noise-key rotation, device revocation, and migration, see [STAGE4_ACCEPTANCE.md](STAGE4_ACCEPTANCE.md). Keep the backup decryption key off the server and verify restored public fingerprints through a trusted channel.

## Verification

The workspace contains more than 150 integration tests covering happy paths, malformed frames, replay, lockouts, privilege boundaries, audit integrity, network interruption, file safety, terminal behavior, tunnels, SPA, nftables, relay attacks, and UDP loss/reordering.

```bash
cargo test --workspace --all-targets
```

Security rules are also checked with targeted source mutants listed under `tools/mutants*.json`: each mutant must be caught by a test rather than merely covered by a line counter.

## Honest status

Stage 8 acceptance remains conditional. The Debian 12 lab verified installed TCP, UDP and Relay, cgroup limits, hybrid authentication and password step-up, signed updates and process-crash recovery. See `STAGE8_ACCEPTANCE.md` for the results and remaining hardware, protocol migration and long-duration workload limits. Extended crypto profiles are opt-in.

**Working prototype, not a finished product.** The core Linux scenarios are implemented and heavily tested. The BSI review history is now included in `main`; REV-009-R1 is conditionally accepted only within its tested scope, and full REV-009 remains **FAIL**. The branch merge does not extend those guarantees to untested installed configurations. See [the security status map](docs/SECURITY_STATUS.md) and [open issues](docs/SECURITY_OPEN_ISSUES.md).

On 2026-11-30 the experimental server DEB was installed on a physical Debian 12 amd64 computer. All five services started; Gatekeeper listened on the internal address at TCP 2222 and SPA UDP 2223, Firewall created its own nftables table with initially empty allowed-address sets, and a local TCP attempt without SPA timed out. Their combined initial memory use was approximately 12.4 MiB. **Authenticated communication between the two physical computers has not yet been tested.** A host INPUT chain with policy DROP requires the [addressed packet-mark integration](deploy/INSTALL.md#existing-input-chain-with-policy-drop); inspect the real host rules before applying it. This was an experimental package, not a stable release.

- Real privileged broker operations are deliberately incomplete; current operations are typed test/restart primitives, not a general root shell.
- Remote desktop and macOS clients are not implemented. A graphical Windows client **preview** now builds, but its terminal and file screens, runtime interoperability and Windows server remain incomplete; see [Windows preview](windows/README.md). The Android debug client is not released.
- UDP lacks NAT hole punching, UDP relay, path-MTU discovery, in-place address migration, and pacing. Automatic failover uses a fresh Noise-authenticated connection and RESUME; it does not race or score routes.
- Sessions survive connection loss but not an `yrld` restart; active session state is currently in memory.
- Stage 7 cryptographic profiles, hybrid ML-KEM transport/signatures, OPAQUE and FIDO2 are default-off and await Stage 8 interoperability, hardware and performance acceptance.
- Optional TPM2-TSS key sealing/native P-256 support is default-off and has passed simulator and virtual TPM checks and awaits physical hardware acceptance; second-device approval remains planned.
- Metadata such as IP addresses, timing, and traffic volume remains visible to the network or relay.

Do not treat a secret port, SPA, or an untrusted relay as authentication. Device keys, passwords, explicit rights, and end-to-end cryptography remain mandatory.

## Documentation

| Document | Purpose |
|---|---|
| [ROADMAP.md](ROADMAP.md) | accepted stage order and long-term product sequence |
| [HANDOFF.md](HANDOFF.md) | implementation snapshot, security guarantees, tests, limits, and continuation guidance |
| [SECURITY_STATUS.md](docs/SECURITY_STATUS.md) | compact map of BSI review results and evidence |
| [SECURITY_OPEN_ISSUES.md](docs/SECURITY_OPEN_ISSUES.md) | open security and acceptance questions |
| [DESIGN.md](docs/DESIGN.md) | product goals, architecture, streams, operations, and roadmap |
| [WIRE.md](docs/WIRE.md) | Noise handshake and the original wire framing |
| [THREATS.md](docs/THREATS.md) | security requirements mapped to tests |
| [RESILIENCE.md](docs/RESILIENCE.md) | resumable sessions and relay behavior |
| [UDP.md](docs/UDP.md) | reliable stream over UDP, security properties, and limits |
| [DESKTOP.md](docs/DESKTOP.md) | remote-desktop design and prerequisites |
| [INSTALL.md](deploy/INSTALL.md) | separated system users, systemd services, and deployment checks |
| [WINDOWS_ARCHITECTURE.md](docs/WINDOWS_ARCHITECTURE.md) | Windows portability results, preview scope and server security blockers |
| [COPIED_FROM.md](COPIED_FROM.md) | provenance and known properties of code copied from YANDI |

## Repository layout

```text
crates/yrl/          YRL client, server, relay, protocols, and integration tests
crates/yrl_link/     link code copied from the YANDI node for evaluation
crates/key_root/     copied key-root library
deploy/              installer, systemd units, and environment example
docs/                architecture, protocol, threat model, and design notes
tools/               mutation-test manifests and runner
```

## Development principles

Threats and failing tests come before implementation. Every security promise should have a test that fails against a deliberately broken mutant. Negative findings and known limitations are documented rather than hidden.

The upstream YANDI source tree is not changed or committed as part of YRL work without separate authorization.
