# Windows client and server: portability audit

Status: portability work started. **No Windows executable or Windows server is implemented or accepted yet.** The Linux server and Android client remain the existing products; REV-009 remains FAIL.

## Measured starting point

The repository already has a Rust client with SPA, pinned Gatekeeper Noise, independently pinned Executor Noise, login, sessions/RESUME, PTY and file transfer. The Android bridge calls that client rather than implementing a second protocol. The Linux server currently has five separate services: Audit, Broker, Executor, Firewall and Gatekeeper.

`cargo check --target x86_64-pc-windows-gnu -p yrl --lib --locked` fails with **369 compiler errors** (exit 101, 2026-12-01). Examples include 48 `std::os::unix` errors, Unix-domain socket imports, Unix file descriptors, `libc::geteuid`, `flock`, `O_NOFOLLOW` and `O_CLOEXEC`. The problem is in the `yrl` library itself: `lib.rs` unconditionally compiles Linux server modules alongside client code. The CLI binary also directly uses Unix file mode and termios APIs. Simply linking the current source as `.exe`, or wrapping a Linux server in an `.exe` launcher, would not provide a native compatible Windows server.

The host has the `x86_64-pc-windows-gnu` Rust target and MinGW linker. GitHub Actions is enabled for this repository and can provide a Windows runner for builds and runtime tests. The available local VMs are Linux; **no native Windows runtime test has been performed**.

The first code extraction moved directory-operation requests, operation status, enrollment requests, step-up messages, SPA packet construction and Noise key types into portable modules. Linux modules re-export their previous APIs and retain their authorization, filesystem and durability logic. The Rust client now refers to the shared modules directly. Linux-only server modules are target-gated, while the Windows client-library target uses the same protocol code. `cargo check --target x86_64-pc-windows-gnu -p yrl --lib --locked` now **passes**. This is a compilation result only: no Windows `.exe`, native key store, UI or server exists yet.

The Unix cryptographic-profile high-water store cannot be used on Windows. A Windows adapter now encrypts the per-peer floor with user-scoped DPAPI, keeps an exclusive file lock, rejects reparse paths and refuses a damaged existing file. A torn in-place write is designed to make the next open fail closed; this favors refusal over recovering an older floor. Its Windows-runner test covers persistence, second-writer refusal and corruption rejection. The adapter still needs review of inherited ACLs, path races and crash/power-loss behavior on a Windows VM before a usable Windows client is accepted. Deleting the store under the same user account can still reset history, as with the existing Unix store; the app must keep profile and key lifecycle together.

A Windows Server 2022 GitHub Actions job checks and builds the portable library with the MSVC Rust toolchain on each relevant change. Run [46648826534](https://github.com/ispolkom/yrl/actions/runs/46648826534) passed, including execution of the DPAPI persistence/lock/corruption test. The first test attempt [46648432980](https://github.com/ispolkom/yrl/actions/runs/46648432980) failed because Cargo also compiled Linux-only binaries for an integration test; moving the test into the library target resolved this. This is a real Windows build and focused runtime gate for the shared code, but it does not run a client/server executable, WFP or ConPTY.

A narrow `yrl_windows` C ABI now exposes identity generation, Gatekeeper probe, pinned SPA/Noise/login connection and PTY lifecycle to a graphical Windows client. It holds a bounded number of sessions and terminals, keeps the shared Rust client in charge of all network packets, uses fixed-size PTY read buffers and does not send packet-by-packet data through the UI boundary. Its local GNU-target DLL build passed. The WPF GUI provides a device key, route/port/pin fields, a Gatekeeper check, login and disconnect. It wraps the device secret with user-scoped DPAPI in LocalAppData, refuses a damaged existing key file and clears managed copies after use. This is a first UI skeleton: profile editing/persistence, terminal rendering, file operations and Windows server administration are still absent. The Windows workflow now builds the Rust DLL and WPF project; no accepted Windows package exists yet.

Targeted Linux checks after extraction: `cargo check -p yrl --lib` and `--bins`; 10 file-operation, 20 visual-directory, 15 operation-journal, 12 enrollment, 16 SPA, 17 step-up and 24 cryptographic-profile tests passed. The arm64 Android `cargo check -p yrl_mobile` passed with the existing NDK toolchain. These tests are scoped regression evidence, not Windows runtime acceptance.

## Shared design

Keep the existing wire format, SPA packet, Noise profiles, independent Gatekeeper/Executor pins, authorization, session sequencing, RESUME and file protocol. Extract the portable codecs, cryptography and client session engine from `yrl` so Windows and Linux compile the same implementation. Linux-specific server and CLI modules then compile only for Linux. Platform adapters provide local key storage, paths, IPC, process isolation, firewall and terminal facilities. No Windows-specific network protocol, automatic pin acceptance, crypto downgrade, or fallback that opens a work port is acceptable.

| Area | Windows client | Windows server |
| --- | --- | --- |
| Network/protocol | Reuse Rust SPA, transport, Noise, auth, RESUME and file engine | Reuse the same Gatekeeper/Executor protocol and server state machine |
| Local secrets | User-scoped DPAPI or CNG wrapping plus restrictive ACLs; report whether hardware protection is actually available | Separate service identities and ACL-protected key material; define backup and rotation before deployment |
| Terminal | A bounded GUI terminal renderer; preserve UTF-8/ANSI and resize | ConPTY for interactive Windows shell and child processes; Windows 10 1809/Server 2019 is the provisional minimum for this feature |
| IPC and privilege | N/A | Protected named pipes with explicit DACLs and peer identity checks; separate service identities and restricted process tokens |
| SPA firewall | Send existing UDP SPA before work connection | A persistent fail-closed work-port block plus temporary WFP authorization after valid SPA; verify priority, expiry and crash behavior against real Windows Firewall policy |
| Files | Windows path adapter, controlled destination and file hashes | Windows ACL and reparse-point aware access checks; never rely on string-prefix path checks or shell commands |
| Packaging | Unsigned test `.exe` first; signing/installer only after acceptance | Separate service executable(s), install/uninstall and rollback procedure; no auto-start before policy verification |

Windows paths are UTF-16, while YRL remote file names are byte strings and a Linux server may expose non-UTF-8 names. A Windows client must display such names reversibly (for example hex) and preserve raw bytes on remote operations; a local Windows file name needs an explicit safe mapping or an error. A Windows server must reject names it cannot represent without silent replacement. Case folding, reserved names, alternate data streams, reparse points and junctions require tests before file operations can be accepted.

The requested first Windows client is **graphical**, with a small number of plain-language actions: find a configured server, connect, enter credentials, use a terminal and transfer files. A separate graphical server administration app shows service health, authorized devices and enrollment controls. The server itself must run as noninteractive service processes: Windows services cannot directly present a user desktop UI. WPF is a reasonable Windows-only UI choice, with a narrow C ABI to the Rust client/server management layer and no protocol implementation in C#. The first test package may contain an `.exe` plus a Rust DLL; a single-file or signed installer claim requires packaging tests.

The term **scan** is still being clarified. The current protocol intentionally leaves an unauthorized server silent behind SPA. A GUI may safely scan **configured routes for already pinned servers** and show authenticated reachability. It cannot truthfully discover unknown YRL servers by anonymous subnet probing. `yrl_link` has separate discovery experiments, but it is not wired into the installed Gatekeeper/Executor identity model. A new enrollment/discovery flow needs its own threat review and must not silently trust keys returned by the network.

A Windows server is a separate, larger port. The five current roles and their trust boundaries must be mapped to Windows services and verified, especially the separation between the network-facing Gatekeeper, privileged Firewall, user process Executor, Broker and Audit. SUDO/ROOT semantics cannot be translated to Administrator or LocalSystem by name alone; unsupported privileged operations must fail explicitly until a Windows policy is implemented and reviewed.

## Implementation sequence

1. Split portable protocol/client modules and Linux platform modules behind explicit target gates or crates. Keep the existing Linux build and tests green. Add a Windows target compile gate in CI.
2. Port client key/profile storage and filesystem staging. Expose coarse Rust operations through a narrow C ABI. Build the graphical client `.exe` and Rust DLL on a Windows runner against an isolated Linux test server. Verify pinned-key rejection, SPA, auth, PTY, PUT/GET hashes and RESUME through the visible UI.
3. Implement Windows service accounts/SIDs, protected named-pipe IPC, persistent fail-closed WFP policy and temporary SPA grants. Test service crash, restart, ACL and firewall arbitration before enabling network listeners.
4. Port Executor process launch, ConPTY, file access and audit/backup lifecycle. Build a separate graphical administration `.exe` that talks to the services through restricted local IPC. Run a Windows server in an isolated Windows VM. Test Linux, Android and Windows clients against it with unchanged protocol vectors and negative security cases.
5. Package reproducible unsigned test executables with SHA-256 and install/removal instructions. Size, startup memory and active-session memory must be measured on Windows. Sign binaries and consider a stable release only after acceptance and security review.

No step above is a PASS from the cross-compile attempt. GitHub Actions can validate builds and tests, but a self-hosted or disposable Windows VM is still needed for WFP, service isolation, ConPTY and cross-device network tests.

## Primary Windows API references

- [CreatePseudoConsole requirements](https://learn.microsoft.com/en-us/windows/console/createpseudoconsole) and [pseudoconsole session setup](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session).
- [WPF desktop UI](https://learn.microsoft.com/en-us/dotnet/desktop/wpf/overview) and [Windows service UI isolation](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services).
- [Windows Filtering Platform overview](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform) and [dynamic-session guidance](https://learn.microsoft.com/en-us/windows/win32/fwp/best-practices). Dynamic grants alone would disappear on crash; the work-port block must remain fail-closed.
- [Named-pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), [restricted tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens) and [service SIDs](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info).
- [DPAPI scope](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata). User-scoped DPAPI wrapping does not make an active Rust X25519 key non-exportable or prove hardware backing.
