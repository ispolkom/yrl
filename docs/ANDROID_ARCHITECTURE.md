# ANDROID-001 — architecture and portability review

Baseline: `bf46cb6153d5a17c91992f1ffa8ef4d36bb8e231` on `main`. This is an implementation plan and a record of code boundaries; it does not change REV-009 FAIL or REV-009-R2 paused status.

## Existing client boundary

`crates/yrl/src/client.rs` already owns route selection (UDP, TCP, relay), SPA before direct routes, outer Gatekeeper Noise IK, an opaque Gatekeeper tunnel, independent inner Executor Noise IK, password login, bounded link queues, session recovery through RESUME, PTY operations, and file PUT/GET. The Android app must call this code. `session.rs`, `link.rs`, `wire.rs`, `filewire.rs`, `udp.rs`, `spa.rs`, and `crypto_profile.rs` implement the same wire behavior on both platforms. Android does not get a protocol fork. JNI calls are coarse operations; Rust owns sockets, handshakes, session state and frame processing. Kotlin owns Activities, lifecycle, SAF document selection, and terminal rendering.

`Client::login` requires an explicitly pinned Executor key. Initial enrollment still requires the existing administrative enrollment ceremony; merely saving a profile does not authorize a new device. A profile must hold independently obtained 32-byte Gatekeeper and Executor pins. Key changes require explicit deletion/re-enrollment, never trust-on-first-use or silent acceptance.

## Platform coupling found

| Area | Coupling | Android treatment |
| --- | --- | --- |
| `client.rs` | path based PUT/GET and persistent profile high-water store | private staging files for SAF; profile store stays in app-private storage |
| `keys.rs` | Unix owner/mode, `O_NOFOLLOW`, Linux TPM option | Android app-private files and Keystore wrapping adapter; no TPM claim |
| `ipc.rs` | Unix socket, peer credentials, `/proc`, ownership | move `secure_tunnel` and shared tunnel constants to a transport-only module |
| `fsops.rs`, `stepup.rs`, `opjournal.rs` | server subprocesses, uid/gid, Unix files | extract shared wire codecs/constants or compile server portions only on Linux |
| `server.rs`, `executor.rs`, `broker.rs`, `gatenet.rs`, `firewall.rs`, `cgroup.rs`, `sandbox.rs`, `pty.rs` | Linux services, nftables, namespaces, PTY, systemd environment | `sandbox.rs` is gated on Android; other server modules remain compiled as a dependency but are not called by the mobile bridge |
| `bin/yrl.rs` and other binaries | terminal, process and Linux path assumptions | replaced by Kotlin UI; binaries never packaged |
| `yrl_link`, `key_root` | separate legacy/link and key lifecycle code; filesystem and TLS native dependencies | not needed by the current `yrl::client` path; no duplicate mobile stack |

The current `yrl` library exports both client and Linux server modules. `client_transport.rs` now carries the shared bounded tunnel, and `yrl_mobile` depends on `yrl` for all network behavior. Android compilation of all three target ABIs succeeded after gating Linux-only `sandbox.rs`. Further extraction would reduce unused server code in the mobile build; it is not needed for initial linking. A direct `libc::getrandom` in the UDP connection ID generator caused an API 27 load failure. It was replaced with `OsRng` without the former predictable time/PID fallback; the APK subsequently loaded on API 27. [Bionic lists `getrandom` as API 28](https://android.googlesource.com/platform/bionic/+/HEAD/docs/status.md).

## Cryptography and local keys

The production baseline is classical `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`0x00010001`) for each server role. `crypto-profiles`, `pq-hybrid`, `opaque-rfc9807`, `hybrid-signatures`, `fido2`, and `tpm2` are default-off in `Cargo.toml`. The optional `pq-hybrid` and `opaque-rfc9807` feature sets passed an arm64 Android `cargo check`, but the shipped APK enables neither, and JNI does not expose OPAQUE login or PQ selection. Runtime interoperability, cost and Stage 8 acceptance are unverified. FIDO2 hardware access and TPM 2.0 Linux TSS are not Android backends. A server requiring an unavailable profile must fail closed. No fallback from profile negotiation or OPAQUE to legacy LOGIN is allowed.

Android Keystore cannot directly perform the existing X25519 Noise static-key operation on all API 27 devices. The practical API 27 design is a per-install, non-exportable Android Keystore AES-GCM wrapping key protecting an exportable X25519 private key at rest. The encrypted app state is loaded into Kotlin JSON while the Activity exists; a secret byte copy is passed to Rust when connecting. Rust copies are zeroized on drop, but Kotlin `String` copies cannot be reliably wiped. This remains a security limitation. Hardware-backed status is reported only after `KeyInfo` confirms it for that key; software Keystore remains a supported but explicitly weaker case. Android backup excludes the encrypted key blob, wrapping metadata, pins and high-water state together. Loss of the wrapping key means re-enrollment, not an insecure recovery fallback. A later StrongBox backend is optional on devices that actually support it. Exact Android Keystore AEAD AAD, transaction/rotation and memory exposure need device validation before acceptance.

## JNI and lifecycle

One Rust runtime owns a bounded session registry. Handles have monotonically increasing identifiers and explicit close. Native calls validate lengths and UTF-8, never retain Java local references across calls, and translate errors to redacted codes. Password bytes are copied once into a zeroizing Rust buffer, then Kotlin clears its input array; neither layer logs them. PTY output is delivered in bounded chunks. Packet-by-packet JNI is forbidden. The current Activity owns the session handle and closes it on destruction or explicit disconnect; process death releases sockets. Rotation therefore disconnects. A durable app-scoped controller remains future work. On network changes the existing client route manager and RESUME rules apply; Android only notifies the controller and updates UI. Background sessions need an explicit foreground-service policy and notification before being enabled; the initial client has no background service.

SAF grants access to selected documents only. Uploads are staged in app-private storage because the current protocol hashes and seeks local paths. Downloads are verified in private storage and copied to a selected SAF destination only after hash validation. Staging is capped at 512 MiB and upload preparation checks private free space. A bounded Rust transfer control reports byte counters and supports cancellation through the existing FILE_ABORT frame; JNI polls operation status without packet callbacks. Private staging and partial files are removed after completion or error. A mid-file disconnect/resume and interactive SAF review are still open.

## Terminal and Android dependencies

The app uses Termux `terminal-emulator` 0.118.0 to parse UTF-8 and ANSI into a bounded 1000-row screen. The current `TextView` displays its text projection and does not render all terminal styling or cursor behavior. Terminal key handling and PTY resize have basic controls but lack an end-to-end server test. The [Termux maintainers identify `terminal-emulator` and `terminal-view` as Apache 2.0](https://github.com/termux/termux-app/discussions/4642); only `terminal-emulator` is used. Kotlin and Gradle dependencies are pinned, with `minSdk = 27`. Required permission is `INTERNET` only for foreground operation. No WebView, analytics, telemetry, all-files access, network listener or background service is part of this stage.

## Build and trust boundaries

Build three Rust targets: `aarch64-linux-android` → `arm64-v8a`, `armv7-linux-androideabi` → `armeabi-v7a`, `x86_64-linux-android` → `x86_64`. Android NDK clang and SDK platform/build-tools are required. Gradle packages the resulting `libyrl_mobile.so`. The API 27 emulator installed and launched the debug APK, generated a device identity through JNI and reopened encrypted state after process restart. A disposable localhost YRL server verified wrong pins/password, Noise/LOGIN, PTY, PUT/GET and RESUME after a forced TCP cut. A headless active-session memory sample was recorded. The Debian physical server and existing virtual polygon are outside the test boundary.
