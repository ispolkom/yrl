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
| `server.rs`, `executor.rs`, `broker.rs`, `gatenet.rs`, `firewall.rs`, `cgroup.rs`, `sandbox.rs`, `pty.rs` | Linux services, nftables, namespaces, PTY, systemd environment | excluded from Android library |
| `bin/yrl.rs` and other binaries | terminal, process and Linux path assumptions | replaced by Kotlin UI; binaries never packaged |
| `yrl_link`, `key_root` | separate legacy/link and key lifecycle code; filesystem and TLS native dependencies | not needed by the current `yrl::client` path; no duplicate mobile stack |

The current `yrl` library exports both client and Linux server modules. A dedicated Android-facing Rust crate depends on `yrl`; moving the shared pieces into client-safe modules and gating Linux modules is required before an Android target can link. The first compiler probe is blocked by missing Android NDK `aarch64-linux-android-clang` in this environment. Rust std targets are installed, but that does not prove Android build support.

## Cryptography and local keys

The production baseline is classical `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`0x00010001`) for each server role. `crypto-profiles`, `pq-hybrid`, `opaque-rfc9807`, `hybrid-signatures`, `fido2`, and `tpm2` are default-off in `Cargo.toml`. PQ dependencies are Rust implementations in principle, but Android cross compilation, interoperability, runtime cost and Stage 8 acceptance are unverified. FIDO2 hardware access and TPM 2.0 Linux TSS are not Android backends. A server requiring an unavailable profile must fail closed. No fallback from profile negotiation or OPAQUE to legacy LOGIN is allowed.

Android Keystore cannot directly perform the existing X25519 Noise static-key operation on all API 27 devices. The practical API 27 design is a per-install, non-exportable Android Keystore AES-GCM wrapping key protecting an exportable X25519 private key at rest. A wrapped key is unwrapped into zeroizing Rust memory only while connecting and cleared after session close. Hardware-backed status is reported only after `KeyInfo` confirms it for that key; software Keystore remains a supported but explicitly weaker case. Android backup excludes the encrypted key blob, wrapping metadata, pins and high-water state together. Loss of the wrapping key means re-enrollment, not an insecure recovery fallback. A later StrongBox backend is optional on devices that actually support it. Exact Android Keystore AEAD AAD, transaction/rotation and memory exposure need device validation before acceptance.

## JNI and lifecycle

One Rust runtime owns a bounded session registry. Handles have monotonically increasing identifiers and explicit close. Native calls validate lengths and UTF-8, never retain Java local references across calls, and translate errors to redacted codes. Password bytes are copied once into a zeroizing Rust buffer, then Kotlin clears its input array; neither layer logs them. PTY output is delivered in bounded chunks. Packet-by-packet JNI is forbidden. A destroyed Activity must not own the native session; an app-scoped controller holds it, closes on explicit disconnect, and process death releases sockets. On network changes the existing client route manager and RESUME rules apply; Android only notifies the controller and updates UI. Background sessions need an explicit foreground-service policy and notification before being enabled; the initial client stops active sessions when app leaves foreground.

SAF grants access to selected documents only. Uploads are staged in app-private storage because the current protocol hashes and seeks local paths. Downloads are verified in private storage and copied to a selected SAF destination only after hash validation. Staging is bounded by available private space and cleaned on cancellation. Large file copying and progress callbacks are future work, not claims of completed transfer UX.

## Terminal and Android dependencies

Use a maintained Android terminal emulator library only after license and API 27 compatibility are verified. The initial implementation can expose PTY bytes through the Rust bridge but must not claim ANSI terminal acceptance until rendering, keyboard and resize are tested. AndroidX and Kotlin dependencies must be pinned, with `minSdk = 27`; no version bump without an explicit blocker record. Required permission is `INTERNET` only for foreground operation. No WebView, analytics, telemetry, all-files access, network listener or background service is part of this stage.

## Build and trust boundaries

Build three Rust targets: `aarch64-linux-android` → `arm64-v8a`, `armv7-linux-androideabi` → `armeabi-v7a`, `x86_64-linux-android` → `x86_64`. Android NDK clang and SDK platform/build-tools are required. Gradle packages the resulting `libyrl_mobile.so`; the APK must be measured with `stat` after a real build. Emulator or physical device is required for launch, JNI lifecycle, network, memory, terminal and transfer acceptance. The Debian physical server and existing virtual polygon are outside the test boundary.
