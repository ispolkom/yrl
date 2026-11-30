# ANDROID-001 acceptance record

Date: 2026-11-30. Debug/development artifact only. `PASS` below means the specific check was run; it is not Android-client acceptance. No production server, key, firewall, service or existing virtual polygon was changed.

| Check | Result | Evidence / limit |
| --- | --- | --- |
| Rust arm64-v8a build | PASS | `android/build-native.sh`, NDK 27.2.12479018, `aarch64-linux-android` |
| Rust armeabi-v7a build | PASS | same script, `armv7-linux-androideabi` |
| Rust x86_64 build | PASS | same script, `x86_64-linux-android` |
| Optional PQ and OPAQUE arm64 checks | PASS (compile only) | `cargo check -p yrl_mobile --target aarch64-linux-android --features yrl/pq-hybrid` and separately `yrl/opaque-rfc9807`; neither feature is enabled in the APK |
| APK build | PASS | `android/gradlew -p android assembleDebug`, SDK 35, minSdk 27 |
| APK install and launch | PASS | isolated API 27 x86_64 AVD `yrl_api27`; `adb install`, `am start`, process alive |
| JNI identity generation and public-key derivation | PASS | API 27 UI action, encrypted `state.bin` created, process remained alive |
| Keystore state reopen after process restart | PASS | `am force-stop` then `am start`; same profile state reopened |
| JNI active-session lifecycle | NOT RUN | no isolated YRL server session |
| Wrong Gatekeeper/Executor pins | NOT RUN | needs isolated server and enrolled test device |
| Wrong account/password | NOT RUN | needs isolated server |
| SPA/Noise/LOGIN/RESUME | NOT RUN | needs isolated server and controlled network faults |
| Wi-Fi/mobile handover | BLOCKED | emulator has no real cellular/Wi-Fi handover topology |
| Terminal PTY input/output and ANSI rendering | NOT RUN | no remote PTY test; text projection lacks full styling |
| File PUT/GET, cancel, resume | NOT RUN | no isolated remote test; operation cancellation not implemented |
| Startup memory | PASS (measurement) | API 27 emulator `dumpsys meminfo`: 13,937 KiB PSS before identity generation; 16,666 KiB after identity |
| Active-session memory | BLOCKED | no isolated active session |
| APK size | PASS (measurement) | debug APK 11,153,791 bytes (`stat`); three native ABIs packaged |
| Permissions | PASS (static) | `aapt dump badging`: only `android.permission.INTERNET` |
| Linux targeted regressions | PASS | `cargo test -p yrl --test terminal --test routes --test files --test udp`: 38/38 |
| Full Linux workspace | PASS with 1 environment exclusion | `cargo test --workspace -- --skip encrypted_recovery_rotation_revocation_and_legacy_migration`: 586 passed, 0 failed, 9 ignored, 1 filtered |

The unfiltered workspace run failed at `keylife` because the existing `yrl-gatekeeper.service` was active. That test requires stopped systemd services; none were stopped or changed for this task. The filtered rerun above passed.

The initial API 27 launch found an unavailable strong `getrandom` symbol. The direct `libc::getrandom` UDP call was replaced with `OsRng`; the subsequent library loaded and the identity flow passed. The original time/PID fallback was removed.

## Security and release gate

No automatic pin replacement or crypto-profile downgrade was added. Profile storage uses an Android Keystore AES-GCM wrapping key, and `KeyInfo` controls the hardware-backed label. This does **not** make YRL's exportable X25519 key hardware-protected in use. The current Kotlin JSON/`String` lifetime, incomplete session/transfer cancellation, terminal display limits and missing server end-to-end tests keep ANDROID-001 below stable-release acceptance. The full REV-009 FAIL and paused R2 status are unaffected.
