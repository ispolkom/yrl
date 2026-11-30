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
| JNI active-session lifecycle | PASS (API 27) | isolated server: connect, PTY, file operations and disconnect; lifecycle across Activity destruction remains NOT RUN |
| Wrong Gatekeeper/Executor pins | PASS (API 27) | both independently altered pins rejected before login in `LabInstrumentation` |
| Wrong account/password | PASS (API 27) | deliberately wrong password rejected; unknown account separately NOT RUN |
| Noise/LOGIN/RESUME | PASS (API 27) | authenticated session against fresh single-process fixture; forced TCP cut through localhost proxy, PTY output after RESUME and RESUME counter > 0 |
| SPA | NOT RUN | isolated fixture does not expose the existing SPA listener; client uses the existing `Knock` path |
| Wi-Fi/mobile handover | BLOCKED | emulator has no real cellular/Wi-Fi handover topology |
| Terminal PTY input/output and resize | PASS (API 27) | command echo, output and 30×100 resize against isolated server |
| ANSI rendering and interactive keyboard | NOT RUN | Termux emulator integration compiles and launches; visual rendering and modifier input need interactive device review |
| File PUT/GET and hash | PASS (API 27) | 128 KiB upload, download and byte equality against isolated server |
| Async transfer progress and cancel | PASS (API 27) | JNI status reached 131072/131072; separate 32 MiB upload was cancelled with state -2 |
| Transfer resume after interruption | NOT RUN | existing Rust protocol retained; no controlled mid-file interruption checked on Android |
| Storage Access Framework UI | NOT RUN | upload/download document picker and copy path require interactive Android review |
| Startup memory | PASS (measurement) | API 27 emulator `dumpsys meminfo`: 13,937 KiB PSS before identity generation; 16,666 KiB after identity |
| Active-session memory | PASS (measurement) | API 27 emulator during authenticated PTY/RESUME instrumentation: 12,759 KiB PSS; headless instrumentation process, so not representative of full visible UI |
| APK size | PASS (measurement) | debug APK 11,307,399 bytes (`stat`); three native ABIs packaged |
| Permissions | PASS (static) | `aapt dump badging`: only `android.permission.INTERNET` |
| Linux targeted regressions | PASS | `cargo test -p yrl --test terminal --test routes --test files --test udp`: 38/38 |
| Full Linux workspace | PASS with 1 environment exclusion | `cargo test --workspace -- --skip encrypted_recovery_rotation_revocation_and_legacy_migration`: 586 passed, 0 failed, 9 ignored, 1 filtered |

The unfiltered workspace run failed at `keylife` because the existing `yrl-gatekeeper.service` was active. That test requires stopped systemd services; none were stopped or changed for this task. The filtered rerun above passed.

The initial API 27 launch found an unavailable strong `getrandom` symbol. The direct `libc::getrandom` UDP call was replaced with `OsRng`; the subsequent library loaded and the identity flow passed. The original time/PID fallback was removed. The isolated server fixture requires an absolute helper path because the server changes the helper's working directory before exec. The test records boolean results and numeric error codes only; lab passwords and keys remain outside the repository.

The final isolated API 27 instrumentation run returned `INSTRUMENTATION_CODE: 0`: all protocol checks, including progress, cancellation and RESUME after a forced TCP cut, were `true`. An earlier repeat against a used fixture returned `-1` because the server's deliberate handshake throttle rejected further attempts after repeated wrong-pin tests. Each complete rerun uses fresh server state. The later forced-cut run succeeded on fresh state.

## Security and release gate

No automatic pin replacement or crypto-profile downgrade was added. Profile storage uses an Android Keystore AES-GCM wrapping key, and `KeyInfo` controls the hardware-backed label. This does **not** make YRL's exportable X25519 key hardware-protected in use. The current Kotlin JSON/`String` lifetime, foreground Activity lifecycle limits, incomplete visual terminal/SAF review, untested SPA and mid-file transfer resume keep ANDROID-001 below stable-release acceptance. The full REV-009 FAIL and paused R2 status are unaffected.
