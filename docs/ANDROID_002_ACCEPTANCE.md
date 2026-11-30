# ANDROID-002 acceptance record

Status: development debug build. Full REV-009 remains **FAIL**. This record distinguishes the API 27 x86_64 emulator and disposable network namespace from a physical smartphone and the installed Debian server. No production host, system firewall, service, key or existing VM was changed.

## Verified in the isolated lab

| Check | Result | Evidence and scope |
| --- | --- | --- |
| nftables DROP before SPA | PASS | Real `NftBackend<RealRunner>` in a disposable user/network namespace; direct work-port TCP timed out and the allowed set was empty. |
| Malformed SPA | PASS | UDP request received no response; no temporary allowance. |
| Authorized SPA and expiry | PASS | API 27 Android instrumentation connected through the existing SPA/Noise path; nft timeout set admitted `127.0.0.1 . 22666` for 3 seconds, then work-port access without a new SPA failed. |
| Wrong Gatekeeper and Executor pins | PASS | Both independently changed pins failed. No automatic replacement. |
| Wrong password | PASS | Existing LOGIN refused it. |
| SPA reconnect | PASS | Fresh SPA reopened a connection after expiry in the full isolated run. |
| Directory larger than 512 entries | PASS | 513-entry fixture returned an explicit `!LIMIT`; the UI reports that it cannot display this directory and never shows a partial list as complete. Pagination is not implemented. |
| Non-UTF-8 filename | PASS | Raw `fffe` name survived LIST and GET through byte-array JNI paths; downloaded content matched. UI displays such a name as hex. |
| File operations | PASS | JNI mkdir, canonical directory, rename, delete, PUT/GET hash, progress and cancellation against isolated server. |
| SAF download and upload through UI | PASS (emulator) | Selected raw-name file from visible file browser, saved it through `ACTION_CREATE_DOCUMENT`, reopened the saved document through `ACTION_OPEN_DOCUMENT`, and uploaded it. Both 8-byte files matched SHA-256 `4668c06ab5f8ecdc4d07ec993cf691e65153b6d20811337c0b13d7ccda224fc8`. |
| Large-directory and raw-name UI | PASS (emulator) | Visible 513-entry directory showed the explicit limit without entries; a non-UTF-8 name appeared as `0xfffe` and its Download action worked. |
| Terminal protocol | PASS | PTY open, write, output and resize. A forced TCP cut on the working port produced a server RESUME event and the subsequent PTY command completed. |
| Terminal UI command | PASS (emulator) | Through the visible Android input field, `echo ANDROID_UI_OK` appeared and returned the expected output in the Termux ANSI renderer. |
| Visible Ctrl+C and keyboard | PASS (emulator) | Fixed extra-key bar remained visible while IME was open. Tapping `^C` interrupted a running `sleep 30` and returned the shell prompt. IME appearance/hide was exercised. |
| Other terminal controls | PASS (emulator, scoped) | `^Z` stopped a running job; Tab completed `ech` to `echo`; Up/Down recalled and cleared command history; Left inserted a character mid-line and Right moved the cursor as expected; a full-screen `vi` session accepted Esc and exited; `^D` ended the shell and the UI reported `Terminal ended`. CTRL+c interrupted a job and ALT+b moved back one word. Cyrillic output `Привет` rendered correctly. |
| Background and rotation | PASS (emulator, limited) | Home and return retained PID and terminal. Rotation to landscape and back retained the same PID and PTY; `echo ROTATE_OK` returned output afterward. The scroll viewport needed manual repositioning after rotation. |
| Mid-file cut, resume and final hash | PASS (emulator) | A TCP cut was delivered after partial progress on a 32 MiB PUT; JNI status reached success and the server file SHA-256 matched 32 MiB of expected zero bytes (`83ee47245398adee79bd9c0a8bc57b821e92aba10f5f9ade8a5d1fae4d8c4302`). |
| Android API 27 debug APK | PASS | Built and launched on isolated x86_64 AVD. Three ABI native libraries are packaged. |
| Size and memory | MEASURED | Final debug APK 11,413,966 bytes, SHA-256 `b4d33ae8ab2a77b4ecb43c77150dd5205e478f6b1c8850d16bb7a28032d4f017`; 16,043 KiB PSS on visible Servers screen and 26,936 KiB PSS with visible authenticated terminal (`dumpsys meminfo`, API 27 x86_64 emulator). These are emulator observations, not physical-device budgets. |
| Linux workspace regression | PASS with exclusion | 586 passed, 0 failed, 9 ignored, one filtered. The unfiltered run stopped at the known `keylife` test that requires stopping `yrl-gatekeeper.service`; the service was not touched. |

The first controlled-cut run was invalid because its namespace process had ended between sessions; a second attempt used a different TCP port, which SPA correctly did not authorize. The valid PTY run used a fresh namespace and cut the same working port. Its PTY RESUME checks passed. Its final reconnect check failed with `WrongProgram` while the Rust workspace was being rebuilt; that single run is not counted as a complete PASS. After the rebuild, a fresh fixture passed every instrumentation check, including mid-file cut and the final SPA reconnect (`INSTRUMENTATION_CODE: 0`).

## Remaining acceptance work

| Check | Result | Reason |
| --- | --- | --- |
| Exact installed physical-server DEB runtime compatibility | NOT RUN | The local `0.0.1+git39687a8.bsi2-1` package and provenance were inspected. `wire.rs`, `session.rs`, `spa.rs`, `fsops.rs` and `gatenet.rs` have no committed diff between its base `39687a8` and this line, but the exact package was not run against Android. The physical host is deliberately untouched. |
| Cyrillic input | NOT RUN | Cyrillic output passed. The emulator's ADB text injection did not produce Cyrillic input through its IME; test with a Russian hardware or soft keyboard on a physical phone. |
| Screen lock and process death | PARTIAL | Emulator power-key exercise launched an unrelated Camera permission dialog; after returning to YRL the PID and terminal remained. A clean lock/unlock and process-death recovery were not proven. |
| Real Wi-Fi/LTE handover and arm64/armv7 runtime | BLOCKED | Require physical Android devices and a controlled network. Emulator results cannot substitute. |
| Hardware-backed Keystore | BLOCKED | Requires device-specific `KeyInfo` evidence; software wrapping is supported without claiming hardware protection. |

The X25519 private key is exportable in the app process and represented in Kotlin JSON as a `String`. Android Keystore AES-GCM wraps the persisted state; it does not make the active X25519 key non-exportable. `allowBackup=false` and extraction rules exclude app data. The app requests only `INTERNET`, has no analytics or background service, and does not print passwords or private keys to Logcat. Plaintext byte arrays are cleared where possible; Java/Kotlin strings and UI text have runtime-managed lifetimes.

A read of emulator Logcat did not contain the isolated test password, and the delivered APK did not contain that password or `lab-config.json`. This is a scoped negative check, not a proof that every future exception path is secret-free.

No stable release or REV-009 closure follows from these checks.
