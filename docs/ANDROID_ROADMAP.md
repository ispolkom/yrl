# ANDROID-001 roadmap

Status: development foundation, no stable release. Baseline `bf46cb6`; full REV-009 remains FAIL and REV-009-R2 paused. The physical server and existing virtual polygon were not touched.

| Substage | Delivered | Remaining for acceptance |
| --- | --- | --- |
| 001.1 portability | client/server dependency map and cryptographic limits | audit all transitive Android native dependencies for optional profiles |
| 001.2 mobile client layer | bounded shared carrier, owned PTY, API 27 safe UDP entropy | remove unused server modules from mobile library; robust registry cancellation |
| 001.3 Android/JNI | Kotlin/Gradle app, three ABI libraries, coarse JNI, API 27 launch and isolated server instrumented session | Activity/process-death session tests |
| 001.4 profiles/connect | encrypted Keystore-wrapped app state, explicit dual pins, Noise/LOGIN and tested RESUME through existing Client | SPA runtime test, hardware Keystore review and shorter Kotlin secret lifetime |
| 001.5 terminal | PTY open/read/write/resize against isolated server, Termux ANSI parser, input modifiers | proper styled terminal view, interactive scroll/cursor review |
| 001.6 files | SAF document selection, private staging, existing PUT/GET, tested hash, progress, speed, cancel and size cap | SAF UI review and mid-file resume test |
| 001.7 acceptance | three ABI builds, debug APK, API 27 launch, isolated server instrumented test and Linux regressions | real Wi-Fi/cellular handover, physical ABI runtime tests and security review |

## Next implementation sequence

1. Replace the Activity-owned session with an app-scoped lifecycle controller. Keep the foreground-only policy or review a foreground service before adding background sessions.
2. Integrate a styled Termux terminal renderer or equivalent Apache-2.0 view; verify scroll, cursor, ANSI styling and modifier keys interactively.
3. Test SAF document picker and partial-file resume after a controlled mid-file cut; specify cleanup of retained partials and cancel during hashing.
4. Exercise SPA, UDP route selection, real Wi-Fi/cellular handover and physical arm64/armv7 devices on isolated targets.
5. Harden Keystore transactions and key lifetime. Verify hardware versus software status, process death, backup exclusion and lost-key recovery by re-enrollment.
6. Repeat performance measurements with a visible active UI and obtain independent security review before any stable release.
