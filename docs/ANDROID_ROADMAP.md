# ANDROID-001 roadmap

Status: development foundation, no stable release. Baseline `bf46cb6`; full REV-009 remains FAIL and REV-009-R2 paused. The physical server and existing virtual polygon were not touched.

| Substage | Delivered | Remaining for acceptance |
| --- | --- | --- |
| 001.1 portability | client/server dependency map and cryptographic limits | audit all transitive Android native dependencies for optional profiles |
| 001.2 mobile client layer | bounded shared carrier, owned PTY, API 27 safe UDP entropy | remove unused server modules from mobile library; robust registry cancellation |
| 001.3 Android/JNI | Kotlin/Gradle app, three ABI libraries, coarse JNI, API 27 launch | automated JNI lifecycle and process-death tests |
| 001.4 profiles/connect | encrypted Keystore-wrapped app state, explicit dual pins, SPA/Noise/LOGIN/RESUME through existing Client | physical enrollment, key-change rejection and wrong-password tests against isolated YRL server; remove long-lived Kotlin secret Strings |
| 001.5 terminal | PTY open/read/write/resize, Termux ANSI parser, keyboard shortcuts | proper styled terminal view, input modifiers, scroll/cursor acceptance, remote end-to-end test |
| 001.6 files | SAF document selection, private staging, existing PUT/GET and hash/resume | transfer progress, per-operation cancellation, download size cap, end-to-end resume tests |
| 001.7 acceptance | three ABI builds, debug APK, API 27 launch/JNI identity/state test, targeted Linux tests | isolated server connection, memory during session, network transitions, security review |

## Next implementation sequence

1. Build an isolated local Gatekeeper/Executor test server in a disposable namespace or container. Never point automated tests at the physical host or existing polygon. Exercise enrollment, both pins, login rejection, RESUME and terminal/file streams.
2. Replace the Activity-owned session with an app-scoped lifecycle controller and bounded worker operations. Disconnect explicitly on backgrounding unless a reviewed foreground-service design is added.
3. Add operation handles to Rust so file progress, speed and cancellation come from actual protocol work. Preserve hash verification and partial-file guarantees.
4. Integrate a proper Termux terminal renderer or equivalent Apache-2.0 view without spawning a local shell or copying untrusted escape sequences into Logcat.
5. Harden the Keystore transaction and key lifecycle. Test hardware versus software status on physical devices, process death, backup exclusion and lost-key recovery by re-enrollment.
6. Repeat Android API 27, current API, arm64 and armv7 runtime acceptance, performance measurements and independent security review. Only then consider a stable release.
