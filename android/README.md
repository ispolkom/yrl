# YRL Android development build

This is a debug prototype, not a stable release. It uses the existing Rust client protocol. A new device must be authorized by the existing YRL enrollment procedure before it can log in.

## Build

Install JDK 17, Android SDK platform 35/build-tools 35, Android NDK 27.2.12479018, and Rust targets for arm64, armv7 and x86_64. From the repository root:

```sh
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
android/build-preview.sh /path/to/new-preview-directory legacy
```

Output: the requested directory contains `yrl-preview-debug.apk`, `SHA256SUMS` and per-ABI `NATIVE-SHA256SUMS`. The script requires Rust 1.96.0 and NDK 27.2.12479018, uses Cargo.lock and checks each library packaged in the APK. Choose `legacy`, `negotiated` or `pq` explicitly; a matching runtime capability check on Android is still required before acceptance. Native `.so` files and ordinary build APKs are generated locally and ignored by Git. The separate ANDROID-002 debug delivery is in `dist/android-002/`. The Gradle wrapper pins 8.9. The build resolves the Termux terminal-emulator and terminal-view 0.118.0 AARs from JitPack. No signing secret or release keystore is in the repository.

For a local runtime check, build `:app:assembleDebugAndroidTest` (the default
`capabilities` runner), install both exact APKs, then run
`adb shell am instrument -w org.yrl.android.test/org.yrl.android.CapabilitiesInstrumentation`.
The result includes the runtime ABI, JNI core JSON and SHA-256 of that ABI's
library entry in the installed APK. Repeat on each supported ABI; packaging
alone does not prove execution.

The network fixture is opt-in: build with `-PyrlTestMode=lab`, copy that
test APK to a separate file before rebuilding the capabilities APK, and run
the lab runner under `org.yrl.android.testlab`. Each test APK contains one
runner. On a device that already has YRL installed, use
`-PyrlIsolatedApp=true` consistently for both the debug app and its test
APKs. It adds the `.bsilab` suffix to the debug app and both test package
names, leaving the installed YRL profile and the release application ID alone.

## Install

```sh
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n org.yrl.android/.MainActivity
```

The debug APK uses Android's local debug signing key. On first launch generate a device identity, record its public key, authorize it using the existing YRL server enrollment flow, then add a server with independently verified Gatekeeper and Executor pins. No trust-on-first-use step exists. The server profile's TCP, UDP and SPA ports are explicit; zero disables optional UDP or SPA. Deleting a profile never changes server keys.

The app requires Android 8.1/API 27 or newer. It requests only `INTERNET`; SAF grants individual files. Backups and device transfers of app data are disabled. The Activity handles orientation and screen-size changes without deliberately closing the session, but rotation with the keyboard open still needs reliable UI acceptance. See [ANDROID-002 acceptance](../docs/ANDROID_002_ACCEPTANCE.md).

## Branded startup

The Android system owns the starting window. API 27–30 uses a centered square
logo on the Node dark surface; API 31+ uses the platform
[splash screen](https://developer.android.com/develop/ui/views/launch/splash-screen)
and the existing padded launcher foreground. Both use the same un-tinted YANDI
asset as the main UI. The app immediately restores the normal Activity theme;
there is no separate Activity, timer or change to enrollment or login.

Acceptance requires a cold start from the launcher on API 27–30 and API 31+.
Observe the real starting window without extending it, then verify that the
normal server screen appears and the selected light/dark styling is unchanged.
The resource compiler alone cannot establish what an Android device displayed.

## Isolated emulator

Create an AVD in a separate directory, never reusing an existing virtual polygon:

```sh
export ANDROID_AVD_HOME=/tmp/yrl-android-lab/avd
mkdir -p "$ANDROID_AVD_HOME"
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" 'emulator' 'system-images;android-27;default;x86_64'
echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd -n yrl_api27 -k 'system-images;android-27;default;x86_64'
"$ANDROID_HOME/emulator/emulator" -avd yrl_api27 -no-window -no-audio -no-snapshot -gpu swiftshader_indirect
```

Use `adb devices` to identify the new emulator. Set `YRL_ADB_SERIAL` to that device's serial; the examples below must never target an existing virtual polygon. No physical server address, password or private key belongs in scripts or test logs.

## Disposable protocol test

Build the test fixture and Android instrumentation APK. Use only a new local state directory and a disposable AVD:

```sh
cargo build -p yrl --bin yrld --example android_lab_server
ANDROID_HOME="$ANDROID_HOME" android/gradlew -p android assembleDebugAndroidTest -PyrlTestMode=lab
export YRL_ADB_SERIAL=emulator-5554 # replace with the new isolated AVD's serial
adb -s "$YRL_ADB_SERIAL" install -r android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$YRL_ADB_SERIAL" shell am instrument -w org.yrl.android.testlab/org.yrl.android.LabInstrumentation
```

The first instrumentation run creates a test identity when none exists and writes its **public** key to `files/lab-public.txt`; its result is `identity_bootstrapped`. Copy only that public key to a temporary host file, then launch a fresh fixture:

```sh
adb -s "$YRL_ADB_SERIAL" shell run-as org.yrl.android cat files/lab-public.txt > /tmp/yrl-client-public.txt
read -r YRL_CLIENT_PUBLIC < /tmp/yrl-client-public.txt
./target/debug/examples/android_lab_server /tmp/yrl-android-test-state "$YRL_CLIENT_PUBLIC" 22666 ./target/debug/yrld
```

In another terminal, provide the generated test configuration to the app privately and run the test:

```sh
adb -s "$YRL_ADB_SERIAL" shell 'run-as org.yrl.android sh -c "umask 077; cat > /data/data/org.yrl.android/files/lab-config.json"' < /tmp/yrl-android-test-state/lab-config.json
adb -s "$YRL_ADB_SERIAL" shell am instrument -w org.yrl.android.testlab/org.yrl.android.LabInstrumentation
adb -s "$YRL_ADB_SERIAL" shell run-as org.yrl.android cat files/lab-result.json
```

The fixture refuses an existing state directory, binds localhost only, generates fresh server keys and a random test password, and keeps its config outside Git with mode 0600. Instrumentation removes the in-app config after each run and returns `INSTRUMENTATION_CODE: -1` if a boolean check fails. Inspect the JSON result as well. Repeated wrong-pin runs can activate the server's handshake throttle; use a fresh fixture directory for a new full run. For a controlled **non-SPA** RESUME test, run `tools/android_lab_proxy.py 22667 22666`, copy the config with port 22667, run instrumentation with `-e pause_ms 20000`, wait for `files/lab-connected`, then send `SIGUSR1` to the proxy process. Stop the fixture, proxy and AVD after testing. Use the same-port namespace proxy below for SPA plus RESUME.

## Isolated SPA and nftables

On a host that allows unprivileged user/network namespaces and has `nft`, `socat` and `nsenter`, create a **new** fixture state directory and launch the SPA variant inside its own namespace. This changes nftables only inside that disposable namespace. Do not reuse the physical server or existing VM state. The namespace process must stay alive for the test.

```sh
unshare -Urn sh -c 'PATH=/usr/sbin:/sbin:$PATH; export PATH; ip link set lo up; exec target/debug/examples/android_lab_server /tmp/yrl-android-spa-new "$1" 22666 target/debug/yrld --spa 22668 3' sh "$YRL_CLIENT_PUBLIC"
```

In a second terminal, set `YRL_NAMESPACE_PID` to that fixture process's PID and run `python3 tools/android_spa_namespace_proxy.py "$YRL_NAMESPACE_PID" 22666 22668`. This binds only host loopback for the AVD's `10.0.2.2` route. Check the namespace's `nft list table inet yrl` and verify work-port DROP before SPA. The proxy preserves the same working port because SPA authorizes that port; changing the proxy's port invalidates the test. Its `SIGUSR1` handler closes active TCP streams for RESUME tests. `YRL_LAB_TCP_DELAY_MS=3` can slow a disposable file-transfer test; it must not be used for performance measurements. Copy only the fresh fixture's mode-0600 `lab-config.json` into the app-private test directory, run instrumentation, and remove all temporary fixtures afterward.

The exact packaged Debian server and physical Wi-Fi/LTE remain separate acceptance checks. The namespace fixture proves Android interoperability with the current source implementation and real nftables rules, not with a deployed host.

### Local file selection preview (EXPERT-014)

The Servers screen opens a separate non-exported “Local files (offline)”
activity using the system `ACTION_OPEN_DOCUMENT` picker, requested local-only
with temporary read permission, up to 64 explicit documents. Provider handling
of LOCAL_ONLY is outside YRL. The list reads display name and optional size
metadata and does not infer a filesystem path from a content URI. A selected
row may be explicitly read for SHA-256 (up to 512 MiB, fixed 64 KiB buffer,
known size must match, cancellation/IO error yields no digest); no file writes,
transfer, NativeBridge, or retained URI grant. The existing manual digest
comparison is separate. Cancelled/malformed choices retain completed selection;
configuration recreation retains the completed temporary selection and query
in memory, stops active lookup/hash, and preserves a pending explicit picker.
Process death retains only a pending-picker flag, no names/URIs/digest. Closing
clears local memory; no auto-retry. All controls use a single scroll container
and RU/EN resources for the local screen. Actual document provider behaviour,
rotation, resize, picker and rendering still require installed validation.
No claim of a bidirectional file manager or remote transfer.

### Desktop illustration (EXPERT-014 preview)

A separate non-exported screen reachable through “Desktop illustration
(offline)” in Servers. It contains only embedded shapes/text; initial state
is stopped, “Show illustration” is explicit, aspect ratios are 16:9, 4:3 and
9:16, with fit and a Stop control. Leaving or recreating the Activity stops
the illustration. The no-connection indicator never changes. It adds no
permissions, screen capture, clipboard, input control, session or network
data path. This is not a remote desktop. Native rendering requires installed
Android validation.

### Local SHA-256 comparison

A non-exported screen reachable without connecting. Enter two checksums
manually and press Compare. Exactly 64 ASCII hex, allowing outer ASCII
whitespace and case differences; filenames, inner whitespace and lookalike
Unicode characters are rejected. Editing either input invalidates a prior
result. Clear is explicit, text is not saved across Activity recreation.
Only text comparison, not file hashing, transfer verification or authenticity.
Native Android rendering must be tested separately.

In the local file name preview, “Compare SHA-256 (manual)” opens the existing
manual comparison screen only when name lookup/picker is idle. No URI,
name, provider metadata, file data or session identity is passed.

The separate local name preview supports a literal, case-insensitive
NFC name filter and visible/total count. Only the already returned display
names are filtered, with platform Unicode case mapping, never a new provider
query. A new accepted selection or Clear resets the filter; cancelling or
refusing a picker leaves the previous list and filter intact.

Local name preview renders controls and isolated UTF-16 surrogates as
`⟦U+XXXX⟧` and doubles a literal `⟦`. Missing or shortened names carry an
explicit annotation; they do not prove file identity. Ordinary square
brackets and valid Unicode are preserved. This is display-only, with
standalone JVM model evidence, not installed-device acceptance.
