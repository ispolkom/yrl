# YRL Android development build

This is a debug prototype, not a stable release. It uses the existing Rust client protocol. A new device must be authorized by the existing YRL enrollment procedure before it can log in.

## Build

Install JDK 17, Android SDK platform 35/build-tools 35, Android NDK 27.2.12479018, and Rust targets for arm64, armv7 and x86_64. From the repository root:

```sh
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
android/build-native.sh
ANDROID_HOME="$ANDROID_HOME" android/gradlew -p android assembleDebug
```

Output: `android/app/build/outputs/apk/debug/app-debug.apk`. Native `.so` files and APKs are generated locally and ignored by Git. The Gradle wrapper pins 8.9. The build resolves the Termux terminal-emulator 0.118.0 AAR from JitPack. No signing secret or release keystore is in the repository.

## Install

```sh
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n org.yrl.android/.MainActivity
```

The debug APK uses Android's local debug signing key. On first launch generate a device identity, record its public key, authorize it using the existing YRL server enrollment flow, then add a server with independently verified Gatekeeper and Executor pins. No trust-on-first-use step exists. The server profile's TCP, UDP and SPA ports are explicit; zero disables optional UDP or SPA. Deleting a profile never changes server keys.

The app requires Android 8.1/API 27 or newer. It requests only `INTERNET`; SAF grants individual files. Backups and device transfers of app data are disabled. Rotation currently ends active sessions. The isolated API 27 protocol test has passed; interactive UI, physical-device and security acceptance remain open.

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
ANDROID_HOME="$ANDROID_HOME" android/gradlew -p android assembleDebugAndroidTest
export YRL_ADB_SERIAL=emulator-5554 # replace with the new isolated AVD's serial
adb -s "$YRL_ADB_SERIAL" install -r android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$YRL_ADB_SERIAL" shell am instrument -w org.yrl.android.test/org.yrl.android.LabInstrumentation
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
adb -s "$YRL_ADB_SERIAL" shell am instrument -w org.yrl.android.test/org.yrl.android.LabInstrumentation
adb -s "$YRL_ADB_SERIAL" shell run-as org.yrl.android cat files/lab-result.json
```

The fixture refuses an existing state directory, binds localhost only, generates fresh server keys and a random test password, and keeps its config outside Git with mode 0600. Instrumentation removes the in-app config after each run and returns `INSTRUMENTATION_CODE: -1` if a boolean check fails. Inspect the JSON result as well. Repeated wrong-pin runs can activate the server's handshake throttle; use a fresh fixture directory for a new full run. For a controlled RESUME test, run `tools/android_lab_proxy.py 22667 22666`, copy the config with port 22667, run instrumentation with `-e pause_ms 20000`, wait for `files/lab-connected`, then send `SIGUSR1` to the proxy process. Stop the fixture, proxy and AVD after testing.
