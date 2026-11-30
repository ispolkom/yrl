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

The app requires Android 8.1/API 27 or newer. It requests only `INTERNET`; SAF grants individual files. Backups and device transfers of app data are disabled. Rotation currently ends active sessions. Remote terminal and file transfer need acceptance against an isolated server before operational use.

## Isolated emulator

Create an AVD in a separate directory, never reusing an existing virtual polygon:

```sh
export ANDROID_AVD_HOME=/tmp/yrl-android-lab/avd
mkdir -p "$ANDROID_AVD_HOME"
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" 'emulator' 'system-images;android-27;default;x86_64'
echo no | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd -n yrl_api27 -k 'system-images;android-27;default;x86_64'
"$ANDROID_HOME/emulator/emulator" -avd yrl_api27 -no-window -no-audio -no-snapshot -gpu swiftshader_indirect
```

Use `adb devices` to select the new emulator explicitly. No physical server address, password or private key belongs in scripts or test logs.
