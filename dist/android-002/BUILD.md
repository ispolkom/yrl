# ANDROID-002 debug APK

Source: `main` through `027778a` (ANDROID-002 source commits `73b0dca`, `027778a`). Baseline: `257278da1ec33aaa53ef9c57949a292391b9809b`. This is a development artifact, not a stable release.

Build environment used: Rust 1.96.0, JDK 17, Android SDK platform/build-tools 35, NDK 27.2.12479018 and Gradle wrapper 8.9. Android application `minSdk=27`, `targetSdk=35`. Native libraries are packaged for arm64-v8a, armeabi-v7a and x86_64. The only requested permission is `INTERNET`.

From the repository root, with the three Rust Android targets installed:

```sh
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
android/build-native.sh
ANDROID_HOME="$ANDROID_HOME" android/gradlew -p android :app:assembleDebug
cp android/app/build/outputs/apk/debug/app-debug.apk dist/android-002/yrl-android-002-debug.apk
cd dist/android-002 && sha256sum yrl-android-002-debug.apk > SHA256SUMS
```

The Gradle build resolves Termux terminal-emulator and terminal-view 0.118.0 (Apache 2.0) from JitPack; a fresh build needs dependency access or a populated cache. Debug signing uses the builder's local Android debug key. A rebuild with a different debug key will have a different APK SHA-256 even when the source matches. No signing private key is in this delivery.

Delivered APK: 11,413,966 bytes; SHA-256 `b4d33ae8ab2a77b4ecb43c77150dd5205e478f6b1c8850d16bb7a28032d4f017`. Verify with `sha256sum -c SHA256SUMS` inside this directory. The isolated API 27 test and limitations are recorded in [the acceptance matrix](../../docs/ANDROID_002_ACCEPTANCE.md).
