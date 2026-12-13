#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 ]]; then echo "usage: $0 NEW-OUTPUT-DIR legacy|negotiated|pq" >&2; exit 64; fi
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
[[ ! -e "$out" ]] || { echo "output already exists" >&2; exit 64; }
: "${ANDROID_HOME:?Set ANDROID_HOME to Android SDK 35}"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to NDK 27.2.12479018}"
command -v unzip >/dev/null
"$root/android/build-native.sh" "$2"
"$root/android/gradlew" -p "$root/android" --no-daemon :app:assembleDebug
apk="$root/android/app/build/outputs/apk/debug/app-debug.apk"
mkdir -m 0700 "$out"
out=$(cd "$out" && pwd)
for abi in arm64-v8a armeabi-v7a x86_64; do
    installed=$(sha256sum "$root/android/app/src/main/jniLibs/$abi/libyrl_mobile.so" | cut -d' ' -f1)
    packaged=$(unzip -p "$apk" "lib/$abi/libyrl_mobile.so" | sha256sum | cut -d' ' -f1)
    [[ "$installed" == "$packaged" ]] || { echo "APK ABI mismatch: $abi" >&2; exit 1; }
    printf '%s  %s\n' "$packaged" "lib/$abi/libyrl_mobile.so" >> "$out/NATIVE-SHA256SUMS"
done
install -m 0644 "$apk" "$out/yrl-preview-debug.apk"
(cd "$out" && sha256sum yrl-preview-debug.apk > SHA256SUMS)
echo "APK preview: $out. Runtime JNI capabilities and installed interoperability remain separate gates." >&2
