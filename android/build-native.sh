#!/usr/bin/env bash
set -euo pipefail
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to an installed NDK}"
root=$(cd "$(dirname "$0")/.." && pwd)
toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
for pair in 'aarch64-linux-android arm64-v8a aarch64-linux-android27' 'armv7-linux-androideabi armeabi-v7a armv7a-linux-androideabi27' 'x86_64-linux-android x86_64 x86_64-linux-android27'; do
    read -r target abi compiler <<< "$pair"
    rustup target add "$target"
    env AR="${toolchain}/llvm-ar" CC="${toolchain}/${compiler}-clang" CARGO_TARGET_$(echo "$target" | tr '[:lower:]-' '[:upper:]_')_LINKER="${toolchain}/${compiler}-clang" cargo build --manifest-path "$root/Cargo.toml" --release -p yrl_mobile --target "$target"
    install -Dm644 "$root/target/$target/release/libyrl_mobile.so" "$root/android/app/src/main/jniLibs/$abi/libyrl_mobile.so"
done
