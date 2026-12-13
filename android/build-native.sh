#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 1 ]]; then echo "usage: $0 legacy|negotiated|pq" >&2; exit 64; fi
case "$1" in
    legacy) features='' ;;
    negotiated) features='crypto-profiles' ;;
    pq) features='pq-hybrid' ;;
    *) echo "unknown feature profile" >&2; exit 64 ;;
esac
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to an installed NDK}"
root=$(cd "$(dirname "$0")/.." && pwd)
toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
grep -Eq '^Pkg.Revision = 27\.2\.12479018$' "$ANDROID_NDK_HOME/source.properties" || { echo "Android NDK 27.2.12479018 required" >&2; exit 1; }
[[ $(rustc --version) == 'rustc 1.96.0 '* ]] || { echo "Rust 1.96.0 required" >&2; exit 1; }
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
for pair in 'aarch64-linux-android arm64-v8a aarch64-linux-android27' 'armv7-linux-androideabi armeabi-v7a armv7a-linux-androideabi27' 'x86_64-linux-android x86_64 x86_64-linux-android27'; do
    read -r target abi compiler <<< "$pair"
    rustup target list --installed | grep -Fxq "$target" || { echo "missing Rust target $target" >&2; exit 1; }
    args=(build --manifest-path "$root/Cargo.toml" --release --locked --no-default-features -p yrl_mobile --target "$target")
    [[ -z "$features" ]] || args+=(--features "yrl/$features")
    env CARGO_TARGET_DIR="$root/target/android-$1-$abi" AR="${toolchain}/llvm-ar" CC="${toolchain}/${compiler}-clang" CARGO_TARGET_$(echo "$target" | tr '[:lower:]-' '[:upper:]_')_LINKER="${toolchain}/${compiler}-clang" cargo "${args[@]}"
    install -Dm644 "$root/target/android-$1-$abi/$target/release/libyrl_mobile.so" "$stage/$abi/libyrl_mobile.so"
done
for abi in arm64-v8a armeabi-v7a x86_64; do
    install -Dm644 "$stage/$abi/libyrl_mobile.so" "$root/android/app/src/main/jniLibs/$abi/libyrl_mobile.so"
    sha256sum "$root/android/app/src/main/jniLibs/$abi/libyrl_mobile.so"
done
