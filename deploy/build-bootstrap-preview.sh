#!/usr/bin/env bash
# Build the isolated bootstrap-only DEB; do not install anything.
set -euo pipefail
if [[ $# != 1 ]]; then echo "usage: $0 NEW-OUTPUT-DIR" >&2; exit 64; fi
out=$1
[[ $out == /* ]] || out=$PWD/$out
[[ ! -e "$out" && ! -L "$out" ]] || { echo "output already exists" >&2; exit 64; }
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
source "$root/deploy/release-source-guard.sh"
commit=$(release_source_guard "$root")
[[ $(rustc --version) == 'rustc 1.96.0 '* ]] || { echo "Rust 1.96.0 required" >&2; exit 1; }
umask 077
mkdir "$out"
out=$(cd "$out" && pwd)
target=x86_64-unknown-linux-gnu
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/cargo/registry/src --remap-path-prefix=$root=/workspace"
export CARGO_TARGET_DIR="${YRL_BUILD_TARGET_DIR:-$out/build-target}"
cargo build --offline --locked --release --jobs 2 --target "$target" --no-default-features \
    --features activation-bootstrap -p yrl --bin yrl-activation-bootstrap
release_source_guard "$root" "$commit" >/dev/null
binary="$CARGO_TARGET_DIR/$target/release/yrl-activation-bootstrap"
python3 -B tools/check_glibc_floor.py --floor 2.36 "$binary"
read -r seen clean arch lock version extra < <("$binary" build-provenance)
[[ -z "${extra:-}" && "$seen" == "$commit" && "$clean" == true && "$arch" == "$target" ]]
[[ "$lock" == "$(sha256sum Cargo.lock | cut -d ' ' -f1)" ]]
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
version="$version+git${commit:0:12}.bootstrap-preview-1"
stage="$out/stage"
place=usr/libexec/yrl/activation/bootstrap
install -d -m 0755 "$stage/DEBIAN" "$(dirname "$stage/$place")" "$stage/usr/share/doc/yrl-activation-bootstrap-preview"
# The build's umask is deliberately restrictive. The data archive's
# existing shared /usr parents must not inherit 0700 from staging.
chmod 0755 "$stage" "$stage/usr" "$stage/usr/libexec" "$stage/usr/libexec/yrl" \
    "$stage/usr/share" "$stage/usr/share/doc"
install -m 0755 "$binary" "$stage/$place"
install -m 0644 "$root/docs/REV009_COORDINATOR_BOOTSTRAP_PACKAGE.md" "$stage/usr/share/doc/yrl-activation-bootstrap-preview/README.md"
install -m 0644 "$root/LICENSE" "$stage/usr/share/doc/yrl-activation-bootstrap-preview/copyright"
printf "%s %s %s\n" "$commit" "$target" "$lock" > "$stage/usr/share/doc/yrl-activation-bootstrap-preview/BUILD-IDENTITY"
chmod 0644 "$stage/usr/share/doc/yrl-activation-bootstrap-preview/BUILD-IDENTITY"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: yrl-activation-bootstrap-preview
Version: $version
Section: admin
Priority: optional
Architecture: amd64
Maintainer: YRL preview packaging <noreply@localhost>
Depends: libc6 (>= 2.36), libgcc-s1
Description: YRL REV-009 bootstrap selector check for Debian 12
 Contains an opt-in bootstrap checker. Installs no service units, trust
 roots, coordinator slots or activation state and launches no processes.
CONTROL
chmod 0644 "$stage/DEBIAN/control"
export SOURCE_DATE_EPOCH=$(git -C "$root" show -s --format=%ct "$commit")
find "$stage" -print0 | xargs -0 touch -h -d "@$SOURCE_DATE_EPOCH"
deb="yrl-activation-bootstrap-preview_${version}_amd64.deb"
# Validate the actual generated archive before exposing the final package name.
# Retain a refused candidate without the final filename or checksum manifest.
dpkg-deb --build --root-owner-group "$stage" "$out/.candidate.deb"
python3 -B tools/verify_bootstrap_package.py "$out/.candidate.deb"
mv -- "$out/.candidate.deb" "$out/$deb"
(cd "$out" && sha256sum -- "$deb" > SHA256SUMS)
printf "Bootstrap-only preview: %s/%s\n" "$out" "$deb"
