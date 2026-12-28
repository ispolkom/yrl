#!/usr/bin/env bash
# Build the opt-in unsigned Linux worker; never install it or start any service.
set -euo pipefail
export LC_ALL=C
die() { echo "$1" >&2; exit 64; }
[[ $# == 1 ]] || die "usage: $0 NEW-OUTPUT-DIR"
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m -- "$1")
[[ ! -e "$1" && ! -L "$1" && ! -e "$out" && ! -L "$out" ]] ||
  die 'Output path already exists.'
case "$out/" in "$root/"*) die 'Output must be outside the source checkout.';; esac
[[ ${CARGO_TARGET_DIR:-} == /* ]] || die 'Set an absolute CARGO_TARGET_DIR.'
target=$(realpath -m -- "$CARGO_TARGET_DIR")
case "$target/" in "$root/"*) die 'Cargo target must be outside the source checkout.';; esac
[[ $(dpkg --print-architecture) == amd64 ]] || die 'Only native Debian amd64 is covered.'
[[ $(rustc +1.96.0 -vV | sed -n 's/^host: //p') == x86_64-unknown-linux-gnu ]] ||
  die 'Expected native Rust 1.96.0 for Linux x86_64 GNU.'
clean() { [[ -z $(git --no-optional-locks status --porcelain --untracked-files=all) ]]; }
cd "$root"
clean || die 'Build requires a clean YRL checkout.'
commit=$(git rev-parse --verify HEAD)
lock_sha=$(sha256sum Cargo.lock | cut -d' ' -f1)
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$commit")
version=$(python3 -B - <<'PY'
import re
import tomllib

with open("Cargo.toml", "rb") as source:
    version = tomllib.load(source)["workspace"]["package"]["version"]
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
    raise SystemExit("Unsupported preview base version")
print(version)
PY
)
version="${version}~preview+git${SOURCE_DATE_EPOCH}.${commit:0:12}"
ui_version=$version
profile=$(printenv YRL_DESKTOP_WORKER_PROFILE || printf legacy)
feature_label=default-disabled
case "$profile" in
  legacy) set -- ;;
  negotiated)
    set -- --features crypto-profiles
    feature_label=crypto-profiles
    version="$version.negotiated"
    ;;
  *) die 'YRL_DESKTOP_WORKER_PROFILE must be legacy or negotiated.' ;;
esac
triple=x86_64-unknown-linux-gnu
cargo +1.96.0 build --release --locked --offline --no-default-features \
  --target "$triple" --target-dir "$target" -p yrl --bin yrl-desktop-worker "$@"
clean && [[ $(git rev-parse HEAD) == "$commit" ]] ||
  die 'Source changed during build.'
[[ $(sha256sum Cargo.lock | cut -d' ' -f1) == "$lock_sha" ]] ||
  die 'Lock file changed during build.'
bin="$target/$triple/release/yrl-desktop-worker"
test -f "$bin" && test -x "$bin" && test ! -L "$bin"
python3 -B tools/check_glibc_floor.py --floor 2.36 "$bin"
python3 -B - "$bin" <<'PY'
import re
import subprocess
import sys

binary = sys.argv[1]
dynamic = subprocess.check_output(["readelf", "-W", "-d", binary], text=True)
libs = set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", dynamic))
expected = {"libc.so.6", "libm.so.6", "libgcc_s.so.1", "ld-linux-x86-64.so.2"}
if "libc.so.6" not in libs or not libs <= expected or re.search(r"\((?:RUNPATH|RPATH)\)", dynamic):
    raise SystemExit("Worker has unexpected dynamic dependencies or runtime search path")
print("ELF dependencies:", ", ".join(sorted(libs)))
PY
mkdir -m 0700 -- "$out"
umask 022
stage="$out/stage"
app="$stage/usr/lib/yrl/desktop"
doc="$stage/usr/share/doc/yrl-desktop-worker-preview"
install -d -m 0755 "$stage/DEBIAN" "$app" "$doc"
install -m 0755 "$bin" "$app/yrl-desktop-worker"
install -m 0644 LICENSE "$doc/copyright"
printf 'source=%s\ncargo-lock-sha256=%s\ntarget=%s\nrustc=%s\nfeatures=%s\n' \
  "$commit" "$lock_sha" "$triple" "$(rustc +1.96.0 -V)" "$feature_label" > "$doc/build-source"
cat > "$stage/DEBIAN/control" <<EOF
Package: yrl-desktop-worker-preview
Version: $version
Section: net
Priority: optional
Architecture: amd64
Maintainer: YRL preview packaging <noreply@localhost>
Depends: yrl-desktop-preview (= $ui_version), libc6 (>= 2.36), libgcc-s1
Description: YANDI Remote Link opt-in Linux desktop session helper
 Enables password sign-in in the matching native YRL desktop preview.
 It is launched only on user request, with no server, systemd service,
 installer scripts, or privileged executable.
EOF
find "$stage" -print0 | xargs -0 touch -h -d "@$SOURCE_DATE_EPOCH"
deb="yrl-desktop-worker-preview_${version}_amd64.deb"
dpkg-deb --build --root-owner-group -Zxz -z6 --threads-max=1 "$stage" "$out/$deb"
(cd "$out" && sha256sum "$deb" > SHA256SUMS)
