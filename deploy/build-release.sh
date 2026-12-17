#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 ]]; then echo "usage: $0 NEW-ARTIFACT-DIRECTORY legacy|negotiated|pq|opaque" >&2; exit 64; fi
out=$1
case "$2" in
  legacy) features='' ;;
  negotiated) features='crypto-profiles' ;;
  pq) features='pq-hybrid'; expected_features='crypto-profiles,pq-hybrid' ;;
  opaque) features='opaque-rfc9807' ;;
  *) echo "unknown feature profile" >&2; exit 64 ;;
esac
expected_features=${expected_features:-$features}
root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/deploy/release-source-guard.sh"
source_commit=$(release_source_guard "$root")
[[ ! -e "$out" ]] || { echo "output already exists" >&2; exit 64; }
[[ $(rustc --version) == 'rustc 1.96.0 '* ]] || { echo "Rust 1.96.0 required" >&2; exit 1; }
# Rust panic and diagnostic strings include dependency source paths. Give the
# registry and checkout the same names on independent build hosts.
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/cargo/registry/src --remap-path-prefix=$root=/workspace"
mkdir -m 0700 "$out"
out=$(cd "$out" && pwd)
target=x86_64-unknown-linux-gnu
args=(build --release --locked --target "$target" --no-default-features -p yrl --bins)
[[ -z "$features" ]] || args+=(--features "$features")
export CARGO_TARGET_DIR="${YRL_BUILD_TARGET_DIR:-$out/build-target}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR=$(cd "$CARGO_TARGET_DIR" && pwd)
export CARGO_TARGET_DIR
cd "$root"
release_source_guard "$root" "$source_commit" >/dev/null
cargo "${args[@]}"
release_source_guard "$root" "$source_commit" >/dev/null
mkdir "$out/artifacts" "$out/capabilities"
for name in yrl yrld yrl-relay yrl-audit yrl-release yrl-update; do
    install -m 0755 "$CARGO_TARGET_DIR/$target/release/$name" "$out/artifacts/$name"
    case "$name" in
      yrl) role=client ;;
      yrld) role=server ;;
      yrl-relay) role=relay ;;
      yrl-audit) role=audit ;;
      yrl-release) role=release-tool ;;
      yrl-update) role=update-tool ;;
    esac
    python3 tools/build_manifest.py create --artifact "$out/artifacts/$name" --probe "$out/artifacts/$name" --role "$role" --expected-features "$expected_features" --output "$out/capabilities/$name.json"
    python3 tools/build_manifest.py verify --artifact "$out/artifacts/$name" --probe "$out/artifacts/$name" --expected-features "$expected_features" --manifest "$out/capabilities/$name.json"
done
release_source_guard "$root" "$source_commit" >/dev/null
(cd "$out/artifacts" && sha256sum yrl yrld yrl-relay yrl-audit yrl-release yrl-update > "$out/SHA256SUMS")
echo "Preview artifacts and capability manifests: $out. Signing remains a separate release operation." >&2
