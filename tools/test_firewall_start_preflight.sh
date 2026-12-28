#!/bin/bash
# Exercise the real CLI with synthetic state and a PATH containing only a
# case-owned nft stub. No network sockets or kernel rules are touched.
set -euo pipefail
if [[ $# != 1 || $1 != /* || ! -x $1 ]]; then
    echo "usage: $0 /absolute/path/to/yrld" >&2
    exit 64
fi
yrld=$1
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -m 700 "$tmp/empty" "$tmp/state" "$tmp/bin"
cat > "$tmp/bin/nft" <<'STUB'
#!/bin/bash
printf '%s\n' "$1" >> "$YRL_TEST_NFT_MARKER"
exit 1
STUB
chmod 700 "$tmp/bin/nft"
env -i HOME="$tmp" PATH="$tmp/bin" "$yrld" init "$tmp/state" >/dev/null
run_failure() {
    local state=$1
    shift
    if timeout 10s env -i HOME="$tmp" PATH="$tmp/bin" YRL_TEST_NFT_MARKER="$tmp/nft.calls" \
      "$yrld" firewall "$state" --ports 2222 --backend nft "$@" >"$tmp/stdout" 2>"$tmp/stderr"; then
        echo 'unexpected startup success' >&2
        return 1
    else
        local rc=$?
        [[ $rc == 1 ]] || { printf 'unexpected startup exit %s\n' "$rc" >&2; return 1; }
    fi
    test ! -s "$tmp/stdout"
    test ! -e "$state/firewall.sock"
}
run_failure "$tmp/empty"
grep -q 'installed Firewall requires Audit' "$tmp/stderr"
test ! -e "$tmp/nft.calls"
printf '%s\n' 'PASS: missing Audit identity stops before nft'
mv "$tmp/state/ipc/gatekeeper.pub" "$tmp/gatekeeper.pub"
run_failure "$tmp/state"
test ! -e "$tmp/nft.calls"
printf '%s\n' 'PASS: missing door peer public identity stops before nft'
mv "$tmp/gatekeeper.pub" "$tmp/state/ipc/gatekeeper.pub"
run_failure "$tmp/state" --gate-exe "$tmp/absent-image"
test ! -e "$tmp/nft.calls"
printf '%s\n' 'PASS: invalid peer executable pin stops before nft'
run_failure "$tmp/state" --gate-exe -
grep -q 'nft failed:' "$tmp/stderr"
diff -u <(printf '%s\n' -f) "$tmp/nft.calls"
printf '%s\n' 'PASS: valid inputs reach the inert nft stub; synthetic backend failure stops startup'
