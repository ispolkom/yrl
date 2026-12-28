#!/bin/bash
set -euo pipefail
umask 077; export LC_ALL=C
report=$1; binary=$2
pin() {
    local value
    value=$(sed -n "s/^$1=//p" "$report/PRE-DISPATCH-PINS.txt")
    [[ "$value" =~ ^[0-9a-f]{64}$ ]]
    printf '%s' "$value"
}
(cd "$report"; sha256sum --strict -c SHA256SUMS)
unshare --user --map-current-user --net /bin/bash -ec '
    test "$(ip -o link | cut -d: -f2 | tr -d " ")" = lo
    test -z "$(ip route show)"
    exec setpriv --no-new-privs --ambient-caps=-all --inh-caps=-all --bounding-set=-all "$@"
' bsi "$binary" test-prepare-anchor-boundary "$report/read-only-inputs" \
    "$(pin signer_sha256)" "$(pin before_sha256)" "$(pin grant_sha256)"
(cd "$report"; sha256sum --strict -c SHA256SUMS)
