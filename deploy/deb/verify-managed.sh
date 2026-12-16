#!/bin/sh
# Read-only guard used before an installed preview generation is removed.
set -eu
identity=/usr/share/yrl/deb-identity
marker=/var/lib/yrl/.deb-managed
current=/opt/yrl/current

fail() { echo "YRL package identity: $*" >&2; exit 1; }
[ -f "$identity" ] && [ -f "$marker" ] || fail 'missing package identity or managed marker'
cmp -s "$identity" "$marker" || fail 'managed marker differs from this package'
read -r name version commit bundle_sha < "$identity"
[ "$name" = yrl-server ] && [ -n "$version" ] && [ -n "$commit" ] && [ -n "$bundle_sha" ] || fail 'invalid package identity'
[ "$(dpkg-query -W -f='${Version}' yrl-server)" = "$version" ] || fail 'installed package version differs'
(cd / && sha256sum -c /usr/share/yrl/SHA256SUMS >/dev/null) || fail 'package payload checksum mismatch'
[ "$(sha256sum /usr/share/yrl/release-SHA256SUMS | cut -d ' ' -f 1)" = "$bundle_sha" ] || fail 'release checksum identity mismatch'
(cd /usr/lib/yrl/bootstrap && sha256sum -c /usr/share/yrl/release-SHA256SUMS >/dev/null) || fail 'release binary checksum mismatch'
[ -L "$current" ] || fail 'active generation is not a symlink'
[ "$(readlink "$current")" = 'releases/00000000000000000000/artifacts' ] || fail 'active generation link differs'
for name in yrl yrld yrl-relay yrl-audit yrl-release yrl-update; do
  [ -f "$current/$name" ] && [ ! -L "$current/$name" ] || fail "missing or linked active $name"
  cmp -s "/usr/lib/yrl/bootstrap/$name" "$current/$name" || fail "active $name differs from package"
done
for unit in /usr/share/yrl/systemd/*; do
  name=${unit##*/}
  [ -f "/etc/systemd/system/$name" ] && [ ! -L "/etc/systemd/system/$name" ] || fail "missing or linked installed $name"
  cmp -s "$unit" "/etc/systemd/system/$name" || fail "installed $name differs from package"
done
for unit in /etc/systemd/system/yrl-*.service; do
  [ -e "$unit" ] || continue
  [ -f "/usr/share/yrl/systemd/${unit##*/}" ] || fail "unexpected installed ${unit##*/}"
done
for service in audit broker executor firewall gatekeeper; do
  pid=$(systemctl show "yrl-$service.service" --property=MainPID --value) || fail "cannot inspect yrl-$service.service"
  case "$pid" in ''|0) continue;; *[!0-9]*) fail "invalid yrl-$service MainPID";; esac
  [ -f "/proc/$pid/exe" ] || fail "missing yrl-$service executable"
  cmp -s "/usr/lib/yrl/bootstrap/yrld" "/proc/$pid/exe" || fail "running yrl-$service differs from package"
done
