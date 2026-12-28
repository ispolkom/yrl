#!/bin/bash
# YRL: install with separate system users. Run as root: sudo ./install.sh <command>
#   prepare <artifact-directory> prepare everything WITHOUT starting it (users, directories, permissions, units)
#   fix                    restore owners and permissions (after yrld authorize / passwd / word set), then verify
#   check                  verify only
#   status                 show service and firewall-rule status
#   update                 refused: use a verified bundle with yrl-update
#   start | stop           start or stop every component
#   remove [--purge]       remove units, rules, and service users; keep data and keys unless --purge is given
set -euo pipefail

# BEGIN ordinary-mode guard (kept identical in the three entry points)
ordinary_mode_guard() {
  if [ -L /var/lib ] || [ ! -d /var/lib ]; then
    echo 'YRL ordinary deployment unavailable: cannot determine layout parent.' >&2
    return 1
  fi
  if ! ordinary_layout_entry=$(find -P /var/lib -mindepth 1 -maxdepth 1 -name yrl-activation -printf x -quit); then
    echo 'YRL ordinary deployment unavailable: cannot determine activation layout.' >&2
    return 1
  fi
  if [ -n "$ordinary_layout_entry" ]; then
    echo 'YRL ordinary deployment unavailable: managed activation layout exists.' >&2
    return 1
  fi
}
# END ordinary-mode guard

STATE=/var/lib/yrl
RUN=/run/yrl
INSTALL=/opt/yrl
BOOT_RELEASE="$INSTALL/releases/00000000000000000000/artifacts"
BIN="$INSTALL/current/yrld"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ "$(id -u)" = 0 ] || { echo "Run as root: sudo $0 $*"; exit 1; }

ask() { read -r -p "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ] || { echo "Stopped; no further changes were made."; exit 1; }; }

case "${1:-}" in
prepare)
  ordinary_mode_guard
  SRC="${2:?provide the directory containing the built YRL binaries}"
  [ -x "$SRC/yrld" ] && [ -x "$SRC/yrl-update" ] || { echo "$SRC does not contain executable yrld and yrl-update binaries"; exit 1; }
  cat <<TXT
The following changes will be made (nothing will be started):
  1. install the bootstrap yrld as release 0 under $INSTALL
  2. create login-disabled system users yrl-gate, yrl-fw, yrl-audit, yrl-broker, and yrl-* groups
  3. create $STATE with service keys (yrld init)
  4. apply owners and permissions from the layout table (yrld install layout)
  5. install systemd units in /etc/systemd/system and configuration in /etc/yrl, without enabling or starting them
Firewall rules and ports remain untouched until you start the services yourself.
TXT
  ask "Continue?"
  ordinary_mode_guard
  for service in yrl-audit yrl-broker yrl-executor yrl-firewall yrl-gatekeeper yrl-update; do
    pid=$(systemctl show "$service" --property=MainPID --value)
    [ "$pid" = 0 ] || { echo "$service is running; refusing to replace its executable" >&2; exit 1; }
  done
  for u in "$HERE"/systemd/*; do
    installed="/etc/systemd/system/${u##*/}"
    if [ -e "$installed" ] || [ -L "$installed" ]; then
      [ -f "$installed" ] && [ ! -L "$installed" ] && cmp -s "$u" "$installed" || {
        echo "$installed is not an unmodified YRL-managed unit; refusing replacement" >&2; exit 1;
      }
    fi
  done
  if [ -e "$INSTALL/current" ] || [ -L "$INSTALL/current" ]; then
    [ -L "$INSTALL/current" ] && [ "$(readlink "$INSTALL/current")" = 'releases/00000000000000000000/artifacts' ] || {
      echo "another active generation exists; refusing bootstrap replacement" >&2; exit 1;
    }
  fi
  for name in yrl yrld yrl-relay yrl-audit yrl-release yrl-update; do
    if [ -e "$BOOT_RELEASE/$name" ] || [ -L "$BOOT_RELEASE/$name" ]; then
      [ -f "$BOOT_RELEASE/$name" ] && [ ! -L "$BOOT_RELEASE/$name" ] && cmp -s "$SRC/$name" "$BOOT_RELEASE/$name" || {
        echo "existing bootstrap $name differs from requested package" >&2; exit 1;
      }
    fi
  done
  mkdir -p -m 0755 "$BOOT_RELEASE"
  for name in yrl yrld yrl-relay yrl-audit yrl-release yrl-update; do
    [ ! -e "$SRC/$name" ] || install -m 0755 -o root -g root "$SRC/$name" "$BOOT_RELEASE/$name"
  done
  if [ ! -e "$INSTALL/current" ]; then ln -s "releases/00000000000000000000/artifacts" "$INSTALL/current"; fi
  "$BIN" install accounts | sh
  if [ ! -e "$STATE/static.key" ]; then
    mkdir -p -m 700 "$STATE"
    "$BIN" init "$STATE" | tee /root/yrl-init.txt
    echo "(public keys were saved to /root/yrl-init.txt)"
  fi
  mkdir -p /etc/yrl
  [ -e /etc/yrl/yrl.env ] || install -m 0644 "$HERE/yrl.env.example" /etc/yrl/yrl.env
  "$BIN" install tmpfiles "$RUN" > /etc/tmpfiles.d/yrl.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/yrl.conf
  "$BIN" install layout "$STATE" "$RUN"
  for u in "$HERE"/systemd/*; do install -m 0644 "$u" /etc/systemd/system/; done
  systemctl daemon-reload
  echo
  "$BIN" install check "$STATE" "$RUN" || true
  cat <<TXT

Next steps:
  sudo $BIN authorize $STATE <device-public-key-hex> <name> exec,shell
  sudo $BIN passwd $STATE <login> exec,shell <system-user>
  sudo $0 fix          # restore owners and permissions after these commands
  sudo $0 start
TXT
  ;;
fix)
  ordinary_mode_guard
  "$BIN" install layout "$STATE" "$RUN"
  "$BIN" install check "$STATE" "$RUN"
  ;;
check)
  "$BIN" install check "$STATE" "$RUN"
  ;;
status)
  systemctl --no-pager --lines=0 status yrl-audit yrl-broker yrl-executor yrl-firewall yrl-gatekeeper || true
  command -v nft >/dev/null && nft list table inet yrl 2>/dev/null || echo "(the yrl rules table does not exist yet)"
  ;;
start)
  ordinary_mode_guard
  "$BIN" install check "$STATE" "$RUN" || { echo "Repair the layout first: sudo $0 fix"; exit 1; }
  systemctl start yrl.target
  systemctl --no-pager --lines=0 status yrl-audit yrl-broker yrl-executor yrl-firewall yrl-gatekeeper
  ;;
update)
  echo "Unsigned in-place updates are disabled. Verify a complete signed bundle and use yrl-update as documented in docs/UPDATES.md." >&2
  exit 1
  ;;
stop)
  ordinary_mode_guard
  systemctl stop yrl.target yrl-gatekeeper yrl-firewall yrl-executor yrl-broker yrl-audit || true
  nft delete table inet yrl 2>/dev/null || true
  ;;
remove)
  ordinary_mode_guard
  managed_units=(yrl-audit.service yrl-broker.service yrl-executor.service yrl-firewall.service yrl-gatekeeper.service yrl-update.service yrl.target)
  for unit in "${managed_units[@]}"; do
    installed="/etc/systemd/system/$unit"
    source="$HERE/systemd/$unit"
    if [ -e "$installed" ] || [ -L "$installed" ]; then
      [ -f "$installed" ] && [ ! -L "$installed" ] && cmp -s "$source" "$installed" || {
        echo "$installed is not an unmodified YRL-managed unit; refusing removal" >&2
        exit 1
      }
    fi
  done
  if [ -e /etc/tmpfiles.d/yrl.conf ] || [ -L /etc/tmpfiles.d/yrl.conf ]; then
    [ -f /etc/tmpfiles.d/yrl.conf ] && [ ! -L /etc/tmpfiles.d/yrl.conf ] || {
      echo "YRL tmpfiles configuration is not a regular file; refusing removal" >&2; exit 1;
    }
  fi
  systemctl stop yrl.target yrl-gatekeeper yrl-firewall yrl-executor yrl-broker yrl-audit yrl-update
  for service in yrl-gatekeeper yrl-firewall yrl-executor yrl-broker yrl-audit yrl-update; do
    [ "$(systemctl show "$service" --property=MainPID --value)" = 0 ] || {
      echo "$service is still running; refusing to remove its unit" >&2
      exit 1
    }
  done
  systemctl disable yrl.target 2>/dev/null || true
  nft delete table inet yrl 2>/dev/null || true
  for unit in "${managed_units[@]}"; do rm -f "/etc/systemd/system/$unit"; done
  rm -f /etc/tmpfiles.d/yrl.conf
  systemctl daemon-reload
  rm -rf "$RUN"
  if [ "${2:-}" = "--purge" ]; then
    ask "Delete ALL data and keys in $STATE, along with yrl-* users and groups?"
    rm -rf "$STATE" /etc/yrl /var/lib/yrl-update "$INSTALL"
    for u in yrl-gate yrl-fw yrl-audit yrl-broker; do userdel "$u" 2>/dev/null || true; done
    for g in yrl-conf yrl-to-audit yrl-to-exec yrl-to-broker yrl-to-fw; do groupdel "$g" 2>/dev/null || true; done
  fi
  if [ "${2:-}" = "--purge" ]; then echo "removed; data deleted"; else echo "removed; data and keys remain in $STATE"; fi
  ;;
*)
  sed -n '2,10p' "$0"
  exit 1
  ;;
esac
