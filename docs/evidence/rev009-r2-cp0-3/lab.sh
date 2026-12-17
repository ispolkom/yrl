#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mode=$1
shift
mkdir -p /mnt/backup/yrl-rev009-cp0-3
scratch=$(mktemp -d /mnt/backup/yrl-rev009-cp0-3/run.XXXXXXXX)
trap 'rmdir "$scratch"' EXIT
bwrap --unshare-all --die-with-parent --clearenv --setenv PYTHONPATH /prior \
    --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
    --dev /dev --bind "$scratch" /tmp --ro-bind "$PWD" /lab \
    --ro-bind "$PWD/../rev009-r2-cp0-2/prototypes" /prior \
    --chdir /lab /usr/bin/python3 -B $mode "$@"
