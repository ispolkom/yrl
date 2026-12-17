#!/bin/bash
# Disposable Debian VM only; no YRL service or host cgroup touched.
set -u
cg=/sys/fs/cgroup/yrl-cp0-probe
sudo mkdir "$cg" || exit 2
cleanup() { sudo sh -c "echo 1 > '$cg/cgroup.kill'" 2>/dev/null || true; sudo rmdir "$cg" 2>/dev/null || true; }
trap cleanup EXIT
sudo sh -c "sleep 30 & child=\$!; echo \$child > '$cg/cgroup.procs'; echo \$child > /tmp/yrl-cp0/cgroup-child.pid"
child=$(cat /tmp/yrl-cp0/cgroup-child.pid)
sudo kill -0 "$child" || exit 3
before=$(cat "$cg/cgroup.events" | sed -n 's/^populated //p')
sudo sh -c "echo 1 > '$cg/cgroup.kill'" || exit 4
for n in $(seq 1 50); do
 after=$(cat "$cg/cgroup.events" | sed -n 's/^populated //p')
 [ "$after" = 0 ] && break
 sleep .05
done
printf 'parent_exited_child_alive_before_kill=true\nchild_pid=%s\ncgroup_populated_before=%s\ncgroup_populated_after=%s\n' "$child" "$before" "$after"
[ "$before" = 1 ] && [ "$after" = 0 ]
