#!/bin/bash
# Run only in a disposable Debian VM after creating private key dirs for codex/nobody.
set -u
cd /tmp/yrl-cp0
server_pub=$(cat server.pub)
client_pub=$(cat client.pub)
expected='gatekeeper|G|epoch=7'
: > ipc-results-v2.log
run_case() {
 label=$1; user=$2; keydir=$3; value=$4; expect=$5; serving=$6
 printf "%s\n" "$serving" > /tmp/yrl-cp0/serving
 ./ipc-bind server /tmp/yrl-cp0/ipc.sock /tmp/yrl-cp0/serverkeys "$client_pub" 65534 "$expected" /tmp/yrl-cp0/serving > server-case.log 2>&1 & spid=$!
 sleep .15
 if [ "$user" = nobody ]; then sudo -u nobody ./ipc-bind client /tmp/yrl-cp0/ipc.sock "$keydir" "$server_pub" "$value" > client-case.log 2>&1; client_exit=$?
 else ./ipc-bind client /tmp/yrl-cp0/ipc.sock "$keydir" "$server_pub" "$value" > client-case.log 2>&1; client_exit=$?; fi
 wait "$spid"; server_exit=$?
 printf '%s client_exit=%s server_exit=%s expected=%s\n' "$label" "$client_exit" "$server_exit" "$expect" >> ipc-results-v2.log
 cat server-case.log client-case.log >> ipc-results-v2.log
}
valid='gatekeeper|G|epoch=7|pid=%PID%|start=%START%|serving=G'
run_case matching nobody /tmp/yrl-cp0/clientkeys "$valid" pass 'OPEN|G|7'
run_case wrong_generation nobody /tmp/yrl-cp0/clientkeys 'gatekeeper|H|epoch=7|pid=%PID%|start=%START%|serving=G' reject 'OPEN|G|7'
run_case wrong_epoch nobody /tmp/yrl-cp0/clientkeys 'gatekeeper|G|epoch=8|pid=%PID%|start=%START%|serving=G' reject 'OPEN|G|7'
run_case wrong_instance nobody /tmp/yrl-cp0/clientkeys 'gatekeeper|G|epoch=7|pid=1|start=0|serving=G' reject 'OPEN|G|7'
run_case wrong_uid codex /tmp/yrl-cp0/clientkeys-codex "$valid" reject 'OPEN|G|7'
run_case wrong_noise_key nobody /tmp/yrl-cp0/badkeys "$valid" reject 'OPEN|G|7'
run_case changed_serving nobody /tmp/yrl-cp0/clientkeys "$valid" reject 'OPEN|H|8'
run_case closed_serving nobody /tmp/yrl-cp0/clientkeys "$valid" reject 'CLOSED|G|7'
cat ipc-results-v2.log
