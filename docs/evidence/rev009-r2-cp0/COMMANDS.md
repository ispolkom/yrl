# CP0 воспроизведение прототипов

Исходная кодовая точка `6d060d4bd2d3b08e419753205e6a056ac48faf39`. Прототипы лежат только в этом evidence-каталоге; Rust `CARGO_TARGET_DIR=/mnt/backup/yrl-rev009-cp0/cargo-target`. Не запускать против действующих YRL служб. Использовался новый QCOW2 overlay `/mnt/backup/yrl-rev009-cp0/cp0-guest.qcow2` поверх выключенного R3.1 лабораторного overlay. На госте все пять YRL-служб были inactive. VM после опытов выключена штатно.

```sh
qemu-img create -f qcow2 -F qcow2 -b /mnt/backup/yrl-r31-vm/removal-overlay.qcow2 /mnt/backup/yrl-rev009-cp0/cp0-guest.qcow2
qemu-system-x86_64 -machine q35 -enable-kvm -m 2048 -smp 2 \
  -drive file=/mnt/backup/yrl-rev009-cp0/cp0-guest.qcow2,if=virtio,format=qcow2 \
  -netdev user,id=cp0net,hostfwd=tcp:127.0.0.1:22224-:22 \
  -device virtio-net-pci,netdev=cp0net,mac=52:54:00:5e:85:09 \
  -display none -daemonize -pidfile /mnt/backup/yrl-rev009-cp0/qemu.pid
```

MAC `52:54:00:5e:85:09` прочитан офлайн из `/etc/systemd/network/00-yrl-lab.network`. На выключенном **disposable overlay** публичный лабораторный SSH key при необходимости вносится командой `virt-customize --ssh-inject codex:file:/home/iam/.ssh/yrl-lab.pub`; backing image не меняется. SSH: `ssh -i /home/iam/.ssh/yrl-lab -o UserKnownHostsFile=/mnt/backup/yrl-rev009-cp0/known_hosts -p 22224 codex@127.0.0.1`. Фактически сначала был внесён public key root, но `PermitRootLogin no` оставил root SSH недоступным; использован существующий public key `codex`. Пароли не подбирались.

## Сборка IPC harness

```sh
CARGO_TARGET_DIR=/mnt/backup/yrl-rev009-cp0/cargo-target cargo generate-lockfile --manifest-path docs/evidence/rev009-r2-cp0/ipc-bind/Cargo.toml
CARGO_TARGET_DIR=/mnt/backup/yrl-rev009-cp0/cargo-target cargo build --manifest-path docs/evidence/rev009-r2-cp0/ipc-bind/Cargo.toml --locked
sha256sum /mnt/backup/yrl-rev009-cp0/cargo-target/debug/cp0-ipc-bind
```

Toolchain хоста: `rustc 1.96.0 (ac68faa20 2026-05-25)`, `cargo 1.96.0 (30a34c682 2026-05-25)`; корневой `Cargo.lock` SHA-256 `a4c00ee48fbac9cba47a2f3ce92333365c99e299495a36cd9f7a359184eac21c`. Итоговый binary SHA-256 `9122d89f8ffb796469462a205445f3c158beb6c6244131e39020f24abaa34d0f`. Rust harness использует `yrl::session::{client_handshake,server_handshake}` и `UnixStream::peer_cred`; отдельные приватные ключи созданы внутри disposable VM и не публикуются. Cargo.lock прототипа сохранён рядом с его source. Положительные и отрицательные вызовы описаны в `run-ipc-vm.sh`; raw вывод — `ipc-results-v3.log`.

Перед `run-ipc-vm.sh` в госте:

```sh
sudo install -d -o codex -g codex -m 700 /tmp/yrl-cp0/serverkeys
sudo install -d -o nobody -g nogroup -m 700 /tmp/yrl-cp0/clientkeys /tmp/yrl-cp0/badkeys
/tmp/yrl-cp0/ipc-bind gen /tmp/yrl-cp0/serverkeys > /tmp/yrl-cp0/server.pub
sudo -u nobody /tmp/yrl-cp0/ipc-bind gen /tmp/yrl-cp0/clientkeys > /tmp/yrl-cp0/client.pub
sudo -u nobody /tmp/yrl-cp0/ipc-bind gen /tmp/yrl-cp0/badkeys > /tmp/yrl-cp0/bad.pub
sudo cp -a /tmp/yrl-cp0/clientkeys /tmp/yrl-cp0/clientkeys-codex
sudo chown -R codex:codex /tmp/yrl-cp0/clientkeys-codex
```

## Python/Linux probes

В disposable Debian guest:

```sh
cd /tmp/yrl-cp0
python3 gate_probe.py --iterations 5 > gate-results-final.json
python3 deadline_probe.py > deadline-results.json
python3 bench_probe.py > bench-results.json   # также bench-raw.csv
python3 fd_probe.py > fd-results.json
python3 crash_probe.py > crash-results.json
python3 state_probe.py > state-results.json
python3 phase_model.py > phase-results.json
bash cgroup-probe-vm.sh > cgroup-results-final.log
bash run-ipc-vm.sh > ipc-results-v3.log
```

`gate_probe.py`, `deadline_probe.py`, `bench_probe.py`, `fd_probe.py`, `crash_probe.py` и остальные исходники сохранены в `prototypes/`. `cgroup-probe-vm.sh` создаёт только `/sys/fs/cgroup/yrl-cp0-probe`, убивает его тестового ребёнка и удаляет группу. `state_probe.py` проверяет ограниченную каноническую форму и отказ; `phase_model.py` — чистая модель без запуска реального Audit. Для восстановления guest использовался публичный лабораторный SSH key, внесённый **только** в одноразовый overlay; root SSH не разрешался политикой гостя, команды шли через учётную запись `codex` с лабораторным `sudo`.

Скрипты не получают производственных путей, ключей или unit names. Микротест Python измеряет kernel/userland этого harness и виртуализацию, не интегрированную производительность YRL.
