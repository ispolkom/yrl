# REV-009-R2-CP0.2 — воспроизводимость и промежуточные ошибки

База `9ec1f0b6c196d7254f1e26cc82ca163050ff8ab2`, ветка `build-001/capabilities-matrix`. Старые `docs/evidence/rev009-r2-cp0/` и `rev009-r2-cp0-1/` не менялись. Перед VM проверены `df -h / /mnt/ssd480 /mnt/backup`, `free -h`, `virsh -c qemu:///session list --all`, `qemu-img info --backing-chain` для выключенного CP0.1 overlay. Создан только новый `/mnt/backup/yrl-rev009-cp0-2/guest.qcow2` поверх него. VM Debian 12, 2 vCPU/2 GiB; пять YRL units inactive; данные окружения в `vm-environment.log`. Продуктовые службы/сеть хоста не запускались и не менялись.

В VM исходные **неизменённые** CP0.1 `strict_state.py`, `activation_models.py`, `gate_cp01.py` скопированы в `/tmp/cp02/rev009-r2-cp0-1/prototypes/`; новые скрипты — в `/tmp/cp02/rev009-r2-cp0-2/prototypes/`. Исполнены:

| Команда внутри VM | Exit | Evidence |
| --- | ---: | --- |
| `python3 /tmp/cp02/rev009-r2-cp0-2/prototypes/reproduce_red.py` | 0 | `vm-red.json`; ожидаемые F05–F09 RED |
| `python3 /tmp/cp02/rev009-r2-cp0-2/prototypes/test_activation_state_v2.py` | 0 | `vm-state-normal.log`, 6/6 |
| `python3 -O /tmp/cp02/rev009-r2-cp0-2/prototypes/test_activation_state_v2.py` | 0 | `vm-state-optimized.log`, 6/6 |
| `python3 /tmp/cp02/rev009-r2-cp0-2/prototypes/audit_ack_recovery.py` | 0 | `vm-audit.log`, пять crash/replay состояний |
| `python3 -O /tmp/cp02/rev009-r2-cp0-2/prototypes/audit_ack_recovery.py` | 0 | `vm-audit-optimized.log` |
| `python3 /tmp/cp02/rev009-r2-cp0-2/prototypes/lock_order_model.py` | 0 | `vm-locks.log`, шесть negative controls |
| `python3 -O /tmp/cp02/rev009-r2-cp0-2/prototypes/lock_order_model.py` | 0 | `vm-locks-optimized.log` |
| `python3 /tmp/cp02/rev009-r2-cp0-2/prototypes/gate_cp02.py` | 0 | `vm-gate.log`, 5661 отказов |
| `python3 -O /tmp/cp02/rev009-r2-cp0-2/prototypes/gate_cp02.py` | 0 | `vm-gate-optimized.log` |

**Промежуточный FAIL:** первый `test_activation_state_v2.py` дал 3 PASS, 1 ERROR (`vm-state-intermediate.log`): тест retry ошибочно сгенерировал тот же T. После изменения T на новый прогон дал 5 PASS (`vm-state-intermediate-2.log`). Затем расширены field/edge/floor проверки и финальный результат — 6 PASS в обоих режимах. Сохранены исходный FAIL и промежуточный результат; тесты не ослаблялись для достижения PASS. Дополнительная проверка связности ACK/floor digest была внесена после первоначального shutdown; VM повторно запущена для финальных двух state прогонов и штатно выключена. Приватных ключей и секретов evidence не содержит.

После каждого запуска VM выполнено `sudo systemctl poweroff`; итоговый QEMU pidfile отсутствует. `SHA256SUMS` покрывает все файлы нового evidence, кроме самого списка.

Финальная критическая самопроверка выявила ещё одно недостающее ограничение модели: ACK не должен меняться на ребре `COMMITTING→SERVING`. Проверка и отрицательный тест добавлены; VM ещё раз запущена для обоих окончательных state прогонов (6/6, exit 0) и штатно выключена. Старый результат не засчитывается вместо последнего прогона.
