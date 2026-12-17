# CP0.1 воспроизводимые команды и журнал

Исходный HEAD: `287c2ad563f8ba70e6e41ea427be35f4b70301a2`, ветка `build-001/capabilities-matrix`. Старый CP0 каталог не изменялся. Все команды Python выполнялись из временного каталога внутри отдельной Debian 12 VM (2 vCPU, 2 GiB RAM) с неактивными YRL units. Overlay `/mnt/backup/yrl-rev009-cp0-1/guest.qcow2` создан поверх **выключенного** CP0 overlay; backing chain проверена `qemu-img info --backing-chain`. Исходные образы не запускались.

В VM в `/tmp/cp01/rev009-r2-cp0/prototypes/` скопированы только исходные `gate_probe.py`, `state_probe.py`, а в `/tmp/cp01/rev009-r2-cp0-1/prototypes/` — новые `*.py`. Соответствующие команды и сохранённые результаты:

| Команда в VM | Exit | Результат |
| --- | ---: | --- |
| `python3 /tmp/cp01/rev009-r2-cp0-1/prototypes/reproduce_red.py` | 0 | `vm-red.log`: три исходных false `SERVING`, статический дефект gate |
| `python3 /tmp/cp01/rev009-r2-cp0-1/prototypes/gate_cp01.py` | 0 | `vm-gate.log`: пять фаз, гонка reader, непрерывные отказы |
| `python3 /tmp/cp01/rev009-r2-cp0-1/prototypes/test_strict_state.py` | 0 | `vm-state-normal.log`: 16 тестов |
| `python3 -O /tmp/cp01/rev009-r2-cp0-1/prototypes/test_strict_state.py` | 0 | `vm-state-optimized.log`: 16 тестов |
| `python3 /tmp/cp01/rev009-r2-cp0-1/prototypes/activation_models.py` | 0 | `vm-models.log`: F03/F04 модели и временный процесс |

Первый локальный запуск `reproduce_red.py` завершился `FileNotFoundError`: разработчик указал неверный уровень `parents[]` в пути к старому скрипту. Путь исправлен, повторный запуск вернул 0 и три RED результата. В первой версии модели Audit `handoff` ошибочно добавлялся после `serving_observed`; это выявлено просмотром `vm-models.log`, исправлено, финальный VM прогон вернул 0 с порядком `intent,closed,handoff,ready,serving_observed`. Эти промежуточные ошибки не являются результатами YRL product code.

До запуска VM локально в одноразовых `tempfile` каталогах выполнялись preflight `reproduce_red.py`, `gate_cp01.py`, `test_strict_state.py`; их результаты сохранены в `red-results.json`, `gate-results.json`, `state-tests-normal.log`. Они не засчитываются как лабораторная проверка: итоговые числа и выводы взяты только из `vm-*` логов. Локальный запуск не обращался к YRL службам, сетевым правилам или установленным данным.

После испытаний исполнено `sudo systemctl poweroff`; QEMU pidfile исчез. Секреты и приватный лабораторный ключ в evidence не сохранялись: `activation_models.py` создаёт временный Ed25519 key внутри VM и удаляет его по завершении.

После финального усиления правил монотонности ACK/`allowed_start` VM была вновь запущена для повторного нормального и `-O` теста, затем снова штатно выключена. Первая попытка `scp` произошла до готовности SSH и завершилась `Connection closed`; следующая показала, что `/tmp/cp01` очистился при перезагрузке. Каталог был создан заново и оба финальных прогона дали 16/16, exit 0. Все промежуточные сетевые ошибки касались только временного гостя.
