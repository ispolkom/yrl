# REV-009-R2-CP0.2 — непрерывность транзакции и восстановление Audit

**База:** `9ec1f0b6c196d7254f1e26cc82ca163050ff8ab2`, ветка `build-001/capabilities-matrix`. **Область:** только отдельные экспериментальные Python прототипы и документация. CP0 остаётся **INCOMPLETE**, полная REV-009 — **FAIL**. Продуктовый код, units, протоколы и evidence CP0/CP0.1 не изменены. [Новые команды и логи](evidence/rev009-r2-cp0-2/COMMANDS.md).

## Независимые RED результаты

В Debian 12 VM исполнен `reproduce_red.py` против **неизменённых** CP0.1 исходников. `vm-red.json` зафиксировал: изменённый T при согласованном новом OPEN fence — `SERVING` (F05); изменённый `source.manifest_sha256` на `COMMITTING→SERVING` — `SERVING` (F06); `SERVING(H)→PREPARED` второго обновления — `Invalid: audit floor` (F07). AST проверка показала `if not ack:return None` перед записью события (F08) и `held=[]` без фактических acquire/release (F09). Старый gate PASS не требовал ни одного обработанного нагрузочного запроса. Exit RED прогона 0 означает, что все ожидаемые **дефекты** воспроизведены.

## F05/F06 — непрерывность T, source и иных полей

**Причина:** CP0.1 `validate_pair` имел специальное ребро `COMMITTING→SERVING`, где проверял epoch и target, но обходил общую проверку T/source/target. Совпадающий с подменённым state fence маскировал нарушение.

**Исправление модели:** `activation_state_v2.py` проверяет T, source, target и trust SHA на каждом ребре, кроме явно открывающего новую транзакцию `SERVING→PREPARED`; `COMMITTING→SERVING` требует тот же T/source/target/trust, epoch +1, serving/allowed_start=target. Ledger SHA может измениться только на ребре подготовки или commit и требует внешнего verified ledger digest для admission. Audit floor сверяется с внешним Audit witness. [Таблица полей и рёбер](REV009_R2_CP0_SPECIFICATION.md) определяет неизменяемые, разрешённые, обязательные, монотонные и сбрасываемые поля. Систематические положительные рёбра и отрицательные мутации полей входят в `test_activation_state_v2.py`; F05/F06 теперь дают CLOSED. **Результат:** PASS модели. Подлинность внешних witness продуктовым кодом не доказана.

## F07 — несколько последовательных обновлений

**Причина:** CP0.1 смешал долговечный Audit floor и ACK текущей транзакции в `audit_ready_seq`; следующий PREPARED правильно обнулял ACK, но монотонное правило ошибочно запрещало этот сброс.

**Исправление модели:** предложен отдельный экспериментальный `YRL-ACTIVATION-2`, чтобы не переосмыслить bytes V1. Добавлены монотонные `audit_floor_seq`/`audit_floor_sha256`; nullable `audit_ready_seq`/`audit_tail_sha256` — ACK конкретного T. Новый T сбрасывает только ACK. Floor никогда не снижается; digest при одинаковом floor seq фиксирован. Модель проверила bootstrap, G→H→J и **100 последовательных обновлений** (G и номера 2…101), неудавшееся обновление, повтор recovery, ранний rollback G только с отдельным witness и новую попытку с другим T. Поздний rollback и admission без rollback witness отвергаются. Нормальный и `python3 -O` прогоны — **6/6 тестов**, exit 0. Промежуточный первый тест завершился FAIL из-за повторного использования T в самом тесте retry; исправлен, лог сохранён. Полнота внешней проверки реального Audit и безопасного rollback остаётся **NOT RUN**.

## F08 — потеря Audit ACK

**Причина:** CP0.1 модель возвращала `None` до записи при `ack=False`; случай «событие долговечно записано, ACK потерян» не моделировался.

**Исправление модели:** `audit_ack_recovery.py` хранит event и сохранённый coordinator ACK в SQLite с `synchronous=FULL` и разными транзакциями. Каждый этап запускается отдельным процессом; авария имитируется `os._exit`, затем новый процесс делает replay. Испытаны: до записи (exit 70); после записи до ACK (71); записано, ACK потерян (72); ACK напечатан/получен, но не сохранён (73); ACK сохранён (0). После каждого рестарта ровно одно событие и один сохранённый ACK с тем же T, SHA-256 digest и sequence=1. Replay с тем же ключом и изменённым payload отвергается. Обычный Python и `-O` — PASS. Это **не** YRL Audit journal, защищённый IPC ACK, две независимые машины или power-cut; реальная интеграция **NOT RUN**.

## F09 — порядок блокировок и отрицательный контроль

**Причина:** `held=[]` в CP0.1 был константой; `check(not held)` всегда проходил и не наблюдал владение.

**Исправление модели:** `lock_order_model.py` ведёт владельцев transaction mutex, gate SH/EX, ledger и keylife offline lock, проверяет порядок и запрет Audit/service/child waits под EX/ledger. Смоделированы конкурирующие updater, recovery и keylife, SH операция с child wait, задержка EX до освобождения SH и последующие waits после release EX/ledger. Шесть заведомо ошибочных сценариев (`audit`, stop, child под EX; ledger до EX; offline без transaction; transaction после SH) все обнаружены; любой пропущенный контроль завершает программу с ошибкой. Обычный Python и `-O` — PASS **модели**, не доказательство отсутствия deadlock в YRL.

## Дополнительный контроль непрерывной нагрузки

`gate_cp02.py` требует `continuous_closed_refused>0` и `allowed=0`; искусственный результат с нулём обработанных запросов обязан дать FAIL. В финальном VM прогоне обработано **5661** отказов, новых допусков после CLOSED — **0**, все дочерние exit codes 0; отрицательный контроль `DETECTED`. При `-O` испытание также PASS. Как и в CP0.1, это не математическое доказательство fair scheduling `flock`; deadline EX должен оставлять CLOSED при отказе.

## Итог и ограничения

| Пункт | Результат |
| --- | --- |
| F05, F06, F07 исходное воспроизведение | RED подтверждён |
| F05/F06 исправленная непрерывность и field mutations | PASS экспериментальной модели |
| F07 bootstrap, 100 updates, recovery/rollback/retry | PASS экспериментальной модели; реальный rollback witness NOT RUN |
| F08 реальный рестарт экспериментального процесса и SQLite replay | PASS лабораторной модели; YRL Audit NOT RUN |
| F09 ресурсная модель и ошибочный порядок | PASS модели; интегрированные locks NOT RUN |
| Новый gate load guard | PASS, нулевая нагрузка обнаруживается |
| Независимая приёмка CP0 | **INCOMPLETE** |

**Блокеры перед CP1:** независимая ревизия V2 schema/миграции; реальный authenticated Audit ACK с crash/replay; trusted ledger/trust/Audit floor witness; доказуемое условие раннего rollback; межпроцессная проверка блокировок и каждого admission path. Ни один результат CP0.2 не закрывает REV-009 и не разрешает production update.
