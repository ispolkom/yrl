# REV-009-R2-CP0 — результаты изолированных прототипов

**База:** `6d060d4bd2d3b08e419753205e6a056ac48faf39`. **Статус CP0: INCOMPLETE до независимого рассмотрения.** Продуктовый код, установленные службы, units и сетевой протокол не менялись. Полная REV-009 — **FAIL**. [Спецификация](REV009_R2_CP0_SPECIFICATION.md), [матрица admission](REV009_R2_CP0_ADMISSION_MATRIX.md), [команды](evidence/rev009-r2-cp0/COMMANDS.md), [сырой CSV](evidence/rev009-r2-cp0/bench-raw.csv) и [SHA256SUMS](evidence/rev009-r2-cp0/SHA256SUMS) относятся только к CP0.

## Среда и границы

Disposable Debian 12.15 guest, kernel 6.1.0-58-cloud-amd64, 2 vCPU, ~2 GiB RAM, Python 3.11.2, cgroup v2; пять YRL units были inactive. Новый QCOW2 overlay на `/mnt/backup` над выключенными лабораторными backing images. Только QEMU user network и SSH loopback; отдельный публичный лабораторный SSH key внесён в **одноразовый** overlay. Гостевой приватный Noise key и overlay в Git не входят. Сборка отдельного Rust IPC harness использовала YRL crate как dependency и target на `/mnt/backup`; binary SHA-256 `9122d89f8ffb796469462a205445f3c158beb6c6244131e39020f24abaa34d0f`. VM штатно выключена, тестовый cgroup удалён. [Среда](evidence/rev009-r2-cp0/vm-environment.txt) и исходники прототипов сохранены. Старые VM/evidence не изменены.

## Результаты по критическим предположениям

| Пункт задания | PASS | FAIL | BLOCKED | NOT RUN |
| --- | --- | --- | --- | --- |
| 1. Формат состояния | Канонический контракт и узкий parser probe | — | — | Реальная атомарная запись и power cut |
| 2. Activation gate | SH/EX, pre-fence, deadline, FD/cgroup mechanics | Гарантированный успешный EX безусловно невозможен | — | Интеграция со всеми службами |
| 3. Пути обслуживания | Кодовая [матрица](REV009_R2_CP0_ADMISSION_MATRIX.md) составлена | — | — | Доказательство покрытия permit в продукте |
| 4. IPC binding | Cross-UID Noise IK/UID/PID/start-time/state макет | Самозаявленный image не удостоверен | — | Root image/boot-id attestation в YRL |
| 5. Audit/recovery | Чистая модель фаз и lock graph | — | — | Реальные Audit ACK, reboot/fault injection |
| 6. Совместимость | Обязательные signed claims и dual-slot правила определены | — | — | Signed bundle и slot recovery prototype |
| 7. Производительность | Сырые microbench/CPU/RSS собраны | — | — | Интегрированная производительность YRL |

**BLOCKED в доступных CP0 опытах: нет.** NOT RUN означает сознательно не начатую продуктовую интеграцию либо ещё не созданный изолированный прототип, а не скрытый PASS.

| Предположение | Статус | Наблюдение и предел |
| --- | --- | --- |
| SH/EX исключают commit при старом permit | PASS, только Linux prototype | Пять проходов с 4 непрерывными readers и одним ~250 ms holder; EX получен только после его завершения. [Raw JSON](evidence/rev009-r2-cp0/gate-results-final.json). |
| Новый admission останавливается **до ожидания EX** | PASS, только prototype | Сначала атомарно опубликован CLOSED, затем readers делали предварительную проверку и повтор под SH. После публикации отдельные 1000 проверок в каждом из 5 проходов дали **0 новых допусков**; поток readers дал 11,794 отказа. Непрерывная нагрузка не доказала fairness `flock`. |
| Writer гарантированно получит EX за конечное время | FAIL как безусловная гарантия | Linux `flock` не обещает строгого fairness; унаследованный FD или застрявший holder может держать SH. Проект требует `LOCK_NB`+deadline, ненулевого exit и сохранения CLOSED. [Deadline prototype](evidence/rev009-r2-cp0/deadline-results.json): через 120.95 ms EX не получен, fence остался CLOSED, 1000 последующих запросов отказаны. |
| Смерть владельца всегда освобождает permit | FAIL как безусловная гарантия | Изолированный владелец, убитый SIGKILL без наследников, освободил lock. Но `dup`, `fork` и `exec` с `pass_fds` сохранили lock после закрытия parent FD; обычный CLOEXEC без `pass_fds` освободил. [FD checks](evidence/rev009-r2-cp0/fd-results.json) — 7/7 PASS как Linux semantics. Parent process exit сам по себе недостаточен. |
| Cgroup barrier обнаруживает child после parent exit | PASS в узком guest prototype | После выхода parent root-child продолжал работать, `cgroup.events populated=1`; `cgroup.kill` привёл к `populated=0`. [Raw](evidence/rev009-r2-cp0/cgroup-results-final.log). Делегированные YRL session cgroups, grandchildren и реальные EXEC/PTY/FILE пока NOT RUN. |
| Две copies и fence fail-closed при повреждении | PASS для parser prototype | Valid pair обслуживает; truncation, missing fence, same seq, stale fence, CLOSED, unknown schema, oversize и duplicate key дают CLOSED. [8 негативных случаев](evidence/rev009-r2-cp0/state-results.json). Реальная ACL/fsync/power-cut реализация NOT RUN. |
| Crash до/после fence, EX, state write и OPEN | PASS для модели | Шесть управляемых SIGKILL boundaries: до fence остаётся G, после fence и до OPEN — CLOSED, после OPEN H до observed — H. [Raw](evidence/rev009-r2-cp0/crash-results.json). Модель не выполняет настоящий Audit или systemd. |
| Все фазы перехода и отсутствие Audit-cycle | PASS только для декларативной модели | [14 проверок](evidence/rev009-r2-cp0/phase-results.json) покрывают фазовые границы, потерю Audit/peer и ориентированный wait graph без цикла. Реальные lock callbacks, Audit ACK, reboot каждой фазы — NOT RUN. |
| Cross-UID IPC binding на существующей криптографии YRL | PASS в пределах harness | `codex` server ↔ `nobody` client, YRL Noise IK + `SO_PEERCRED`, PID/start-time из `/proc`, тестовый serving file: 1 приём, 7 отказов (generation, epoch, instance, UID, Noise key, changed serving, CLOSED). [Raw](evidence/rev009-r2-cp0/ipc-results-v3.log). Serving file был текстовым макетом, а не новым production state. |
| Authenticated заявка поколения доказывает хеш бинарника peer | FAIL | Первая версия harness приняла вымышленный `pid42`; после исправления PID/start-time проверяются по ядру, но cross-UID `/proc/PID/exe` и принадлежность signed release должен удостоверять root coordinator. Noise ключ удостоверяет роль, не образ. [Промежуточный опыт](evidence/rev009-r2-cp0/ipc-results-intermediate.log). |
| Отсутствие deadlock в полном Audit/updater/keylife/systemd | NOT RUN | Модель lock order ациклична, но интегрированных участников нет. Нужен отдельный fault-injection prototype до CP1. |
| Signed compatibility claims и dual-slot coordinator recovery | NOT RUN | Форматы и требуемые проверки заданы в спецификации; signed bundle/slot switch не испытывались. |

Промежуточные ошибки и их исправления приведены в [отдельном журнале](evidence/rev009-r2-cp0/intermediate-errors.md). Итоговые PASS не стирают ошибки harness или исходный установленный MIXED GENERATION.

## Измерения prototype

Из [гостевых сырых измерений](evidence/rev009-r2-cp0/bench-raw.csv), без YRL traffic и без реального формата/peer probes:

| Операция Python harness | p50 | p95 | p99 | max | Выборка |
| --- | ---: | ---: | ---: | ---: | ---: |
| Одно чтение состояния | 15.956 µs | 17.563 µs | 24.096 µs | 202.171 µs | 10,000 |
| Предварительный fence + SH + повтор + state + unlock, последовательно | 56.102 µs | 62.982 µs | 133.222 µs | 7,526.799 µs | 10,000 |
| То же, 4 параллельных процесса | 54.576 µs | 61.956 µs | 228.215 µs | 35,770.507 µs | 20,000 |

CPU последовательных 10,000 permits — 592.65 ms; параллельных 20,000 — сумма CPU 1,188.33 ms за 618.90 ms wall. Python RSS peak: parent 16,208 KiB, workers 12,856–12,884 KiB каждый. Это стоимость **Python harness/виртуализации**, не будущей Rust реализации YRL; постоянного coordinator процесса prototype не запускал. Публикация CLOSED через `fsync(file)+rename+fsync(dir)` в 5 проходах заняла 96.40–159.55 ms (медиана 101.41 ms); ожидание EX после fence 60.48–123.83 ms (максимум 123.83 ms); суммарно до EX 220.03–220.48 ms (медиана 220.29 ms). Ранее допущенный ~250 ms holder задавал основную часть drain. Внутренние задержки VM и backing chain заметны; измерять итоговый YRL следует только после интеграции.

## Критическая самопроверка и переход к CP1

**Safety:** двойная проверка fence под SH и EX после CLOSED образуют понятный локальный барьер, если *каждый* путь обслуживания удерживает permit до завершения side effect. [Матрица](REV009_R2_CP0_ADMISSION_MATRIX.md) показывает, что текущие `tokio::spawn`, долгие PTY/tunnel, session grace и дочерние cgroups не удовлетворяют этому условию автоматически. Никакого доказательства для интегрированного YRL пока нет. При пропуске одного пути MIXED GENERATION снова возможен.

**Progress:** пять нагрузочных проходов завершились, но Linux `flock` не даёт математического предела ожидания writer. Безусловную гарантию прогресса отвергаем. Deadline и CLOSED сохраняют безопасность при отсутствии прогресса; для эксплуатации нужны диагностика держателей permit и управляемый stop/cgroup drain.

**Durability:** две copies и fence могут расходиться после crash; reader должен отказывать при любой неоднозначности. Прототип проверил ограниченный parser и логический порядок, но не права root/group, реальный ext4 power cut, Audit/ledger reconciliation или потерю всего диска. Whole-state rollback остаётся R4.

**IPC:** Noise IK и UID действительно работают между разными UID; самозаявленный release/instance недостаточен для image attestation. Root проверка PID/start-time/exe и привязка к signed manifest — обязательный следующий proof. `boot_id` и PID reuse после reboot в harness не проверены. Макет serving file не является production authority.

**Audit/recovery:** чистая модель оставляет вход закрытым на промежуточных фазах и допускает H после OPEN до `serving_observed`, потому что до OPEN обязателен `ready(T)` ACK. Реальный Audit handoff, идемпотентность событий и lock order не доказаны. Нельзя называть `serving_observed` атомарным commit.

**Вывод:** CP0 имеет PASS по узким Linux/Noise прототипам, FAIL по двум слишком сильным предположениям (гарантированный EX и самодостаточная attestation), NOT RUN по интеграции. **Полностью принимать CP0 и начинать CP1 пока нельзя**: требуется независимый review формата, pre-fence и матрицы покрытия, затем адресные прототипы Audit/lock-order и root image attestation. Продуктовая реализация и production update не разрешены этим отчётом. REV-009 остаётся **FAIL**.
