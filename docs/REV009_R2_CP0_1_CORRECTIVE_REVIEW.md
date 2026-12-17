# REV-009-R2-CP0.1 — корректирующая ревизия изолированных прототипов

**Исходный SHA:** `287c2ad563f8ba70e6e41ea427be35f4b70301a2`. **Среда:** отдельная Debian 12 VM, 2 vCPU/2 GiB, все пять YRL units inactive; временный overlay на `/mnt/backup`. **Статус:** CP0 **INCOMPLETE**, полная REV-009 **FAIL**. Продуктовый код, units, действующий протокол и старые CP0 evidence не менялись. Новая доказательная база: [каталог CP0.1](evidence/rev009-r2-cp0-1/COMMANDS.md).

## F01 — конкурентный admission

**Исходный дефект и независимое воспроизведение.** В старом `gate_probe.py` оба блока из 1000 запросов находятся после `LOCK_EX` (строка 84 против 87/90); второй перезаписывает первый. `allowed_before_fence` суммирует счётчики за весь прогон, включая время после CLOSED. AST-проверка неизменённого скрипта зафиксирована в `vm-red.log`. Такой результат не доказывал отсутствие новых admissions в окне CLOSED→EX.

**Исправление и результат.** Независимый `gate_cp01.py` помечает пять фаз по управляющим барьерам, а не времени окончания операции. Публикация fence линеаризуется на `rename` завершённой записи; admission — на обязательном повторном чтении fence **под SH**. Предварительное чтение оптимизирует поток отказов и не даёт разрешения. Межпроцессные `Event` гарантируют гонку: reader прошёл предварительное OPEN до CLOSED, получил SH после CLOSED и отказал. Все дочерние процессы имеют конечные wait/join и проверенные exit codes. В VM получено: до CLOSED 100/100, CLOSED→EX 0/100, при EX 0/100, после EX при CLOSED 0/100, после OPEN H 100/100; гонка 0 допусков; непрерывный поток 5438 отказов, 0 допусков; exit codes 0/0/0. Публикация заняла 146.24 ms, намеренная задержка до drain 105.78 ms, EX после освобождения permit — 0.012 ms. Эти значения зависят от VM и fsync, не являются показателями YRL.

**Ограничение.** Один детерминированный прогон доказывает проверенный порядок событий, а не математический bound ожидания EX. `flock` не гарантирует fair queue. При deadline EX coordinator обязан оставить durable CLOSED и сообщить об отказе. Не проверен каждый путь product admission и фактические долгие user side effects.

## F02 — строгий parser состояния

**Исходный дефект и независимое воспроизведение.** Старый `state_probe.py` выдаёт `SERVING` для: `state.0 seq=1/state.1 seq=2`; `seq=true` в старшем по возрасту slot; `trust_sha256="invalid"` в актуальном state. Все три envelope сформированы его собственным `enc()` с корректным checksum. Результат `vm-red.log` — три false `SERVING`, ожидаемо `CLOSED`. Причина: нет проверки parity, Python `bool` проходит `isinstance(..., int)`, часть полей не проверяется семантически.

**Исправление и результат.** Отдельный `strict_state.py` проверяет envelope/canonical JSON, полный набор полей, точный тип чисел, границы u64, digest/T, вложенные generation, nullable-пары, фазы, соседние seq, разрешённые переходы, T/source/target/epoch, floors, OPEN fence и state. Даже старший valid slot не позволяет игнорировать младший invalid slot. Для CLOSED создана диагностическая проверка T/source/epoch без открытия обслуживания. `test_strict_state.py`: 16 постоянных тестов, включая все три исходных случая, положительный bootstrap и цепочку PREPARED→SERVING, recovery, отрицательные поля/типы/границы/переходы/fence. В VM **16/16** при Python и **16/16** при `python3 -O`; оба exit 0. `unittest` не полагается на отключаемый `assert`.

**Ограничение.** Это parser/model, не product code. Проверка CLOSED base_seq при утрате исторического SERVING slot требует ledger/Audit reconciliation; локальный parser не может доказать подлинность старого state. SHA защищает от случайного повреждения, не от целого root rollback — R4. Полные crash/power-cut тесты новой логики и независимая ревизия ещё не проведены.

## F03 — bootstrap IPC activation

**Исходное противоречие.** CP0 требовал digest OPEN fence в `ROLE_BIND`, но readiness H является предусловием OPEN. Наивная зависимость `READY→OPEN→READY` циклична.

**Исправленная спецификация.** [CP0 specification](REV009_R2_CP0_SPECIFICATION.md) разделяет закрытый `PREPARE_BIND(T,H,epoch_H,digest CLOSED,nonce,role)` и обслуживающий `SERVE_BIND(H,epoch_H,digest OPEN,nonce,role)` поверх будущего аутентифицированного локального IPC с существующими UID/Noise identity. Канал подготовки разрешает только `AUDIT_HANDOFF`, `HEALTH`, `READY` и запрещает пользовательские IPC_TUNNEL/IPC_OPEN/EXEC/ROOT/PTY/FILE/tunnel/RESUME. Подтверждение H/T/epoch и process instance обязательно. Только durable SERVING(H), OPEN H и новая служебная проверка допускают user work. `activation_models.py` проверил ацикличный граф `Audit ACK→four READY→SERVING→OPEN` и отказ user operations в CLOSED; `vm-models.log` — PASS **модели**.

**Ограничение.** Фактический новый локальный frame, cross-UID prepare handshake, UID/Noise/process-image binding и запрет user operations в пяти службах **NOT RUN**; модель не доказывает интеграционную безопасность.

## F04 — Audit, аттестация, совместимость и coordinator

| Проверка | Результат | Ограничение |
| --- | --- | --- |
| Audit handoff, critical ACK, порядок `intent→closed→handoff→ready→serving_observed`, идемпотентный replay и отказ без ACK | PASS модели, 5 journal entries | Реальный Audit journal/ACK **NOT RUN**. Промежуточный неверный порядок модели выявлен и исправлен. |
| Порядок блокировок: transaction mutex→EX→ledger, release EX/ledger до Audit wait | PASS модели | В реальных процессах и при fault injection **NOT RUN**. |
| PID, `/proc` start time, boot_id, SHA-256 образа процесса | PASS в отдельном временном VM процессе, четыре ложных claim отвергнуты | Root/unit/cgroup attestation, PID reuse race и меж-UID полномочия **NOT RUN**. |
| Подписанный compatibility claim, integrity и недоверенный ключ | PASS: временный OpenSSL Ed25519 key, tamper и чужой ключ отвергнуты | Только минимальный subset claims, product manifest и release trust **NOT RUN**. |
| Два coordinator slots: допустимый выбор, отсутствующая/повреждённая/противоречивая копия | PASS модели, все дефекты дают CLOSED | Подпись slots, fsync, реальный bootstrap и power loss **NOT RUN**. |

Модель ACK не заменяет фактическую аутентифицированную запись security journal. Самозаявленный PID/образ не является аттестацией без root-проверки process instance, unit/cgroup и подписанного артефакта. Временный лабораторный ключ не входит в репозиторий. Отсутствие интеграционной проверки оставляет F04 **INCOMPLETE**.

## Критическая оценка и следующий контроль

| Вопрос | Статус CP0.1 | Причина |
| --- | --- | --- |
| Независимое воспроизведение F01/F02 | PASS | RED результаты получены на неизменном CP0 коде. |
| Новый gate и строгий parser в изолированной VM | PASS в указанной области | Детерминированные барьеры и 16 тестов; это экспериментальные программы. |
| Локальная модель bootstrap без цикла | PASS модели | Реальный аутентифицированный prepare IPC **NOT RUN**. |
| Audit/compatibility/coordinator интеграция | INCOMPLETE | Часть моделей PASS, реальные service/ledger/boot зависимости **NOT RUN**. |
| Полная приёмка CP0 | INCOMPLETE | Требуется независимая оценка и реальные межпроцессные fault/ACK/slot опыты. |

**К CP1 пока не переходить.** Перед его разрешением независимая проверка должна оценить семантику `PREPARE_BIND`, полноту фаз и границы CLOSED recovery, затем потребовать реальный cross-UID YRL Noise prepare IPC, Audit ACK с crash/replay, root/unit/cgroup attestation, полный signed compatibility manifest и power-cut двух coordinator slots. Это не меняет статус REV-009 **FAIL** и не разрешает production update.
