# REV-009-R2-CP0 — спецификация состояния и протокола допуска

**База:** `6d060d4bd2d3b08e419753205e6a056ac48faf39`. **Статус:** проект CP0 для независимой проверки; продуктовая реализация отсутствует. REV-009 остаётся **FAIL**. Архитектурный выбор B задан в [независимой ревизии](REV009_R2_V2_INDEPENDENT_ARCHITECTURE_REVIEW.md). Эта спецификация уточняет его после прототипов, особенно границу между закрытием новых admissions и ожиданием exclusive lock.

**Уточнение CP0.1:** нижеследующие правила проверки являются обязательными; исходный CP0 parser их не выполнял. Результаты и пределы проверки приведены в [корректирующей ревизии](REV009_R2_CP0_1_CORRECTIVE_REVIEW.md). CP0 остаётся **INCOMPLETE** до независимой приёмки.

**Уточнение CP0.2:** правила `YRL-ACTIVATION-1` ниже сохранены как исторический CP0/CP0.1 проект; они **не пригодны** для нескольких последовательных обновлений и не являются форматом product data. Новый изолированный кандидат `YRL-ACTIVATION-2` и инварианты переходов описаны в §8; см. [CP0.2 corrective review](REV009_R2_CP0_2_CORRECTIVE_REVIEW.md). Смешивать magic версий либо молча читать V1 как V2 запрещено.

## 1. Модель угроз и объекты

Канонический каталог будущей реализации — `/var/lib/yrl-activation`, root:`yrl-serving`, mode `0750`; группа даёт пяти системным UID только чтение. В нём находятся `activation.lock` (стабильный inode, `0640`), `state.0`, `state.1` и `fence` (`0640`), root-owned. Службы не могут создавать, менять или удалять их. У всех чтений `O_NOFOLLOW|O_CLOEXEC`; проверяются владелец, mode, regular file, `nlink=1`, родительский каталог и предел размера. `activation.lock` никогда не заменяется; его удаление/подмена означает отказ и ручное восстановление. Root writer сериализуется отдельным каноническим transaction mutex; ни CLI-параметр `LEDGER`, ни `/opt/yrl/current` не меняют эти пути. Группа/права существуют **только в будущем дизайне**, штатные units сейчас не менялись.

Система защищает от crash, ошибочного bundle и обычного независимого рестарта. SHA-256 в формате обнаруживает повреждение, не подтверждает происхождение и не защищает от намеренного отката всего диска привилегированным root. Это отдельная R4 задача. Целостность подписанного manifest по-прежнему проверяется release trust; digest в activation record только связывает решение с проверенным manifest.

## 2. Точный `YRL-ACTIVATION-1`

Файл каждого slot имеет **строго** следующие байты: ASCII `YRL-ACTIVATION-1\n`, десятичная длина payload без ведущих нулей и `\n`, 64 lowercase hex SHA-256 от payload и `\n`, затем payload и один заключительный `\n`; после него EOF. Payload ≤4096 bytes; весь файл ≤4200 bytes. Payload — UTF-8 ASCII JSON object с ключами в приведённом ниже лексикографическом порядке, разделителями `,`/`:` без пробелов, без escape-представлений для разрешённых ASCII значений; повтор, лишний или пропущенный ключ отвергается. Числа — JSON unsigned decimal `0..2^64-1`, без `-`, exponent, дроби и ведущих нулей. `null` только в явно nullable полях. Parser повторно сериализует и требует byte-for-byte equality до доверия полям. Неизвестный schema/phase — отказ, не fallback.

```json
{"allowed_start":{"manifest_sha256":"<64 lowercase hex>","number":1},"audit_ready_seq":null,"audit_tail_sha256":null,"data_format":1,"epoch":1,"ledger_sha256":"<64 lowercase hex>","max_release":1,"metadata_expiry":0,"phase":"SERVING","seq":1,"serving":{"manifest_sha256":"<64 lowercase hex>","number":1},"source":null,"target":null,"time_floor":0,"transaction_id":null,"trust_sha256":"<64 lowercase hex>"}
```

Это пример синтаксиса, не реальная запись: строки в угловых скобках заменяются ровно 64 hex. Точный набор верхних ключей фиксирован. Generation — object ровно из `manifest_sha256` и `number`, где number 1..2^64-1; `serving` и `source` не превышают `max_release`, а новый `target` может превышать прежний max до commit. `transaction_id` — `null` только при начальном bootstrap; иначе 32 lowercase hex для случайных 16 байт. `seq` и `epoch` начинаются с 1 и монотонно растут, переполнение закрывает обслуживание. `phase` ∈ `SERVING`, `PREPARED`, `CLOSED`, `OLD_STOPPED`, `AUDIT_H`, `STARTING`, `READY`, `COMMITTING`, `RECOVERY_REQUIRED`. В `SERVING` поле `serving` — generation, `allowed_start` — то же поколение, `source/target` либо `null` для bootstrap, либо подписанные G/H последней транзакции. Во всех остальных фазах `serving=null`; `allowed_start=null` до `OLD_STOPPED`, затем `target`. Наличие `allowed_start=target` само по себе **не** разрешает любую роль: в `OLD_STOPPED` разрешён только Audit H после проверки остановки Audit G, в `AUDIT_H` и `STARTING` — Broker/Firewall, затем Executor, затем Gatekeeper по фазовым предпосылкам; ни один из них не имеет user admission до SERVING. В переходе `source`/`target` и T обязательны и неизменны. `ledger_sha256` — digest канонического файла действующего update ledger после последней синхронизации, не substitute для его независимой проверки. `trust_sha256` — digest проверенной публичной trust policy. Floors (`max_release`, `time_floor`, `metadata_expiry`, `data_format`) сверяются с прежним ledger; нельзя снизить первые три или менять data_format без отдельной миграции. `audit_ready_seq` и `audit_tail_sha256` становятся ненулевыми только после critical ACK готовности целевого Audit и сверки его подписанной цепи; они не означают, что вход уже открыт.

Slot записи чередуется: `seq` odd → `state.1`, even → `state.0`. Writer под EX gate и каноническим transaction mutex создаёт private temp `0600` в том же каталоге, пишет весь envelope, `fsync(file)`, `rename` поверх нужного slot, `fsync(directory)`; затем читает обратно и проверяет. Reader под SH выбирает строго больший valid `seq`; если оба valid, их seq должны отличаться ровно на 1, а неизменные T/floors и разрешённые переходы — согласоваться. Две записи с одинаковым seq, скачок seq, конфликт поколений, обе invalid, одна valid с возможным неизвестным более новым commit или ledger/Audit mismatch дают **CLOSED для admissions** и ручную/закреплённую recovery-проверку. Recovery может использовать один valid slot только после внешней сверки trust, ledger, Audit и реальных процессов; reader сам не «лечит» state. Отсутствие обоих slots не означает G: первоначальный bootstrap возможен лишь после полной остановки legacy units, проверки G и явной root-команды.

Для допуска reader обязан проверить **оба** slots, включая их точные типы и паритет `seq`, а не только выбранный старший slot. JSON `true` не является integer, несмотря на совместимость `bool` и `int` в Python. Для всех digest (включая вложенные generation и nullable audit digest) требуется ровно 64 lowercase hex; T — ровно 32 lowercase hex. `seq`, `epoch`, `max_release`, `data_format` и generation number находятся в `1..2^64−1`; прочие числовые поля в `0..2^64−1`, кроме ненулевого `audit_ready_seq`. В `SERVING` bootstrap T/source/target равны `null` вместе; после bootstrap все три заданы, `serving=allowed_start=target`. В `PREPARED`/`CLOSED` нет `serving`, `allowed_start` и target Audit ACK; начиная с `OLD_STOPPED` `allowed_start=target`; начиная с `AUDIT_H` имеется парный `audit_ready_seq`/`audit_tail_sha256`. `RECOVERY_REQUIRED` всегда закрыт и допускает как ещё не полученный, так и сохранённый Audit ACK; `allowed_start` там только `null` или `target`. Единственный переход `SERVING(G)→PREPARED` вводит новый T и source=G; `COMMITTING→SERVING(H)` увеличивает epoch ровно на один. В прочих соседних состояниях T/source/target/epoch неизменны; `seq` возрастает ровно на один, установленные floors и Audit sequence не уменьшаются. Незнакомый переход требует CLOSED. Эти локальные проверки не заменяют внешней сверки ledger/Audit и не защищают от полного намеренного rollback root-состояния.

## 3. Отдельный pre-fence `YRL-ADMISSION-FENCE-1`

`fence` использует тот же envelope/канонический JSON/пределы, но magic `YRL-ADMISSION-FENCE-1\n` и payload ровно с ключами `base_seq`, `epoch`, `generation`, `mode`, `transaction_id`. `mode` — `OPEN` или `CLOSED`. При `OPEN` generation и epoch равны текущему `SERVING`; `base_seq` равен его seq; T совпадает с последней транзакцией (или `null` при bootstrap). При `CLOSED` T обязателен, generation/epoch указывают исходное G и `base_seq` — seq исходного SERVING. Writer записывает CLOSED через temp/fsync/rename/fsync **до** ожидания EX, уже имея transaction mutex и зафиксировав Audit `intent(T)`; открытие требует durable `SERVING(H)` и проверки пяти H. В течение транзакции CLOSED остаётся связанным с T/G даже когда seq state растёт. Любое отсутствие, повреждение, несовпадение OPEN с state либо противоречивое CLOSED закрывает admission. OPEN никогда не выводится из отсутствия файла. При повторном OPEN writer пишет H/новый epoch/новый seq/тот же T; post-commit cleanup не изменяет `SERVING` slot без нового fence commit.

Reader сначала **предварительно** читает fence по имени. Если CLOSED/invalid/missing — отказывает, не запрашивая SH lock. Если OPEN, берёт SH, заново открывает fence **по имени**, читает его и state, проверяет их связь, собственный release/epoch и требуемые peers. Только после этой второй проверки операция получает permit. FD предварительного чтения нельзя переиспользовать: он мог указывать на старый inode после rename. Если reader успел пройти повторную проверку до публикации CLOSED, его permit считается старой операцией и writer ждёт его завершения. После атомарной публикации CLOSED новые операции не проходят повторную проверку, в том числе на уже открытом TCP/IPC. Это safety argument при кооперирующемся коде и обычной файловой когерентности Linux; полный перечень путей, где его надо применить, дан в [матрице admission](REV009_R2_CP0_ADMISSION_MATRIX.md).

Writer после CLOSED берёт EX через `LOCK_EX|LOCK_NB` с монотонным deadline. Поток отклоняемых запросов после предварительной проверки не держит SH; гонка «прочитал OPEN до rename, запросил SH после» заканчивается быстрым отказом под SH. Linux `flock` не обещает строгой очереди и ограниченного времени writer. При превышении deadline coordinator выдаёт ненулевой код и диагностическое событие, **оставляет CLOSED**; recovery/оператор отдельно устанавливает причину (живой долгий permit, унаследованный FD, child/cgroup, ошибочный reader). Никакого автоматического OPEN G/H из timeout нет. Контрольные 5 опытов дают наблюдаемый прогресс, не математическое доказательство отсутствия starvation.

## 4. Владение permit, FD и cgroup

SH permit удерживается владельцем операции до завершения каждого side effect и его потомков. Он не передаётся дочернему процессу как неявная гарантия: Linux `flock` привязан к open file description, `dup` и `fork` делят его, `FD_CLOEXEC` защищает только обычный exec и не закрывает копию после fork. Child, который унаследовал FD, может удержать writer после выхода parent. Будущая реализация обязана явно закрывать gate FD в pre-exec child (`close_range`/проверенный spawn hook), держать permit в Executor и отдельно проверять пустоту **делегированного session cgroup** после kill. Если parent погиб, permit может исчезнуть раньше продолжающегося child: cgroup barrier обязателен до H start. Неочищенный cgroup или неизвестный PID оставляет CLOSED. Проверка привилегий и cgroup namespace выполняется в установленной Debian VM, а не выводится из микротеста `flock`.

Порядок ресурсов: transaction mutex → краткий EX gate → краткий legacy ledger lock. Под EX не ждать systemd, Audit, IPC, cgroup или keylife. SH на операции не должен ждать EX; вызовы Audit/peer под SH допустимы только если те не запрашивают EX и имеют deadline. `keylife offline` сначала transaction mutex, затем прежний offline guard; coordinator не ждёт offline guard с EX. Долгие операции закрываются bounded drain/явным stop; если side effect не прекратился, OPEN H запрещён. Отказ любой проверки — отказ операции, не переход к другому поколению.

## 5. IPC generation binding

Для Gatekeeper↔Executor, Executor↔Broker, Gatekeeper↔Firewall и всех Audit источников сохраняются существующие Unix `SO_PEERCRED`/UID, provisioned static Noise IK keys и authenticated secure frame. После завершения Noise handshake, **до** `IPC_TUNNEL`/`IPC_OPEN`, peer передаёт внутри защищённого локального канала fixed-version `ROLE_BIND`: `role`, signed manifest digest, release number, epoch, process instance (`boot_id`, PID, `/proc` start time или 128-bit random nonce), T и digest OPEN fence. Ответ `ROLE_BIND_ACK` содержит те же generation/epoch и nonce вызова; ошибка/старый peer/unknown version — отказ до действия. Никаких собственных криптографических примитивов и новых клиентских wire frames. `SO_PEERCRED` сверяет заявленную роль с ожидаемым UID; root coordinator независимо сверяет `/proc/PID/exe` hash/unit/cgroup, поскольку другие UID не всегда могут читать `/proc`. Самозаявленный role/generation в authenticated канале недостаточен без закреплённого image и gate state: скомпрометированный сервис может заявить любой текст. Точный формат локального frame и replay tests — часть будущего CP3; CP0 должен проверить cross-UID достижимость и честно пометить отсутствие полного YRL Noise prototype.

**CP0.1 исправляет цикл bootstrap:** приведённый выше `ROLE_BIND` с digest `OPEN` применим только к *служебному обслуживанию после открытия* и в дальнейшем именуется `SERVE_BIND`. До `SERVING(H)` fence остаётся `CLOSED(T,G,epoch_G,base_seq_G)`. H Audit и остальные H роли используют отдельный аутентифицированный `PREPARE_BIND` поверх того же существующего защищённого локального IPC: `role`, UID/Noise identity, manifest H, epoch-кандидат `epoch_G+1`, process instance, T, digest **CLOSED** fence, nonce. ACK повторяет T/H/epoch/nonce. Его allowlist ограничен `AUDIT_HANDOFF`, `HEALTH`, `READY` и необходимыми локальными проверками; `IPC_TUNNEL`, `IPC_OPEN`, пользовательские EXEC/ROOT/PTY/FILE/tunnel/RESUME и любые побочные эффекты пользовательского обслуживания запрещены. Peer с другим T/H/epoch либо OPEN digest на канале подготовки получает отказ. Coordinator получает H readiness/critical Audit ACK при CLOSED, долговечно записывает `SERVING(H)`, затем OPEN; только после повторного чтения OPEN и новой `SERVE_BIND` служба может открыть user admission. Существующий продуктовый IPC формат этим документом не изменяется; frame semantics и cross-UID интеграция остаются отдельным будущим испытанием. Граф ожидания подготовки направлен `coordinator→Audit H ACK→H READY→durable SERVING→OPEN`; ни один H READY не ждёт OPEN.

## 6. Audit, восстановление и совместимость

Critical event `YRL-ACTIVATION-EVENT-1` содержит ровно `event` ∈ `intent|closed|handoff|ready|serving_observed|failed|recovery`, `transaction_id`, `source`/`target` manifest SHA-256, `epoch`, `phase`, `state_seq`, `result` ∈ `ok|error`, `previous_audit_tail_sha256`. Поля/пределы T/digest/seq те же, что в activation record; событие кодируется как канонический JSON ≤1024 bytes и входит в существующий **аутентифицированный** Audit critical channel. Обязательный ACK — номер security-journal записи и digest принятого canonical event; локальный coordinator сверяет оба и сохраняет их в state до использования ACK как барьера. Идемпотентный ключ `(T,event,phase,state_seq)`; повтор после crash не объявляет новое решение. Существующий Audit `Event`/ACK не содержит всех этих полей: расширение локального формата и миграция reader — **блокер будущей реализации**, не результат CP0.

Минимальный порядок: G Audit `intent` ACK → fence CLOSED и EX barrier → G Audit `closed` ACK → G Audit stop/tail verified → H Audit start и `handoff` ACK → H пять peers ready, H Audit `ready` ACK → ledger/pointer/state SERVING H durable → fence OPEN H durable → H Audit `serving_observed` ACK. `intent` и `ready` не называются completed. Повтор одного T/phase/seq допускается и различим, Audit и state reconciliation сравнивает seq/хеши. Если coordinator погиб после OPEN H до `serving_observed`, H может обслуживать только при живом Audit H и подтверждённом `ready`; recovery дописывает `serving_observed` или закрывает fence при несогласованности. Нельзя откатить уже выполненный side effect молча. При отсутствии Audit gate закрыт до восстановления; coordinator читает state до запуска Audit, исключая цикл «Audit нужен, чтобы запустить Audit». Никакой lock gate/ledger не удерживается во время ожидания Audit ACK. Полная fault matrix и реальные Audit ACK пока **NOT RUN** в CP0.

Будущий подписанный manifest должен включать фиксированный `compatibility_v1` с этими обязательными claims; отсутствие любого claim — несовместимость, а не default:

| Claim | Тип и правило проверки до CLOSED |
| --- | --- |
| `platform`, `arch`, `role_artifacts` | Точные строки host OS/arch; массив из шести `{name, role, sha256, mode}` без дубликатов, mode только заранее разрешённый executable mode. |
| `activation_schema_read_min/max`, `activation_schema_write` | Целевые службы и pinned recovery читают нынешнюю schema; writer поддерживает заявленную target schema. |
| `ipc_bind_min/max` | Непустое пересечение протоколов всех пяти ролей; версия ROLE_BIND обязательна и не понижается неявно. |
| `config_schema_min/max`, `data_format_min/max/target` | Локальные config/data в интервале; для R2 `data_format_target=1`, миграция не выполняется. |
| `audit_journal_read_min/max`, `audit_journal_write`, `op_journal_read_min/max`, `op_journal_write` | H читает сохранённые журналы; допустимый G rollback читает всё, что H мог записать. Иначе rollback запрещён. |
| `crypto_profiles_supported`, `crypto_profiles_required`, `crypto_floor_min` | Текущая локальная политика/сохранённые минимумы входят в поддерживаемый набор; нет auto-fallback на более слабый профиль. Клиентские floors других устройств локально не доказываются. |
| `coordinator_recovery_min/max`, `bootstrap_min` | Оба pinned slots и bootstrap понимают все возможные durable phases до переключения slot. |

Массивы канонически сортируются, числовые диапазоны включительны, `min<=max`, неизвестный claim или алгоритм отказывает. Сам `compatibility_v1` входит в подписанные manifest bytes; текущий формат manifest этих claims не содержит, поэтому нужен отдельно ревизованный формат следующей версии. Только криптографическая подпись без host/IPC/data проверки не означает совместимость.

Исходная миграция от legacy без gate возможна только через полный stop пяти units, проверку пустых cgroups, подписи G и сохранённого состояния, затем bootstrap CLOSED и запуск одного gate-aware поколения; старый процесс не получает OPEN. Pinned coordinator вне `current` поставляется двухслотово в root-owned `/usr/libexec/yrl/activation/{slot-a,slot-b}` с закреплённым малым bootstrap; его root-owned dual-copy `slot-selection` не берётся из `/opt/yrl/current`. Minimal bootstrap проверяет подпись slot, digest, read/recovery compatibility со всеми достижимыми фазами, меняет выбор через fsync+rename+fsync только при CLOSED, хранит прежний slot до успешного recovery и не выбирает код по `current`. Новый slot должен пройти read-only dry-run восстановления всех фаз старой schema до выбора. Неопределённый selector, потеря обоих slots либо отсутствие совместимого recovery — CLOSED/ручное восстановление. `max`, time/metadata floors, revocations и локальные crypto minima не уменьшаются при rollback. Целиком откатанный root-диск всё ещё вне защиты до R4.

## 7. Критерии CP0

См. [протокол прототипов](REV009_R2_CP0_PROTOTYPE_RESULTS.md). **PASS** означает только указанное свойство прототипа; **FAIL** — опровергнутое предположение; **BLOCKED** — недоступная среда; **NOT RUN** — неиспытанное поведение. CP0 не принят до независимого рассмотрения. К CP1 и продуктовой реализации по этой спецификации не переходить.

## 8. CP0.2: непрерывность транзакции и Audit floor (экспериментальный кандидат)

Новый state envelope сохраняет канонический JSON, checksum, ограничения 4096/4200 bytes и чередование slot по паритету `seq`, но использует magic **`YRL-ACTIVATION-2`**. Старый magic отвергается. Верхний объект состоит ровно из 20 ключей: `allowed_start`, `audit_floor_seq`, `audit_floor_sha256`, `audit_ready_seq`, `audit_tail_sha256`, `data_format`, `epoch`, `ledger_sha256`, `max_release`, `metadata_expiry`, `outcome`, `phase`, `seq`, `serving`, `source`, `target`, `time_floor`, `transaction_id`, `trust_sha256`. Типы, u64 границы и nested generation из §2 сохраняются. `outcome` ∈ `bootstrap|pending|forward|rollback`. `audit_floor_seq` — долговечный монотонный журналный максимум (0 при bootstrap), `audit_floor_sha256=null` только при 0; при одинаковом seq digest неизменен. Пара `audit_ready_seq`/`audit_tail_sha256` относится **только к текущей транзакции** и может сбрасываться в `SERVING→PREPARED` с новым T. ACK seq не превышает floor; при равенстве seq digests совпадают. При увеличении floor его digest должен быть сверён с реальным Audit, чего один state parser доказать не может.

Значения `SERVING` при bootstrap: T/source/target/ACK `null`, `outcome=bootstrap`, `serving=allowed_start=G`. После успешного commit: T/source/target заданы, `outcome=forward`, `serving=allowed_start=target`, ACK задан. Закрытая подготовка: `outcome=pending`, `serving=null`; `PREPARED`/`CLOSED` не имеют `allowed_start` и transaction ACK; `OLD_STOPPED` имеет `allowed_start=target`, ACK ещё нет; с `AUDIT_H` ACK задан. `RECOVERY_REQUIRED` остаётся CLOSED и сохраняет уже полученный ACK/floor/allowed_start; произвольная потеря ACK в рамках того же T запрещена. Rollback G возможен только из раннего CLOSED до запуска H при независимом witness остановки/отсутствия H side effect, с тем же T, `outcome=rollback`, `serving=allowed_start=source`, старым epoch. Без witness admission остаётся CLOSED.

Инварианты каждого соседнего state (`seq` строго +1) задаются таблицей. `I` — неизменно; `A` — изменение разрешено только с внешней проверкой; `R` — обязано измениться; `M` — монотонно; `Z` — разрешённый сброс. Не перечисленное поле неизменно.

| Ребро | T/source/target/trust | epoch | serving/allowed_start | ledger SHA | Audit floor | transaction ACK | outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| bootstrap `SERVING→SERVING` | I | I | I | I | M | I | I |
| `SERVING→PREPARED` | новый T **R**, source=старое serving, target новый, trust I | I | serving→null, allowed→null **R** | A: проверенный intent ledger | M | Z: `null` | `pending` **R** |
| `PREPARED→CLOSED` | I | I | I | I | M | I | I |
| `CLOSED→OLD_STOPPED` | I | I | allowed=target **R** | I | M | I | I |
| `OLD_STOPPED→AUDIT_H` | I | I | I | I | M + внешняя Audit сверка | ACK **R** | I |
| `AUDIT_H→STARTING→READY→COMMITTING` | I | I | I | I | M | ACK monotonic | I |
| `COMMITTING→SERVING(H)` | **I, включая T и source** | +1 **R** | serving=allowed=target **R** | A: проверенный commit ledger | M | ACK сохранён | `forward` **R** |
| любая закрытая фаза→`RECOVERY_REQUIRED` и разрешённое возобновление | I | I | сохранение уже установленного allowed | I | M | сохранение полученного ACK | `pending` I |
| ранний `CLOSED→SERVING(G)` rollback | I | I | serving=allowed=source **R** | I | M | ACK остаётся null | `rollback` **R**, внешний witness |

`max_release`, `time_floor`, `metadata_expiry` и Audit floor монотонны на **каждом** ребре; `data_format` фиксирован без отдельной миграции. Сохранённые ACK seq/digest согласуются с floor. Для `OPEN` нужны совпадение fence с текущим `SERVING`, обе полные последовательные state записи и внешние verified `ledger_sha256`, `trust_sha256`, Audit floor; отсутствие любого witness даёт CLOSED. Локальный parser не может доказать подлинность ledger/Audit/trust или свидетельство безопасного rollback, а общий root rollback остаётся R4. Полный набор claim и миграция V1→V2 — предмет независимой ревизии; продуктовых данных этого формата сейчас нет.

Audit recovery различает «не записано», «записано без доставленного ACK», «ACK доставлен, но не сохранён coordinator» и «ACK сохранён». Идемпотентный ключ `(T,event,state_seq)`, canonical digest и journal sequence должны сохраняться при повторе после crash. Coordinator не ждёт Audit ACK, остановки служб или дочерних процессов под EX/ledger lock. Конкурирующие updater/recovery/keylife сначала сериализуются transaction mutex. Экспериментальная SQLite модель CP0.2 проверяет эти правила только на уровне собственных процессов и не подменяет YRL Audit journal.

## 9. CP0.3 — закрытие рёбер и долговечная ссылка на авторизацию

Кандидат `YRL-ACTIVATION-3` заменяет V2 для дальнейшей ревизии. Envelope, canonical JSON, лимиты и типы сохраняются. V2 не читается как V3. Вместо `audit_ready_seq` и `audit_tail_sha256` хранится nullable объект `ack`. Добавлены nullable `resume_phase`, `rollback_sha256` и `rollback_closed_seq`. Остальные поля V2 сохраняются. Формат `YRL-LAB-WITNESS-1` существует только в эксперименте.

Во всех строках таблицы `seq` обязан увеличиваться ровно на один. `phase` меняется согласно ребру. **Все поля, не указанные в строке, неизменны**, включая `data_format` и `trust_sha256`. Под «floor Audit» понимается пара `audit_floor_seq/audit_floor_sha256`. При её продвижении новая пара должна ссылаться на запись в доверенной истории Audit. При равном seq digest неизменен. Ни один floor не убывает. Все пары фаз вне таблицы запрещены.

| Ребро | Обязательные изменения и назначение | Разрешённые дополнительные изменения |
| --- | --- | --- |
| SERVING → SERVING, все три outcome | Только увеличение seq. Скопировать все поля решения. | Нет |
| SERVING → PREPARED | Новый T, source из прежнего serving, target с номером строго выше max_release, outcome=pending. Сброс serving и allowed_start, прежнего ACK и обеих ссылок rollback в null. | Проверенный intent ledger, рост time_floor и metadata_expiry |
| PREPARED → CLOSED | Только смена фазы. | Floor Audit |
| CLOSED → OLD_STOPPED | allowed_start=target. | Floor Audit |
| OLD_STOPPED → AUDIT_H | Новый ACK с journal seq выше прежнего floor и с seq нового AUDIT_H. Floor Audit обязан продвинуться как минимум до этого ACK. | Floor Audit может оказаться выше ACK при подтверждённой записи истории |
| AUDIT_H → STARTING | Только смена фазы. | Floor Audit |
| STARTING → READY | Только смена фазы. | Floor Audit |
| READY → COMMITTING | Только смена фазы. | Floor Audit |
| COMMITTING → SERVING | outcome=forward, serving=target, epoch +1, max_release=номер target. | Проверенный commit ledger и floor Audit |
| CLOSED → SERVING | outcome=rollback, serving=allowed_start=source, установить две ссылки на подтверждённый CLOSED. | Нет |
| Любая из семи закрытых фаз → RECOVERY_REQUIRED | resume_phase=исходная фаза. | Нет |
| RECOVERY_REQUIRED → RECOVERY_REQUIRED | Только увеличение seq. | Нет |
| RECOVERY_REQUIRED → сохранённая закрытая фаза | resume_phase=null. | Нет |

Bootstrap имеет null T/source/target/ACK/rollback, outcome=bootstrap и `serving=allowed_start=G`. У forward обязателен ACK. У rollback ACK отсутствует, требуются обе ссылки на доказательство. Поле allowed_start сохраняет правила фаз из §8. На исчерпании seq или epoch нельзя оборачивать счётчик. Инициализация при утрате записей требует отдельной процедуры.

Запись авторизации rollback связывает T, полные source/target, прежний epoch, CLOSED seq, ledger SHA и trust SHA. Она записывается долговечно **до** записи rollback SERVING и OPEN, одним авторитетным решением на T. Reader проверяет ссылку в каждой rollback записи, в том числе в старшем по возрасту слоте. Хранение должно пережить ротацию, рестарт и повтор recovery. Очистка допускается после удаления всех долговечных ссылок и завершения recovery. Сама допустимость раннего rollback требует подтверждения отсутствия эффектов H. Читатель не выводит такое подтверждение из одной фазы или из булева аргумента. Согласованный образ старых слотов и доверенного хранилища, намеренно восстановленный целиком, относится к R4.

Новое событие ACK имеет тип `audit_ready`, T, target generation, candidate epoch, seq состояния AUDIT_H, SHA-256 его canonical payload без поля ack, journal seq и digest. Привязка payload проверяется при первом переходе, а полный объект затем сверяется с внешней исторической записью. Доказательство прогресса floor должно включать соответствие доверенной цепи журнала. Эксперимент использует согласованные записи в отдельном файле и сверку с ожидаемым текущим floor, ledger и trust. Подлинность, свежесть, выдача и отзыв внешних подтверждений этим файлом не доказываются. Реальная подстановка digest из нового state в качестве доверенного input запрещена. T должен выделяться доверенным способом без повторов, включая историю за пределами двух слотов. [Результаты и разграничение этапов](REV009_R2_CP0_3_CORRECTIVE_REVIEW.md).

## 10. Уточнение CP4: намерение перед записью, подтверждение после записи

Одобрено владельцем 20.12.2026. Прежняя формула CP0.3 из §9 остаётся
историческим описанием модели и не применяется для установленного
перехода `OLD_STOPPED → AUDIT_H`: её хеш уже включал результат будущей
записи Audit.

1. До вызова Audit координатор проверяет и долговечно фиксирует
   `YRL-AUDIT-H-INTENT-1`: T, boot, точные хеши предыдущих CLOSED и
   OLD_STOPPED, исходную и целевую сборки, проверенные ссылки ledger
   и trust, следующий state seq, текущую и целевую эпохи и **прежнюю**
   доверенную отметку Security с координатой сегмента. Проекция
   однозначна, версионирована и не включает новый ACK или новый floor.
2. Только авторизованный путь управляемого Audit может принять
   `audit_ready`, связанное с SHA-256 этого точного canonical intent.
   Обычный канал событий, включая Owner, такой записи не создаёт.
   Сам факт принятия не является долговечной записью или checkpoint.
3. После записи координатор сверяет точное событие, доказательство
   покрытия checkpoint и проверяемую непрерывность от *прежней*
   отметки. Координата подтверждения включает журнал, поколение
   сегмента, позицию и хеш записи; одна позиция внутри сегмента
   неоднозначна после ротации. Новый floor и ACK сохраняются только
   после этой сверки и повторного чтения тех же закрытых входов.
4. После потери ответа сверяется то же ранее сохранённое намерение и
   связанная с ним история. При неоднозначности или утрате покрытия
   не повторять запись вслепую и не открывать H. Не держать EX во
   время ожидания ответа, остановки, записи или проверки Audit.

До включения установленного writer нужен новый явно различимый
формат установленного состояния или однозначно версионированное
поле. Старые синтетические записи CP0.3 не получают новых полномочий.
Наблюдение одного закреплённого checkpoint само по себе не доказывает
непрерывность, полную уникальность по всем сегментам или право
продвигать floor.

### Кандидат первого состояния V4

Для перехода AUDIT_H предлагается отдельная envelope
`YRL-ACTIVATION-4`: скопировать проверенные поля предшественника
OLD_STOPPED, увеличить seq ровно на один, заменить фазу и заменить
поля V3 `ack`, `audit_floor_seq`, `audit_floor_sha256` на
`audit_receipt` и `audit_floor`. Кандидат связывает точные ранее
закреплённые файлы intent и receipt. Граница floor — покрытая on-log
checkpoint запись в конце проверенного интервала, а не позиция
самой записи checkpoint, указанной в подписанной вершине. В Security
координата `(segment, sequence)` должна быть строго новее прежней;
при переходе между сегментами локальная позиция может уменьшиться.
Снимок целиком остаётся CLOSED, пока отдельные требования CP2/CP3/CP4
не примут соответствующие свидетельства. Нельзя записывать V4 в
рабочий слот, пока нет проверенного writer и полного перехода чтения.
