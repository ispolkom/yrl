# BUILD-001-R3.1 — корректирующая ревизия программной части

Дата: 2026-12-17. Ветка: `build-001/capabilities-matrix`. Исходный опубликованный commit: `5b317fb2f0468a12d13442f391636891c2efcb5f`. Финальная кодовая точка: `ec17f3fe4e23f8b47a9e0b318145e6e76f545e10`. Это preview; merge в `main`, стабильный релиз и производственное обновление не выполнялись. Полная REV-009 остаётся **FAIL**. Архитектурное исправление смешанных поколений процессов отложено отдельным заданием.

## Итог по блокам

| Блок | Статус | Проверенный результат |
| --- | --- | --- |
| A, выбор аутентификации | PASS | Подтверждён обход явно запрошенного OPAQUE при сборке без feature и аналогичный риск для FIDO2. Теперь недоступный или конфликтующий выбор отвергается локально до запроса пароля и сети. Три постоянных unit tests и установленный legacy CLI подтвердили отказ без prompt и fallback. Отсутствие явного выбора сохраняет парольный режим; серверная политика не менялась. Все клиентские команды проходят общий `connect()`. |
| B, сборка DEB | PASS | Обязательные Python `assert` заменены явным валидатором с диагностикой и ненулевым кодом: clean tree, commit, Cargo.lock, target/arch, rustc, closure, роль каждого конкретного бинарника, имя/SHA артефакта, полнота и дубликаты. 8 прежних и 6 новых unit tests прошли, новые 6 также прошли с `python3 -O`. Проверки включены в CI. |
| C, удаление | PASS | Установщик удаляет только точные пять управляемых unit-файлов после проверки принадлежности и успешной остановки. В Debian VM прошли штатное и повторное удаление, защита ключа, OPAQUE и всего неуправляемого состояния, постороннего `yrl-` unit, отказ при изменённом поколении и при искусственном отказе `systemctl stop`, повторные maintainer scripts и восстановление marker после частичного `postinst`. [Процедура восстановления](../deploy/INSTALL.md) дополнена. |
| D, воспроизводимость | PASS в указанной области | Две независимые чистые локальные сборки и Debian 12 CI на `ec17f3f` дали одинаковые SHA шести Rust-бинарников, шести capabilities manifests, частей DEB и целого DEB. Условия: Rust 1.96.0, один Cargo.lock, amd64 и legacy closure. SHA DEB: `d71d088ec12f22a755647f3ce5ca238bb3503610964b94c7dff16a9f2d8ce0ab`. Перенос в другую ОС/toolchain и иные closures не доказаны. |
| E, Windows и Android | PASS для сценариев; BLOCKED для runtime | PowerShell диагностика проверяет полный комплект и SHA256SUMS, README, спецификацию TPM, Secure Boot, .NET Desktop, VC++ и фактически загруженную YRL DLL. Windows CI собрал комплект; физический Windows GUI runtime, Android ARM и аппаратный FIDO2 без подтверждённого доступа остаются BLOCKED. |
| F, ресурсный baseline | PASS | OPAQUE preview DEB измерен в изолированной Debian 12 VM. Получены размеры, RSS каждой службы, суммарный RSS, CPU, время старта, подключения, LOGIN и разрешённого EXEC; сырые пробы, медианы, диапазоны и условия в JSON. |
| G, лабораторная подпись | PASS, только лаборатория | Тестовый Ed25519 root/delegate подписал комплект шести точных release-бинарников. Проверка доверенной подписи прошла, изменение бинарника и недоверенный root отвергнуты. Производственные ключи не применялись; это не закрывает REV-009. |
| H, финальная регрессия | PASS | Все шесть workspace closures прошли из чистого checkout `ec17f3f`. Для каждой отдельно прошёл keylife в Debian VM с неактивными лабораторными службами. Linux и Windows GitHub CI успешны на той же кодовой точке. |

## Подтверждённые дефекты и исправления

Исходный клиент мог после явного `YRL_AUTH_OPAQUE` попасть в обычный парольный LOGIN в сборке без OPAQUE, а FIDO2-настройка без соответствующего feature также игнорировалась. [До исправления](evidence/build-001-r3-1/auth-before.txt) и [адресный прогон](evidence/build-001-r3-1/auth-selection.log) сохраняют исходную ветку и результаты исправленного CLI. Конфликт OPAQUE/FIDO2 теперь диагностируется до ввода секрета.

Упаковка ранее использовала Python `assert` в обязательных проверках, которые исчезают с `-O`; [исходный фрагмент](evidence/build-001-r3-1/deb-assert-before.txt) сохранён. Валидатор сверяет каждое имя бинарника с его собственной ролью, проверяет release manifest и комплект целиком. В [Python журнале](evidence/build-001-r3-1/python-tests.log) 8+6+6 PASS, 0 FAIL, все exit 0. В CI Debian job перенесён в Debian 12: промежуточный Ubuntu 24 бинарник требовал GLIBC_2.39 при Debian 12 policy libc >=2.36. [ABI сравнение](evidence/build-001-r3-1/ci-abi-comparison.json) фиксирует GCC/GLIBC; [временный CI FAIL](evidence/build-001-r3-1/ci-container-intermediate-fail.log) из-за Git safe.directory исправлен отдельным commit.

Установщик ранее применял общую маску `yrl-*.service`; [исходный фрагмент](evidence/build-001-r3-1/remove-before.txt) сохранён. Точный список и сравнение содержимого unit защищают посторонний `yrl-foreign-lab.service`. Перед удалением проверяется остановка и отсутствие работающих управляемых процессов. [Машинный протокол VM](evidence/build-001-r3-1/vm-removal.json) включает одинаковые SHA состояния до и после двух удалений. Искусственный отказ остановки проверялся PATH shim, не реальным неубиваемым процессом.

Исходное расхождение DEB имело две воспроизведённые причины: метки времени упаковки и абсолютные пути в Rust `.rodata`; сборка Ubuntu 24 также меняла ABI и GCC. `SOURCE_DATE_EPOCH` от Git commit, нормализация mtime в staging, `--remap-path-prefix` для исходного дерева и Cargo registry, а также Debian 12 CI устранили расхождение при проверенных условиях. [Полное сравнение](evidence/build-001-r3-1/reproducibility.json) содержит SHA всех 6+6 файлов, `debian-binary`, `control.tar.xz`, `data.tar.xz` и итогового DEB. Совпадение manifests само по себе не использовалось как доказательство. Один Cargo.lock и один Rust toolchain применялись к двум независимым target-каталогам на `/mnt/backup`; `/mnt/ssd480` для тяжёлых новых сборок не использовался.

## Финальная регрессия

Команда каждой конфигурации: `cargo test --workspace --all-targets --locked --no-default-features [--features ...] -- --test-threads=1 --skip encrypted_recovery_rotation_revocation_and_legacy_migration`. Выделенный keylife выполнен из соответствующего test binary в Debian VM. Все запуски на чистом `ec17f3f`, Rust 1.96.0; точные команды, SHA бинарников, exit, длительность и полные журналы находятся в [регрессионной сводке](evidence/build-001-r3-1/regression-summary.json) и связанных `.log`. `FILTERED=1` в workspace означает именно отдельно запущенный keylife; 9 `IGNORED` сохранены.

| Features | Workspace PASS / FAIL / IGNORED / FILTERED | Секунды | Keylife PASS / FAIL | Секунды |
| --- | --- | ---: | --- | ---: |
| default | 593 / 0 / 9 / 1 | 272 | 1 / 0 | 28 |
| crypto-profiles | 594 / 0 / 9 / 1 | 290 | 1 / 0 | 27 |
| pq-hybrid | 596 / 0 / 9 / 1 | 318 | 1 / 0 | 34 |
| hybrid-signatures | 602 / 0 / 9 / 1 | 326 | 1 / 0 | 46 |
| opaque-rfc9807 | 596 / 0 / 9 / 1 | 318 | 1 / 0 | 42 |
| hybrid-signatures,fido2 | 605 / 0 / 9 / 1 | 333 | 1 / 0 | 49 |

Ранние прогоны времязависимого `l7_unknown_and_known_logins_cost_the_same_time` дважды дали FAIL при конкурирующих локальных сборках (57.44/22.79 и 46.61/22.17 мс). [Промежуточные ошибки](evidence/build-001-r3-1/intermediate-failures.json) сохранены; [отдельный повтор](evidence/build-001-r3-1/login-timing-targeted.log) и все шесть полных финальных конфигураций прошли без изменения теста или ожидаемого поведения. Первый внешний ресурсный probe получил отказ LOGIN из-за завершающего перевода строки в лабораторном файле пароля; probe исправлен, продуктовый код не менялся, [ошибка сохранена](evidence/build-001-r3-1/resource-probe-intermediate-fail.log).

## Установленный DEB, ресурсы, подпись, CI

OPAQUE DEB SHA `6a20fc711df55d4f1ff808153f2e3a385f8d3f3835570bcaa45736dc5d1e2c48`, размер 2,747,844 байта. В Debian 12.15 VM (2 vCPU, 4 GiB RAM, kernel 6.1.0-58-cloud-amd64, `legacy-v1`) медиана суммарного RSS пяти служб сразу после запуска 20,488 KiB (20,308–20,500), после пяти сессий 141,080 KiB. RSS Executor после сессий 123,568 KiB: это заметная исходная точка для будущего анализа, без заявления об утечке. CPU в простое 0 тиков за 10 секунд, при пяти EXEC 3.56% одного vCPU за 5.05 секунды. Медиана старта 642 мс; SPA+Noise 424 мс, LOGIN на канале 24.9 мс, разрешённый `EXEC /usr/bin/true` после LOGIN 648 мс. Полная операция с установлением канала и LOGIN 1,004 мс. Диапазоны, размеры всех бинарников и сырые пять проб — в [resource-baseline.json](evidence/build-001-r3-1/resource-baseline.json). RSS сумма может считать shared pages несколько раз; виртуализация влияет на время.

[Лабораторная подпись](evidence/build-001-r3-1/signature-lab.json) прошла 7 проверок, включая altered artifact и untrusted root. Закрытые тестовые ключи не входят в evidence. [Linux CI](https://github.com/ispolkom/yrl/actions/runs/50001846824) и [Windows CI](https://github.com/ispolkom/yrl/actions/runs/50001980599) на `ec17f3f` завершились SUCCESS; структура jobs в [ci-final.json](evidence/build-001-r3-1/ci-final.json). Windows CI не является проверкой физического GUI runtime.

## Оставшиеся статусы и полигон

**FAIL:** полная REV-009, включая архитектуру смешанных поколений. **BLOCKED:** Windows GUI в госте и независимость Windows клиентов, физический Android ARM, аппаратный FIDO2. **NOT RUN:** производственное обновление, стабильный релиз и независимый toolchain/другой dependency mirror; они не входили в разрешённую лабораторную проверку. **INCOMPLETE:** полная приёмка BUILD-001 до закрытия BLOCKED и отдельной REV-009 задачи.

Владелец должен предоставить доступ к Windows GUI, физическому Android ARM и аппаратному FIDO2 для оставшихся runtime-испытаний. Гостевой [автономный диагностический комплект](../windows/README.md) подготовлен. Все лабораторные VM после испытаний выключены, backing images не запускались, физические службы, Firewall/NAT/FORWARD, сайты, резервные копии и `yrl-rev009-r2-repro` не затронуты. На момент закрытия кодовых испытаний свободно: `/` 28 GiB, `/mnt/ssd480` 29 GiB, `/mnt/backup` 417 GiB. [Артефакты](evidence/build-001-r3-1/artifacts.json) и [SHA256SUMS](evidence/build-001-r3-1/SHA256SUMS) описывают точную кодовую точку и evidence.
