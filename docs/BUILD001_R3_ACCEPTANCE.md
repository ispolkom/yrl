# BUILD-001-R3 — диагностика floor, идентичность DEB и обязательная аутентификация

Дата: 2026-12-16. Ветка: `build-001/capabilities-matrix`. Исходная точка: `826c9be8e433f23b7abb3dc80a1b394905bf09b4`; итоговая кодовая точка: `942e9618861859654d0f179f5065c7f475bd8c84`. Результат — **частичная приёмка R3**. Это preview, без merge в `main` и без стабильного релиза. REV-009 остаётся **FAIL**; смешанные поколения REV-009-R2 не исправлены.

## Что исправлено

1. `Client::connect_opts` ранее терял локальную ошибку повреждённого profile floor при переборе маршрутов и сообщал сетевой timeout. Теперь floor проверяется до сетевого обращения; повторная проверка перед каждым handshake остаётся, а её локальная ошибка прекращает перебор маршрутов. [Адресный тест](../crates/yrl/src/client.rs) и [установленный CLI](evidence/build-001-r3/canonical-corrupt-floor.log) подтверждают `local crypto profile store: damaged crypto profile store`, exit 1 и неизменность файла. Тест сети или сервера не заменяет этот локальный диагноз.
2. DEB получил файл идентичности, связанный с версией пакета, исходным commit и полным SHA-256 списка шести release-бинарников. Debian Version содержит отпечатки фактического Cargo feature-набора и списка бинарников. `prerm` до остановки служб проверяет marker, версию dpkg, файлы пакета, release-бинарники, активное поколение, установленные units и файлы работающих процессов. `install.sh remove` требует успешной остановки пяти служб до удаления units. [Мутации](evidence/build-001-r3/deb-removal-mutations-vm.log) marker, unit, бинарника и package payload все вызвали ожидаемый отказ; [финальная unit-мутация](evidence/build-001-r3/canonical-removal-refusal.log) оставила пять процессов активными и после восстановления прошла `dpkg -V`.
3. Package `preinst` теперь отвергает сборку без OPAQUE при существующем `/var/lib/yrl/opaque` и сборку без FIDO2 при существующем FIDO state в известных путях. Признаки поддержки вставляются из проверенного Rust capabilities manifest при упаковке. [Канонический legacy DEB](evidence/build-001-r3/canonical-package-install-vm.log) отказал до распаковки при сохранённой OPAQUE записи; SHA состояния не изменился. [Контролируемый FIDO fixture](evidence/build-001-r3/fido-state-deb-refusal.log) вызвал отдельный FIDO отказ; это проверка package guard, без аппаратной FIDO аутентификации. Возможность удалить данные вручную с правами root не является свойством этого guard.
4. `deploy/build-release.sh` получил явный `opaque` профиль. На установленном [каноническом OPAQUE DEB](evidence/build-001-r3/canonical-package-install-vm.log) ранее зарегистрированная учётная запись прошла SPA → Gatekeeper → Executor → OPAQUE LOGIN → `exec /usr/bin/id` (`uid=1000`) → Audit. Неверный OPAQUE пароль и legacy парольный LOGIN отказали; [серверный журнал](evidence/build-001-r3/canonical-server-audit.log) фиксирует `account requires OPAQUE`, единственный разрешённый `exec` и успешную проверку Audit. Пять `/proc/<pid>/exe` имеют SHA пакетного `yrld`. Исходные OPAQUE тесты дополнены положительной операцией и неправильным доказательством; FIDO исходный тест проверяет запрет парольного LOGIN при активной записи без токена.
5. Linux CI запускается также при изменениях `deploy/**`, собирает и проверяет preview DEB из чистого checkout, хранит пакет и SHA. Для FIDO source test установлены системные `libfido2-dev` и `libudev-dev` из Ubuntu. Первые [CI FAIL](evidence/build-001-r3/ci-0c1dbec-fail.txt) и [повторный FAIL](evidence/build-001-r3/ci-1d2b22c-fail.txt) из-за отсутствовавшего `libfido2.pc` сохранены. [Финальный run](https://github.com/ispolkom/yrl/actions/runs/49890422639) на `942e961` завершился SUCCESS в обоих jobs: 15 PASS и 5 NOT RUN в source matrix, 10/10 мутаций manifest отвергнуты, DEB собран и проверен. CI не выполняет установленный продукт в VM.

## Артефакты и фактическая матрица

[Машинный список артефактов](evidence/build-001-r3/artifacts-942e961.json) содержит commit, clean flag, Cargo.lock, Rust toolchain, features, пути и SHA-256. Оба локальных DEB созданы из чистого worktree на `942e961` с Rust 1.96.0 и `--locked`:

| Артефакт | SHA-256 |
| --- | --- |
| Канонический legacy DEB | `1aecf627dd4733d5bf53963c7531b3fda97c8416606992b1b4e0546c94d07568` |
| Канонический OPAQUE DEB | `ce129b301a13bdcd4f22309a2a204a9a877daef0c361042a1a6d4c4cc21f7e4f` |
| Канонический OPAQUE CLI `yrl` | `fbf6b53b73ad51499cf6099f085fcf34db6715a08a0094329d3a0e3d541e4a5b` |
| Канонический OPAQUE `yrld` | `b5140f0189dc81a79753735540666a3587aab3ee1b80631b91bfd11af3c88101` |
| CI legacy DEB того же commit | `bc3d86a7141f51054a6d9acf672ddb66efb1f3adac7caa991c3f47d80b128205` |

CI и локальная сборки одного commit и features дали **разные бинарные SHA**. Внутренние SHA и manifests каждой сборки согласованы, а Debian Version теперь различается за счёт отпечатка бинарников; см. [сравнение](evidence/build-001-r3/canonical-ci-package-identity.log), [список CI](evidence/build-001-r3/ci-legacy-release-SHA256SUMS) и [локальный список](evidence/build-001-r3/local-legacy-release-SHA256SUMS). Побайтовая воспроизводимость не доказана. Манифест и package identity не являются криптографической подписью или аттестацией памяти.

[Машинная матрица установленной системы](evidence/build-001-r3/installed-matrix-942e961.json) указывает уровень, исходный commit и журнал каждой ячейки. Основные итоги:

| Сценарий | Уровень | Результат |
| --- | --- | --- |
| Повреждённый floor, точный OPAQUE CLI | До сети | PASS, точная локальная причина |
| OPAQUE, правильный пароль, `id`, Audit | Установленная операция | PASS |
| OPAQUE, неправильный пароль | LOGIN | PASS, отказ |
| Legacy LOGIN при обязательном OPAQUE | LOGIN | PASS, отказ с серверной причиной |
| Legacy DEB при сохранённом OPAQUE state | Установка | PASS, отказ до распаковки |
| Изменённый unit, попытка удалить OPAQUE DEB | Удаление | PASS, отказ до остановки служб |
| FIDO state fixture, legacy DEB | Установка | PASS на точке `1d2b22c`, аппаратная аутентификация не проверена |

Изолированный сервер `yrl-build001-r3-removal` — новый QCOW2 overlay поверх выключенного R2 серверного overlay; исходный R2 образ сохранил SHA-256 `683e40c60ccfbdcde96533e5afb9df52aa2ba54bd95bd0b77926d9e0e8c1c2cb`. Клиентом был существующий R2 Debian clone. Физические Firewall/NAT/FORWARD, сайты и отдельный REV-009-R2 стенд не менялись. После испытаний все VM выключены; в R3 серверном overlay оставлен канонический OPAQUE DEB.

## Регрессия и ограничения

Финальный [workspace default журнал](evidence/build-001-r3/canonical-workspace-default.log) из чистого worktree `942e961` содержит 61 итоговую строку: **590 PASS, 0 FAIL, 9 IGNORED, 1 FILTERED**, exit 0. FILTERED — только `encrypted_recovery_rotation_revocation_and_legacy_migration`, потому что этот тест требует отсутствия активных YRL служб. Его финальный test binary SHA `2149dc5cd3c85757bf72c8b9dc1befd6546902b0f22f622a012c7c759c0ad637` отдельно выполнен в Debian клиентском клоне с неактивными службами: [1 PASS](evidence/build-001-r3/canonical-keylife-vm.log), exit 0. Итого 591 выполненный PASS; девять IGNORED остаются IGNORED. [Восемь build tool unit tests](evidence/build-001-r3/build-tool-unit.log) также прошли. Первая ошибочная команда с относительным путём журнала [зафиксирована](evidence/build-001-r3/workspace-default-setup-error.txt), Cargo тогда не запускался. Шесть feature-конфигураций R2 принадлежат старому commit и не засчитываются как регрессия R3. Дополнительные OPAQUE/FIDO source tests и три профиля handshake присутствуют в финальной [CI матрице](evidence/build-001-r3/ci-matrix-942e961.json).

**BLOCKED:** Windows GUI против точного R3 DEB, независимость Windows клиентов, физический Android ARM и реальная FIDO assertion без доступного устройства. **NOT RUN:** новое Android APK против R3 DEB, полный установленный FIDO вход, обновление/rollback смешанного поколения, подписанный релиз и побайтовая повторяемость. R2 Android x86_64 результат остаётся только доказательством R2. Код не менял wire-протокол, default features, SPA, pinning, profile floor, Audit или модель доверия. Полная независимая приёмка BUILD-001 и REV-009 требует отдельного рассмотрения.

Следующий этап: испытать точные Windows и ARM артефакты после доступа к средам, реальный FIDO токен, проверить package guard для всех будущих путей хранения и провести независимую проверку подписанной цепочки выпуска. Для деплоя с частично выполненным `postinst` возможен отказ автоматического удаления до ручной ревизии поколения; это сознательно fail-closed состояние и отдельная задача операционного восстановления.
