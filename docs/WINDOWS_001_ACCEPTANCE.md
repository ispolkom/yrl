# WINDOWS-001 — испытание графического клиента Windows

Дата испытаний: 2026-12-02. Статус: **частичная приёмка предварительного клиента**. Проверенные функции входа работают с установленной серверной сборкой DEB; клиент остаётся неподписанным preview и не является стабильным релизом. Полный REV-009 остаётся **FAIL**.

## Происхождение и контрольные суммы

- `main` во время испытаний: `81907c8ce969c85e5ab3b58d7f8a3b187a424703`.
- Проверен **готовый**, не пересобранный комплект `dist/windows-client-preview`. Источник артефакта: [Windows Rust core, run 46650996526](https://github.com/ispolkom/yrl/actions/runs/46650996526), `headSha=3e55dcd0c997bb2dfb3fbe2be479db70e50e4d3c`, результат `success`.
- Все семь записей `SHA256SUMS` повторно совпали **внутри Windows**: [снимок](evidence/windows-001/guest-sha256.png). SHA-256 самого файла `SHA256SUMS`: `80242ef72dc05643215845bb32b539bd091b370ff268ccfd42404ed5dc9715bf`.

| Файл комплекта | SHA-256 |
| --- | --- |
| `README.md` | `189b74d0c4569ec095ad29b40b6a35e4c30919e4227d5673613ba1d4e6509a2f` |
| `yrl_windows.dll` | `c0de1571ccdc1177082eeaf29a7591d4fefaf799f0ecc1238c9e099c3aa4a9fe` |
| `Yrl.Client.deps.json` | `ab231ec3cd3db4e9480fccd24bbd3d50213db760370d0e0687dacb540029a947` |
| `Yrl.Client.dll` | `0f279189fdbf5bde7ec030d99fb633481d02049c34e61c55a41bfc7d41cfd1f0` |
| `Yrl.Client.exe` | `77add6e58a188a4d44daa015671cba62864eabfb0a92ec65c3c3788ba7f74923` |
| `Yrl.Client.pdb` | `7c40e6c1f2dd8f6e833a0a3116514f7f0f36061dd588d44a09a2d35d889b856d` |
| `Yrl.Client.runtimeconfig.json` | `73b37384bb001e78db2014d328750eb2990393712fd63cd00c0f41965b3dbe96` |

## Среда и маршруты

| Узел | Параметры |
| --- | --- |
| `yrl-win11-client-01` | `qemu:///session`, Windows 11 Pro 26H2 x64, измеренная гостевая сборка `26300.9974` ([реестр Windows](evidence/windows-001/win-build.png)); исходно указана `26300.9457`, за время работы гостевая ОС обновилась. Учётная запись `yrltest`; отдельный мостовой интерфейс `Ethernet 2`, `192.168.77.14/24`. Дополнительный user-mode NIC сохранён. |
| Первичный сервер `yrl-test-01` | Существующий изолированный полигон, `192.168.77.11`. Его серверная сборка оказалась несовместима с feature-набором Windows preview; тестовые службы после проверки возвращены в исходное неактивное состояние. |
| Совместимый сервер `yrl-win001-server-01` | **Новая отдельная** Debian 12 VM, `192.168.77.15/24`. Установлен точный `yrl-server_0.0.1+git39687a8.bsi2-1_amd64.deb`, SHA-256 `026cdc8b683a09a0ae2674e82b3de6080796290e3638f8d9bbec6be7400b31f6`; установленный `/opt/yrl/current/yrld` имеет SHA-256 `79478042c52dc6035c9da5716ec928cb628b6845a73f80e5f84eef0b732c1baf`. |

У новой VM работали все пять штатных служб (`audit`, `broker`, `firewall`, `executor`, `gatekeeper`) с разделением пользователей. `install.sh check` и `dpkg -V yrl-server` прошли. Клиенту создана отдельная непривилегированная учётная запись `windows001`, её ключ зарегистрирован на **тестовом** сервере. Топология: Windows `192.168.77.14` → мост `yrlbr0` → Debian `192.168.77.15`, TCP 2222, UDP SPA 2223. Системные Firewall, NAT и FORWARD физического хоста не менялись; физический сервер не затронут. Состояние сервера: [текстовый снимок](evidence/windows-001/disposable-server-state.txt), события: [журнал](evidence/windows-001/disposable-server-events.txt).

В конфигурации VM указаны OVMF secure loader и эмулируемый TPM 2.0; они не отключались. Defender в госте сообщил `AMServiceEnabled=True`, `RealTimeProtectionEnabled=True`: [снимок](evidence/windows-001/system-info.png). Проверка `Confirm-SecureBootUEFI` из обычного процесса вернула `UnauthorizedAccessException`, а `Get-Tpm` не выдал статус готовности. Поэтому **состояние Secure Boot и готовность TPM внутри гостя остаются BLOCKED**, хотя конфигурация гипервизора присутствует. DPAPI не считается доказательством аппаратной неизвлекаемости ключа.

На исходной Windows не было .NET и `VCRUNTIME140.dll`. Установлены [официальный .NET 8 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/8.0) `8.0.34` и [официальный Microsoft Visual C++ Redistributable x64](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170) `14.52.37029`; подпись VC++ установщика была `Valid`. Его SHA-256: `9c02c9ed120f671b900e6b9471d890e3b2414117a7e53f4ae2e855466fa2b7c9`. До установки VC++ DLL не загружался, окно запрещало подключение: [окно](evidence/windows-001/identity-unavailable.png), [ошибка модуля](evidence/windows-001/vcruntime-missing.png). После установки GUI создал ключ и запустился. Упаковка/README комплекта должны явно указывать эту зависимость.

## Матрица испытаний

| Проверка | Результат | Доказательство и граница вывода |
| --- | --- | --- |
| Появление окна, русский текст, элементы управления, закрытие | **PASS** | [первый запуск](evidence/windows-001/gui-first-run.png), [созданный ключ](evidence/windows-001/gui-identity-created.png), [закрытие соединения](evidence/windows-001/disconnected.png). Окно реально отрисовано в госте. |
| Генерация и отображение публичного ключа устройства | **PASS** | Публичный ключ `6fcdcf1bdde32fbd1fc1398d397e213d4d71a923348fd3f81b8fcbd889f6b244` отображён в UI и использован при регистрации. |
| Ввод адреса, портов и двух закреплённых ключей; пустые параметры | **PASS** | [незаполненный маршрут](evidence/windows-001/empty-route-validation.png) отвергнут до подключения. Неверные ключи проверены ниже. Отдельная матрица всех неверных числовых портов не проводилась. |
| Отсутствие зависания UI при сетевой ошибке | **PASS в проверенном сценарии** | Проверка с неправильным Gatekeeper вернулась с ошибкой, кнопки снова активны: [снимок](evidence/windows-001/wrong-gate.png). Профилирование всех типов сетевых ошибок не проводилось. |
| DPAPI-хранилище и идентичность после закрытия и перезагрузки | **PASS** | `%LOCALAPPDATA%\YRL\identity.dpapi`, 262 байта; SHA-256 до и после reboot `756bb197fcee2229ac77b74c324d1750591b52b1693e10c8eba86997f58bbc0f`. Публичный ключ совпал: [до](evidence/windows-001/dpapi-before-reboot.png), [после](evidence/windows-001/identity-after-reboot.png), [хэш после](evidence/windows-001/dpapi-after-reboot.png). |
| Повреждённая тестовая копия хранилища | **PASS** | Шифртекст скопирован, один байт копии изменён. GUI показал «Ключ устройства недоступен. Подключение запрещено.» и выключил кнопки: [снимок](evidence/windows-001/corrupt-identity-gui.png). Исходные байты восстановлены из резервной копии и сверены по SHA-256: [снимок](evidence/windows-001/restored-identity-gui.png). |
| Расшифровка DPAPI другой локальной учётной записью | **PASS — отказ** | Временный непривилегированный `yrlother` не смог вызвать `CryptUnprotectData` на копии шифртекста; после теста учётная запись и копия удалены: [снимок](evidence/windows-001/dpapi-cross-user.png). Это не защита от администратора или компрометации самого `yrltest`. |
| Маршрут и рабочий TCP-порт до SPA | **PASS — DROP** | Windows видел ICMP до `.15`, но `Test-NetConnection` показал `TcpTestSucceeded=False` для 2222: [снимок](evidence/windows-001/pre-spa-deb.png). |
| SPA и временный nftables-допуск | **PASS** | GUI успешно проверил Gatekeeper: [снимок](evidence/windows-001/probe-deb.png). Журнал: `spa: accepted`; nft set `inet yrl allowed4` содержал `192.168.77.14 . 2222 timeout 30s`. Позже set пуст: [состояние](evidence/windows-001/disposable-server-state.txt). |
| Проверка ключа Gatekeeper | **PASS** | Заведомо неверный pin дал отказ; сервер зафиксировал `spa: dropped (wrong-server)` и не выполнил LOGIN: [GUI](evidence/windows-001/wrong-gate.png), [журнал](evidence/windows-001/disposable-server-events.txt). |
| Независимая проверка ключа Executor | **PASS** | С правильным Gatekeeper и неправильным Executor вход отвергнут, сервер фиксирует отказ рукопожатия без `login ok`: [GUI](evidence/windows-001/wrong-executor.png). В UI сообщение об ошибке общее, что не раскрывает детали серверной проверки. |
| Неправильный пароль | **PASS — отказ** | GUI «Вход отклонён», сервер `login failed via 'windows001'`: [GUI](evidence/windows-001/wrong-password.png), [журнал](evidence/windows-001/disposable-server-events.txt). |
| Незарегистрированный ключ устройства | **PASS — отказ** | На время теста ключ удалён только из авторизации одноразового сервера, затем файл восстановлен. GUI не прошёл SPA, сервер `spa: dropped (unknown-client)`, nft set пуст: [GUI](evidence/windows-001/unregistered-device.png), [журнал](evidence/windows-001/disposable-server-events.txt). |
| Успешный LOGIN, отключение, повторное подключение | **PASS** | GUI сообщил о проверенных двух ключах и входе; сервер `key accepted` и `login ok`. Затем UI отключился и повторный LOGIN прошёл: [вход](evidence/windows-001/positive-login.png), [отключение](evidence/windows-001/disconnected.png), [повторное подключение](evidence/windows-001/reconnect.png). Один TCP connect сам по себе не считался аутентификацией. |
| Терминал, файловый менеджер, Windows-сервер | **NOT RUN / вне объёма** | Эти функции отсутствуют в текущем Windows GUI и не считаются регрессией WINDOWS-001. |

## Установленные дефекты и ограничения

1. **Отсутствующая зависимость в комплекте.** На чистой Windows 11 `Yrl.Client.exe` не смог загрузить `yrl_windows.dll`, пока не был установлен VC++ v14 x64 Runtime (`VCRUNTIME140.dll`). README preview упоминал только .NET Desktop Runtime. Клиент корректно запретил подключение, но причина видна только из отдельной диагностики DLL. Установщики взяты с сайтов Microsoft, криптографические проверки не ослаблялись.
2. **Несовместимый feature-набор старого полигона.** На `yrl-test-01` TCP после SPA открывался, но сервер многократно писал `connection dropped (gate handshake failed)`: [фрагмент журнала](evidence/windows-001/old-lab-handshake-failure.txt). Его `yrld` SHA-256 `fe646c887242015e20c72ff49fe2384bdb31fa9bc660117b189ff55572e8d6b6` содержит маркеры `YRL-CRYPTO-OFFER` и `YRL-CRYPTO-SELECT`; в проверенном `yrl_windows.dll` их нет (`crates/yrl_windows/Cargo.toml` подключает `yrl` без feature `crypto-profiles`). Точный серверный DEB этих маркеров тоже не содержит и успешно авторизовал клиент. Следовательно, совместимость определяется сборочным профилем протокола; старую VM нельзя считать совместимым сервером для этого preview. Это не исправлялось отключением проверок.
3. **Повторные попытки при неверном ключе.** Один вызов GUI при неверном Gatekeeper/Executor вызвал серию SPA/handshake-записей в пределах таймаута; UI затем освободился. Верхняя граница попыток и нагрузка требуют отдельного анализа, но новых функций в рамках WINDOWS-001 не вводилось.
4. Пакет остаётся неподписанным preview без установщика, сохранения серверных профилей, терминала и файлового UI. Проверка не доказывает устойчивость к длительным потерям сети и не закрывает REV-009.

В журнал и скриншоты не включены пароль Windows, пароль YRL, закрытые ключи или DPAPI-шифртекст. Для воспроизведения независимым проверяющим нужны **собственные** тестовые учётные данные; сохранённые доказательства содержат только публичные ключи и хэши.
