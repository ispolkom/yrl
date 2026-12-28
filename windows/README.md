# YRL Windows client preview

For isolated guest diagnosis, run `Inspect-Guest.ps1` from the trusted
source checkout to collect OS, Secure Boot, TPM specification, .NET Desktop
8 and VC++ runtime status. Review the output before sharing it because it
can identify the guest. The packaged preview does not ship scripts that
both check and execute its contents.

This is an **unsigned, incomplete preview** of the graphical Windows client. It contains `Yrl.Client.exe` and `yrl_windows.dll`; keep them in the same directory. It requires Windows 10/11 x64 with the [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/8.0) and the [Microsoft Visual C++ v14 Redistributable (x64)](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170). The native DLL failed to load on a clean Windows 11 installation without `VCRUNTIME140.dll`; see the [WINDOWS-001 acceptance report](../docs/WINDOWS_001_ACCEPTANCE.md). No Windows server is included.

The current window can create a device identity, check an already configured Gatekeeper using SPA and its pinned key, authenticate with both Gatekeeper and Executor pins, and disconnect. The `Проверить шлюз` button does **not** discover unknown servers or verify Executor. The device must already be enrolled on the server. The development tree also includes a text-only terminal preview and a remote browse/download window; those additions are not proof that an older preview package contains them. Saved address drafts are available as described below; full saved trust configurations and server administration are not included. Do not treat this preview as an accepted release.

The private device key is wrapped by user-scoped Windows DPAPI in `%LOCALAPPDATA%\YRL\identity.dpapi`. The Rust client's cryptographic-profile history is stored separately in `%LOCALAPPDATA%\YRL\profile_floor.dpapi`. DPAPI wrapping does not prove hardware-backed storage. Back up these files according to your security policy; deleting the profile history can reset a local downgrade floor. The program refuses a corrupt existing identity file.

Saved profiles in the existing main window support names, favorites, and
optional explicitly saved address/ports. Applying a saved address requires
confirmation, rechecks the saved snapshot, clears former pinned-key and
sign-in fields, and does not connect. Credentials, keys and identity paths
are not stored in these drafts. A missing native component remains a visible
blocker. This is not a saved trust configuration or installed MSI acceptance.

Local connection history records up to 32 successful results accepted by
the existing main-window state, with only an opaque profile identifier
(or no identifier) and a timestamp. It duplicates no endpoint, keys,
account or password. Clear history explicitly without removing profiles.
An unavailable history store does not change the result of a session.
This is not an Audit receipt or a server-side confirmation.

## Package boundary

The client's initial load uses the absolute path to the adjacent Rust
bridge, with the Windows dependency search limited to the bridge
directory and System32. It does not change the process-wide search path
or fall back to the working directory or PATH. See Microsoft's
[LoadLibraryExW reference](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw).
This is not protection against a modified installation directory or
already loaded modules, and does not authenticate the publisher.

If the bridge cannot load, login and gateway probing stay disabled. A
missing dependency reports the package and VC++ x64 prerequisites
instead of reporting a lost device key. The startup check does not create
or load the device identity on this error path.

Before executing an extracted preview, verify it **from a trusted copy
of the source tools**, with the SHA-256 of `SHA256SUMS` obtained through
a separate trusted source for the intended build. Set `$approvedSha256` to that lowercase digest:

```powershell
python tools/windows_preview_inventory.py verify C:\path\to\preview --expected-manifest-sha256 $approvedSha256
```

This checks the exact flat file inventory (including the executable,
managed assembly, runtime and dependency manifests, and Rust bridge)
without executing the kit. Check in a stable local directory you
control. Do not use a digest calculated from the same untrusted
download as proof of authenticity. This does not replace signed
release provenance.

To prepare a fresh lab copy without running anything, use an existing,
private parent directory outside the package:

```powershell
python tools/windows_preview_inventory.py stage C:\path\to\preview C:\trusted-lab-parent --expected-manifest-sha256 $approvedSha256
```

The command verifies before copying, checks the exact new copy again,
and reports only the staged path. It neither creates shortcuts nor
launches the client. A normal test launch is a separate choice after
verifying package provenance and Windows prerequisites. The source and
parent must remain under your control during the check and copy; this is
not protection against concurrent changes by another local user.

The next installer acceptance gate is a per-user Windows x64 install
from an independently verified package: check the .NET 8 Desktop
Runtime and VC++ x64 prerequisites, use the bundled YANDI mark for
application and installer, and keep installed binaries separate from
the DPAPI identity and profile floor. Upgrade and uninstall must not
alter either DPAPI file. Validate install, launch, upgrade and removal
under an ordinary user without elevation, services, PATH changes or
silent dependency downloads. Until then the unsigned portable directory
is not an installed release.

## Windows notification area

The running client shows the existing YANDI icon and the name **YANDI Remote
Link (YRL)**. Double-click or select **Открыть YRL** to restore the current
window. **Выход** uses the normal window-close path, including its busy and
session cleanup rules. When a dialog is open, it is brought forward instead
of being bypassed. Closing the main window never hides it in the tray.
There is no autostart, background service or account/session detail in the
notification area. Windows may put the icon in its system overflow menu.

## Build from source

On Windows x64 with Rust 1.96.0, Visual Studio C++ Build Tools, and .NET 8 SDK with WPF support:

```powershell
cargo +1.96.0 build -p yrl_windows --release --locked --no-default-features --target x86_64-pc-windows-msvc
dotnet publish windows/Yrl.Client/Yrl.Client.csproj -c Release -r win-x64 --self-contained false -o dist/windows-client-preview
Copy-Item target/x86_64-pc-windows-msvc/release/yrl_windows.dll dist/windows-client-preview/
```

The GitHub Actions `Windows Rust core` workflow produces a short-lived unsigned artifact with the executable, DLL, a core-derived `build-capabilities.json` and `SHA256SUMS`. Verify the checksums before running. `Yrl.Client.exe build-capabilities` reports the linked Rust core plus `loaded_artifact_sha256` for the DLL loaded from its own directory; compare this hash to the DLL and manifest. It does not report installed server policy. Start `Yrl.Client.exe`, copy its device public key to the server administrator for enrollment, and enter the server address, TCP/SPA ports, Gatekeeper and Executor public keys, account and password. The workflow still produces a ZIP preview and does not enroll the client automatically.

### Author an internal per-user MSI

This optional path starts from an already verified x64 framework-dependent
preview directory with the matching native bridge and its observed
build-capabilities manifest. It is not a signing or release step. Obtain
the package manifest SHA-256 through a separate trusted channel and put the
MSI work in a private directory outside the source.

```text
python3 tools/windows_preview_wix.py /path/to/preview /private/lab-parent --expected-manifest-sha256 <approved-sha256> --icon windows/Yrl.Client/Assets/Yrl.ico --version 0.0.1
cd <printed-authoring-directory>
wixl -a x64 -o YrlPreview-lab-x64.msi YrlPreview.wxs
```

The MSI uses the original YANDI icon and installs under
`%LOCALAPPDATA%\Programs\YANDI\YRL`, separately from the YRL profile and
device identity. It adds a **YANDI Remote Link Preview** shortcut to the
installing user's Start menu; it does not start the app automatically.
It does not install prerequisites, run the app, change
system policy, or support automatic upgrades. Remove an existing distinct
Preview version before installing another. Assign a new numeric MSI
version to a changed payload rather than reusing a product identity.
Test installation and removal under an ordinary account; compilation or
manifest verification alone does not establish that behavior. The MSI
authoring path makes no claim of publisher authentication.


### Installed lab result

The internal MSI 0.0.2 built from client and installer source
`b8ab358462713b77166925ba6ef005e6ee58fff7` was tested on an isolated
Windows 11 Pro guest with its network disconnected. MSI SHA-256:
`63bf1846a5730b60c0325216bb07534d6136b46196367a1a493f3ecdec37c3f3`.
This identifies the tested artifact, not a public release or a signature.

A standard user installed it, opened the actual GUI from the per-user Start
shortcut, and closed the window. The installed client reported the expected
native DLL digest. Uninstall removed the program and shortcut and left the
generated test device identity byte-for-byte unchanged. No identity bytes were
exported. A separate run confirmed that a distinct 0.0.1 installation blocks
0.0.2 until the old version is uninstalled, as designed.

Those offline installer runs did not test a negotiated security-profile
floor, an upgrade in place, another network, or a separately built CI
package. The separate installed session below tests the same MSI but does
not close CP2, CP4, or REV-009.

### Choosing a server for the installed Windows lab build

Use the binaries' `build-capabilities` output, not just the YRL version
number. The installed Windows 0.0.2 lab MSI (client source `b8ab358`) and
the Debian 12 lab server built from `73e069a` declared the same compiled
wire format (`legacy-v1`), profile (`0x00010001`), and device-key plus
password authentication. The captured server capability output did not
report its effective runtime policy. Matching declarations alone do not
establish device enrollment, either server pin, SPA, LOGIN, terminal access,
or compatibility with a different build.

If the server requires options this client does not support, select a
compatible client build. Do not lower the server policy to make an older
preview connect.

### Installed session: Windows Preview 0.0.2 to Debian 12

The exact MSI above was used under a standard Windows user against the
isolated Debian server at `73e069a96e59b288415560b94ed12984f91996cb`.
Only the two test guests were connected; there was no external route. The
new test device was enrolled for shell access with a separate nonprivileged
server account. The installed GUI completed login with both server keys
pinned, opened the text terminal, and returned `YRL-WIN-MSI002` as remote
output (the input command contained the two parts separately).

After GUI Disconnect the server had no established test TCP session.
Local Audit verification passed. For the same test account, device and
session, its ordinary journal had one Executor open, one successful PTY
operation and one close. The synthetic enrollment and account permissions
were then revoked. This verifies one positive installed session, not
Audit checkpoint coverage, retransmission, recovery, or WAN access.

The standard-user fixture reported install, GUI close, uninstall and profile
removal, but its parent process did not return a usable child exit code.
The collector rejected that aggregate receipt (harness status 61). The
independently observed GUI output, server TCP and Audit findings above
do not represent an all-green installer harness.

### Opening the terminal in a short window

The internal MSI 0.0.3 for source `55b88f315496a368177cecbdffa154a0843809f5`
was exercised by a standard user against the same isolated Debian 12 lab.
After **Open Terminal**, the input appeared within the window and accepted
a command without a scroll or another click. The server returned the
split-command marker `YRL-WIN-FOCUS003`. After disconnect, the server had no
established test TCP session and Audit verified one open, one PTY operation
and one close for the same synthetic session. The synthetic enrollment was
revoked. This is a focused installed usability check, not a release or
a repeat of the full acceptance matrix. The outer installer test harness
still did not obtain the Windows child-process exit code (status 61);
the functional evidence was collected separately.

### Offline .NET 8 helper checks

The two smoke executables compile the same C# helper files as the WPF
app and run on .NET 8 without a Windows desktop, device profile, or
server. Use an installed .NET 8 SDK/runtime:

```text
dotnet run --project windows/tests/RemoteDirectorySnapshot.Smoke -c Release
dotnet run --project windows/tests/TerminalTranscript.Smoke -c Release
```

The Windows workflow runs both before packaging, restricts runtime
roll-forward to .NET 8 patches, and fails if either exits unsuccessfully.
This verifies snapshot parsing and PTY transcript decoding, not the
installed GUI, native DLL, transport, or installer.


### Startup and device identity

The regular GUI first displays the original YANDI mark and the full YRL
name in its own window, then opens the connection form when local device
identity initialization returns. There is no artificial display timer,
second process, or added connection. Failure opens the same form with a
specific diagnostic and leaves sign-in disabled. The two command-line
probes do not show the startup view.

### Локальный выбор файлов (EXPERT-014, preview)

Отдельная панель «На устройстве» открывает штатный диалог Windows по явному
нажатию пользователя. Поддерживаются выбор нескольких файлов, просмотр полного
пути, длинных Unicode-имён и очистка списка. Отмена диалога сохраняет текущий
выбор. Выбранные имена остаются только в памяти окна, файлы не читаются и не
отправляются; это не реализация загрузки или файлового менеджера локальных
каталогов. Операции существующей панели сервера не изменены. Блокировки,
доступность диалога и внешний вид требуют проверки нативной WPF-сборки.
Модель проверяется через LocalFileSelection.Smoke (синтетические строки).

### Рабочий стол — локальная иллюстрация (EXPERT-014 preview)

Кнопка «Рабочий стол · локальное демо» открывает дочернее модальное окно.
Изначально остановлено, запуск явный, 16:9 / 4:3 / 9:16, Viewbox Uniform для
сохранения пропорций. Stop и потеря активации останавливают иллюстрацию.
Постоянная надпись «Нет подключения», фигуры и текст встроены в XAML.
Нет захвата экрана, буфера, ввода, сетевых операций, обращения к Native или
сессии. Нативная WPF-компиляция, отрисовка и потеря активации требуют проверки
на Windows. Это не удалённый рабочий стол.

### Локальное сравнение SHA-256

Отдельное окно доступно до подключения. Введите две суммы вручную, нажмите
«Сравнить». Ровно 64 ASCII hex, внешний пробел/табуляция/перевод строки и
регистр допускаются, имя файла/внутренние пробелы/Unicode-двойники нет.
Изменение любого поля отменяет прошлый результат. Очистка явная.
Сравниваются только строки; операция не читает файлы, не проверяет
происхождение эталона, не подтверждает передачу. WPF требует нативной проверки.

### Файлы на устройстве до подключения

Отдельное окно запускается из основного экрана без сеанса. Штатный диалог
выбора имён, показ полного пути, прежний выбор при отмене или отказе, явный
сброс. До 64 элементов на один новый выбор; превышение или пустой/неполный
результат отклоняется целиком, а не обрезается. Существующая панель сервера
и её действия не изменяются. Встроенная кнопка сравнения SHA-256 открывает
ручное сравнение строк, не читает выбранные файлы. Нативная WPF проверка
требуется отдельно.

В отдельном локальном окне поиск по уже отображённому имени, не по пути,
с нормализацией NFC и регистронезависимым сравнением платформы.
Буквальная подстрока, не regex. Счётчик «показано из всего»; изменение
запроса снимает выделение, новый принятый выбор/очистка сбрасывают фильтр,
отмена сохраняет прежний выбор. Поиск ничего не читает и не передаёт.

В локальном предпросмотре имён `⟦U+XXXX⟧` обозначает управляющий
символ или непарный surrogate; буквальный `⟦` удваивается. Обычные
имена и квадратные скобки не меняются. Отображаемые строки не являются
входом файловых операций. Это проверено на моделях, не в установленном WPF.
