# YANDI Remote Link — Linux Desktop Preview

The native GTK 3 preview can sign in to a compatible YRL server and open one
optional, line-oriented remote terminal. The UI also works without the session
helper: it can validate the format of connection settings and display the
managed CLI's public build metadata without connecting.

## Install on a Debian test client

Use the trusted pair of `yrl-desktop-preview` and
`yrl-desktop-worker-preview` DEBs built from the same clean Git revision and
with exactly the same package version. The worker package is for Debian amd64
and depends on the exact UI version. The UI needs Python 3, PyGObject and GTK 3,
including the SVG pixbuf loader (`librsvg2-common` on Debian) so GTK theme
resources also load when recommended packages are omitted.
Install through the Debian package manager from trusted local packages and
dependency sources. These packages are unsigned internal previews; compare
their SHA-256 values with a trusted manifest before installation. Matching a
checksum copied alongside an untrusted download does not establish provenance.
Neither package installs or starts a server, creates an account or changes
network policy. Launch **YANDI Remote Link** from the desktop as a normal user.
Do not start the GUI as root.

If only the UI is installed, sign-in is unavailable by design. It looks for the
helper at the fixed installed path, not on the user's shell path. The optional
**Check installed CLI** button checks build metadata from the managed CLI; it
does not establish server compatibility, publisher trust, or connectivity.

## Connect and open a terminal

1. Ask the administrator for the host, TCP port, and any UDP or SPA ports
   required by the server, plus both public keys: **Gatekeeper** and
   **Executor**. Verify the keys through a separate trusted channel before
   entering them. **Validate settings** checks format only, not host reachability
   or trust.
2. Select the local device identity folder provisioned for your account and enter
   your server account and password. The administrator must have authorized
   the device on that server. Do not copy private keys into the form or send
   them to support. The GUI does not save these form values.
3. For a terminal, enable **Sign in for terminal preview** before pressing
   **Sign in**. A successful sign-in does not open a shell. Select
   **Open remote terminal** explicitly. The account must have the server's shell
   permission. The request being queued does not establish that the shell is open.
4. Type one line and press Enter. Use the **Ctrl+C** button to interrupt a running
   command. Use **Close terminal** to end the terminal session, or
   **Cancel / disconnect** to stop on the client. A local stop does not by itself
   prove that the server released its resources or wrote an Audit entry.

For connection or pin failures, check the address, configured ports and both
pins with the administrator. Do not substitute keys based on the failed
connection. For a local security-profile error, ask the administrator to check
the identity folder; do not delete the security profile. The terminal is plain
text and defaults to 24 rows by 80 columns. Edit **Rows** and **Columns**
before opening. After the first output, **Apply terminal size** requests a new
size without typing a shell command. Resizing the window does not send anything,
and a queued request is not a server confirmation. This GUI does not support
full-screen terminal applications, automatic terminal reopen or a system tray.
The saved-profile dialog supports a name, favorite flag, and optional explicitly
saved address/ports. Applying a saved address requires confirmation, clears
existing pinned-key and sign-in fields, and never starts a connection. Local
profile drafts never store credentials, keys or identity-folder paths; the
current product still requires separately verified keys before ordinary sign-in.
Local file operations are not YRL network transfer acceptance. The local
history lists up to 32 locally accepted successful sign-ins with timestamp and
an opaque associated profile ID (or unknown for a manual/removed profile).
Neither endpoints, keys nor sign-in data are duplicated in history, and the
history cannot initiate a connection. Clearing history is explicit and retains
saved profiles. These local events are not server Audit receipts.

## Verified scope

The installed packages built from client `2da79e17e742` passed a two-VM Debian 12
test against server `73e069a96e59b288415560b94ed12984f91996cb`: authenticated
sign-in with both pins, explicit terminal open, remote command output, Ctrl+C
and a subsequent command, and close. A separate local Audit check after a clean
server shutdown and restart found the matching open, terminal and close events.
This does not cover rotation, unexpected power loss, independent checkpoint
verification, other server versions or public-network deployment. CP2 and CP4
are open and REV-009 remains RED.

## Build the preview

Run `linux/build-preview-deb.sh NEW-OUTPUT-DIR` from a clean checkout.
The build requires Git, Python 3.11+ with GI/GdkPixbuf, `desktop-file-validate`
and `dpkg-deb`. The output is an unsigned internal preview and a SHA-256
inventory; the builder never installs anything. It pins the source timestamp
and original PNG, preserves that PNG for the app and About, and uses a
proportional 512×512 alpha rendition as the standard hicolor launcher icon.

For development without installing, run
`/usr/bin/python3 -B linux/yrl_desktop.py` from the checkout in a graphical
Debian session. Local checks:

```sh
python3 -B -m unittest discover -s linux
python3 -OB -m unittest discover -s linux
desktop-file-validate linux/org.yrl.desktop.desktop
xvfb-run -a /usr/bin/python3 -B linux/smoke_profile_gtk.py
```

## Worker development notes

### Development-only Linux worker

The worker is not installed by the UI-only DEB. The GTK form calls the
worker only from the fixed managed path; tests inject an isolated path.
Build it using
`cargo build --locked --offline -p yrl --bin yrl-desktop-worker`.
Test the pipe using
`python3 -B linux/smoke_worker_pipe.py target/debug/yrl-desktop-worker`.
The smoke test uses a nonexistent fixture identity and opens no network link.

The one-shot Linux worker takes no arguments. The frontend keeps the
anonymous stdin pipe open: the frame is `YRLD`, two big-endian unsigned
16-bit lengths, bounded UTF-8 JSON settings, then raw password bytes.
The JSON has exactly `host`, `tcp`, `udp`, `spa`, `gatekeeper`,
`executor`, `identity_dir` and `account`. UDP and SPA may be null; the
two role pins are hexadecimal. The password must not be in JSON, logs,
arguments or environment. After the frame, one byte or EOF asks the
helper to stop. Stdout carries only fixed status lines. This is a private
local interface, not a change to the YRL network protocol. The helper is
password-only, and disposal does not confirm server-side cleanup.

Test the GTK bridge with
`xvfb-run -a /usr/bin/python3 -B linux/smoke_session_gtk.py target/debug/yrl-desktop-worker`.
The actual helper test fails before any network access because the fixture
identity does not exist. Tests for the signed-in UI and cleanup use a separately
injected synthetic process; they do not prove a real server login.
The password field is cleared after each attempt. The mutable send buffer is
erased, but this is not a guarantee of erasure inside GTK or Python.

### Opt-in worker package (Debian amd64 preview)

`linux/build-worker-deb.sh NEW-OUTPUT-DIR` builds an unsigned helper DEB
from the same clean Git revision as the UI-only DEB. It requires Rust
1.96.0, a populated offline Cargo cache, an absolute `CARGO_TARGET_DIR`
outside the checkout, GNU binutils, Python 3.11+ and `dpkg-deb`. The
worker DEB depends on the exact matching UI package. The default Worker uses\nlegacy wire. Set the build environment option YRL_DESKTOP_WORKER_PROFILE to\nnegotiated to package a Worker with crypto-profiles for a negotiated server.\nThe negotiated Worker has its own package version and depends on the same\nUI revision. The UI still works
offline by itself. Neither package starts a service or changes system
configuration. Use the paired packages only for preview evaluation; the verified test
configuration above is not a production support claim.

### Optional remote terminal preview

Select terminal preview before signing in, then choose Open remote terminal
after sign-in. This is a separate opt-in mode; default sign-in still uses the
legacy worker handshake. Matching frontend and worker must agree on the new
local interface version before either side interprets a terminal frame. No changes to the YRL network
protocol are needed.

Each terminal frame has a one-byte kind, a two-byte big-endian payload
length, then exactly that many bytes, on the private worker pipes. Current
kinds are OPEN (1, rows/columns), INPUT (2, 1–4096 bytes), RESIZE
(3, rows/columns), CLOSE (4, empty), OUTPUT (17, 1–16384 bytes), EXIT (18,
signed big-endian 32-bit process status), FAILED (19, empty), and LOST (20,
empty). Geometry is two unsigned big-endian 16-bit integers, each 1–1000.
Do not parse remote output as frame headers or worker status, and never
interpolate it into errors or desktop commands.

The preview opens at most one explicitly requested terminal on the existing
authenticated session. Successful enqueue of a PTY request does not prove that
the server opened a PTY. The output is bounded plain text; the preview does not
interpret remote cursor sequences, markup, clipboard writes, links, or desktop
actions. Enter sends one line, and Ctrl+C is an explicit input action. The offline fixture tests below do not verify remote PTY operation.

The standalone Rust fixture verifies that the two implementations interpret
the same bytes. It is not a Cargo binary or part of either package. From the
checkout, using a fresh local temporary directory:

    tmp=$(mktemp -d)
    rustc --edition 2021 --test crates/yrl/src/bin/desktop_terminal_frames/mod.rs -o "$tmp/codec-tests"
    "$tmp/codec-tests"
    rustc --edition 2021 linux/terminal_frames_fixture.rs -o "$tmp/codec-fixture"
    python3 -B linux/smoke_terminal_frames.py "$tmp/codec-fixture"

The fixture uses blocking I/O only with the bounded test subprocess. The
experimental worker now also supports a separate opt-in mode. A parent first
sends the exact eight bytes 59 52 4c 54 00 01 00 00 (hex). It must read the
exact echo before sending the existing YRLD credential frame. A legacy helper
rejects the probe before receiving any password. Do not retry with credentials
after a failed or mismatched probe.

In this mode, authenticated is frame kind 21 with empty payload. The worker
may finish with kind 22 and one byte: 1 invalid settings, 2 identity error,
3 connection or pin failure, 4 local profile error, 5 authentication failure,
6 local stop, 7 connection ended. EOF can also end the mode. Do not assume a
final frame exists when the parent closes the channel or I/O fails. This
preview permits one terminal on the existing authenticated Client. Terminal
exit or explicit close ends this local session. The worker stops on a full
eight-command queue or stalled stdout and never retries a partially written
frame. The real-worker offline smoke tests version negotiation and failures before
network access, not remote PTY behavior.

The experimental Python bridge uses a dedicated I/O thread and bounded queues
of eight commands and eight display events. The UI can poll a bounded batch;
there is no callback queued on GTK for every byte or line. The bridge sends
credentials only after the exact version echo and accepts one explicit OPEN
after the worker's typed authentication event. No input is accepted after
local close or a terminal-end event. The UI DEB includes the bridge modules
but does not install or run the worker. GTK tests use an isolated virtual
screen with the actual worker for the pre-network refusal and a synthetic
worker for terminal interaction; they do not prove a real remote terminal.

While reading or selecting older terminal output, new output does not
move the viewport to the bottom or clear the selection. Choose
**Jump to latest output** to follow the end again. The preview still
keeps only the latest 32,768 characters; older text may age out.

### Optional read-only file workspace

Choose files preview before signing in to display the authorized server directory.
This is a distinct sign-in mode in this preview; terminal and files do not
yet share a window's session. File copies and modifications are not offered.
The UI-only and helper packages must come from the same commit.

After a matching eight-byte local hello (YRLF, NUL, version 1, two NULs),
the helper uses the ordinary bounded password frame and authenticated YRL
client. It accepts directory requests only. A complete bounded response is
published atomically; an oversized or refused listing never replaces the
previous result. There is no new network message, no display-text path used
as a request, and no new server-side permission. The old YRLT terminal
handshake and default sign-in remain available.

The Xvfb smoke tests cover the real helper's refusal before networking with a
missing identity, and use an injected process for successful/partial replies
and a wrong-version check. No real server login is covered by these tests.

### EXPERT-014 local selection

The Device pane now supports multiple selections in a user-chosen local directory.
The footer shows exact file-count/byte totals without traversing directories or
following links; the selected path is shown for one item. Refresh, navigation
and disconnect clear the selection. This does not start or queue a transfer, add
remote permissions, or change the existing single-selection download workflow.

### Локальный SHA-256 (EXPERT-014 preview)

В панели «На устройстве» выберите один обычный файл до 512 МиБ и нажмите
«SHA-256 локального файла». Только это действие начинает считывание.
Проверка читает блоками не более 256 КиБ, без записи файлов, сетевых запросов,
автоматической передачи или записи дайджеста в журнал. Показаны прогресс,
отмена и локальная контрольная сумма. Смена выбора, каталога или отсоединение
сбрасывают результат и отменяют подсчёт. Символьные ссылки и специальные
файлы не принимаются; проверяется изменившийся размер и метаданные.
Linux открывает закреплённый обычный inode, не новую подстановку имени.
Это SHA-256 фактически прочитанных байтов, не блокировка файла, не гарантия
атомарного снимка против параллельного писателя и не подтверждение передачи.

Возможен ручной ввод эталонной контрольной суммы (ровно 64 ASCII hex,
без имени файла; допускаются пробелы по краям и любой регистр).
Сравнение выполняется только при наличии полного локального результата.
Несовпадение, неверный формат и ожидание результата различаются.
При изменении выбора очищаются и результат, и введённый эталон.
Совпадение не доказывает происхождение эталона или факт передачи.

### Рабочий стол — локальная демонстрация (EXPERT-014 preview)

Кнопка «Рабочий стол · демо» в шапке открывает отдельное окно с
надписью «Нет подключения». Оно изначально остановлено; только
«Показать демонстрацию» отображает встроенный синтетический образец.
Поддерживаются 16:9, 4:3 и 9:16 с сохранением пропорций и явная остановка.
Повторное открытие не создаёт дубликат, закрытие основного окна закрывает
демонстрацию. Тёмная палитра ограничена этим окном и отключена при
HighContrast. Интерфейс не захватывает экран, не использует ввод/буфер,
не подключается к серверу и не управляет сессией. Это не удалённый рабочий стол.

### Локальные файлы без подключения (EXPERT-014 preview)

Кнопка «Файлы на устройстве · без подключения» на начальном экране
открывает отдельное локальное окно, даже если helper не установлен.
Используются та же явно выбранная локальная папка, просмотр имён,
множественное выделение, штатный локальный SHA-256 с отменой и ручным
эталоном. Нет серверного списка, отправки/скачивания, запроса к Native
или переключения состояния сеанса. При закрытии окно отменяет подсчёт,
отбрасывает запоздалый результат чтения каталога и очищает выбор;
повторное открытие начинается с пустой панели.

Локальная панель поддерживает поиск по отображаемому имени: обычное
сравнение подстроки без учёта регистра с NFC, без regex, обращения к
файловой системе или серверу из поля поиска. Счётчик «показано из всего»,
выбор и старый SHA-256 очищаются при изменении фильтра. При обновлении
или смене папки фильтр сбрасывается. Открытие папки и SHA-256 по-прежнему
используют исходную запись снимка, а не нормализованное имя и не индекс
отфильтрованного списка. Серверный список остаётся без этого фильтра.

Обнаруженный на установленной Debian-копии дефект: прежний Python callback
Gtk.DrawingArea мог не отрисоваться без необязательного python3-gi-cairo,
хотя проверка состояний окна проходила. Вместо добавления лишней зависимости
встроенный синтетический образец использует только нативные Gtk.Stack,
Gtk.AspectFrame и виджеты. Проверка теперь проверяет видимые дочерние
элементы, фактическое выделение пропорций и пиксели искусственного окна в
отдельном Xvfb. Никакого захвата реального экрана или нового разрешения.

### Локальное копирование без замены (только офлайн-окно)

В отдельном окне «Файлы на устройстве · без подключения» выберите один
обычный файл до 512 МиБ и нажмите «Копировать локально…». Выберите новое
локальное имя, проверьте источник/назначение в отдельном диалоге и явно
нажмите «Копировать». Выбор сам ничего не копирует. Существующее имя,
включая ссылку, не заменяется; публикация атомарной hardlink-операцией
на том же файловом носителе, без fallback на перезаписывающий rename.
Копия создаётся с правами 0600, не переносит исходные режимы/время.
Приватная staging-папка 0700, чтение/запись блоками до 256 КиБ, SHA-256
повторно проверен по staging-байтам, проверяются наблюдаемые метаданные.
Отмена до публикации удаляет созданный временный файл/папку; если
очистка не удалась, сообщается возможность остатка, а не скрывается.
Уже опубликованный файл не удаляется при поздней отмене, возможная
ошибка синхронизации/очистки даёт предупреждение о созданной копии.
Не доказательство неизменности файла против конкурентного писателя.
Нет рекурсии, автоматического копирования, сетевых запросов, отправки/
скачивания, изменения исходника или доступа к рабочему сеансу.

### Offline queue of local copies

In the existing **Файлы на устройстве** window, select two or more regular
files and choose **Копировать выбранные файлы…**. Select a local destination
folder and inspect every source and destination path before confirming. The queue
runs one copy at a time (up to 32 files, 512 MiB each, 2 GiB total). It preserves
original filenames and does not replace existing entries. An existing name is
reported individually; other selected files may continue. Cancelling stops the
current copy before publication where possible and skips remaining items; a copy
already published is not undone. Uncertain cleanup/publication stops the queue.
The overall bar counts terminal outcomes, not successful transfers; verified
saved bytes, each item's copy/readback progress and SHA-256 are separate.
No network connection or remote upload is involved.

When a local copy or queue is active, closing the local-files window or main
window requests cancellation and leaves the operation's dialog available until
its result and cleanup are known. Close again after completion. Local write
threads are non-daemon so normal interpreter exit does not abandon cleanup.
An abrupt process kill, power loss, or unresponsive filesystem is not a
completed cancellation and is not included in this guarantee.

The queue table bounds long path columns so outcomes remain visible by default.
Select any row to inspect and copy its complete source and destination paths,
result, and SHA-256 below the table; table column widths remain adjustable.

## Local folder creation (offline file manager)

Open **On-device files** and explicitly select a local folder in either
pane. Right-click that pane's list (or press **Ctrl+Shift+N**) to choose
**New local folder**. Check the displayed parent folder and type a single
new folder name, then confirm **Create folder**. Cancel before confirmation
does not create anything. An existing name is never replaced. A confirmed
successful result refreshes the current listing; it does not open the new
folder or start a copy. For an unconfirmed outcome, inspect the destination
before trying anything again. This action only operates on the local pane
and does not enable remote file operations.
