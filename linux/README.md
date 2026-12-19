# YANDI Remote Link — Linux Desktop Preview

This is the initial native GTK 3 surface of M6, not an accepted GUI client.
It displays the original YANDI image and has an About dialog and one working
offline operation: check the managed client's public compile-time build
metadata. A separate form checks the syntax of a host, ports and two public
keys without resolving, connecting, verifying trust, or saving any fields.
The build check only calls `/opt/yrl/current/yrl build-capabilities` when the
user presses the check button. It does not open network connections, read
credentials, use a shell, or expose the child process's raw output. Matching
metadata is not publisher verification or a check of server policy.

Run from the checkout with `/usr/bin/python3 -B linux/yrl_desktop.py` in a
graphical Debian session with `python3-gi` and `gir1.2-gtk-3.0`.
An absent managed CLI has an explicit local error. The UI-only package does
not ship the server, CLI, or session helper. Sign-in controls appear only
with a root-controlled helper at its fixed installed path. Its optional
line-oriented terminal preview is not a full terminal emulator. Saved profiles,
a system tray, and transfers are not available in this Linux preview.

## Offline Debian package

Run `linux/build-preview-deb.sh NEW-OUTPUT-DIR` from a clean checkout.
The build requires Git, Python 3.11+ with GI/GdkPixbuf, `desktop-file-validate`
and `dpkg-deb`. The output is an unsigned internal preview and a SHA-256
inventory; the builder never installs anything. It pins the source timestamp
and original PNG, preserves that PNG for the app and About, and uses a
proportional 512×512 alpha rendition as the standard hicolor launcher icon.
Installing the UI package does not start a service, change the network,
or install a server. An ordinary Debian graphical account can open the GUI
after its GTK dependencies have been installed by the package manager.

Local checks:

```sh
python3 -B -m unittest discover -s linux
python3 -OB -m unittest discover -s linux
desktop-file-validate linux/org.yrl.desktop.desktop
xvfb-run -a /usr/bin/python3 -B linux/smoke_profile_gtk.py
```

## Next step: a session, not a second protocol

The first live GUI slice should connect through the existing Rust Client
and require independent Gatekeeper and Executor pins. The GTK thread
should not own the connection or wait synchronously for authentication;
one session owner runs the existing login, retains the handle and closes
it even if the window closes. Do not send passwords in arguments or
environment, or turn a transport probe into a signed-in indication.
A cancelled or unconfirmed close means the client stopped locally;
it is not proof of server-side cleanup. In the isolated two-peer lab
verify the UI, connection state and actual session/PTY cleanup together.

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
worker DEB depends on the exact matching UI package; the UI still works
offline by itself. Neither package starts a service or changes system
configuration. Use the paired packages only in the isolated acceptance
lab until real sign-in and cleanup have been verified.

### Optional remote terminal preview

Select terminal preview before signing in, then choose Open remote terminal
after sign-in. This is a separate opt-in mode; default sign-in still uses the
legacy worker handshake. Matching frontend and worker must agree on the new
local interface version before either side interprets a terminal frame. No changes to the YRL network
protocol are needed.

Each terminal frame would have a one-byte kind, a two-byte big-endian payload
length, then exactly that many bytes, on the private worker pipes. Current
candidate kinds are OPEN (1, rows/columns), INPUT (2, 1–4096 bytes), RESIZE
(3, rows/columns), CLOSE (4, empty), OUTPUT (17, 1–16384 bytes), EXIT (18,
signed big-endian 32-bit process status), FAILED (19, empty), and LOST (20,
empty). Geometry is two unsigned big-endian 16-bit integers, each 1–1000.
Do not parse remote output as frame headers or worker status, and never
interpolate it into errors or desktop commands.

The preview opens at most one explicitly requested terminal on the existing
authenticated session. Successful enqueue of a PTY request does not prove that
the server opened a PTY. The output is bounded plain text; the preview does not
interpret remote cursor sequences, markup, clipboard writes, links, or desktop
actions. Enter sends one line, and Ctrl+C is an explicit input action. Remote
PTY operation and installed acceptance have not yet been verified.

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
