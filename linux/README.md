# YANDI Remote Link — Linux Desktop Preview

This is the initial native GTK 3 surface of M6, not an accepted GUI client.
It displays the original YANDI image and has an About dialog and one working
offline operation: check the managed client's public compile-time build
metadata. It only calls `/opt/yrl/current/yrl build-capabilities` when the
user presses the check button. It does not open network connections, read
credentials, use a shell, or expose the child process's raw output. Matching
metadata is not publisher verification or a check of server policy.

Run from the checkout with `/usr/bin/python3 -B linux/yrl_desktop.py` in a
graphical Debian session with `python3-gi` and `gir1.2-gtk-3.0`.
An absent managed CLI has an explicit local error. The .desktop entry defines
future package paths; it is not installed into this machine by this change.
A package will need to ship the existing unmodified PNG and its license
beside the script and the same PNG under the name `org.yrl.desktop` in the
hicolor icon theme. No credentials, profiles, tray, login, PTY, transfers,
or installer are wired into this slice. Native session support should use
the existing Rust client rather than passing secrets through CLI arguments
or reimplementing the wire protocol.

Local checks:

```sh
python3 -B -m unittest discover -s linux
python3 -OB -m unittest discover -s linux
desktop-file-validate linux/org.yrl.desktop.desktop
```
