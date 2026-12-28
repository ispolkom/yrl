# Synthetic native local destination navigation fixture

Use the exact built Yrl.Client.dll in a disposable fixture project's
input/ directory. Build with the trusted cached Windows Desktop .NET 8
SDK, then run LocalNavigationFixture.dll with dotnet only in the existing
isolated Windows client, without yrl_windows.dll or a network connection.
The fixture constructs the existing local file-manager window and its own
temporary directories. It invokes actual context-menu actions for a
directory, parent and refresh, checks an explicit root boundary and a
vanished synthetic folder, checks the preserved synthetic file, and
captures the WPF window. No copy, connection or remote operation is run.

Expected 12 assertions per RU/EN dark/light process,
LOCAL_NAV_PASS=12 and NATIVE_LOCAL_NAV_PHASES=4.
This fixture has been compiled, not yet executed natively at the time
of adding it. Do not treat compilation or portable models as native
evidence.
