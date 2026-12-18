# YRL Windows client preview

For isolated guest diagnosis, run `Inspect-Guest.ps1` to collect OS, Secure Boot, TPM specification, .NET Desktop 8 and VC++ runtime status. Run `Verify-Preview.ps1` from the package directory to copy every file listed in `SHA256SUMS` into a fresh user directory, verify both copies and probe the loaded YRL DLL. Review inventory output before sharing it because it can identify the guest.

This is an **unsigned, incomplete preview** of the graphical Windows client. It contains `Yrl.Client.exe` and `yrl_windows.dll`; keep them in the same directory. It requires Windows 10/11 x64 with the [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/8.0) and the [Microsoft Visual C++ v14 Redistributable (x64)](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist?view=msvc-170). The native DLL failed to load on a clean Windows 11 installation without `VCRUNTIME140.dll`; see the [WINDOWS-001 acceptance report](../docs/WINDOWS_001_ACCEPTANCE.md). No Windows server is included.

The current window can create a device identity, check an already configured Gatekeeper using SPA and its pinned key, authenticate with both Gatekeeper and Executor pins, and disconnect. The `Проверить шлюз` button does **not** discover unknown servers or verify Executor. The device must already be enrolled on the server. The development tree also includes a text-only terminal preview and a remote browse/download window; those additions are not proof that an older preview package contains them. Saved server profiles, upload and server administration are not included. Do not treat this preview as an accepted release.

The private device key is wrapped by user-scoped Windows DPAPI in `%LOCALAPPDATA%\YRL\identity.dpapi`. The Rust client's cryptographic-profile history is stored separately in `%LOCALAPPDATA%\YRL\profile_floor.dpapi`. DPAPI wrapping does not prove hardware-backed storage. Back up these files according to your security policy; deleting the profile history can reset a local downgrade floor. The program refuses a corrupt existing identity file.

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

The GitHub Actions `Windows Rust core` workflow produces a short-lived unsigned artifact with the executable, DLL, a core-derived `build-capabilities.json` and `SHA256SUMS`. Verify the checksums before running. `Yrl.Client.exe build-capabilities` reports the linked Rust core plus `loaded_artifact_sha256` for the DLL loaded from its own directory; compare this hash to the DLL and manifest. It does not report installed server policy. Start `Yrl.Client.exe`, copy its device public key to the server administrator for enrollment, and enter the server address, TCP/SPA ports, Gatekeeper and Executor public keys, account and password. The preview has no installer or automatic server enrollment.
