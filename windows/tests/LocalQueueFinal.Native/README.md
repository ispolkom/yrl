# Synthetic native WPF queue-observer fixture

Use the exact built Yrl.Client.dll, copy it into a disposable fixture project's
`input/` directory, then build `QueueFinalFixture.csproj` with the trusted
cached Windows Desktop .NET 8 SDK. Run `dotnet QueueFinalFixture.dll` on
the existing isolated Windows 11 test machine, without yrl_windows.dll.
Only the local WPF window is constructed, never the main app; no copy
operation or connection is executed. All path names and rows are artificial.

Four fresh child processes (RU/EN × dark/light) each assert 10 invariants.
The parent records logs and actual WPF window captures in a new
`BSI-WPF-QueueFinal-*` directory in the guest's temporary directory.
A pass requires all four `QUEUE_FINAL_PASS=10` and
`NATIVE_QUEUE_FINAL_PHASES=4`.
This tests presentation of an injected observer snapshot, not an actual
failed copy, installed client, or network transfer.
