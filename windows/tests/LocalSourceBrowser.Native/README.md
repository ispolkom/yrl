# Combined local WPF source and destination browser fixture

Build the fixture against the exact trusted Yrl.Client.dll placed in the
disposable project's input/ directory. Use the existing isolated Windows
client, with no remote native DLL and no network. Run LocalSourceFixture.dll
with dotnet. It constructs the actual existing local WPF window and its own
temporary folders; source and destination context actions are exercised,
including explicit root limits, refresh, stale selection refusal, file
selection versus copy availability, return to manual selection and clear.
At 150%, the fixture checks whether the first real row is visible at
ordinary and minimum window sizes. It captures the actual WPF window.
No actual copy, server, connection or remote operation is invoked.

Expected LOCAL_SOURCE_NATIVE_PASS=26 in each fresh RU/EN dark/light
process and NATIVE_LOCAL_SOURCE_PHASES=4. This fixture has been compiled,
not executed at the time of adding it. It supersedes the destination-only
fixture for the combined product candidate, without changing its prior
status. A failed geometry check must be retained, not counted as success.
