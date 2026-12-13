# Run in an elevated PowerShell console inside each new Windows guest.
# Read-only inventory. Save stdout outside Git if it includes hostnames or user names.
Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber
Confirm-SecureBootUEFI
Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled, ManufacturerVersion
Get-MpComputerStatus | Select-Object AMServiceEnabled, RealTimeProtectionEnabled, AntivirusEnabled
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
Get-NetAdapter | Select-Object Name, Status, MacAddress, InterfaceDescription
Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
Get-Command dotnet -ErrorAction SilentlyContinue | Select-Object Source, Version
dotnet --list-runtimes
Get-Item "$env:WINDIR\System32\VCRUNTIME140.dll" -ErrorAction SilentlyContinue | Select-Object FullName, VersionInfo
# After copying the exact preview package from a verified source:
# Get-FileHash .\Yrl.Client.exe, .\yrl_windows.dll -Algorithm SHA256
# .\Yrl.Client.exe build-capabilities
# Compare loaded_artifact_sha256 to Get-FileHash .\yrl_windows.dll.
