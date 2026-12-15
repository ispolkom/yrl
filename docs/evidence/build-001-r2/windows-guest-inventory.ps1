# BUILD-001-R2: run in an elevated PowerShell in each Windows guest.
# Read-only. Send the resulting text after reviewing it for host/user names.
$ErrorActionPreference = 'Continue'
$os = Get-CimInstance Win32_OperatingSystem
"OS=$($os.Caption) VERSION=$($os.Version) BUILD=$($os.BuildNumber) ARCH=$($os.OSArchitecture)"
try { "SECURE_BOOT=$(Confirm-SecureBootUEFI)" } catch { "SECURE_BOOT_ERROR=$($_.Exception.Message)" }
try { $tpm = Get-Tpm; "TPM_PRESENT=$($tpm.TpmPresent) TPM_READY=$($tpm.TpmReady) TPM_ENABLED=$($tpm.TpmEnabled) TPM_SPEC=$($tpm.ManufacturerVersion)" } catch { "TPM_ERROR=$($_.Exception.Message)" }
try { $mp = Get-MpComputerStatus; "DEFENDER_SERVICE=$($mp.AMServiceEnabled) DEFENDER_REALTIME=$($mp.RealTimeProtectionEnabled) DEFENDER_AV=$($mp.AntivirusEnabled)" } catch { "DEFENDER_ERROR=$($_.Exception.Message)" }
Get-NetFirewallProfile | ForEach-Object { "FIREWALL_$($_.Name)=$($_.Enabled) INBOUND=$($_.DefaultInboundAction) OUTBOUND=$($_.DefaultOutboundAction)" }
Get-NetAdapter | ForEach-Object { "ADAPTER=$($_.Name) STATE=$($_.Status) MAC=$($_.MacAddress)" }
Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "IP=$($_.IPAddress)/$($_.PrefixLength) IF=$($_.InterfaceAlias)" }
try { dotnet --list-runtimes } catch { 'DOTNET_NOT_FOUND' }
foreach ($path in @("$env:WINDIR\System32\VCRUNTIME140.dll", "$env:WINDIR\System32\VCRUNTIME140_1.dll")) {
    if (Test-Path $path) { $f = Get-Item $path; "VC_RUNTIME=$path VERSION=$($f.VersionInfo.FileVersion)" } else { "VC_RUNTIME_MISSING=$path" }
}
