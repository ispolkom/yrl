# Read-only guest inventory. Run in PowerShell; no administrator rights required for the bundle check.
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
"OS=$($os.Caption) VERSION=$($os.Version) BUILD=$($os.BuildNumber) ARCH=$($os.OSArchitecture)"
try { "SECURE_BOOT=$(Confirm-SecureBootUEFI)" } catch { "SECURE_BOOT_UNAVAILABLE=$($_.Exception.Message)" }
try {
    $tpm = Get-Tpm
    "TPM_PRESENT=$($tpm.TpmPresent) TPM_READY=$($tpm.TpmReady) TPM_ENABLED=$($tpm.TpmEnabled)"
    $device = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftTpm -ClassName Win32_Tpm
    "TPM_SPEC=$($device.SpecVersion)"
} catch { "TPM_UNAVAILABLE=$($_.Exception.Message)" }
try {
    $runtimes = & dotnet --list-runtimes
    if ($LASTEXITCODE -ne 0) { throw "dotnet exit $LASTEXITCODE" }
    $desktop = @($runtimes | Where-Object { $_ -match '^Microsoft\.WindowsDesktop\.App 8\.' })
    "DOTNET_DESKTOP_8_PRESENT=$($desktop.Count -gt 0)"
    $desktop
} catch { "DOTNET_DESKTOP_8_UNAVAILABLE=$($_.Exception.Message)" }
foreach ($arch in @('x64')) {
    $key = "HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\$arch"
    try {
        $vc = Get-ItemProperty $key
        "VC_RUNTIME_$arch=$($vc.Installed) VERSION=$($vc.Version)"
    } catch { "VC_RUNTIME_$arch`_UNAVAILABLE=$($_.Exception.Message)" }
}
foreach ($name in @('VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')) {
    $path = Join-Path $env:WINDIR "System32\$name"
    if (Test-Path $path) { "VC_DLL=$name VERSION=$((Get-Item $path).VersionInfo.FileVersion)" }
    else { "VC_DLL_MISSING=$name" }
}
