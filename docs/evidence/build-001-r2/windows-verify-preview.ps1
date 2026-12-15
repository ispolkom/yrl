# Run inside a Windows test guest from the BUILD-001-R2 read-only ISO.
# Uses a separate directory and leaves the prior client bundle untouched.
$ErrorActionPreference = 'Stop'
$destination = Join-Path $env:LOCALAPPDATA 'YRL-BUILD001-R2-preview'
if (Test-Path $destination) { throw "Refusing to overwrite $destination" }
New-Item -ItemType Directory -Path $destination | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'Yrl.Client*') $destination
Copy-Item (Join-Path $PSScriptRoot 'yrl_windows.dll') $destination
Copy-Item (Join-Path $PSScriptRoot 'SHA256SUMS') $destination
Copy-Item (Join-Path $PSScriptRoot 'build-capabilities.json') $destination
foreach ($line in Get-Content (Join-Path $destination 'SHA256SUMS')) {
    $parts = $line.Trim() -split '\s+', 2
    if ($parts.Count -ne 2) { throw 'Malformed SHA256SUMS' }
    $actual = (Get-FileHash (Join-Path $destination $parts[1].Trim()) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $parts[0].ToLowerInvariant()) { throw "Hash mismatch: $($parts[1])" }
}
"BUNDLE_SHA256_PASS=true"
"DLL_SHA256=$((Get-FileHash (Join-Path $destination 'yrl_windows.dll') -Algorithm SHA256).Hash.ToLowerInvariant())"
Push-Location $destination
try {
    $runtime = & .\Yrl.Client.exe build-capabilities
    if ($LASTEXITCODE -ne 0) { throw "Client exit $LASTEXITCODE" }
    $cap = $runtime | ConvertFrom-Json
    $manifest = Get-Content .\build-capabilities.json -Raw | ConvertFrom-Json
    if ($cap.loaded_artifact_sha256 -ne $manifest.artifact.sha256) {
        throw 'Loaded DLL hash differs from manifest'
    }
    if ($cap.loaded_artifact_sha256 -ne (Get-FileHash .\yrl_windows.dll -Algorithm SHA256).Hash.ToLowerInvariant()) {
        throw 'Loaded DLL hash differs from packaged file'
    }
    "RUNTIME_CAPABILITIES=$runtime"
} finally { Pop-Location }
