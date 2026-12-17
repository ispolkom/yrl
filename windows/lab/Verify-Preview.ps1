# Copy the complete checksummed preview into a fresh user directory, then probe its loaded DLL.
$ErrorActionPreference = 'Stop'
$source = $PSScriptRoot
$sums = Join-Path $source 'SHA256SUMS'
if (-not (Test-Path $sums -PathType Leaf)) { throw 'SHA256SUMS missing' }
$records = @(Get-Content $sums)
if ($records.Count -lt 3) { throw 'Incomplete preview checksum list' }
$files = @{}
foreach ($line in $records) {
    if ($line -cnotmatch '^([0-9a-f]{64})  ([^\\/]+)$') { throw "Malformed SHA256SUMS entry: $line" }
    $name = $Matches[2]
    if ($name -eq '.' -or $name -eq '..' -or $files.ContainsKey($name)) { throw "Duplicate or unsafe entry: $name" }
    $files[$name] = $Matches[1]
}
foreach ($required in @('README.md', 'Yrl.Client.exe', 'yrl_windows.dll', 'build-capabilities.json')) {
    if (-not $files.ContainsKey($required)) { throw "Missing required bundle file: $required" }
}
$destination = Join-Path $env:LOCALAPPDATA ("YRL-BUILD001-R3.1-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $destination | Out-Null
foreach ($name in $files.Keys) {
    $from = Join-Path $source $name
    if (-not (Test-Path $from -PathType Leaf)) { throw "Missing source file: $name" }
    $actual = (Get-FileHash $from -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $files[$name]) { throw "Source checksum mismatch: $name" }
    Copy-Item -LiteralPath $from -Destination (Join-Path $destination $name)
    $copied = (Get-FileHash (Join-Path $destination $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($copied -cne $files[$name]) { throw "Copied checksum mismatch: $name" }
}
Push-Location $destination
try {
    $runtime = & .\Yrl.Client.exe build-capabilities
    if ($LASTEXITCODE -ne 0) { throw "Client exit $LASTEXITCODE" }
    $cap = $runtime | ConvertFrom-Json
    $manifest = Get-Content .\build-capabilities.json -Raw | ConvertFrom-Json
    $dllHash = (Get-FileHash .\yrl_windows.dll -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($cap.loaded_artifact_sha256 -cne $dllHash -or $manifest.artifact.sha256 -cne $dllHash) {
        throw 'Loaded YRL DLL differs from copied DLL or manifest'
    }
    "BUNDLE_PASS=true LOADED_DLL_SHA256=$dllHash DIRECTORY=$destination"
} finally { Pop-Location }
