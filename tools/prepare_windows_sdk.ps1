# Stages trusted official SDK only. No driver load, installation or elevation.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [Parameter(Mandatory=$true)][ValidateSet("amd64","arm64")][string]$Architecture
)
$ErrorActionPreference = "Stop"
$archiveHash = "dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace"
$hashes = @{
    amd64 = "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3"
    arm64 = "75bcdc025d6c00e8315af5d62b869d760ca6a253fc82d70f146e789f059a3e0c"
}
$destination = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw "Choose a new output directory; no overwrite." }
$temp = Join-Path ([IO.Path]::GetTempPath()) ("cc-sdk-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $zip = Join-Path $temp "wireguard-nt.zip"
    Invoke-WebRequest -Uri "https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip" -OutFile $zip
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $archiveHash) {
        throw "Official SDK archive hash mismatch."
    }
    Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $temp "unpacked")
    $dll = Join-Path $temp "unpacked\wireguard-nt\bin\$Architecture\wireguard.dll"
    if ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hashes[$Architecture]) {
        throw "Architecture DLL hash mismatch."
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $dll
    if ($signature.Status -ne "Valid") { throw "DLL Authenticode signature not valid; nothing staged." }
    New-Item -ItemType Directory -Path $destination | Out-Null
    Copy-Item -LiteralPath $dll -Destination (Join-Path $destination "wireguard.dll")
    Copy-Item -LiteralPath (Join-Path $temp "unpacked\wireguard-nt\LICENSE.txt") -Destination $destination
    Write-Output ("Staged DLL: " + (Join-Path $destination "wireguard.dll"))
    Write-Output ("SHA256: " + $hashes[$Architecture])
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
