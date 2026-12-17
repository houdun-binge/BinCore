[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseDirectory,
    [switch]$SkipSmoke,
    [switch]$RequireAuthenticode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = [IO.Path]::GetFullPath($ReleaseDirectory)
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    throw "release directory does not exist: $root"
}
$manifestPath = Join-Path $root "manifest.json"
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "manifest.json is missing"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.name -ne "BinCore") {
    throw "unexpected manifest name: $($manifest.name)"
}
if ([string]::IsNullOrWhiteSpace([string]$manifest.version)) {
    throw "manifest version is missing"
}

$manifestPaths = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::Ordinal)
foreach ($entry in @($manifest.files)) {
    $relative = [string]$entry.path
    if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative)) {
        throw "unsafe manifest path: $relative"
    }
    $candidate = [IO.Path]::GetFullPath((Join-Path $root $relative))
    if (-not $candidate.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "manifest path escapes release directory: $relative"
    }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "manifest file is missing: $relative"
    }
    $file = Get-Item -LiteralPath $candidate
    if ([int64]$file.Length -ne [int64]$entry.size) {
        throw "size mismatch: $relative"
    }
    $actualHash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne [string]$entry.sha256) {
        throw "sha256 mismatch: $relative"
    }
    if (-not $manifestPaths.Add($relative.Replace('\', '/'))) {
        throw "duplicate manifest path: $relative"
    }
}

$actualPaths = @(
    Get-ChildItem -LiteralPath $root -Recurse -File |
        ForEach-Object {
            $_.FullName.Substring($root.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
        } |
        Where-Object { $_ -notin @("manifest.json", "SHA256SUMS.txt") } |
        Sort-Object
)
$expectedPaths = @($manifestPaths | Sort-Object)
if (Compare-Object -ReferenceObject $expectedPaths -DifferenceObject $actualPaths) {
    throw "release directory contains files absent from manifest, or manifest entries are missing"
}

$hashFile = Join-Path $root "SHA256SUMS.txt"
if (-not (Test-Path -LiteralPath $hashFile -PathType Leaf)) {
    throw "SHA256SUMS.txt is missing"
}
$hashEntries = @{}
foreach ($line in Get-Content -LiteralPath $hashFile) {
    if ($line -notmatch '^([0-9a-f]{64}) \*(.+)$') {
        throw "malformed SHA256SUMS line"
    }
    $relative = $Matches[2].Replace('\', '/')
    if ($hashEntries.ContainsKey($relative)) {
        throw "duplicate SHA256SUMS entry: $relative"
    }
    $hashEntries[$relative] = $Matches[1]
}
$sumPaths = @(
    Get-ChildItem -LiteralPath $root -Recurse -File |
        Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
        ForEach-Object {
            $_.FullName.Substring($root.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
        } |
        Sort-Object
)
if (Compare-Object -ReferenceObject $sumPaths -DifferenceObject @($hashEntries.Keys | Sort-Object)) {
    throw "SHA256SUMS.txt does not cover exactly the release files"
}
foreach ($relative in $sumPaths) {
    $actualHash = (Get-FileHash -LiteralPath (Join-Path $root $relative) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $hashEntries[$relative]) {
        throw "SHA256SUMS mismatch: $relative"
    }
}

if ($RequireAuthenticode) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw "Authenticode verification requires Windows"
    }
    foreach ($relative in @("bin/bincore.exe", "bin/bincored.exe")) {
        $path = Join-Path $root $relative
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            throw "Authenticode signature is not valid: $relative ($($signature.Status): $($signature.StatusMessage))"
        }
    }
}

if (-not $SkipSmoke) {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw "binary smoke checks require Windows; pass -SkipSmoke on other hosts"
    }
    $client = Join-Path $root "bin\bincore.exe"
    $server = Join-Path $root "bin\bincored.exe"
    foreach ($binary in @($client, $server)) {
        $versionOutput = & $binary --version
        if ($LASTEXITCODE -ne 0) {
            throw "version command failed: $binary"
        }
        $helpOutput = & $binary --help
        if ($LASTEXITCODE -ne 0) {
            throw "help command failed: $binary"
        }
        if (-not (($versionOutput -join "`n").Contains([string]$manifest.version))) {
            throw "binary version does not match manifest: $binary"
        }
        if (($helpOutput -join "`n").Length -lt 20) {
            throw "binary help output is unexpectedly short: $binary"
        }
    }
}

Write-Output "release verified: $root"
