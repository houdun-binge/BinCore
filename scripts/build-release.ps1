[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "..\dist"),
    [string]$ArtifactDirectory = "",
    [string]$WintunDll = "",
    [switch]$SkipBuild,
    [switch]$Offline
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-PeMachine([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4d -or $bytes[1] -ne 0x5a) {
        throw "file is not a PE executable or DLL: $Path"
    }
    $headerOffset = [BitConverter]::ToInt32($bytes, 0x3c)
    if ($headerOffset -lt 0 -or $headerOffset + 6 -gt $bytes.Length) {
        throw "PE header offset is outside the file: $Path"
    }
    if ($bytes[$headerOffset] -ne 0x50 -or $bytes[$headerOffset + 1] -ne 0x45 -or
        $bytes[$headerOffset + 2] -ne 0 -or $bytes[$headerOffset + 3] -ne 0) {
        throw "file has no PE signature: $Path"
    }
    return [BitConverter]::ToUInt16($bytes, $headerOffset + 4)
}

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$metadataArguments = @("metadata", "--no-deps", "--format-version", "1")
if ($Offline) {
    $metadataArguments = @("metadata", "--offline", "--no-deps", "--format-version", "1")
}
$metadataJson = & cargo @metadataArguments
if ($LASTEXITCODE -ne 0) {
    throw "cargo metadata failed with exit code $LASTEXITCODE"
}
$metadata = $metadataJson | ConvertFrom-Json
$versions = @(
    $metadata.packages |
        Where-Object { $_.name -in @("bincore-client", "bincore-server") } |
        ForEach-Object { $_.version } |
        Select-Object -Unique
)
if ($versions.Count -ne 1) {
    throw "bincore-client and bincore-server must share exactly one package version"
}
$version = [string]$versions[0]
$displayVersion = "b$version"
$rustcVersion = & rustc -vV
if ($LASTEXITCODE -ne 0) {
    throw "rustc -vV failed with exit code $LASTEXITCODE"
}
$hostLine = @($rustcVersion | Where-Object { $_ -like "host:*" })
if ($hostLine.Count -ne 1) {
    throw "cannot determine Rust host target"
}
$target = ([string]$hostLine[0]).Substring(5).Trim()
$rustcRelease = @($rustcVersion | Where-Object { $_ -like "release:*" })
if ($rustcRelease.Count -ne 1) {
    throw "cannot determine Rust compiler version"
}

if (-not $SkipBuild) {
    $buildArguments = @(
        "build",
        "--release",
        "--locked",
        "-j",
        "1",
        "-p",
        "bincore-client",
        "--bin",
        "bincore",
        "-p",
        "bincore-server",
        "--bin",
        "bincored"
    )
    if ($Offline) {
        $buildArguments = @("build", "--offline") + $buildArguments[1..($buildArguments.Count - 1)]
    }
    & cargo @buildArguments
    if ($LASTEXITCODE -ne 0) {
        throw "release build failed with exit code $LASTEXITCODE"
    }
}

if ([string]::IsNullOrWhiteSpace($ArtifactDirectory)) {
    $ArtifactDirectory = Join-Path ([string]$metadata.target_directory) "release"
}
$artifactRoot = [IO.Path]::GetFullPath($ArtifactDirectory)
$expectedMachine = switch -Wildcard ($target) {
    "x86_64-*" { [uint16]0x8664; break }
    "aarch64-*" { [uint16]0xaa64; break }
    default { throw "unsupported Windows PE target: $target" }
}
$binaries = @(
    (Join-Path $artifactRoot "bincore.exe"),
    (Join-Path $artifactRoot "bincored.exe")
)
foreach ($binary in $binaries) {
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
        throw "missing release binary: $binary"
    }
    if ((Get-PeMachine $binary) -ne $expectedMachine) {
        throw "release binary architecture does not match ${target}: $binary"
    }
}

$outputRoot = [IO.Path]::GetFullPath($OutputDirectory)
$stageName = "BinCore-$displayVersion-$target"
$stage = [IO.Path]::GetFullPath((Join-Path $outputRoot $stageName))
if ([IO.Path]::GetDirectoryName($stage) -ne $outputRoot) {
    throw "refusing to stage outside the requested output directory"
}
if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
foreach ($directory in @("bin", "deploy", "docs", "drivers", "tools")) {
    New-Item -ItemType Directory -Path (Join-Path $stage $directory) -Force | Out-Null
}

Copy-Item -LiteralPath (Join-Path $artifactRoot "bincore.exe") -Destination (Join-Path $stage "bin\bincore.exe")
Copy-Item -LiteralPath (Join-Path $artifactRoot "bincored.exe") -Destination (Join-Path $stage "bin\bincored.exe")
Copy-Item -LiteralPath (Join-Path $repoRoot "LICENSE") -Destination (Join-Path $stage "LICENSE")
Copy-Item -LiteralPath (Join-Path $repoRoot "deploy\bincored.conf.example") -Destination (Join-Path $stage "deploy\bincored.conf.example")
Copy-Item -LiteralPath (Join-Path $repoRoot "deploy\bincored.service") -Destination (Join-Path $stage "deploy\bincored.service")
Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination (Join-Path $stage "README.md")
Copy-Item -LiteralPath (Join-Path $repoRoot "docs\user-guide.md") -Destination (Join-Path $stage "docs\user-guide.md")
Copy-Item -LiteralPath (Join-Path $repoRoot "docs\architecture.md") -Destination (Join-Path $stage "docs\architecture.md")
Copy-Item -LiteralPath (Join-Path $repoRoot "docs\protocol.md") -Destination (Join-Path $stage "docs\protocol.md")
Copy-Item -LiteralPath (Join-Path $repoRoot "docs\deployment.md") -Destination (Join-Path $stage "docs\deployment.md")
Copy-Item -LiteralPath (Join-Path $repoRoot "wiki") -Destination (Join-Path $stage "wiki") -Recurse
Copy-Item -LiteralPath (Join-Path $repoRoot "scripts\verify-release.ps1") -Destination (Join-Path $stage "tools\verify-release.ps1")
Copy-Item -LiteralPath (Join-Path $repoRoot "scripts\upgrade-bincored.sh") -Destination (Join-Path $stage "tools\upgrade-bincored.sh")

if (-not [string]::IsNullOrWhiteSpace($WintunDll)) {
    $wintunPath = [IO.Path]::GetFullPath($WintunDll)
    if (-not (Test-Path -LiteralPath $wintunPath -PathType Leaf)) {
        throw "Wintun DLL does not exist: $wintunPath"
    }
    if ((Get-PeMachine $wintunPath) -ne $expectedMachine) {
        throw "Wintun DLL architecture does not match ${target}: $wintunPath"
    }
    Copy-Item -LiteralPath $wintunPath -Destination (Join-Path $stage "drivers\wintun.dll")
}
else {
    Remove-Item -LiteralPath (Join-Path $stage "drivers") -Recurse -Force
}

$releaseNotes = @"
BinCore $displayVersion ($target, release)

1. Run bin\bincore.exe check --config PATH and bin\bincored.exe check --config PATH.
2. New Windows services: use service-install --config PATH --name NAME.
3. Existing services: run the new binary with service-install --replace and the
   original NAME; a running service is restarted, and startup failure rolls back
   the executable path, arguments, and SCM failure policy.
4. Wintun and TAP-Windows6 are not distributed by this archive. Supply the
   matching driver yourself and point configuration at it.
5. Verify the extracted archive with tools\verify-release.ps1 before deployment.
6. Linux bincored hosts can use tools\upgrade-bincored.sh with the full deployment
   guide in docs\deployment.md.
7. Offline usage guides are available from README.md and wiki\首页.md.
8. BinCore is licensed under the Apache License, Version 2.0; see LICENSE.
"@
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $stage "RELEASE.txt"), $releaseNotes, $utf8)

$files = @(
    Get-ChildItem -LiteralPath $stage -Recurse -File |
        Sort-Object FullName
)
$manifestFiles = @()
foreach ($file in $files) {
    $relative = $file.FullName.Substring($stage.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
    $manifestFiles += [ordered]@{
        path = $relative
        size = [int64]$file.Length
        sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$manifest = [ordered]@{
    name = "BinCore"
    version = $displayVersion
    target = $target
    profile = "release"
    rustc = ([string]$rustcRelease[0]).Substring(8).Trim()
    cargo_lock_sha256 = (Get-FileHash -LiteralPath (Join-Path $repoRoot "Cargo.lock") -Algorithm SHA256).Hash.ToLowerInvariant()
    generated_at_utc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    files = $manifestFiles
}
$manifestPath = Join-Path $stage "manifest.json"
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 5) + "`n", $utf8)

$hashLines = @(
    Get-ChildItem -LiteralPath $stage -Recurse -File |
        Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
        Sort-Object FullName |
        ForEach-Object {
            $relative = $_.FullName.Substring($stage.Length).TrimStart([char[]]@('\', '/')).Replace('\', '/')
            $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash *$relative"
        }
)
[IO.File]::WriteAllLines((Join-Path $stage "SHA256SUMS.txt"), [string[]]$hashLines, $utf8)

& (Join-Path $PSScriptRoot "verify-release.ps1") -ReleaseDirectory $stage

$archivePath = Join-Path $outputRoot "$stageName.zip"
if (Test-Path -LiteralPath $archivePath) {
    Remove-Item -LiteralPath $archivePath -Force
}
Compress-Archive -LiteralPath $stage -DestinationPath $archivePath -CompressionLevel Optimal
$extractRoot = [IO.Path]::GetFullPath(
    (Join-Path $outputRoot (".verify-archive-" + [Guid]::NewGuid().ToString("N")))
)
if ([IO.Path]::GetDirectoryName($extractRoot) -ne $outputRoot) {
    throw "refusing to verify archive outside the requested output directory"
}
try {
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractRoot
    $extractedStage = Join-Path $extractRoot $stageName
    & (Join-Path $PSScriptRoot "verify-release.ps1") -ReleaseDirectory $extractedStage
}
finally {
    if (Test-Path -LiteralPath $extractRoot) {
        Remove-Item -LiteralPath $extractRoot -Recurse -Force
    }
}
$archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$archivePath.sha256", "$archiveHash  $stageName.zip`n", $utf8)

Write-Output "release directory: $stage"
Write-Output "release archive: $archivePath"
Write-Output "archive sha256: $archiveHash"
