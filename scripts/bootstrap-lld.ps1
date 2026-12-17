$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$manifest = Join-Path $root "tools\bincore-lld\Cargo.toml"
$outputDir = Join-Path $root "tools\bin"
$sysroot = (& rustc --print sysroot).Trim()
$tripleRoot = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-gnu"
$rawLld = Join-Path $tripleRoot "bin\rust-lld.exe"
$targetLib = Join-Path $tripleRoot "lib"
$selfContained = Join-Path $targetLib "self-contained"
$crt = Join-Path $selfContained "crt2.o"
$rsBegin = Join-Path $targetLib "rsbegin.o"
$rsEnd = Join-Path $targetLib "rsend.o"

foreach ($path in @($rawLld, $crt, $rsBegin, $rsEnd)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required linker input is missing: $path"
    }
}

$previousLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER
$previousRustflags = $env:RUSTFLAGS
try {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $rawLld
    $env:RUSTFLAGS = "-C link-arg=$crt -C link-arg=$rsBegin -C link-arg=$rsEnd -L native=$targetLib -L native=$selfContained"
    & cargo build --release --manifest-path $manifest
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed for the BinCore linker wrapper"
    }
} finally {
    if ($null -eq $previousLinker) {
        Remove-Item Env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER -ErrorAction SilentlyContinue
    } else {
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = $previousLinker
    }
    if ($null -eq $previousRustflags) {
        Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
    } else {
        $env:RUSTFLAGS = $previousRustflags
    }
}

$built = Join-Path $root "tools\bincore-lld\target\release\bincore-lld.exe"
if (-not (Test-Path -LiteralPath $built -PathType Leaf)) {
    throw "Built linker wrapper was not found: $built"
}
New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
$configured = Join-Path $outputDir "rust-lld.exe"
Copy-Item -LiteralPath $built -Destination $configured -Force
Write-Output "BinCore linker wrapper installed: $configured"
