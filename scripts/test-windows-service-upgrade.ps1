[CmdletBinding()]
param(
    [string]$BincoreExecutable = "",
    [string]$ServiceName = "",
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "this acceptance test requires Windows"
}
if (-not $Force) {
    throw "this test installs and restarts a temporary Windows service; pass -Force on an isolated test host"
}
$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run this test from an elevated administrator terminal"
}

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
if ([string]::IsNullOrWhiteSpace($BincoreExecutable)) {
    $BincoreExecutable = Join-Path $repoRoot "target\release\bincore.exe"
}
$BincoreExecutable = [IO.Path]::GetFullPath($BincoreExecutable)
if (-not (Test-Path -LiteralPath $BincoreExecutable -PathType Leaf)) {
    throw "bincore executable does not exist: $BincoreExecutable"
}

$suffix = [Guid]::NewGuid().ToString("N").Substring(0, 10)
if ([string]::IsNullOrWhiteSpace($ServiceName)) {
    $ServiceName = "BinCoreUpgradeTest-$suffix"
}
$pipeA = "bincore-upgrade-a-$suffix"
$pipeB = "bincore-upgrade-b-$suffix"
$root = [IO.Path]::GetFullPath((Join-Path $env:ProgramData "BinCoreUpgradeAcceptance"))
$temporary = [IO.Path]::GetFullPath((Join-Path $root $suffix))
if (-not $temporary.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "temporary test directory escaped the acceptance root"
}
New-Item -ItemType Directory -Path $temporary -Force | Out-Null

function Invoke-Bincore {
    param([string[]]$Arguments)
    $output = & $BincoreExecutable @Arguments 2>&1
    return [pscustomobject]@{
        ExitCode = $LASTEXITCODE
        Output = ($output -join "`n")
    }
}

function Wait-ForControlPipe {
    param([string]$Pipe, [int]$Seconds = 15)
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        $result = Invoke-Bincore @("control", "--pipe", $Pipe, "status")
        if ($result.ExitCode -eq 0) {
            return
        }
        Start-Sleep -Milliseconds 200
    }
    throw "control pipe did not become ready: $Pipe"
}

function Get-ServicePid {
    $result = Invoke-Bincore @("service-status", "--name", $ServiceName)
    if ($result.ExitCode -ne 0) {
        throw "service-status failed: $($result.Output)"
    }
    if ($result.Output -notmatch "(?m)^pid: (\d+)\s*$") {
        throw "service-status did not report a running PID: $($result.Output)"
    }
    return [int]$Matches[1]
}

function Get-FreeUdpPort {
    $probe = New-Object System.Net.Sockets.UdpClient(
        (New-Object System.Net.IPEndPoint([Net.IPAddress]::Loopback, 0))
    )
    try {
        return ([Net.IPEndPoint]$probe.Client.LocalEndPoint).Port
    }
    finally {
        $probe.Dispose()
    }
}

function ConfigPath([string]$Name) {
    return ($temporary + "\" + $Name).Replace("\", "/")
}

$occupied = $null
$serviceMayExist = $false
try {
    $generated = Invoke-Bincore @(
        "keygen",
        "--identity", (Join-Path $temporary "identity.key"),
        "--network", (Join-Path $temporary "network.key")
    )
    if ($generated.ExitCode -ne 0) {
        throw "keygen failed: $($generated.Output)"
    }

    $portA = Get-FreeUdpPort
    $occupied = New-Object System.Net.Sockets.UdpClient(
        (New-Object System.Net.IPEndPoint([Net.IPAddress]::Loopback, 0))
    )
    $portB = ([Net.IPEndPoint]$occupied.Client.LocalEndPoint).Port
    if ($portA -eq $portB) {
        throw "failed to allocate distinct UDP ports"
    }

    foreach ($config in @(
        @{ Path = (Join-Path $temporary "a.conf"); Port = $portA; Pipe = $pipeA },
        @{ Path = (Join-Path $temporary "b.conf"); Port = $portB; Pipe = $pipeB }
    )) {
        $content = @"
[bincore]
format = 1

[interface]
mode = service
identity-file = $(ConfigPath "identity.key")
network-file = $(ConfigPath "network.key")
virtual-ip = 10.254.0.1
listen = 127.0.0.1:$($config.Port)

[control]
pipe = $($config.Pipe)
"@
        [IO.File]::WriteAllText([string]$config.Path, $content, (New-Object System.Text.UTF8Encoding($false)))
        $check = Invoke-Bincore @("check", "--config", [string]$config.Path)
        if ($check.ExitCode -ne 0) {
            throw "preflight failed for $($config.Path): $($check.Output)"
        }
    }

    $install = Invoke-Bincore @(
        "service-install", "--config", (Join-Path $temporary "a.conf"),
        "--name", $ServiceName, "--start", "manual"
    )
    if ($install.ExitCode -ne 0) {
        throw "service install failed: $($install.Output)"
    }
    $serviceMayExist = $true
    $start = Invoke-Bincore @("service-start", "--name", $ServiceName)
    if ($start.ExitCode -ne 0) {
        throw "service start failed: $($start.Output)"
    }
    Wait-ForControlPipe $pipeA
    $firstPid = Get-ServicePid

    $replace = Invoke-Bincore @(
        "service-install", "--replace", "--config", (Join-Path $temporary "a.conf"),
        "--name", $ServiceName
    )
    if ($replace.ExitCode -ne 0) {
        throw "successful replacement failed: $($replace.Output)"
    }
    Wait-ForControlPipe $pipeA
    $secondPid = Get-ServicePid
    if ($firstPid -eq $secondPid) {
        throw "successful replacement did not start a new process"
    }

    $failedReplacement = Invoke-Bincore @(
        "service-install", "--replace", "--config", (Join-Path $temporary "b.conf"),
        "--name", $ServiceName
    )
    if ($failedReplacement.ExitCode -eq 0) {
        throw "replacement unexpectedly succeeded while the new UDP port was occupied"
    }
    if (-not $failedReplacement.Output.Contains("previous service restored and restarted")) {
        throw "failed replacement did not report rollback: $($failedReplacement.Output)"
    }
    Wait-ForControlPipe $pipeA
    $thirdPid = Get-ServicePid
    if ($thirdPid -eq $secondPid) {
        throw "rollback did not restart the previous service"
    }
    $pipeB = Invoke-Bincore @("control", "--pipe", $pipeB, "status")
    if ($pipeB.ExitCode -eq 0) {
        throw "new configuration remained active after rollback"
    }

    Write-Output "successful replacement PID: $firstPid -> $secondPid"
    Write-Output "failed replacement rolled back and restarted PID: $secondPid -> $thirdPid"
}
finally {
    if ($serviceMayExist) {
        $null = Invoke-Bincore @("service-uninstall", "--name", $ServiceName)
    }
    if ($null -ne $occupied) {
        $occupied.Dispose()
    }
    if (Test-Path -LiteralPath $temporary) {
        Remove-Item -LiteralPath $temporary -Recurse -Force
    }
}
