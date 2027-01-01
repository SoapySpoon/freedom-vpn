param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath
)

$ErrorActionPreference = 'Stop'
$serviceName = 'FREEDOMVPN'
$scExe = Join-Path $env:SystemRoot 'System32\sc.exe'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer from an elevated PowerShell session.'
}
if (-not (Test-Path -LiteralPath $scExe -PathType Leaf)) {
    throw 'Windows Service Control (sc.exe) is unavailable.'
}

$resolvedBinary = (Resolve-Path -LiteralPath $BinaryPath).Path
$binary = Get-Item -LiteralPath $resolvedBinary -Force
$requiredPrefix = $programFiles.TrimEnd('\') + '\FREEDOM VPN\'
if ($binary.PSIsContainer -or ($binary.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'The service binary must be a regular, non-reparse-point file.'
}
if (-not $resolvedBinary.StartsWith($requiredPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Install freedom-service.exe under '$requiredPrefix' before registering the service."
}
if ($binary.Name -ne 'freedom-service.exe') {
    throw 'The service executable must be named freedom-service.exe.'
}

function Invoke-Sc {
    param([string[]]$Arguments)
    & $scExe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failed (exit $LASTEXITCODE): $($Arguments -join ' ')"
    }
}

$existing = $false
& $scExe query $serviceName *> $null
if ($LASTEXITCODE -eq 0) {
    $existing = $true
}

if ($existing) {
    & $scExe stop $serviceName *> $null
    $deadline = (Get-Date).AddSeconds(45)
    do {
        Start-Sleep -Seconds 1
        $query = & $scExe query $serviceName 2>&1
        if (($query -join ' ') -match 'STATE\s+:\s+1\s+STOPPED') { break }
    } while ((Get-Date) -lt $deadline)
    if (($query -join ' ') -notmatch 'STATE\s+:\s+1\s+STOPPED') {
        throw 'FREEDOMVPN did not stop cleanly; refusing to replace its service registration.'
    }
    Invoke-Sc @('config', $serviceName, 'binPath=', ('"' + $resolvedBinary + '"'), 'start=', 'auto', 'obj=', 'LocalSystem')
} else {
    Invoke-Sc @('create', $serviceName, 'binPath=', ('"' + $resolvedBinary + '"'), 'start=', 'auto', 'obj=', 'LocalSystem')
}

Invoke-Sc @('description', $serviceName, 'FREEDOM VPN protected tunnel and provisioning service')
Invoke-Sc @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/15000/restart/30000')
Invoke-Sc @('failureflag', $serviceName, '1')
Invoke-Sc @('start', $serviceName)

Write-Output 'FREEDOMVPN is installed as an automatic Local System service.'
Write-Output 'Install a deployment bootstrap file with: freedom configure-bootstrap bootstrap.json'
