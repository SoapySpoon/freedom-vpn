$ErrorActionPreference = 'Stop'
$serviceName = 'FREEDOMVPN'
$scExe = Join-Path $env:SystemRoot 'System32\sc.exe'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this uninstaller from an elevated PowerShell session.'
}
if (-not (Test-Path -LiteralPath $scExe -PathType Leaf)) {
    throw 'Windows Service Control (sc.exe) is unavailable.'
}

& $scExe query $serviceName *> $null
if ($LASTEXITCODE -eq 1060) {
    Write-Output 'FREEDOMVPN is not installed.'
    exit 0
}
if ($LASTEXITCODE -ne 0) {
    throw "Unable to query FREEDOMVPN (exit $LASTEXITCODE)."
}

& $scExe stop $serviceName *> $null
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Sleep -Seconds 1
    $query = & $scExe query $serviceName 2>&1
    if (($query -join ' ') -match 'STATE\s+:\s+1\s+STOPPED') { break }
} while ((Get-Date) -lt $deadline)

if (($query -join ' ') -notmatch 'STATE\s+:\s+1\s+STOPPED') {
    throw 'FREEDOMVPN did not stop cleanly. The service registration was left intact so its firewall protection is not bypassed.'
}

& $scExe delete $serviceName
if ($LASTEXITCODE -ne 0) {
    throw "Unable to delete FREEDOMVPN (exit $LASTEXITCODE)."
}

Write-Output 'FREEDOMVPN service registration removed. Bootstrap and DPAPI-protected client data were retained.'
