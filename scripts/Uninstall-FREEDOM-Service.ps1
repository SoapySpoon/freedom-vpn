#requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$serviceName = 'FREEDOMVPN'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -eq $service) {
    Write-Output 'FREEDOM VPN service is not installed.'
    return
}

if ($service.Status -ne 'Stopped') {
    Stop-Service -Name $serviceName -Force
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}

& $sc delete $serviceName
if ($LASTEXITCODE -ne 0) {
    throw "Service deletion failed with exit code $LASTEXITCODE."
}

Write-Output 'FREEDOM VPN service removed. ProgramData configuration and recovery state were retained.'
