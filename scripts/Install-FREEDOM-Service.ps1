#requires -RunAsAdministrator
param(
    [string]$SourceBinary = (Join-Path $PSScriptRoot '..\target\release\freedom-service.exe')
)

$ErrorActionPreference = 'Stop'
$serviceName = 'FREEDOMVPN'
$installDirectory = Join-Path $env:ProgramFiles 'FREEDOM VPN'
$installedBinary = Join-Path $installDirectory 'freedom-service.exe'
$sc = Join-Path $env:SystemRoot 'System32\sc.exe'

if (-not (Test-Path -LiteralPath $SourceBinary -PathType Leaf)) {
    throw "Service binary was not found: $SourceBinary"
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw 'FREEDOM VPN service is already installed. Use the repair procedure instead.'
}

New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
Copy-Item -LiteralPath $SourceBinary -Destination $installedBinary -Force

$binaryArgument = 'binPath= "' + $installedBinary + '"'
& $sc create $serviceName $binaryArgument 'start= auto' 'obj= LocalSystem' 'DisplayName= FREEDOM VPN Service'
if ($LASTEXITCODE -ne 0) {
    Remove-Item -LiteralPath $installedBinary -Force -ErrorAction SilentlyContinue
    throw "Service creation failed with exit code $LASTEXITCODE."
}

& $sc description $serviceName 'FREEDOM VPN privileged networking service'
if ($LASTEXITCODE -ne 0) {
    & $sc delete $serviceName | Out-Null
    throw 'Could not set the service description.'
}

& $sc failure $serviceName 'reset= 86400' 'actions= restart/5000/restart/15000/restart/30000'
if ($LASTEXITCODE -ne 0) {
    & $sc delete $serviceName | Out-Null
    throw 'Could not configure service recovery actions.'
}
& $sc failureflag $serviceName 1
if ($LASTEXITCODE -ne 0) {
    & $sc delete $serviceName | Out-Null
    throw 'Could not enable service failure actions.'
}

try {
    Start-Service -Name $serviceName
    $service = Get-Service -Name $serviceName
    if ($service.Status -ne 'Running') {
        throw 'Service did not reach the Running state.'
    }
}
catch {
    & $sc stop $serviceName | Out-Null
    & $sc delete $serviceName | Out-Null
    throw
}

Write-Output 'FREEDOM VPN service installed. VPN connection provisioning is not yet enabled in this build.'
