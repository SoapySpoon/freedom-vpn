#requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$programData = $env:ProgramData
if ([string]::IsNullOrWhiteSpace($programData)) { $programData = 'C:\ProgramData' }
$directory = Join-Path $programData 'FREEDOM\Configurations'
$statePath = Join-Path $directory 'firewall-state.json'
$configPath = Join-Path $directory 'freedom.conf.dpapi'
$wireguardExe = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$serviceName = 'WireGuardTunnel$freedom'

if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) {
    throw 'No saved FREEDOM firewall state exists. No firewall policy was changed.'
}

# Stop the tunnel before removing the persistent outbound guard. If its
# service state is ambiguous, leave outbound blocking in place.
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $service) {
    if (-not (Test-Path -LiteralPath $wireguardExe -PathType Leaf)) {
        throw 'WireGuard executable is missing; firewall remains blocked.'
    }
    & $wireguardExe '/uninstalltunnelservice' 'freedom'
    if ($LASTEXITCODE -ne 0) {
        throw "WireGuard tunnel uninstall failed with exit code $LASTEXITCODE; firewall remains blocked."
    }
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($null -eq $service) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($null -ne $service) {
        throw 'WireGuard tunnel service is still present; firewall remains blocked.'
    }
}

if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    Remove-Item -LiteralPath $configPath -Force
}

$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
if ($state.SchemaVersion -ne 1 -or $null -eq $state.Profiles -or $state.Profiles.Count -ne 3) {
    throw 'Saved firewall state is invalid; manual recovery is required.'
}
foreach ($profile in $state.Profiles) {
    $action = [string]$profile.DefaultOutboundAction
    if ($action -ne 'Allow' -and $action -ne 'Block') {
        throw 'Saved firewall policy contains an unsupported action; manual recovery is required.'
    }
}

$state.Mode = 'RestorePending'
$tmp = "$statePath.tmp"
[System.IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $state -Depth 4 -Compress), [System.Text.UTF8Encoding]::new($false))
Move-Item -LiteralPath $tmp -Destination $statePath -Force

$ruleNames = @('FREEDOM-Tunnel-Allow', 'FREEDOM-WireGuard-Endpoint', 'FREEDOM-DHCPv4', 'FREEDOM-DHCPv6', 'FREEDOM-NDP')
foreach ($name in $ruleNames) {
    $existing = Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction Stop
    }
}
foreach ($name in $ruleNames) {
    $remaining = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue
    if ($null -ne $remaining) {
        throw "FREEDOM firewall rule $name could not be removed; outbound blocking remains active."
    }
}

foreach ($profile in $state.Profiles) {
    Set-NetFirewallProfile -PolicyStore PersistentStore -Profile $profile.Name -DefaultOutboundAction ([string]$profile.DefaultOutboundAction)
}

$active = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
foreach ($saved in $state.Profiles) {
    $current = $active | Where-Object { $_.Name -eq $saved.Name }
    if ($null -eq $current -or [string]$current.DefaultOutboundAction -ne [string]$saved.DefaultOutboundAction) {
        throw "Unable to restore firewall profile $($saved.Name); recovery state was retained."
    }
}

Remove-Item -LiteralPath $statePath -Force
Write-Output 'FREEDOM firewall policy restored. The VPN tunnel is stopped.'
