param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Enable', 'AllowTunnel', 'Verify', 'Restore')]
    [string]$Action,
    [Parameter(Mandatory = $true)]
    [string]$StatePath,
    [string]$TunnelAlias,
    [string]$WireGuardExe,
    [string]$GatewayAddress,
    [int]$GatewayPort
)

$ErrorActionPreference = 'Stop'
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($currentSid -ne 'S-1-5-18') { throw 'FREEDOM firewall operations must run as Local System.' }
$RuleNames = @('FREEDOM-Tunnel-Allow', 'FREEDOM-WireGuard-Endpoint', 'FREEDOM-DHCPv4', 'FREEDOM-DHCPv6', 'FREEDOM-NDP')

function Get-ActiveProfiles {
    $firewallService = Get-Service -Name MpsSvc
    if ($firewallService.Status -ne 'Running') { throw 'Windows Defender Firewall service is not running.' }
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3) { throw 'Unable to enumerate all Windows Firewall profiles.' }
    foreach ($profile in $profiles) {
        if (-not $profile.Enabled) { throw "Windows Firewall profile $($profile.Name) is disabled." }
        $action = [string]$profile.DefaultOutboundAction
        if ($action -ne 'Allow' -and $action -ne 'Block') { throw "Unsupported outbound policy for profile $($profile.Name)." }
    }
    return $profiles
}

function Read-State {
    if (-not (Test-Path -LiteralPath $StatePath -PathType Leaf)) { throw 'FREEDOM firewall state is missing.' }
    $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    if ($state.SchemaVersion -ne 1 -or $null -eq $state.Profiles -or $state.Profiles.Count -ne 3) { throw 'FREEDOM firewall state is invalid.' }
    if ($state.Mode -ne 'Active' -and $state.Mode -ne 'RestorePending') { throw 'FREEDOM firewall state mode is invalid.' }
    return $state
}

function Write-State($state) {
    $temporaryPath = "$StatePath.tmp"
    $json = ConvertTo-Json -InputObject $state -Depth 4 -Compress
    [System.IO.File]::WriteAllText($temporaryPath, $json, [System.Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
        Move-Item -LiteralPath $temporaryPath -Destination $StatePath -Force
    } else {
        [System.IO.File]::Move($temporaryPath, $StatePath)
    }
}

function Ensure-Rule($name, $create) {
    $existing = Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $existing) { & $create }
}

function Ensure-BaseRules {
    if ([string]::IsNullOrWhiteSpace($WireGuardExe) -or -not [System.IO.Path]::IsPathRooted($WireGuardExe) -or -not (Test-Path -LiteralPath $WireGuardExe -PathType Leaf)) {
        throw 'The official WireGuard executable path is invalid.'
    }
    if ([string]::IsNullOrWhiteSpace($GatewayAddress) -or $GatewayPort -lt 1 -or $GatewayPort -gt 65535) {
        throw 'The gateway endpoint is invalid.'
    }

    Remove-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-WireGuard-Endpoint' -ErrorAction SilentlyContinue
    New-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-WireGuard-Endpoint' -DisplayName 'FREEDOM VPN WireGuard endpoint' -Direction Outbound -Action Allow -Enabled True -Profile Any -Program $WireGuardExe -Protocol UDP -RemoteAddress $GatewayAddress -RemotePort $GatewayPort | Out-Null

    Ensure-Rule 'FREEDOM-DHCPv4' {
        New-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-DHCPv4' -DisplayName 'FREEDOM VPN DHCPv4' -Direction Outbound -Action Allow -Enabled True -Profile Any -Program "$env:SystemRoot\System32\svchost.exe" -Service Dhcp -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null
    }
    Ensure-Rule 'FREEDOM-DHCPv6' {
        New-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-DHCPv6' -DisplayName 'FREEDOM VPN DHCPv6' -Direction Outbound -Action Allow -Enabled True -Profile Any -Program "$env:SystemRoot\System32\svchost.exe" -Service Dhcp -Protocol UDP -LocalPort 546 -RemotePort 547 | Out-Null
    }
    Ensure-Rule 'FREEDOM-NDP' {
        New-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-NDP' -DisplayName 'FREEDOM VPN IPv6 NDP' -Direction Outbound -Action Allow -Enabled True -Profile Any -Protocol ICMPv6 -IcmpType 133,134,135,136 | Out-Null
    }
}

function Ensure-OutboundBlocked {
    Set-NetFirewallProfile -PolicyStore PersistentStore -Profile Domain,Private,Public -DefaultOutboundAction Block
    $active = Get-ActiveProfiles
    foreach ($profile in $active) {
        if ([string]$profile.DefaultOutboundAction -ne 'Block') { throw "Outbound blocking is not effective for profile $($profile.Name)." }
    }
}

function Verify-Rule($name) {
    $rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $rule -or [string]$rule.Enabled -ne 'True' -or [string]$rule.Direction -ne 'Outbound' -or [string]$rule.Action -ne 'Allow') {
        throw "Required FREEDOM firewall rule $name is not active."
    }
}

function Remove-FreedomRules {
    foreach ($name in $RuleNames) {
        $existing = Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $existing) {
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction Stop
        }
    }
    foreach ($name in $RuleNames) {
        $remaining = Get-NetFirewallRule -PolicyStore ActiveStore -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $remaining) {
            throw "FREEDOM firewall rule $name could not be removed."
        }
    }
}

function Restore-OriginalPolicy($state) {
    foreach ($profile in $state.Profiles) {
        Set-NetFirewallProfile -PolicyStore PersistentStore -Profile $profile.Name -DefaultOutboundAction ([string]$profile.DefaultOutboundAction)
    }
    $active = Get-ActiveProfiles
    foreach ($saved in $state.Profiles) {
        $current = $active | Where-Object { $_.Name -eq $saved.Name }
        if ($null -eq $current -or [string]$current.DefaultOutboundAction -ne [string]$saved.DefaultOutboundAction) {
            throw "Unable to restore outbound policy for profile $($saved.Name)."
        }
    }
}

switch ($Action) {
    'Enable' {
        $createdState = $false
        if (Test-Path -LiteralPath $StatePath -PathType Leaf) {
            $state = Read-State
            if ($state.Mode -ne 'Active') { throw 'A firewall restore is pending; complete recovery before reconnecting.' }
        } else {
            $profiles = Get-ActiveProfiles
            $state = [pscustomobject]@{
                SchemaVersion = 1
                Mode = 'Active'
                Profiles = @(
                    $profiles | ForEach-Object {
                        [pscustomobject]@{
                            Name = [string]$_.Name
                            DefaultOutboundAction = [string]$_.DefaultOutboundAction
                        }
                    }
                )
            }
            $stateDirectory = Split-Path -Parent $StatePath
            if (-not (Test-Path -LiteralPath $stateDirectory -PathType Container)) { throw 'Protected FREEDOM state directory is missing.' }
            Write-State $state
            $createdState = $true
        }

        try {
            Ensure-BaseRules
            Ensure-OutboundBlocked
            Verify-Rule 'FREEDOM-WireGuard-Endpoint'
            Verify-Rule 'FREEDOM-DHCPv4'
            Verify-Rule 'FREEDOM-DHCPv6'
            Verify-Rule 'FREEDOM-NDP'
            Write-Output 'OK'
        } catch {
            if ($createdState) {
                try {
                    Remove-FreedomRules
                    Restore-OriginalPolicy $state
                    Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue
                } catch {
                    # Keep the snapshot if rollback is incomplete so recovery can restore the original policy later.
                }
            }
            throw
        }
    }

    'AllowTunnel' {
        $state = Read-State
        if ($state.Mode -ne 'Active') { throw 'The firewall guard is not in the active state.' }
        if ([string]::IsNullOrWhiteSpace($TunnelAlias) -or $TunnelAlias -notmatch '^[A-Za-z0-9_-]{1,32}$') { throw 'The tunnel interface alias is invalid.' }
        Ensure-OutboundBlocked
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-Tunnel-Allow' -ErrorAction SilentlyContinue
        New-NetFirewallRule -PolicyStore PersistentStore -Name 'FREEDOM-Tunnel-Allow' -DisplayName 'FREEDOM VPN tunnel interface' -Direction Outbound -Action Allow -Enabled True -Profile Any -InterfaceAlias $TunnelAlias | Out-Null
        Verify-Rule 'FREEDOM-Tunnel-Allow'
        Write-Output 'OK'
    }

    'Verify' {
        $state = Read-State
        if ($state.Mode -ne 'Active') { throw 'The firewall guard is not in the active state.' }
        Ensure-OutboundBlocked
        Verify-Rule 'FREEDOM-WireGuard-Endpoint'
        Verify-Rule 'FREEDOM-DHCPv4'
        Verify-Rule 'FREEDOM-DHCPv6'
        Verify-Rule 'FREEDOM-NDP'
        Verify-Rule 'FREEDOM-Tunnel-Allow'
        Write-Output 'OK'
    }

    'Restore' {
        $state = Read-State
        $state.Mode = 'RestorePending'
        Write-State $state
        Remove-FreedomRules
        Restore-OriginalPolicy $state
        Remove-Item -LiteralPath $StatePath -Force
        Write-Output 'OK'
    }
}
