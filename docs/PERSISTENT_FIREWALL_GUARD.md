# Persistent Windows Firewall Guard

## Purpose

The official WireGuard for Windows tunnel service installs a native WFP
kill switch for a single-peer full-tunnel configuration. Those filters are
held in a dynamic WFP session and are removed when the tunnel service process
exits. FREEDOM therefore adds a separate persistent Windows Defender Firewall
outbound block as a crash-safety layer.

The guard is stored in the Windows PersistentStore and survives FREEDOM
process exit, WireGuard tunnel-service exit, and reboot. The guard is not
considered production-ready until its interaction with the native WireGuard
WFP filters and real Windows firewall profiles has been tested.

## Activation sequence

1. Run the FREEDOM service as Local System.
2. Ensure Windows Defender Firewall service is running and all three profiles
   are enabled.
3. Snapshot each active profile's original DefaultOutboundAction in a
   protected ProgramData state file.
4. Add a narrow UDP allow-rule for the official WireGuard executable to the
   configured IP-literal gateway endpoint.
5. Add DHCPv4, DHCPv6, and IPv6 Neighbor Discovery control-plane exceptions.
6. Set Domain, Private, and Public profile DefaultOutboundAction to Block.
7. Verify the effective ActiveStore policy and each required rule.
8. Install the WireGuard tunnel service from its DPAPI-encrypted config.
9. Verify the active tunnel has exactly one peer with 0.0.0.0/0 and ::/0 and
   a recent handshake from the configured peer key.
10. Add an outbound allow-rule for the WireGuard tunnel interface alias.
11. Verify the persistent block and all allow-rules before reporting the
    firewall guard ready.

Until step 10, ordinary application traffic remains blocked. The interface
allow-rule is added only after the tunnel interface exists and the expected
peer handshake has been verified.

## Allowed traffic

- WireGuard UDP traffic from the official wireguard.exe process to the
  configured gateway endpoint only.
- DHCPv4 and DHCPv6 control traffic from the Windows DHCP service.
- IPv6 Neighbor Discovery control messages.
- Outbound application traffic on the FREEDOM WireGuard interface only.
- Loopback traffic handled by Windows Firewall's normal loopback behavior.

WireGuard's native WFP kill switch additionally restricts traffic to the
tunnel and configured DNS servers while the tunnel service is running.

## Failure behavior

- If Windows Firewall is disabled, unavailable, or cannot enforce the
  outbound block, tunnel startup must not continue.
- If the gateway allow-rule cannot be created, the tunnel must not start.
- If the tunnel interface rule cannot be created or verified, tear down the
  tunnel and restore the saved policy only after teardown is confirmed.
- If tunnel teardown is uncertain, retain the persistent outbound block.
- If FREEDOM or WireGuard crashes, the persistent outbound block and endpoint
  exception remain in the Windows PersistentStore.
- If restoration fails, keep the state file and block in place for recovery.

The guard deliberately prefers temporary loss of connectivity over silently
falling back to unprotected traffic.

## Restoration

Normal disconnect order:
1. Uninstall/stop the WireGuard tunnel service.
2. Remove its encrypted configuration file.
3. Remove FREEDOM firewall allow-rules.
4. Restore each profile's saved DefaultOutboundAction.
5. Verify the effective profile values.
6. Delete the recovery snapshot only after successful verification.

The snapshot is protected by the ProgramData DACL and contains only the
original outbound policy values. It does not contain private keys or traffic
metadata.

## Emergency recovery

Run PowerShell as Administrator and execute:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\Restore-FREEDOM-Firewall.ps1
```

The recovery script stops the FREEDOM WireGuard tunnel service before
restoring the saved firewall policy. If it cannot confirm the tunnel is
stopped or the snapshot is valid, it leaves the outbound block in place.
Do not manually delete the state file to bypass recovery.

## Important limitations and test requirements

This is a Windows Firewall policy implementation, not yet a verified
production kill switch. It must be tested on supported Windows 10/11 builds
for:
- Firewall profile behavior and Group Policy interaction.
- New-NetFirewallRule support for InterfaceAlias before/after adapter creation.
- WireGuard endpoint handshake while outbound default policy is Block.
- Application traffic on the tunnel interface after the allow-rule is added.
- DNS, IPv4, IPv6, DHCP, NDP, sleep/resume, network changes, and gateway switch.
- FREEDOM process crash, WireGuard service crash, forced termination, and reboot.
- Restore behavior when the original outbound action was Allow or Block.
- Recovery from partial activation and partial restoration.

The firewall guard must refuse to operate when the effective firewall policy
cannot be controlled or verified. It must never silently claim success.
