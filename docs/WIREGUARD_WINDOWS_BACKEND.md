# Windows WireGuard Backend Evaluation

## Candidate

The preferred initial backend candidate is the official WireGuard for Windows
project, using its maintained tunnel-service and WireGuardNT components rather
than implementing WireGuard cryptography, packet processing, or a virtual
adapter in FREEDOM VPN.

Official project documentation:
- https://github.com/WireGuard/wireguard-windows
- https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md

The project documents separate tunnel services and a manager service. FREEDOM
VPN should retain its own unprivileged UI and evaluate controlling only the
official tunnel-service component, rather than embedding or reusing the
WireGuard manager UI.

## Documented integration surface

The official Windows client documents installing and uninstalling a tunnel
service through its command-line interface. It also documents a protected
configuration form with a .conf.dpapi extension, where configuration bytes
are protected with Windows DPAPI and associated with the tunnel name.

These are documented integration capabilities. The repository now contains a
narrow Windows DPAPI wrapper that uses CurrentUser scope and the tunnel name as
the DPAPI description, matching the documented WireGuard format. It has not
yet been tested for interoperability with a pinned WireGuard release. The
exact command-line behavior, service account, configuration permissions,
status reporting, and uninstall behavior must be verified before integration.

## Integration requirements

1. Pin an official release and verify its Authenticode signature, publisher,
   version, architecture, download source, and cryptographic hash.
2. Review the backend license and redistribution obligations.
3. Use a dedicated tunnel configuration generated only from validated,
   authenticated gateway data.
4. Never pass private keys through command-line arguments, environment
   variables, logs, or desktop-to-service IPC.
5. Do not leave plaintext tunnel configuration in temporary directories.
6. Protect configuration files and directories with restrictive Windows ACLs.
7. Run the configuration-encryption operation as Local System so its DPAPI
   CurrentUser scope matches the official WireGuard tunnel service identity.
   Do not substitute machine scope: the wrapper deliberately does not set
   CRYPTPROTECT_LOCAL_MACHINE.
8. Do not enable arbitrary PreUp, PostUp, PreDown, or PostDown command
   execution from untrusted configuration.
9. Treat a successful service start or WireGuard handshake as insufficient
   evidence of complete network protection.
10. Independently inspect and test firewall behavior, routes, DNS, IPv4,
    IPv6, endpoint changes, service crashes, reboot, sleep/resume, and
    uninstall/recovery.

## Kill-switch policy

WireGuard for Windows documents a native WFP kill switch when a tunnel has
exactly one peer with an AllowedIPs /0 route and normal route-table behavior.
The generated FREEDOM configuration has exactly one peer, includes both
0.0.0.0/0 and ::/0, and does not set Table = off. The runtime checks the
active peer's AllowedIPs using wg.exe before accepting the tunnel as ready.

The native rules allow WireGuard tunnel traffic, configured DNS servers,
loopback, DHCP, and IPv6 NDP while blocking other traffic. This is a strong
starting point and avoids reimplementing WireGuard's packet-filter policy.

However, the current WireGuard implementation uses a dynamic WFP session.
The WFP session is closed when the tunnel service exits, which removes those
filters. Therefore the native kill switch alone does not prove fail-closed
behavior across a tunnel-service crash. A separate persistent FREEDOM outbound-block guard and emergency recovery
script now exist in the repository. They have not yet been run on Windows;
service-recovery integration and real crash/reboot tests remain mandatory
before production claims.

Do not rely only on a successful handshake. Verify the active AllowedIPs,
the WFP filters, DNS behavior, routes, IPv4/IPv6 behavior, and service-crash
handling on real Windows systems.

## Current status

The repository now contains code to generate a full-tunnel configuration,
store it as a DPAPI blob under a restricted ProgramData DACL, invoke
wireguard.exe to install/uninstall the tunnel service, and query wg.exe for a
recent handshake from the expected peer. This code has not yet been compiled
or run on a real Windows machine, and interoperability with a pinned official
WireGuard release is not yet verified.

The runtime now attempts to install and verify the persistent Windows
Firewall outbound block and tunnel-interface allow-rule. This code has not
been run on Windows. It does not independently verify routes, DNS behavior,
or end-to-end IPv4/IPv6 leak protection. It must not be used as a standalone
VPN client or report Protected until those controls exist and are tested.
