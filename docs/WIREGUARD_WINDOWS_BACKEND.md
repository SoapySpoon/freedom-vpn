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

A full-tunnel WireGuard configuration is not, by itself, proof of a kill
switch. The implementation must ensure that firewall restrictions are
installed before tunnel startup, that the gateway endpoint remains reachable
through a narrowly scoped exception, and that non-tunnel traffic stays
blocked during tunnel failure and service shutdown.

Do not rely on a UI checkbox or an undocumented assumption about backend
firewall behavior. Inspect the actual Windows Filtering Platform / firewall
policy and verify it with fault-injection tests.

## Current status

The repository now contains code to generate a full-tunnel configuration,
store it as a DPAPI blob under a restricted ProgramData DACL, invoke
wireguard.exe to install/uninstall the tunnel service, and query wg.exe for a
recent handshake from the expected peer. This code has not yet been compiled
or run on a real Windows machine, and interoperability with a pinned official
WireGuard release is not yet verified.

The runtime does not install or verify a Windows kill switch, routes, DNS
behavior, or IPv4/IPv6 leak protection. It must not be used as a standalone
VPN client or report Protected until those controls exist and are tested.
