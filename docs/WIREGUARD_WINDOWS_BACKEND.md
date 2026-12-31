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

These are documented integration capabilities, not yet implemented by
FREEDOM VPN. The exact command-line behavior, service account, DPAPI scope,
configuration permissions, status reporting, and uninstall behavior must be
verified against a pinned release before integration.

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
7. Select and document the DPAPI protection scope based on the actual service
   identity; do not assume user scope and machine scope are interchangeable.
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

Evaluation only. FREEDOM VPN does not yet invoke wireguard.exe, install a
WireGuard tunnel service, generate .conf.dpapi files, or enforce a Windows
kill switch.
