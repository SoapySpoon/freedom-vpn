# Windows Networking Architecture

## Status

Design and policy-model stage. This document describes intended behavior,
not an implemented Windows networking service.

## Component boundaries

- The desktop application runs without administrator privileges.
- The core library contains platform-independent connection policy.
- The Windows platform crate models Windows-specific protection policy.
- A future privileged Windows service will be the only component permitted
  to modify system routes, DNS configuration, firewall policy, or tunnel state.

The desktop application must not receive unrestricted administrative access.

## Startup policy

1. Validate configuration and gateway identity.
2. Prepare a restrictive firewall policy.
3. Keep ordinary traffic blocked.
4. Establish the WireGuard tunnel.
5. Verify routing.
6. Verify DNS behavior.
7. Verify IPv6 protection.
8. Enter the protected state only after every required check passes.

The current Rust policy model represents this sequence. It does not execute
these operating-system operations.

## Failure policy

If verification fails or the tunnel becomes unhealthy:

1. Keep traffic blocked.
2. Tear down or recover the tunnel as appropriate.
3. Do not silently fall back to an unprotected connection.
4. Report an honest failure state to the user.

Recovery must be designed and tested before live firewall integration.
A broken service must not leave the user permanently without a safe,
documented recovery path.

## WireGuard integration

FREEDOM VPN should use maintained WireGuard implementations and supported
Windows components. It must not implement custom cryptography or invent
a replacement VPN protocol.

The project must review licensing, distribution, update integrity,
and compatibility before selecting specific binaries or libraries.

## Secret handling

- Private keys remain on the user's device.
- Secrets must never appear in logs or diagnostic reports.
- Configuration and key storage require appropriate Windows access controls.
- The control plane must not receive users' private keys or browsing history.

## Verification requirements

Before a connection can be described as protected, implementation and
integration tests must verify:

- Tunnel health and peer identity.
- Route correctness.
- DNS behavior.
- IPv4 and IPv6 leak protection.
- Firewall policy enforcement.
- Failure and recovery behavior.

A successful tunnel handshake alone is not proof of complete protection.

## Current limitations

This crate is an unprivileged policy model. It does not yet:

- Install or configure Windows Firewall rules.
- Create a Windows service.
- Install or configure a WireGuard adapter.
- Change routes or DNS settings.
- Guarantee leak prevention on a real machine.

These capabilities require separate implementation and security testing.
