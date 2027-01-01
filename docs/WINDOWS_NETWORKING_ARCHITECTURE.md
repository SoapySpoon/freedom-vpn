# Windows Networking Architecture

## Status

Design and policy-model stage. This document describes intended behavior,
not an implemented Windows networking service.

## Component boundaries

- The desktop application runs without administrator privileges.
- The core library contains platform-independent connection policy.
- The Windows platform crate models Windows-specific protection policy and
  enforces legal transitions in an in-memory lifecycle state machine.
- A future privileged Windows service will be the only component permitted
  to modify system routes, DNS configuration, firewall policy, or tunnel state.

The desktop application must not receive unrestricted administrative access.

## Startup policy

1. Validate the local configuration and reject unsupported or malformed values.
2. Prepare a restrictive firewall policy before starting the tunnel.
3. Keep ordinary traffic blocked.
4. Establish the WireGuard tunnel.
5. Verify the connected peer against the configured gateway identity.
6. Verify routing and DNS behavior.
7. Verify IPv4 and IPv6 protection.
8. Confirm endpoint reachability and tunnel health.
9. Enter the protected state only after every required check passes.

The official WireGuard for Windows tunnel service can install its native WFP
kill switch for a single-peer full-tunnel configuration. FREEDOM's generated
configuration is shaped to meet that documented condition and the runtime
checks the active peer's full-tunnel AllowedIPs and recent handshake. The
policy model represents the intended ordering and requires an explicit
successful gateway-identity check. Its lifecycle state machine requires the sequence
Stopped → Starting → Verifying → RunningProtected. It rejects attempts to
complete verification from any other state. Failed verification returns a block-and-teardown plan and remains in Blocking
until the service worker confirms those operations; runtime failure follows
the same pattern before it can enter FailedClosed.

These are in-memory policy decisions only. They do not execute operating-system
operations or authenticate a real WireGuard peer.

## Failure policy

If verification fails or the tunnel becomes unhealthy:

1. Keep traffic blocked.
2. Tear down or recover the tunnel as appropriate.
3. Do not silently fall back to an unprotected connection.
4. Report an honest failure state to the user.

The lifecycle model requires a Blocking phase before a runtime failure can be
marked FailedClosed, and before a normal disconnect can finish. The real
service must only complete these transitions after verifying that the
corresponding firewall and tunnel operations succeeded.

WireGuard's native WFP filters are held in a dynamic session and are removed
when the tunnel service exits. The repository now includes a separate
persistent Windows Firewall outbound-block guard and emergency recovery
script intended to cover service crashes and restart gaps. This implementation
has not yet been run on Windows; its effective policy, crash persistence, and
recovery behavior must be verified before production use.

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

- Tunnel health and cryptographic peer identity against trusted configuration.
- Route correctness, including default-route and split-tunnel policy.
- DNS behavior and resolver changes.
- IPv4 and IPv6 leak protection.
- Firewall policy enforcement and persistence during service failure.
- Endpoint reachability, failure handling, and recovery behavior.

A successful tunnel handshake alone is not proof of complete protection.
A reachable endpoint alone is not proof of authenticated gateway identity.

## Current limitations

This crate is an unprivileged policy model. It does not yet:

- Verify the persistent FREEDOM firewall guard against real Windows Firewall profiles, service crashes, and reboot.
- Create FREEDOM's own Windows service host and authenticated IPC transport.
- Verify WireGuard adapter creation and lifecycle on supported Windows versions.
- Authenticate a live gateway or inspect a live tunnel.
- Change routes or DNS settings.
- Guarantee leak prevention on a real machine.

These capabilities require separate implementation and security testing.
