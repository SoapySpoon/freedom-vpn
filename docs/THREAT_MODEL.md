# Threat Model

## Status and assurance

This is an initial design threat model, not evidence that the intended
protections are currently implemented. FREEDOM VPN is experimental. It has no
production gateway network, live Windows tunnel service, verified kill
switch, or independent security audit. Do not rely on it for sensitive
activity.

The repository includes configuration validation, signed-directory
verification against a caller-supplied key, typed IPC framing, and in-memory
private-key handling. Production trust-root provisioning, Windows enforcement,
and persistent key protection remain unimplemented.

## Security goals

When the full system is implemented and verified, FREEDOM VPN aims to:

- Protect traffic between the client and VPN gateway from passive observers
  on untrusted local networks.
- Reduce what the access ISP can infer about destination IPs and application
  traffic carried through the VPN.
- Prevent accidental DNS, IPv4, IPv6, and route leakage when the tunnel or
  privileged service fails.
- Authenticate gateway configuration and prevent unauthorized directory
  modification or rollback.
- Keep client private keys local and minimize operational data collection.

These are goals, not current product guarantees.

## Assets

- Client WireGuard private key and any key-encryption material.
- Gateway public keys, trusted directory roots, and accepted directory sequence.
- Tunnel traffic and routing state.
- DNS requests and resolver configuration.
- Client configuration and service authorization policy.
- Software update metadata and installed binaries.
- Diagnostic data, which must not contain secrets or browsing activity.

## Adversaries and in-scope threats

- Passive observers on public Wi-Fi or local networks.
- An ISP observing traffic between the client and VPN entry.
- Unprivileged local processes attempting to control the privileged service.
- An attacker modifying or replaying gateway-directory data.
- A malicious or compromised gateway operator.
- Accidental service, tunnel, DNS, routing, or firewall failure.

## Out of scope or only partially mitigated

- Malware, a compromised operating system, kernel compromise, or an attacker
  with local administrator privileges.
- Browser cookies, account logins, browser fingerprinting, GPS, and
  information voluntarily disclosed.
- A malicious VPN exit observing destination metadata and application traffic
  that is not protected by end-to-end encryption.
- Global passive observers correlating traffic entering and leaving the VPN.
- Legal or physical coercion of a user or infrastructure operator.
- Traffic analysis based on packet timing and volume.

A VPN does not make a user absolutely anonymous and does not make unsafe
browsing, malware, or account identification disappear.

## Trust boundaries

1. **Desktop application:** unprivileged; may request only typed, bounded
   operations. It must not directly change privileged networking state.
2. **Windows networking service:** future narrow privileged component. It
   must authenticate its IPC caller, validate every request, and exclusively
   own firewall, route, DNS, and tunnel operations.
3. **Gateway directory:** signed data verified against a trust root that must
   be provisioned securely. A public key supplied by an arbitrary caller is
   not itself a trust anchor.
4. **Entry gateway:** can observe the client's source IP and connection timing.
5. **Exit gateway:** can observe destination metadata and any application
   traffic not protected by end-to-end encryption.
6. **Control plane:** must not receive client private keys or browsing history.
7. **Update infrastructure:** must not be able to install unsigned or
   rollback-vulnerable client code.

## Security invariants

- Never equate an active tunnel or successful handshake with complete
  leak protection.
- Never display Protected until tunnel, gateway identity, routing, DNS,
  IPv6, endpoint, and firewall checks required by the platform have passed.
- No plaintext fallback on tunnel or verification failure.
- Firewall restrictions must be active before tunnel startup and remain in
  force during failure and recovery.
- Keep client private keys local; never place them in IPC or logs.
- Treat configuration, IPC messages, and gateway-directory bytes as
  untrusted input.
- Reject unknown configuration/protocol fields and oversized IPC frames.
- Signed-directory rollback protection is only effective if the accepted
  sequence is stored in protected durable local state.
- On uncertainty or failure, block traffic rather than silently bypassing
  the tunnel, while retaining a documented user recovery path.
- Minimize logs and document every retained field and retention period.

## Known implementation gaps

- No production trust-root distribution, delegated key rotation, or emergency
  signing-key revocation.
- No persistent rollback-state storage.
- No secure private-key generation or integrated end-to-end private-key lifecycle. DPAPI configuration encryption and ACL-restricted storage primitives exist but are not yet connected to a FREEDOM service host.
- No Windows named-pipe ACL or caller authentication implementation.
- The official WireGuard CLI runtime path is implemented but not yet verified on Windows.
- WireGuard's native WFP kill switch is dynamic-session scoped and does not
  survive tunnel-service process exit. A separate persistent Windows Firewall
  guard is implemented in the repository but has not yet been verified on a
  real Windows system or through crash/reboot fault injection.
- No FREEDOM Windows service host or authenticated IPC. Route/DNS verification
  and end-to-end IPv4/IPv6 leak protection remain unimplemented.
- No signed updater or independent security review.

## Verification requirements

Before making production claims, test on supported Windows versions with
real network adapters and fault injection. Cover tunnel interruption,
service crash, reboot, sleep/resume, network changes, IPv4/IPv6, DNS changes,
gateway identity mismatch, directory rollback, unauthorized IPC clients,
upgrade failure, uninstall, and recovery.

Independent security review is required before a production release.
