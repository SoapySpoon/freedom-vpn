# WireGuard Configuration Generation

## Status

The freedom-wireguard-config crate generates a minimal full-tunnel WireGuard
configuration from a validated ClientConfig, a locally held PrivateKey, and
provisioned interface addresses. The output is held in a Zeroizing<String>.
The Windows storage crate can encrypt that output as a WireGuard-compatible
DPAPI blob and write it beneath ProgramData with a protected DACL.

The generator alone does not start WireGuard or provision client addresses.
Separate Windows runtime and firewall crates now orchestrate tunnel-service
installation and a persistent outbound block, but that code has not yet been
run on Windows. The generated configuration has not been tested against a
pinned official WireGuard for Windows release.

## Generated policy

The generator writes exactly one peer and both default routes:
- 0.0.0.0/0
- ::/0

It does not emit a Table = off directive. This matches the documented
WireGuard for Windows native kill-switch activation conditions: one peer with
an AllowedIPs /0 route, with the normal routing table behavior. The runtime
also queries wg.exe and rejects any active tunnel that does not report exactly
one peer with both default routes.

The native WireGuard kill switch installs Windows Filtering Platform rules
that allow the tunnel, configured DNS, loopback, DHCP, and IPv6 NDP while
blocking other traffic. This behavior is provided by WireGuard for Windows,
not custom FREEDOM firewall code. See
https://github.com/WireGuard/wireguard-windows/blob/master/docs/netquirk.md
and
https://github.com/WireGuard/wireguard-windows/blob/master/tunnel/firewall/blocker.go.

**Important limitation:** WireGuard's current implementation creates a
dynamic WFP session. Those filters are removed when the tunnel service shuts
down or its process exits. This does not provide an independent persistent
kill switch across a service crash. FREEDOM now includes a separate persistent outbound-block guard intended to
cover this gap. Its persistence and interaction with WireGuard must pass
real-machine fault-injection tests before complete fail-closed protection can
be claimed.

The generator writes only:
- Interface private key.
- Interface addresses.
- DNS server addresses.
- MTU.
- Peer public key.
- Full-tunnel AllowedIPs for IPv4 and IPv6.
- Gateway endpoint.
- Persistent keepalive.

It does not emit PreUp, PostUp, PreDown, PostDown, custom scripts, arbitrary
routes, or user-supplied command execution.

## Validation

- The client configuration must pass the shared configuration validator.
- The selected gateway ID must exist in that configuration.
- DNS server entries must be valid unicast IP literals and cannot be
  unspecified, multicast, or loopback addresses.
- At least one IPv4 and one IPv6 interface address are required.
- Interface addresses must have valid prefixes, cannot be unspecified,
  multicast, loopback, or duplicated.
- MTU must be between 1280 and 9000 bytes; default is 1420.
- Full-tunnel routes include both 0.0.0.0/0 and ::/0.

Requiring both address families prevents silently constructing an IPv4-only
interface while the policy expects IPv6 to be handled. The Windows firewall
must still block any address family that the tunnel cannot safely carry.

## Secret handling

The generator does not implement key generation. It accepts the PrivateKey
wrapper, creates a temporary Base64 representation in zeroizing memory, and
returns the full configuration in a zeroizing buffer. The caller should pass
the bytes directly to ProtectedConfigStore::write_wireguard_config and drop
the generated configuration promptly.

Do not print, serialize, log, or persist the plaintext configuration. The
DPAPI blob is protected for the Local System account; the privileged service
must run under that identity for compatibility with the official WireGuard
tunnel service.

## Provisioning still required

A trusted control plane must allocate client IPv4/IPv6 addresses and DNS
settings, associate the client's public key with the account/device policy,
and deliver gateway configuration through the authenticated signed directory
or another authenticated provisioning channel. No such production control
plane currently exists.
