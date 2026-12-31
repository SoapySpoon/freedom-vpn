# WireGuard Configuration Generation

## Status

The freedom-wireguard-config crate generates a minimal full-tunnel WireGuard
configuration from a validated ClientConfig, a locally held PrivateKey, and
provisioned interface addresses. The output is held in a Zeroizing<String>.
The Windows storage crate can encrypt that output as a WireGuard-compatible
DPAPI blob and write it beneath ProgramData with a protected DACL.

This does not start WireGuard, provision client addresses, create a Windows
service, or enforce firewall and route policy. The generated configuration
has not yet been tested against a pinned official WireGuard for Windows
release.

## Generated policy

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
