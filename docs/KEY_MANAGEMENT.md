# Client Key Management

## Key generation

The Windows runtime generates WireGuard client keypairs through the official
`wg.exe genkey` and `wg.exe pubkey` commands. FREEDOM does not implement
Curve25519 or any other cryptographic primitive itself.

The private key is parsed into a non-printable `PrivateKey` wrapper. Its
owned bytes are zeroized on drop. Temporary Base64 text and the process output
buffer are also held in zeroizing memory. The public key is a separate
non-secret type suitable for registration with the gateway control plane.

## Persistence

The private key is included in the generated WireGuard interface configuration.
The configuration is encrypted with Windows DPAPI and written as a
WireGuard-compatible `.conf.dpapi` file beneath the ACL-restricted
ProgramData directory.

The intended encryption and decryption identity is Local System, matching the
official WireGuard tunnel service. The persistent firewall guard refuses to
run unless its caller is Local System. The Windows service host and named-pipe transport now exist, but the host is
not yet integrated with key generation, signed provisioning, or tunnel lifecycle.

## Privacy rules

- Never send a client private key to the control plane or gateway.
- Only the public key may be registered with a gateway.
- Never put private keys in IPC messages, logs, command-line arguments,
  crash reports, or plaintext files.
- Do not derive or store stable user identifiers from private keys.
- Key rotation and revocation must be supported by future provisioning
  infrastructure without retaining old private keys longer than necessary.

## Remaining work

The key-generation code, DPAPI configuration storage, and a Local System
DPAPI recovery path for the private key exist. The recovered key is returned
only in the zeroizing `PrivateKey` wrapper. End-to-end provisioning, durable
key rotation, revocation, and service-host integration remain incomplete. The DPAPI blob
format must still be verified against a pinned official WireGuard Windows
release.
