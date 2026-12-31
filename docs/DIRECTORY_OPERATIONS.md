# Signed Gateway Directory Operations

## Schema

Directory schema version 3 contains:
- A monotonically increasing sequence number.
- Issue and expiry Unix timestamps.
- Gateway IDs, IP-literal endpoints, and WireGuard public keys.
- Each gateway's canonical IPv4/IPv6 client networks and its own IPv4/IPv6 DNS server addresses.

The client verifier checks the Ed25519 signature over a domain separator and
the exact original payload bytes, then validates the schema, timestamps,
gateway configuration, DNS addresses, and sequence number.

## Offline signing key

The Ed25519 signing seed is a raw 32-byte file. Generate it on a dedicated
offline machine:

```sh
openssl rand -out freedom-directory-root.raw 32
chmod 600 freedom-directory-root.raw
```

Derive the public key:

```sh
cargo run -p freedom-directory-signer --bin freedom-directory-pubkey -- freedom-directory-root.raw
```

Keep the private seed offline and backed up securely. Never put it on a gateway,
web server, client, or in this repository. The public key must be pinned into
the client through a separately reviewed trust-root release process. That
trust-root provisioning process is not implemented yet.

## Payload example

Replace every documentation-only address, key, and timestamp before signing. The gateway
public key must be the actual WireGuard public key, and DNS addresses must be
reachable through the corresponding VPN tunnel.

```json
{
  "schema_version": 2,
  "sequence": 1,
  "issued_at": 1800000000,
  "expires_at": 1800600000,
  "gateways": [
    {
      "id": "gateway-example",
      "name": "Example gateway",
      "endpoint": "198.51.100.10:51820",
      "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
      "client_ipv4_network": "10.8.0.0/24",
      "client_ipv6_prefix": "fd00:8::/64",
      "server_ipv4_address": "10.8.0.1",
      "server_ipv6_address": "fd00:8::1"
    }
  ]
}
```

## Sign a snapshot

The signer validates the payload and emits a JSON envelope containing the
Base64 payload and Ed25519 signature:

```sh
cargo run -p freedom-directory-signer --bin freedom-directory-sign -- directory.json freedom-directory-root.raw > directory.signed.json
```

Publish only the signed envelope over an authenticated HTTPS distribution
channel. The client must still verify the signature locally; HTTPS is not a
replacement for the signature.

## Sequence and expiry operations

- Increase sequence by exactly one for every published snapshot.
- Never reuse an old sequence, even after a rollback or server restore.
- Keep directory lifetime within the verifier's seven-day maximum.
- Keep issue time within the verifier's five-minute future-skew limit.
- Revoke compromised gateways by removing them in a new, higher-sequence
  signed snapshot.
- Rotate the signing root through a separately authenticated application
  update; do not silently replace the pinned public key.

The Windows runtime now has a protected monotonic sequence store and a
verification method that persists the accepted sequence before returning a
verified directory. This code has not yet been run on Windows. The production
trust root still must be pinned by the signed application release process.

## Current limitations

The repository contains an offline signer and client-side verifier, but no
production gateway directory, online publishing service, pinned production
root key, durable sequence store, key-rotation mechanism, or deployed gateway
fleet. No sample key or endpoint in this document is a production credential.
