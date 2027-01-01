# Client Provisioning and Signed Leases

## Purpose

A client must never send its WireGuard private key to the control plane or
gateway. The client generates its keypair locally. The public key is submitted
for peer registration; the control plane returns a signed lease assigning the
client to one gateway and one IPv4/IPv6 address pair.

## Lease contents

Schema version 1 includes:

- A monotonically increasing per-client sequence number.
- Gateway ID.
- Canonical Base64 client public key.
- Assigned IPv4 and IPv6 host addresses.
- Issue and expiry Unix timestamps.

The lease does not contain a private key, account password, browsing history,
DNS query history, or destination metadata. The current maximum lease lifetime
is 24 hours.

## Client verification

The client must verify all of the following before starting a tunnel:

1. Ed25519 signature against a separately pinned provisioning public key.
2. Canonical envelope and payload encoding, with strict schema parsing.
3. Lease expiry, issue-time skew, and maximum lifetime.
4. Sequence number against protected local state bound to the client public key.
5. Exact match between the lease's client public key and the public key derived
   from the locally held private key.
6. Gateway ID exists in the already signature-verified gateway directory.
7. Assigned IPv4 and IPv6 addresses are usable host addresses inside that
   gateway's signed client subnets and are not the gateway's own resolver
   addresses.

The Windows runtime persists the lease sequence before returning a verified
lease. Tunnel startup and resume APIs require a `VerifiedClientLease`, not
arbitrary caller-supplied addresses.

## Control-plane requirements

The control plane is not implemented yet. When built, it must:

- Authenticate gateway operators and protect gateway provisioning credentials.
- Accept client public keys only; never request or accept client private keys.
- Allocate addresses atomically without collisions.
- Add the peer to the gateway using the root-only peer management mechanism.
- Issue a signed lease only after peer provisioning succeeds.
- Persist each client's lease sequence before issuing the next lease.
- Keep online lease-signing keys separate from the offline gateway-directory
  root key, rotate them deliberately, and publish their trust roots through
  signed application releases.
- Apply abuse controls without collecting browsing or DNS histories.
- Avoid logging client public keys, assigned addresses, or registration tokens
  unless an explicit operational requirement and retention policy justify it.

## Current limitations

The repository implements the lease data model, signing helper, verification,
address checks, and Windows-side sequence persistence. It does not yet include
the online control-plane API, client registration UI, production provisioning
trust root, address-allocation database, or a deployed gateway fleet. The
Windows service still rejects Connect with `NotConfigured`.
