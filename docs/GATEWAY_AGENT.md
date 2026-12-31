# Signed Gateway Agent

## Current implementation

The Linux gateway agent:

- Polls a configured HTTPS control-plane endpoint.
- Uses a per-gateway bearer token stored in a root-only file.
- Rejects HTTP, embedded URL credentials, query strings, and redirects.
- Verifies Ed25519 command signatures against a pinned command public key.
- Checks command expiry, gateway ID, command ID format, and a monotonic per-gateway sequence.
- Applies only typed peer add/remove actions; it never accepts shell commands or arbitrary WireGuard configuration.
- Invokes the idempotent `freedom-peerctl` helper, which validates peer keys,
  address families, subnet membership, address uniqueness, and registry permissions.
- Persists the last applied command ID and sequence in a root-only state file.
- Retries polling and acknowledgements without logging peer keys, addresses,
  bearer tokens, or traffic metadata.

The Ansible template installs the agent as root with a restricted systemd
capability set, a read-only system filesystem except the peer registry and
agent state directories, remote network access limited to the required
address families, and automatic restart on failure.

## Command format

A command is a signed JSON envelope containing a canonical Base64 payload.
The payload includes:

- Schema version.
- Unique lowercase hexadecimal command ID.
- Monotonic sequence number for the gateway.
- Gateway ID.
- Issue and expiry timestamps (maximum lifetime 10 minutes).
- A typed `add_peer` or `remove_peer` action.

Add commands carry only the client public key and assigned IPv4/IPv6 host
routes. The agent verifies the command before invoking the peer helper. The
client private key never reaches the gateway.

## Replay and retry behavior

Peer operations are idempotent. The agent persists the command sequence and
ID after applying a command and before acknowledging it. If it crashes after
applying the peer change but before persisting state, replaying the same
command safely repeats the operation. If it crashes after persisting state
but before acknowledgement, it recognizes the same sequence and command ID
and sends the acknowledgement again without reapplying the change.

A sequence gap or rollback is rejected. The control plane must deliver
commands in order and must not issue the next sequence until the previous
command has been acknowledged or explicitly resolved.

## Control-plane contract

The agent expects:

- `GET /v1/gateways/{gateway_id}/commands` — a signed command envelope, or
  HTTP 204 when no command is queued.
- `POST /v1/gateways/{gateway_id}/commands/{command_id}/ack` — JSON containing
  the sequence and a result of `applied` or `failed`.

The API server, database, token issuance/rotation, command-signing key
management, and operational deployment are not yet implemented. Therefore
the agent is not currently usable against a live FREEDOM control plane.
Do not enable it against an untrusted or placeholder endpoint.
