# FREEDOM VPN Control Plane

## Status

The repository now contains a self-hosted control-plane binary with a SQLite
store, proof-of-work registration, address allocation, a signed gateway
command queue, client lease issuance, and client revocation. It has not yet
been deployed, load-tested, or security-audited. The Windows client does not
yet implement the complete registration and lease-fetch workflow.

The service binds only to loopback because it does not terminate TLS itself.
Expose it through a correctly configured HTTPS reverse proxy.

## Build

On a Linux server or Linux build host:

```sh
cargo build --release -p freedom-control-plane --bin freedom-control-plane --bin freedom-keygen
```

The resulting binaries are:

- `target/release/freedom-control-plane`
- `target/release/freedom-keygen`

Install the service binary as `/usr/local/sbin/freedom-control-plane`.
Keep the key-generation utility on a trusted key-management machine.

## Signing keys

Generate three independent Ed25519 keypairs in a private directory:

```sh
install -d -m 0700 "$HOME/freedom-keys"
cargo run --release -p freedom-control-plane --bin freedom-keygen -- "$HOME/freedom-keys"
```

The tool creates:

- `directory-root.seed` and `directory-root.pub`
- `lease-signing.seed` and `lease-signing.pub`
- `gateway-command.seed` and `gateway-command.pub`

All files are created with mode 0600. Keep `directory-root.seed` offline and
use it only with the offline directory signer. Copy only its public key to
the control plane and client release process. The lease and gateway-command
seeds are online signing keys; install them only on the control-plane host,
owned by its dedicated service user. The gateway agent receives only
`gateway-command.pub`. The Windows client must pin the lease-signing public
key in an authenticated application release before accepting leases.

Never commit any seed, bearer token, registration token, or private key.

## Gateway authentication

Generate a unique high-entropy token for each gateway, for example:

```sh
openssl rand -hex 32
```

Place the raw token in Ansible Vault as
`vault_freedom_gateway_agent_token`. Configure the exact token's SHA-256
hex digest in `gateway-tokens.toml`:

```sh
printf '%s' "$TOKEN" | sha256sum
```

The control plane stores only the digest. The gateway agent stores the raw
token in a root-only file. Use a different token for every gateway and rotate
tokens deliberately.

## Installation layout

Create a dedicated unprivileged service account and private directories:

- `/etc/freedom-control-plane` — owner `freedom-control-plane`, mode 0700.
- `/var/lib/freedom-control-plane` — owner `freedom-control-plane`, mode 0700.

Install the example configuration as
`/etc/freedom-control-plane/control-plane.toml`, the token hash map as
`gateway-tokens.toml`, the signed directory envelope as `directory.json`,
and the two online signing seed files. All files must be owned by the service
user and mode 0600. The config example is
[control-plane.example.toml](control-plane.example.toml); the token map example
is [gateway-tokens.example.toml](gateway-tokens.example.toml).

Install [freedom-control-plane.service](freedom-control-plane.service) as
`/etc/systemd/system/freedom-control-plane.service`, then enable it. The
service has no Linux capabilities and can write only to its private database
directory.

## HTTPS reverse proxy

Use a reverse proxy such as Caddy to terminate TLS and forward requests to
`127.0.0.1:8080`. The example
[Caddyfile](Caddyfile.example) disables access logging because request paths,
registration tokens, and gateway identifiers should not be retained in
ordinary access logs. Keep proxy error logs free of authorization headers and
request bodies. Do not expose the loopback service directly.

## API

- `GET /health` — liveness response.
- `GET /v1/directory` — current signed gateway directory.
- `GET /v1/challenges` — one-time proof-of-work challenge.
- `POST /v1/register` — register a WireGuard public key and queue peer setup.
- `POST /v1/lease` — retrieve a signed lease using the registration bearer token.
- `POST /v1/revoke` — queue peer removal.
- `GET /v1/gateways/{gateway_id}/commands` — authenticated gateway-agent poll.
- `POST /v1/gateways/{gateway_id}/commands/{command_id}/ack` — gateway acknowledgement.

Registration requires a one-time challenge. The client hashes the raw 32-byte
nonce followed by its ASCII solution with SHA-256 and finds a digest with the
advertised number of leading zero bits. The challenge expires and is consumed
on the first registration attempt. This raises the cost of automated abuse;
it is not a complete Sybil or denial-of-service defense.

The registration response returns a random 256-bit bearer token once. The
client must protect it locally (the planned Windows integration uses DPAPI).
The control plane stores only its SHA-256 digest. It issues a signed client
lease only after the gateway agent acknowledges peer installation.

## Data minimization

The control plane does not store source IP addresses, DNS queries, browsing
history, or traffic destinations. It necessarily retains an active client's
WireGuard public key, assigned tunnel addresses, gateway ID, and registration
token hash while the peer is active. After successful revocation, the peer
record and queued command data are deleted. Minimal command receipts are
retained for up to seven days for idempotent acknowledgement retries.
SQLite secure-delete and WAL checkpointing are enabled, but filesystem,
backup, snapshot, and storage-device retention must also be configured by the
operator.

This is not a claim of anonymity. The gateway can observe connected peer
public keys and assigned tunnel addresses, and the exit gateway can observe
destination metadata.

## Operational limitations

- No control-plane deployment automation, monitoring, backup/restore
  procedures, abuse-response workflow, or independent security audit exists yet.
- The Windows application does not yet automate registration, store the
  registration token, fetch directories/leases, or drive the service lifecycle.
- Gateway tokens and signing keys require an operator-managed rotation process.
- The reverse proxy must enforce HTTPS and must not log credentials or bodies.
- Production use requires load testing, fault injection, database recovery
  testing, external review, and real gateway/client integration testing.
