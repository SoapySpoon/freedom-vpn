# FREEDOM VPN

Free, open-source, privacy-first VPN for everyone.

> **Experimental project — not a production VPN.** There is no production gateway network, live Windows tunnel service, end-to-end leak protection, or independent security audit. Do not use this project to protect sensitive activity.

## Principles

- No advertisements, subscriptions, or paid security tiers; equal core security for every user.
- No sale of user data or privileged backdoors.
- Minimize operational data and retention.
- Use established, reviewed cryptographic protocols and maintained libraries.
- Fail closed: never silently fall back to unprotected traffic.
- Publish threat models, test results, limitations, and security reports.
- Make no claims of absolute anonymity.

## Architecture

- Rust workspace with a platform-independent connection state model.
- Strict versioned configuration parsing and semantic validation.
- Ed25519-signed gateway-directory verification with expiry and sequence checks.
- Bounded, versioned client-service IPC message types, length-prefixed framing, per-connection replay checks, and a platform-independent request orchestrator.
- Redacted, non-serializable, zeroizing in-memory private-key wrapper.
- Windows runtime keypair generation through the official WireGuard tools.
- Full-tunnel WireGuard configuration generator with IPv4/IPv6 interface validation and zeroizing output buffers.
- Narrow Windows DPAPI wrapper and ACL-restricted encrypted configuration storage primitives (WireGuard interoperability not yet verified).
- Windows-first protection policy model with mandatory gateway identity verification.
- Official WireGuard tunnel-service integration code exists, but it has not yet been verified on Windows.
- A narrowly scoped privileged service is intended to own route, firewall, DNS, and tunnel changes.
- The desktop UI must not directly modify networking state.

## Current implementation

Implemented:
- Platform-independent connection state and verification model.
- Windows startup/failure policy model with fail-closed decisions.
- Strict versioned client configuration parser and semantic validation.
- Ed25519-signed gateway-directory verification, protected sequence persistence, and offline signing/public-key derivation tools.
- Signed client provisioning leases bound to a locally held public key and gateway-assigned IPv4/IPv6 addresses.
- Linux gateway agent with signed, short-lived peer commands, per-gateway replay protection, persisted command outcomes, and idempotent peer updates.
- Self-hosted Unix control-plane service with proof-of-work registration, per-gateway bearer-token authentication, persistent SQLite peer state, signed command delivery, lease issuance, revocation, and an offline signing-key utility (not deployed or production-audited).
- HTTPS control-plane client for signed-directory retrieval, proof-of-work registration, bounded response parsing, lease polling, and revocation (not yet wired into the Windows service or protected token storage).
- Ansible template for self-hosted WireGuard gateway, nftables, Unbound, and peer synchronization (not deployed or tested).
- Windows Local System service host and bounded local named-pipe IPC transport; connection requests are deliberately rejected until provisioning is configured.
- Ed25519 signed-directory verification against a caller-supplied trust root, including signature, expiry, schema, gateway, and sequence checks.
- Typed IPC request/response types, bounded JSON framing, state mapping, and constrained service-command dispatch.
- In-memory private-key wrapper with redacted Debug output and zeroization on drop.
- Windows storage primitive that applies a protected SYSTEM/Administrators DACL and stores generated DPAPI-encrypted WireGuard configuration blobs only.
- Windows runtime code that installs the official WireGuard tunnel service, checks the active peer configuration for full-tunnel IPv4/IPv6 AllowedIPs, and verifies a recent handshake against the expected peer key. Actual Windows route-table installation, DNS behavior, and end-to-end leak prevention still require real-machine testing.
- Persistent Windows Firewall outbound-block implementation with profile snapshot/restore, tunnel-only allow rules, and an emergency recovery script (not yet run on Windows).
- Generated configuration is designed to activate WireGuard for Windows' native WFP kill switch; a separate persistent outbound firewall guard is implemented in code but not yet tested.
- Dependency update configuration and cargo-deny policy checks in CI.
- Documentation of configuration, gateway trust, IPC, and secret-handling boundaries.

Not implemented:
- Production trust-root provisioning, key rotation/revocation, and durable rollback-state storage.
- Secure key generation or an integrated end-to-end private-key lifecycle using the storage primitives.
- Verified live WireGuard tunnel operation or production gateway.
- WireGuard-compatible DPAPI blob interoperability test against the official Windows client.
- Integration of the Windows service host with the runtime, production trust-root pinning, authenticated client provisioning, and verified end-to-end network enforcement.
- End-to-end control-plane client integration with the Windows service, DPAPI-protected registration-token persistence, lease verification orchestration, and reconnect/revoke lifecycle.
- Real-machine verification of the persistent firewall guard, route installation, DNS behavior, and IPv4/IPv6 leak prevention.
- Verified kill switch or real-machine IPv4/IPv6 leak prevention.
- Desktop application, installer, secure updater, or independent security audit.

## Build and test

Install the current stable Rust toolchain, then run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md), [docs/GATEWAY_DIRECTORY.md](docs/GATEWAY_DIRECTORY.md), [docs/IPC_PROTOCOL.md](docs/IPC_PROTOCOL.md), [docs/SECRET_HANDLING.md](docs/SECRET_HANDLING.md), [docs/WIREGUARD_WINDOWS_BACKEND.md](docs/WIREGUARD_WINDOWS_BACKEND.md), [docs/WINDOWS_DPAPI.md](docs/WINDOWS_DPAPI.md), [docs/WIREGUARD_CONFIG.md](docs/WIREGUARD_CONFIG.md), [docs/PERSISTENT_FIREWALL_GUARD.md](docs/PERSISTENT_FIREWALL_GUARD.md), [docs/KEY_MANAGEMENT.md](docs/KEY_MANAGEMENT.md), [docs/DIRECTORY_OPERATIONS.md](docs/DIRECTORY_OPERATIONS.md), [docs/WINDOWS_SERVICE.md](docs/WINDOWS_SERVICE.md), [docs/CLIENT_PROVISIONING.md](docs/CLIENT_PROVISIONING.md), [docs/GATEWAY_AGENT.md](docs/GATEWAY_AGENT.md), [docs/FUNDING.md](docs/FUNDING.md), [docs/PRIVACY.md](docs/PRIVACY.md), and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).


## Windows bootstrap and service flow

The Windows service reads deployment-specific trust configuration from `%ProgramData%\\FREEDOM\\Configurations\\bootstrap.json`. With valid deployment keys installed, it registers a client, persists its private key and registration token with Local System DPAPI, verifies the signed gateway directory and provisioning lease, and starts the verified WireGuard runtime. It reports `Protected` only after runtime checks pass. Install it from an elevated terminal with `freedom configure-bootstrap bootstrap.json`. See [Windows bootstrap configuration](docs/BOOTSTRAP_CONFIGURATION.md).

No production control-plane URL, signing keys, or gateway infrastructure are included. The example values are placeholders. Manual service registration scripts are documented in [Windows installation](docs/WINDOWS_INSTALLATION.md); a signed MSI installer, desktop UI, real-machine leak testing, and independent security review remain outstanding.
