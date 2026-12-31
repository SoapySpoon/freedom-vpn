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
- Full-tunnel WireGuard configuration generator with IPv4/IPv6 interface validation and zeroizing output buffers.
- Narrow Windows DPAPI wrapper and ACL-restricted encrypted configuration storage primitives (WireGuard interoperability not yet verified).
- Windows-first protection policy model with mandatory gateway identity verification.
- WireGuard is the intended tunnel protocol; live tunnel integration is not implemented.
- A narrowly scoped privileged service is intended to own route, firewall, DNS, and tunnel changes.
- The desktop UI must not directly modify networking state.

## Current implementation

Implemented:
- Platform-independent connection state and verification model.
- Windows startup/failure policy model with fail-closed decisions.
- Strict versioned client configuration parser and semantic validation.
- Ed25519 signed-directory verification against a caller-supplied trust root, including signature, expiry, schema, gateway, and sequence checks.
- Typed IPC request/response types, bounded JSON framing, state mapping, and constrained service-command dispatch.
- In-memory private-key wrapper with redacted Debug output and zeroization on drop.
- Windows storage primitive that applies a protected SYSTEM/Administrators DACL and stores generated DPAPI-encrypted WireGuard configuration blobs only.
- Windows runtime code that invokes the official WireGuard CLI, verifies the single-peer IPv4/IPv6 full-tunnel routes, and checks a recent handshake against the expected peer key (not yet run on Windows).
- Generated configuration is designed to activate WireGuard for Windows' native WFP kill switch while the tunnel service is running; independent crash-safe firewall protection is still missing.
- Dependency update configuration and cargo-deny policy checks in CI.
- Documentation of configuration, gateway trust, IPC, and secret-handling boundaries.

Not implemented:
- Production trust-root provisioning, key rotation/revocation, and durable rollback-state storage.
- Secure key generation or an integrated end-to-end private-key lifecycle using the storage primitives.
- Verified live WireGuard tunnel operation or production gateway.
- WireGuard-compatible DPAPI blob interoperability test against the official Windows client.
- Windows named-pipe transport, service process, caller authorization, or network enforcement.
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

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md), [docs/GATEWAY_DIRECTORY.md](docs/GATEWAY_DIRECTORY.md), [docs/IPC_PROTOCOL.md](docs/IPC_PROTOCOL.md), [docs/SECRET_HANDLING.md](docs/SECRET_HANDLING.md), [docs/WIREGUARD_WINDOWS_BACKEND.md](docs/WIREGUARD_WINDOWS_BACKEND.md), [docs/WINDOWS_DPAPI.md](docs/WINDOWS_DPAPI.md), [docs/WIREGUARD_CONFIG.md](docs/WIREGUARD_CONFIG.md), [docs/PERSISTENT_FIREWALL_GUARD.md](docs/PERSISTENT_FIREWALL_GUARD.md), [docs/FUNDING.md](docs/FUNDING.md), [docs/PRIVACY.md](docs/PRIVACY.md), and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
