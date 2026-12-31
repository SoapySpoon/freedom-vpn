# FREEDOM VPN

Free, open-source, privacy-first VPN for everyone.

> **Experimental project — not a production VPN.** There is no production gateway network, live Windows tunnel service, end-to-end leak protection, or independent security audit. Do not use this project to protect sensitive activity.

## Principles

- Equal core security for every user; no paid security tiers or privileged backdoors.
- Minimize operational data and retention.
- Use established, reviewed cryptographic protocols and maintained libraries.
- Fail closed: never silently fall back to unprotected traffic.
- Publish threat models, test results, limitations, and security reports.
- Make no claims of absolute anonymity.

## Architecture

- Rust workspace with a platform-independent connection state model.
- Strict versioned configuration parsing and semantic validation.
- Bounded, versioned client-service IPC message types and length-prefixed framing.
- Windows-first protection policy model with mandatory gateway identity verification.
- WireGuard is the intended tunnel protocol; live tunnel integration is not implemented.
- A narrowly scoped privileged service is intended to own route, firewall, DNS, and tunnel changes.
- The desktop UI must not directly modify networking state.

## Current implementation

Implemented:
- Platform-independent connection state and verification model.
- Windows startup/failure policy model with fail-closed decisions.
- Strict versioned client configuration parser and semantic validation.
- Typed IPC request/response types, bounded JSON framing, and state mapping.
- Example configuration and documentation of gateway trust and IPC boundaries.
- Windows CI workflow for formatting, tests, and Clippy.

Not implemented:
- Live WireGuard tunnel or production gateway.
- Authenticated/signed gateway directory or trust-root distribution.
- Windows named-pipe transport, service process, caller authorization, or network enforcement.
- Verified kill switch or real-machine IPv4/IPv6 leak prevention.
- Desktop application, installer, secure updater, or independent security audit.

## Build and test

Install the current stable Rust toolchain, then run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md), [docs/CONFIGURATION.md](docs/CONFIGURATION.md), [docs/IPC_PROTOCOL.md](docs/IPC_PROTOCOL.md), and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
