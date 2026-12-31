# FREEDOM VPN

Free, open-source, privacy-first VPN for everyone.

> **Experimental project — not a production VPN.** No production gateway network, independent security audit, or end-to-end leak protection has been completed. Do not use this project to protect sensitive activity.

## Principles
- Equal core security for every user; no paid security tiers or privileged backdoors.
- Minimize operational data and retention.
- Use established, reviewed cryptographic protocols and maintained libraries.
- Fail closed: never silently fall back to unprotected traffic.
- Publish threat models, test results, limitations, and security reports.
- Make no claims of absolute anonymity.

## Initial technical direction
- Rust workspace for the core.
- WireGuard as the initial tunnel protocol (integration is not yet implemented).
- Windows-first networking integration.
- A narrowly scoped privileged service will eventually own route, firewall, DNS, and tunnel changes.
- The desktop UI must not directly modify networking state.

## Repository status
This starter establishes project documentation, workspace boundaries, and a testable core state model. It does **not** yet connect to a VPN server or enforce a Windows kill switch.

## Build and test
Install the current stable Rust toolchain, then run:

```powershell
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for the next steps.
