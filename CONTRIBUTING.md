# Contributing

Thanks for your interest in FREEDOM VPN.

## Before contributing
- Read [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- Keep changes small and testable.
- Do not add custom cryptography or unreviewed obfuscation.
- Do not claim a security property unless a test demonstrates it and its limits are documented.

## Local checks
Run:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Pull requests
Explain the problem, design, security implications, tests performed, and known limitations. Security-sensitive changes require careful review.
