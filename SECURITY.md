# Security Policy

## Current status
FREEDOM VPN is experimental and is not safe to rely on for sensitive activity. It has not undergone an independent security audit and currently provides no production VPN tunnel or Windows leak protection.

## Reporting a vulnerability
Do not publish exploitable details in a public issue. Until a dedicated security contact is established, contact the repository owner privately through GitHub.

Please include:
- affected commit or release;
- affected component and platform;
- impact and prerequisites;
- reproducible steps or a minimal proof of concept;
- any suggested mitigation.

Do not include real users' private data.

## Security engineering rules
- Do not implement custom cryptographic primitives.
- Do not log private keys, credentials, DNS queries, destination addresses, or browsing activity.
- Never send client private keys to a control plane.
- Treat configuration and gateway-directory data as untrusted input.
- Do not report `Protected` until tunnel, routing, DNS, IPv6, and firewall checks required by the platform have passed.
- On uncertainty or failure, block traffic rather than silently bypassing the tunnel.
- Require code review and automated tests for security-sensitive changes.
- Require independent review before production claims.
- Deny unsafe Rust throughout the workspace. The only permitted FFI boundaries are the narrowly scoped `windows-dpapi` and `windows-ipc` crates; every unsafe block must document pointer validity, ownership, and handle lifetime.
