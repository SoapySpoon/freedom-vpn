# Development Roadmap

This roadmap separates code that can be implemented in the repository from
behavior that must be validated on real Windows systems. No milestone should
be described as production-ready solely because unit tests pass.

## Milestone 0 — reproducible foundation

- [x] Establish Rust workspace and Windows CI.
- [x] Define platform-independent connection state and verification interfaces.
- [x] Define Windows fail-closed startup and failure policy model.
- [x] Add strict versioned client configuration parsing and validation.
- [ ] Run the full workspace test, formatting, and Clippy checks after the current implementation batch.
- [ ] Add dependency auditing and reproducible release builds.

## Milestone 1 — authenticated gateway configuration

- [x] Validate gateway identifiers, IP-literal endpoints, and WireGuard public-key encoding.
- [ ] Define a signed gateway-directory format and canonical serialization.
- [ ] Implement signature verification against a securely distributed trust root.
- [ ] Define key rotation, expiry, rollback prevention, and emergency revocation.
- [ ] Add test vectors and malformed-directory tests.

## Milestone 2 — Windows service and IPC

- [ ] Define a versioned, bounded, typed client/service protocol.
- [ ] Implement a Windows service with least privilege and explicit service recovery.
- [ ] Restrict IPC access with Windows security descriptors and authenticate caller identity.
- [ ] Keep all privileged network changes inside the service.
- [ ] Add safe install, uninstall, repair, and emergency recovery paths.

## Milestone 3 — WireGuard and network enforcement

- [ ] Select and pin a maintained WireGuard Windows implementation after licensing and update review.
- [ ] Generate and store client private keys locally using Windows-protected storage.
- [ ] Establish and monitor authenticated WireGuard peers.
- [ ] Implement firewall policy before tunnel startup; verify persistence across service failures and reboot.
- [ ] Implement routes, DNS handling, IPv4 and IPv6 leak prevention, and MTU handling.
- [ ] Test sleep/resume, network changes, endpoint failure, crashes, uninstall, and recovery.

## Milestone 4 — desktop application

- [ ] Build an unprivileged Windows UI for connection, gateway selection, settings, and diagnostics.
- [ ] Display truthful states; never infer protection from a tunnel handshake alone.
- [ ] Ensure diagnostics exclude keys, DNS queries, destinations, and browsing activity.
- [ ] Add accessibility and localization.

## Milestone 5 — operations and releases

- [ ] Design gateway operations, abuse response, capacity, monitoring, and retention minimization.
- [ ] Establish signed update metadata, secure update delivery, rollback protection, and recovery.
- [ ] Publish reproducible builds, software bill of materials, and release provenance.
- [ ] Complete independent security review and remediation.

## Later research

- Gateway selection and performance metrics that do not profile browsing activity.
- Policy-driven privacy/performance choices that cannot weaken security.
- Multi-hop only with separate trust domains and independently operated infrastructure.
- Camouflage only by evaluating existing reviewed transports; never invent encryption or promise invisibility.

## Release gate

No production release until Windows enforcement, kill-switch behavior, DNS and
IPv4/IPv6 leak protection, update integrity, operational practices, and recovery
have been independently tested and externally reviewed.
