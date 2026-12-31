# Development Roadmap

This roadmap separates code that can be implemented in the repository from
behavior that must be validated on real Windows systems. No milestone should
be described as production-ready solely because unit tests pass.

## Milestone 0 — reproducible foundation

- [x] Establish Rust workspace and Windows CI.
- [x] Define platform-independent connection state and verification interfaces.
- [x] Define Windows fail-closed startup and failure policy model.
- [x] Add strict versioned client configuration parsing and validation.
- [x] Add a redacted, non-serializable in-memory private-key wrapper with zeroization on drop.
- [x] Add Dependabot updates and cargo-deny dependency policy checks.
- [ ] Run the full workspace test, formatting, Clippy, and dependency-policy checks after the current implementation batch.
- [ ] Add reproducible release builds and artifact provenance.

## Milestone 1 — authenticated gateway configuration

- [x] Validate gateway identifiers, IP-literal endpoints, and WireGuard public-key encoding.
- [x] Define a signed gateway-directory envelope whose signature covers exact payload bytes.
- [x] Implement strict Ed25519 verification against a caller-supplied trust root.
- [x] Enforce directory schema, expiry, maximum validity window, and caller-supplied sequence floor.
- [x] Add tests for valid signatures, tampering, wrong trust roots, expiry, rollback, and malformed payloads.
- [ ] Provision the initial trust root securely in the application.
- [ ] Define root/delegated signing-key rotation, revocation, and emergency recovery.
- [ ] Persist accepted sequence state in protected local storage and test rollback after restore.

## Milestone 2 — Windows service and IPC

- [x] Define versioned, bounded, typed client/service request and response messages.
- [x] Add four-byte length-prefixed JSON framing with a strict 64 KiB message limit.
- [x] Reject unknown fields, unsupported protocol versions, zero request IDs, and malformed gateway IDs.
- [x] Map internal service states to constrained public states without confusing Verifying and Protected.
- [x] Add platform-independent request dispatch and connect/disconnect lifecycle coordination.
- [x] Enforce strictly increasing request IDs per IPC session to reject replayed requests.
- [ ] Implement a Windows named-pipe transport with restrictive security descriptors.
- [ ] Authenticate and authorize the connecting Windows caller.
- [x] Add a Local System Windows service host with SCM lifecycle and automatic service recovery configuration.
- [x] Add bounded local named-pipe IPC with an explicit DACL, remote-client rejection, and session checks.
- [ ] Integrate the service host with the Windows runtime and enforce per-user authorization policy.
- [ ] Keep all privileged network changes inside the service.
- [x] Add a standalone emergency firewall recovery script.
- [x] Add development service install/uninstall scripts and SCM failure-restart configuration.
- [ ] Add production-signed installer, upgrade, repair, and runtime-aware recovery paths.

## Milestone 3 — WireGuard and network enforcement

- [x] Evaluate the official WireGuard for Windows tunnel-service integration path.
- [x] Add a narrow CurrentUser DPAPI wrapper using the tunnel-name description expected by WireGuard.
- [x] Add ACL-restricted ProgramData storage for encrypted tunnel configuration blobs.
- [x] Generate full-tunnel WireGuard configuration with validated IPv4/IPv6 interface addresses and zeroizing secret buffers.
- [ ] Verify DPAPI blob interoperability against a pinned official WireGuard Windows release.
- [x] Add an unverified Windows runtime path that invokes the official WireGuard CLI, installs/uninstalls a tunnel service, and checks the expected peer's recent handshake.
- [ ] Select and pin a maintained WireGuard Windows implementation after licensing and update review.
- [x] Generate client keypairs using the official wg.exe tool and hold private keys in zeroizing wrappers.
- [ ] Integrate DPAPI configuration storage into the FREEDOM service and complete key provisioning, rotation, and revocation.
- [ ] Establish and monitor authenticated WireGuard peers.
- [x] Add persistent Windows Firewall outbound-block implementation, tunnel endpoint/interface exceptions, profile snapshot/restore, and emergency recovery script.
- [ ] Verify the firewall guard and WireGuard WFP interaction on real Windows systems, including service crashes and reboot.
- [ ] Implement routes, DNS handling, IPv4 and IPv6 leak prevention, and MTU handling.
- [ ] Test sleep/resume, network changes, endpoint failure, crashes, uninstall, and recovery.

## Milestone 4 — desktop application

- [ ] Build an unprivileged Windows UI for connection, gateway selection, settings, and diagnostics.
- [ ] Display truthful states; never infer protection from a tunnel handshake alone.
- [ ] Ensure diagnostics exclude keys, DNS queries, destinations, and browsing activity.
- [ ] Add accessibility and localization.

## Milestone 5 — operations and releases

- [x] Add an Ansible template for WireGuard, nftables, Unbound, root-only peer registry, and boot-time peer synchronization.
- [ ] Deploy and independently verify gateways; design operations, abuse response, capacity, monitoring, and retention minimization.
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
