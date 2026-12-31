# Development Roadmap

## Milestone 0 — reproducible foundation
- Establish Rust workspace and CI.
- Add formatting, linting, unit tests, dependency review, and security reporting.
- Define typed state and verification interfaces.

## Milestone 1 — Windows networking research
- Document Windows routing, DNS, IPv6, firewall, and service boundaries.
- Build a non-production test harness.
- Define fail-closed behavior and recovery behavior before touching live routes.

## Milestone 2 — WireGuard integration
- Use maintained WireGuard implementations and documented key handling.
- Keep private keys local and protect them with OS facilities.
- Test handshake, route installation, DNS behavior, IPv6 behavior, disconnect, sleep/resume, and network changes.

## Milestone 3 — independent verification
- Add automated leak tests and fault injection.
- Verify that failures block traffic.
- Publish reproducible test procedures and limitations.

## Later research
- Gateway selection and performance metrics.
- Policy-driven privacy/performance choices that cannot weaken security.
- Multi-hop only with separate trust domains and independently operated infrastructure.
- Camouflage only by evaluating existing reviewed transports; never invent encryption or promise invisibility.

## Release gate
No production release until the Windows kill switch and leak protection are independently tested, update integrity is designed, operational practices are documented, and an external security review has been completed.
