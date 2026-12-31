# Privacy Policy Design

## Status

This is the intended privacy policy for the project architecture, not a
statement that a production service is currently operating. FREEDOM VPN has
no production gateway network or deployed control plane. Before launch, the
project must publish an operational privacy notice that identifies the
infrastructure operators, exact data fields, purposes, retention periods,
processors, and jurisdictional requirements.

## Product commitments

- No advertisements or third-party advertising trackers.
- No subscriptions or paid security tiers.
- No sale, rental, or commercial sharing of personal data.
- No browsing-history profiles.
- No DNS-query or destination-history analytics.
- No private-key upload to the control plane.
- No telemetry enabled by default.

## Intended data minimization

The client should not collect or retain:
- Browsing history or destination URLs.
- DNS query history.
- Application usage or per-app traffic history.
- Client private keys or recovery copies.
- Persistent identifiers used to profile users across sessions.

The service may need short-lived operational information to establish and
maintain a connection, diagnose faults, prevent abuse, and protect capacity.
Before launch, every retained field must be documented with its purpose,
access controls, retention period, and deletion process. Security logs must
not become traffic logs.

## VPN trust limits

A VPN changes which network operators can observe traffic; it does not remove
all observation.

- The access ISP and local Wi-Fi operator can generally observe the client
  connecting to a VPN gateway and may observe timing and volume.
- The entry gateway can observe the client's source IP and connection timing.
- The exit gateway can observe destination IPs and unencrypted application
  traffic.
- End-to-end encryption such as HTTPS remains important.
- Global traffic correlation, compromised devices, browser fingerprinting,
  cookies, account logins, GPS, and user disclosures are not solved by a VPN.

FREEDOM VPN must never claim absolute anonymity or invisibility.

## Telemetry and diagnostics

Any future optional diagnostic upload must be opt-in, explain the exact fields
before sending, exclude private keys and traffic content, and offer a way to
review the report. Diagnostics should be generated locally and redacted by
default.

## Gateway and infrastructure operations

Gateway operators must publish their roles, jurisdictions, retention rules,
and incident-response contact. Multi-hop routing only changes trust
boundaries when entry and exit infrastructure are independently operated.
It does not defeat global traffic correlation.

## Launch requirements

Before public service launch, publish:
- The final operational privacy notice and retention schedule.
- A list of infrastructure operators and data processors.
- The exact metadata collected by gateways and the control plane.
- Access-control and deletion procedures.
- An incident-response process and security contact.
- Independent review of the privacy implementation and logging behavior.
