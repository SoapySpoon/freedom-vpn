# Threat Model (Initial)

## Security goals
FREEDOM VPN aims to protect network traffic from passive observation on untrusted local networks and reduce what an ISP can learn about destinations and application traffic between the client and VPN exit.

## In scope
- Untrusted Wi-Fi and local-network observers.
- ISP observation of traffic between client and VPN entry.
- Accidental DNS, IPv6, or route leakage, once platform protections exist.
- Unauthorized or tampered gateway-directory data, once signed directory verification exists.

## Out of scope or only partially mitigated
- Malware, a compromised operating system, or an attacker with administrator/kernel access.
- Browser cookies, account logins, browser fingerprinting, GPS, and information voluntarily disclosed.
- A malicious VPN exit observing destination metadata and unencrypted application traffic.
- Global passive observers correlating traffic entering and leaving the VPN.
- Legal or physical coercion of a user or infrastructure operator.

## Trust boundaries
1. Client application: untrusted for privileged OS changes.
2. Privileged networking service: narrow authority over routes, firewall, DNS, and tunnel lifecycle.
3. Entry gateway: can observe the client's source IP and connection timing.
4. Exit gateway: can observe destination metadata and any application traffic not protected by end-to-end encryption.
5. Control plane: must not receive client private keys or browsing history.

## Core rules
- Never equate an active tunnel with verified leak protection.
- Never display `Protected` until every required platform check succeeds.
- No plaintext fallback on tunnel or verification failure.
- Keep client private keys local.
- Minimize logs and document every retained field and retention period.
- Multi-hop does not defeat global traffic correlation and only improves trust separation when operators and infrastructure are genuinely independent.
