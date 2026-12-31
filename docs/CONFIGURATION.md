# Client Configuration

## Status

Schema version 1 is implemented in the `freedom-config` crate. The desktop
application and Windows networking service do not yet consume this file.
The example values are documentation placeholders and do not identify a
real FREEDOM VPN gateway.

## Loading rules

Configuration is untrusted input. Applications must use
`ClientConfig::parse` rather than deserializing configuration independently.
The parser rejects unknown fields and then validates semantic constraints.

- Only schema version 2 is accepted.
- Gateway IDs are 1–48 ASCII letters, digits, underscores, or hyphens.
- Gateway IDs must be unique.
- Gateway names must be non-empty and at most 80 bytes.
- Endpoints must be IP-literal socket addresses with a non-zero port.
- Every gateway must publish canonical IPv4 client subnet and IPv6 client prefix values, plus its own IPv4 and IPv6 DNS/server addresses.
- The gateway DNS addresses must be valid host addresses inside the corresponding client tunnel networks.
- Client tunnel networks for different gateways must not overlap.
- At least one and at most eight DNS server entries are required; each must exactly match one of the selected default gateway's signed DNS/server addresses.
- The configured default gateway must exist in the gateway list.
- WireGuard public keys must be canonical standard Base64 encoding of 32
  non-zero bytes.
- At most 256 gateways and 8 DNS servers are accepted.

## Why endpoints are IP literals

This first schema deliberately does not accept hostnames. Resolving a hostname
while loading untrusted configuration could cause DNS traffic outside the
tunnel before protection is established. A later design may support signed
gateway directories with a carefully specified bootstrap resolution process.

## Gateway trust

A syntactically valid public key is not automatically trusted. The client must
obtain gateway configuration from an authenticated source, verify its signature
against a trust root distributed securely with the application, and bind the
gateway ID, endpoint, and WireGuard public key together. The current config
crate validates structure only; it does not verify signatures or authenticate
a live peer.

## Secret material

Client private keys must never be placed in this configuration file, gateway
directory, command-line arguments, logs, or crash reports. Private keys require
separate local generation and protected storage, with narrowly scoped access
for the networking service.

## Example

See [config.example.json](../config.example.json). Its reserved example IP and
sample key are not usable production credentials.
