# Signed Gateway Directory

## Status

The freedom-directory crate verifies Ed25519 signatures over exact payload
bytes, validates gateway entries using the shared configuration rules, checks
schema and time bounds, and rejects directory sequence rollback when the
caller supplies a minimum accepted sequence.

This does not yet provision a production trust root, fetch directories over
the network, persist rollback state, rotate signing keys, or revoke compromised
keys. No production gateway directory is currently published.

## Envelope format

The envelope is a JSON object with exactly two fields:

- payload: canonical standard Base64 encoding of the signed UTF-8 JSON payload.
- signature: canonical standard Base64 encoding of a 64-byte Ed25519 signature.

The signature covers a fixed FREEDOM VPN gateway-directory domain separator
followed by the decoded payload bytes exactly. The verifier does not parse
and reserialize the payload before checking the signature; whitespace and
byte-level representation are therefore part of the signed content.

The payload contains schema_version, monotonically increasing sequence,
issued_at, expires_at, and a list of gateway records. Unknown fields are
rejected. Each gateway is checked with the shared configuration validator.

## Verification rules

- The caller supplies a 32-byte trusted Ed25519 public key.
- Signature verification uses strict Ed25519 verification.
- Envelope size is limited to 512 KiB; decoded payload is limited to 256 KiB.
- Directory schema version must be supported.
- Sequence must be greater than or equal to the caller's minimum accepted
  sequence. The stateful DirectoryVerifier rejects repeated or lower
  sequences during one process lifetime. The application must persist the
  latest accepted sequence in protected local storage; otherwise rollback
  protection does not survive restarts.
- Issued-at timestamps may be at most five minutes in the future.
- Expired directories are rejected.
- Validity windows may not exceed seven days.
- Gateway IDs, endpoints, names, and WireGuard public-key encodings must pass
  the shared configuration validation rules.

## Trust-root operations still required

A secure release must define and implement:

1. How the initial trust root is authenticated and embedded or provisioned.
2. How root-key rotation works without allowing an attacker to replace trust.
3. How directory signing keys are delegated, rotated, expired, and revoked.
4. How emergency revocation and recovery work if a signing key is compromised.
5. How sequence state is stored against local rollback and disk restoration.
6. How directory downloads are fetched without leaking user activity or
   bypassing the tunnel policy.

A public key passed by an arbitrary caller is not a trust root. The caller must
obtain it from an authenticated, integrity-protected source. The current crate
only verifies against the exact key it is given.
