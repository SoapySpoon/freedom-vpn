# Secret Handling

## Status

The freedom-secrets crate provides a small in-memory wrapper for 32-byte
WireGuard private-key material. It rejects malformed encodings and all-zero
keys, redacts Debug output, does not implement Clone or serialization, and
zeroizes its owned byte array when dropped.

This is only one part of key security. It does not generate keys, protect
memory from a compromised kernel or administrator, persist keys, or integrate the Windows DPAPI compatibility wrapper with protected persistent storage. The tunnel adapter and privileged service
must be designed so that key material is exposed to as few components and
for as little time as possible.

## Handling requirements

- Generate keys using an operating-system cryptographically secure random
  source or a maintained WireGuard implementation.
- Never derive a WireGuard key from a user password.
- Never place private keys in gateway configuration, signed directories,
  command-line arguments, environment variables, IPC messages, logs, or
  crash reports.
- Keep key storage local to the device and protect persisted material with
  Windows-supported user or machine protection appropriate to the service
  security model.
- Avoid unnecessary copies. Any caller-owned input buffer remains the
  caller's responsibility to zeroize.
- Do not implement custom cryptography or key exchange.
- Ensure the UI cannot read or request raw private-key bytes.
- Define key rotation and secure deletion behavior before production release.

The wrapper's explicit byte-access closure is intended for a narrowly scoped
tunnel adapter. Callers must not retain or print the reference.
