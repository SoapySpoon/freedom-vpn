# Windows DPAPI Boundary

## Status

The windows-dpapi crate contains the only intentional unsafe-code exception
in the current workspace. All other crates retain forbid(unsafe_code).
The wrapper calls the documented Windows DPAPI APIs and manages their
LocalAlloc-owned output buffers.

The DPAPI wrapper is a compatibility primitive, not a complete key store. A
separate windows-storage crate creates a ProgramData configuration directory
with a protected DACL and writes encrypted blobs only. Neither crate installs
a Windows service or invokes WireGuard.

## Compatibility contract

WireGuard for Windows uses CryptProtectData with the tunnel name as the
description string and CryptUnprotectData checks that description. The
FREEDOM wrapper mirrors that format:

- CurrentUser DPAPI scope; CRYPTPROTECT_LOCAL_MACHINE is not set.
- CRYPTPROTECT_UI_FORBIDDEN is set.
- No optional entropy is supplied.
- The tunnel name is stored as the DPAPI description and verified on decrypt.
- Tunnel names are restricted to short ASCII identifiers.
- Input and output sizes are bounded.

The encrypting process must run as the same Windows account as the tunnel
service. The intended integration is for the privileged FREEDOM service and
the WireGuard tunnel service to run as Local System. This must be verified
against a pinned WireGuard release before use.

## Memory handling

- DPAPI plaintext output is copied into a Zeroizing buffer.
- The DPAPI-allocated plaintext buffer is zeroized before LocalFree.
- DPAPI description memory and encrypted output buffers are released with
  LocalFree.
- No plaintext configuration is written by this crate.
- Callers remain responsible for zeroizing their own plaintext inputs.

## Unsafe-code boundary

Unsafe code is confined to the windows-dpapi crate. The wrapper checks input
bounds before entering FFI, keeps all input buffers alive for the duration of
the call, initializes output blobs before passing them to Windows, checks
success and null outputs, copies only the returned byte count, and releases
each DPAPI allocation exactly once.

The wrapper's Windows integration tests exercise DPAPI round trips and
description mismatch handling. They do not establish interoperability with
the official WireGuard binary; that remains a separate integration test.

## Important limitations

DPAPI protects data according to the current Windows account and machine
context. It is not a substitute for restrictive filesystem ACLs. The windows-storage primitive applies a protected DACL granting access only to
Local System and Built-in Administrators, sets Local System as directory owner,
and rejects reparse points. It must be invoked by the Local System service;
its behavior still requires real Windows ACL and adversarial testing.

The DPAPI wrapper must not be used from an interactive user's process if the
result is intended for a Local System tunnel service. A user-scope blob from
one account is not interchangeable with a blob from another account.
