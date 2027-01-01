# Local Client-Service Protocol

## Status

The `freedom-protocol` crate defines versioned request and response message
types and bounded length-prefixed JSON framing. The Windows named-pipe
transport, caller authentication, and ACL configuration are not implemented yet.
A platform-independent orchestrator now validates requests against the loaded
gateway configuration and returns constrained service commands, but does not
execute operating-system operations. This crate is not a security boundary by itself.

## Wire framing

Each message is encoded as:

1. A four-byte unsigned big-endian payload length.
2. Exactly that many UTF-8 JSON bytes.

The maximum payload is 65,536 bytes. Zero-length and oversized frames are
rejected before payload allocation. A truncated header or payload is an I/O
error. Each message carries protocol version 1 and a non-zero request ID. Within a
single authenticated pipe connection, request IDs must increase strictly;
the orchestrator's per-connection RequestSession rejects duplicate and
out-of-order IDs. A new session is created for each new pipe connection.

## Request surface

The client may request only:
- `connect` with a validated gateway identifier.
- `disconnect`.
- `get_status`.

The protocol deliberately does not accept arbitrary commands, executable
paths, firewall rules, routes, DNS server settings, raw WireGuard configuration,
or private keys from the desktop UI. The service must resolve gateway IDs
against its own validated configuration and enforce its own policy.

## Responses

The service may acknowledge acceptance, report a constrained public state,
or reject a request with a stable error code. The public `protected` state
must only be emitted after the Windows service has completed every real
protection verification. Mapping an internal `Verifying` state to the
public protocol is explicitly distinct from `Protected`.

## Required transport security

Before this protocol is used by a real service:

- Use a local Windows named pipe with an explicit, restrictive security
  descriptor; do not expose a TCP listener.
- Authorize only the intended interactive user/session and the service
  identity. Do not rely on pipe names as authentication.
- Impersonate and verify the caller where appropriate, then revert safely.
- Prevent untrusted clients from creating or replacing the pipe endpoint.
- Enforce one bounded message per request, request timeouts, and connection
  limits.
- Treat every message as untrusted even after caller authorization.
- Keep private keys and raw secrets out of all IPC messages.
- Add integration tests for unauthorized clients, malformed messages,
  oversized frames, disconnect races, and service restart.

## Important limitation

The message codec supplies neither confidentiality nor peer authentication.
Named-pipe ACLs and Windows caller verification must be implemented and
reviewed separately. Do not connect an untrusted transport directly to
privileged network operations.
