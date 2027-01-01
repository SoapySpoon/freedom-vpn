# Windows Service and Local IPC

## Current implementation

The repository now contains:

- A Windows Service Control Manager host named `FREEDOMVPN`.
- A Local System service installation script with automatic startup and
  service-failure restart actions.
- A local named-pipe transport at
  `\\.\pipe\FREEDOM-VPN-IPC-v1`.
- A protected pipe DACL granting access to Local System, Administrators, and
  interactive users.
- Remote-client rejection and session checks: clients must originate from a
  non-zero interactive session, while clients accept only a session-zero
  service endpoint.
- Versioned JSON frames with a 64 KiB maximum, bounded I/O, per-operation
  timeouts, and a limit on concurrent connections.
- A deliberately fail-closed service response: `Connect` returns
  `NotConfigured` until trusted gateway provisioning is available.

## Installation (development build only)

Build the release service binary on Windows:

```powershell
cargo build --release -p freedom-windows-service
```

Then run PowerShell as Administrator:

```powershell
.\scripts\Install-FREEDOM-Service.ps1
```

Remove the service with:

```powershell
.\scripts\Uninstall-FREEDOM-Service.ps1
```

The uninstall script retains ProgramData configuration and recovery state. The service executable remains in Program Files.

The command-line client can query the service:

```powershell
cargo run --release -p freedom-cli -- status
```

The `connect` command currently receives `NotConfigured`; it does not start a VPN until the signed-directory trust root and client provisioning flow are integrated.
The emergency firewall recovery procedure is documented in
[Persistent Windows Firewall Guard](PERSISTENT_FIREWALL_GUARD.md).

## IPC security boundary

The desktop process is unprivileged. It may request only typed operations
defined by `freedom-protocol`; it cannot send shell commands, arbitrary
PowerShell, firewall rule definitions, route commands, private keys, or raw
WireGuard configuration.

The named pipe is local-only and rejects remote clients. The DACL allows
interactive local users to connect, while the service checks the client
session ID. This is not per-user authorization: any local interactive user
may request the supported machine-wide VPN actions. A future implementation
must decide and document whether multiple Windows user sessions share one
machine-wide tunnel or require session-specific policy.

The client checks that the server pipe belongs to session zero. The service
uses `FILE_FLAG_FIRST_PIPE_INSTANCE` through Tokio's first-instance option
to prevent silently attaching to a pre-created pipe. A local administrator
can still replace the service binary or impersonate a privileged service;
local administrator and kernel compromise are outside the VPN threat model.

## Not yet connected to the VPN runtime

The service host currently does not instantiate `TunnelManager`, fetch or
verify a production signed directory, provision a client key with a gateway,
or control a live tunnel. It reports Disconnected and rejects Connect with
NotConfigured. This is intentional: a service that accepts connection
requests without a pinned trust root and authenticated provisioning would
create a false sense of protection.

Before enabling Connect, the service must:

1. Load a production gateway trust root pinned by a signed application release.
2. Fetch and verify the signed directory and persist its sequence.
3. Provision a unique client public key and tunnel addresses without sending
   the private key off-device.
4. Start or resume the WireGuard tunnel through the Windows runtime.
5. Verify firewall policy, peer identity, routes, DNS, and IPv4/IPv6 behavior.
6. Return Protected only after every required check succeeds.

## Release requirements

The service installer and named-pipe transport are implementation foundations,
not a production installer or independently audited privilege boundary.
They must be tested on supported Windows builds, including service startup,
reboot, crash recovery, concurrent clients, malformed frames, unauthorized
sessions, service upgrades, and uninstall recovery.
