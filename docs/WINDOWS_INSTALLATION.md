# Windows service installation

The repository contains the service host and command-line client, but does not yet produce a signed MSI installer. The PowerShell scripts provide the current manual service-registration path.

## Install

1. Build the workspace for Windows.
2. Copy the resulting binaries into an administrator-protected directory such as:

   `C:\Program Files\FREEDOM VPN\`

3. Open an elevated PowerShell session and run:

   ```powershell
   .\scripts\install-service.ps1 -BinaryPath "C:\Program Files\FREEDOM VPN\freedom-service.exe"
   ```

The installer requires the service executable to be a regular file under Program Files, registers it as an automatic Local System service, and configures restart recovery. Local System is required for the current DPAPI, firewall, and WireGuard integration.

4. Obtain the real control-plane URL and signing public keys from the authenticated FREEDOM deployment channel. Do not use the placeholder values in bootstrap.example.json.
5. Install the bootstrap file from an elevated terminal:

   ```powershell
   freedom configure-bootstrap .\bootstrap.json
   ```

6. Restart the FREEDOMVPN service. With valid deployment infrastructure and trust roots, the service attempts provisioning and tunnel verification automatically.

## Uninstall

Run from an elevated PowerShell session:

```powershell
.\scripts\uninstall-service.ps1
```

The uninstaller waits for a clean service stop before deleting the service registration. The service shutdown handler attempts to stop the tunnel before restoring the saved firewall policy. If the service cannot stop, the script refuses to delete the registration.

The uninstaller retains bootstrap configuration and DPAPI-protected client identity/token data so a reinstall can reuse the same client identity. Removing that data is a separate administrative operation and is not currently automated.

## Release limitations

These scripts are not a signed installer and have not been exercised on a clean Windows machine. A production release still needs signed binaries/installer, upgrade and rollback handling, explicit service recovery tests, Windows route/DNS/leak tests, and independent security review.
