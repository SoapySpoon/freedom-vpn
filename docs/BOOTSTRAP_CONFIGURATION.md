# Windows bootstrap configuration

The Windows service requires deployment-specific bootstrap settings before it can provision a client. The example file at `bootstrap.example.json` is deliberately nonfunctional: its hostname and public keys are placeholders.

## Install location

Install the validated file as:

```text
%ProgramData%\FREEDOM\Configurations\bootstrap.json
```

The Windows protected-storage component creates this directory and applies an ACL for Local System and Built-in Administrators. The file contains public trust anchors and service configuration, not client private keys or bearer tokens. Client keys and registration tokens are stored separately using Local System DPAPI.

Install or replace the file using an elevated terminal:

```powershell
freedom configure-bootstrap .\bootstrap.json
```

The command validates the schema and trust-root key encodings before writing
the file into the protected ProgramData directory. Restart the FREEDOMVPN
Windows service after changing bootstrap settings. The command does not create
a control-plane account, deploy gateways, or make placeholder keys trustworthy.

## Fields

- `schema_version`: currently `1`.
- `control_plane_url`: HTTPS URL of the deployed FREEDOM control plane. HTTP, embedded credentials, query strings, and fragments are rejected.
- `directory_root_public_key`: canonical Base64 encoding of the 32-byte Ed25519 public key that signs the gateway directory.
- `provisioning_public_key`: canonical Base64 encoding of the 32-byte Ed25519 public key that signs client provisioning leases.
- `default_gateway`: gateway identifier that must exist in the currently verified signed directory.
- `mtu`: integer from 1280 through 1420; the default is 1420.

The key fields are trust anchors, not secrets. They must be obtained through an authenticated release/deployment channel and must match the keys used by the deployed directory signer and control plane. The sample keys must never be used in production.

## Trust and operational notes

The bootstrap file is validated strictly and bounded to 8 KiB. Its containing directory is ACL-restricted by the Windows service. Local Administrators are trusted to administer this machine; a local administrator can change the trust roots and therefore change which control plane the client trusts.

A syntactically valid 32-byte Base64 value is not proof that the corresponding signer is deployed or trustworthy. Production deployment still requires publishing and pinning the actual signing keys, provisioning the gateway directory, and testing the complete signed-directory/lease flow. Until those values are installed, the service must fail closed and reject connection attempts.
