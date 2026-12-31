# FREEDOM Gateway Infrastructure

This directory contains an Ansible starting point for a self-operated
WireGuard exit gateway on Ubuntu Server. It is infrastructure code, not a
deployed FREEDOM VPN network. No public gateways are currently operated by
this repository.

## Requirements

- Ubuntu Server 24.04 LTS or a later supported LTS release.
- A server with a public IPv4 address and a UDP port reachable from clients.
- A stable uplink interface name (for example, `eth0`).
- A routed IPv6 prefix or a deliberate NAT66 deployment decision.
- An administrator SSH CIDR restricted to your management address.
- Ansible 2.15+ on the management machine.

## Configure

1. Copy `ansible/group_vars/all.example.yml` to `ansible/group_vars/all.yml`.
2. Replace the documentation-only network values with addresses assigned to
   your gateway.
3. Generate a WireGuard server keypair on the gateway or a secure offline
   machine using `wg genkey` and `wg pubkey`.
4. Store the server private key in Ansible Vault. Do not commit plaintext keys.
5. Set the real uplink interface and restrict `admin_ssh_cidr`.
6. Review the nftables and Unbound templates before deployment.

Encrypt the variable file:

```sh
ansible-vault encrypt ansible/group_vars/all.yml
```

Run the playbook:

```sh
ansible-playbook -i ansible/inventory.example.ini ansible/playbook.yml --ask-vault-pass
```

## What the playbook configures

- WireGuard tools and a single `wg0` interface.
- IPv4/IPv6 forwarding.
- nftables input, forwarding, and NAT rules.
- Unbound recursive DNS, restricted to VPN client subnets.
- systemd services for nftables, Unbound, WireGuard, and boot-time peer synchronization.
- An optional signed-command gateway agent, disabled by default, which polls an HTTPS control plane and applies only signed peer add/remove commands.

The playbook installs a root-only peer registry helper and a boot-time
systemd synchronization unit. Operators can provision a client public key
manually after assigning unused addresses:

```sh
sudo /usr/local/sbin/freedom-peerctl \
  --registry /etc/freedom-gateway/peers.json \
  --interface wg0 \
  --ipv4-network 10.8.0.0/24 \
  --ipv6-network fd00:8::/64 \
  --server-ipv4 10.8.0.1 \
  --server-ipv6 fd00:8::1 \
  add --public-key <client-public-key> --ipv4 10.8.0.2 --ipv6 fd00:8::2
```

Remove a peer with the same global options followed by
`remove --public-key <client-public-key>`. Reconcile the live interface with
the protected registry using `sync`. The helper validates canonical
WireGuard public keys, subnet membership, address uniqueness, registry
permissions, and revocation state. The registry contains public keys and
assigned tunnel addresses only; it never contains client private keys.

This is manual operator provisioning, not an authenticated registration
control plane. Address allocation, client authentication, signed directory
publication, and abuse controls remain outstanding. Never add a shared
client private key to this repository.

## Optional gateway agent

The Linux agent verifies short-lived Ed25519-signed commands, binds each
command to the configured gateway ID, enforces a monotonic per-gateway
sequence, and applies peer changes through the idempotent root-only
`freedom-peerctl` helper. Its bearer token and configuration are stored in
root-only files; the command-signing public key is pinned in the agent config.
The agent does not receive client private keys or traffic/DNS logs.

The control-plane HTTP API is not implemented or deployed yet. Keep
`freedom_gateway_agent_enabled: false` until an HTTPS control plane, per-gateway
token, and command-signing public key have been provisioned.

When those components exist:

1. Build the agent on a Linux build host:
   `cargo build --release -p freedom-gateway-agent`.
2. Set `freedom_gateway_agent_enabled: true` in the encrypted Ansible vars.
3. Set the real gateway ID, HTTPS control-plane URL, and pinned command
   public key in `group_vars/all.yml`.
4. Store `vault_freedom_gateway_agent_token` in Ansible Vault; never place the
   token in plaintext inventory or source control.
5. Re-run the playbook. It installs the agent and its restricted systemd unit.

The agent expects these control-plane routes:

- `GET /v1/gateways/{gateway_id}/commands` — returns a signed command or 204.
- `POST /v1/gateways/{gateway_id}/commands/{command_id}/ack` — accepts an
  acknowledgement containing the command sequence and `applied` or `failed`.

## Important operational requirements

- Use independent gateways and operators if multi-hop is ever introduced.
- Disable traffic, DNS, and connection logging unless a documented security
  requirement explicitly needs a narrowly defined event.
- Keep the server OS and WireGuard packages patched.
- Restrict SSH to the management CIDR and use key-based authentication.
- Monitor capacity and service health without collecting client browsing or
  DNS histories.
- The example IPv6 configuration uses a ULA prefix with NAT66 enabled. For a
  production deployment, prefer a provider-routed IPv6 prefix where possible.
- Do not publish a gateway in a signed directory until its firewall, DNS,
  IPv4, IPv6, and peer-isolation behavior has been independently tested.

## Status

Template only. It has not been deployed or tested on a real gateway. The
control plane, public gateway fleet, abuse controls, and independent
operational review remain outstanding.
