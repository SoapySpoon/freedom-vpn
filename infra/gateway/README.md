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
- systemd services for nftables, Unbound, and WireGuard.

The playbook does not provision clients, assign unique client addresses,
publish a signed gateway directory, or operate a registration/control plane.
Peer provisioning must be added through an authenticated control-plane
component. Never add a shared client private key to this repository.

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
