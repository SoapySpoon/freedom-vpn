#!/usr/bin/env python3
"""Minimal root-only WireGuard peer registry helper for FREEDOM gateways.

The registry contains public keys and assigned tunnel addresses only. It never
stores client private keys or emits packet/DNS/activity logs.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_REGISTRY_BYTES = 1024 * 1024
MAX_PEERS = 4096
INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


class PeerCtlError(Exception):
    """Expected operator-facing validation or execution error."""


def parse_public_key(value: str) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as error:
        raise PeerCtlError("public key is not valid standard Base64") from error
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode() != value:
        raise PeerCtlError("public key must be canonical Base64 for 32 non-zero bytes")
    return value


def parse_client_addresses(args: argparse.Namespace) -> tuple[str, str]:
    try:
        ipv4_network = ipaddress.ip_network(args.ipv4_network, strict=True)
        ipv6_network = ipaddress.ip_network(args.ipv6_network, strict=True)
        ipv4 = ipaddress.ip_address(args.ipv4)
        ipv6 = ipaddress.ip_address(args.ipv6)
        server_ipv4 = ipaddress.ip_address(args.server_ipv4)
        server_ipv6 = ipaddress.ip_address(args.server_ipv6)
    except ValueError as error:
        raise PeerCtlError("invalid client address or gateway subnet") from error

    if ipv4_network.version != 4 or ipv6_network.version != 6 or server_ipv4.version != 4 or server_ipv6.version != 6:
        raise PeerCtlError("gateway subnet address families are invalid")
    if ipv4.version != 4 or ipv4 not in ipv4_network or ipv4 in {
        ipv4_network.network_address,
        ipv4_network.broadcast_address,
        server_ipv4,
    }:
        raise PeerCtlError("client IPv4 address is not an assignable address in the gateway subnet")
    if ipv6.version != 6 or ipv6 not in ipv6_network or ipv6 in {
        ipv6_network.network_address,
        server_ipv6,
    }:
        raise PeerCtlError("client IPv6 address is not an assignable address in the gateway prefix")
    if ipv4.is_unspecified or ipv4.is_multicast or ipv4.is_loopback:
        raise PeerCtlError("client IPv4 address is not usable")
    if ipv6.is_unspecified or ipv6.is_multicast or ipv6.is_loopback:
        raise PeerCtlError("client IPv6 address is not usable")
    return f"{ipv4}/32", f"{ipv6}/128"


def validate_registry(value: Any, args: argparse.Namespace) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"schema_version", "peers"}:
        raise PeerCtlError("peer registry has an invalid shape")
    if value["schema_version"] != SCHEMA_VERSION or not isinstance(value["peers"], list):
        raise PeerCtlError("unsupported peer registry schema")
    if len(value["peers"]) > MAX_PEERS:
        raise PeerCtlError("peer registry exceeds the maximum peer count")

    try:
        ipv4_network = ipaddress.ip_network(args.ipv4_network, strict=True)
        ipv6_network = ipaddress.ip_network(args.ipv6_network, strict=True)
        server_ipv4 = ipaddress.ip_address(args.server_ipv4)
        server_ipv6 = ipaddress.ip_address(args.server_ipv6)
    except ValueError as error:
        raise PeerCtlError("gateway subnet configuration is invalid") from error
    if ipv4_network.version != 4 or ipv6_network.version != 6:
        raise PeerCtlError("gateway subnet address families are invalid")

    seen_keys: set[str] = set()
    seen_addresses: set[str] = set()
    for peer in value["peers"]:
        if not isinstance(peer, dict) or set(peer) != {"public_key", "ipv4", "ipv6", "status"}:
            raise PeerCtlError("peer registry entry has an invalid shape")
        if not isinstance(peer["status"], str) or peer["status"] not in {"active", "revoked"}:
            raise PeerCtlError("peer registry contains an invalid peer status")
        key = parse_public_key(peer["public_key"])
        if key in seen_keys:
            raise PeerCtlError("peer registry contains duplicate public keys")
        seen_keys.add(key)
        try:
            ipv4 = ipaddress.ip_interface(peer["ipv4"])
            ipv6 = ipaddress.ip_interface(peer["ipv6"])
        except (TypeError, ValueError) as error:
            raise PeerCtlError("peer registry contains an invalid IP address") from error
        if (ipv4.version != 4 or ipv4.network.prefixlen != 32 or ipv4.ip not in ipv4_network
                or ipv4.ip in {ipv4_network.network_address, ipv4_network.broadcast_address, server_ipv4}
                or ipv4.ip.is_unspecified or ipv4.ip.is_multicast or ipv4.ip.is_loopback):
            raise PeerCtlError("peer registry IPv4 address is outside the usable client subnet")
        if (ipv6.version != 6 or ipv6.network.prefixlen != 128 or ipv6.ip not in ipv6_network
                or ipv6.ip in {ipv6_network.network_address, server_ipv6}
                or ipv6.ip.is_unspecified or ipv6.ip.is_multicast or ipv6.ip.is_loopback):
            raise PeerCtlError("peer registry IPv6 address is outside the usable client prefix")
        for address in (ipv4, ipv6):
            canonical = str(address)
            if canonical in seen_addresses:
                raise PeerCtlError("peer registry contains duplicate client addresses")
            seen_addresses.add(canonical)
    return value


def load_registry(path: Path, args: argparse.Namespace) -> dict[str, Any]:
    if path.is_symlink() or path.parent.is_symlink():
        raise PeerCtlError("peer registry path cannot be a symbolic link")
    if not path.exists():
        return {"schema_version": SCHEMA_VERSION, "peers": []}
    parent_mode = stat.S_IMODE(path.parent.stat().st_mode)
    if parent_mode & 0o077:
        raise PeerCtlError("peer registry directory permissions must deny group and other access")
    metadata = path.stat()
    if metadata.st_size > MAX_REGISTRY_BYTES:
        raise PeerCtlError("peer registry exceeds the size limit")
    if stat.S_IMODE(metadata.st_mode) & 0o077:
        raise PeerCtlError("peer registry permissions must deny group and other access")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PeerCtlError("peer registry cannot be read or parsed") from error
    return validate_registry(value, args)


def save_registry(path: Path, registry: dict[str, Any]) -> None:
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(parent.stat().st_mode) & 0o077:
        raise PeerCtlError("peer registry directory permissions must be 0700 or stricter")

    payload = (json.dumps(registry, sort_keys=True, indent=2) + "\n").encode()
    if len(payload) > MAX_REGISTRY_BYTES:
        raise PeerCtlError("peer registry exceeds the size limit")

    descriptor, temporary_name = tempfile.mkstemp(prefix=".peers-", dir=parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_name, path)
        os.chmod(path, 0o600)
        directory_fd = os.open(parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def run_wg(args: argparse.Namespace, *wg_args: str) -> None:
    try:
        subprocess.run(
            [args.wg_binary, *wg_args],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise PeerCtlError("WireGuard peer operation failed; retry with the sync command") from error


def require_root() -> None:
    if os.geteuid() != 0:
        raise PeerCtlError("peer changes must be run as root")


def current_peers(args: argparse.Namespace) -> set[str]:
    try:
        result = subprocess.run(
            [args.wg_binary, "show", args.interface, "peers"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise PeerCtlError("unable to inspect the active WireGuard peer set") from error
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def command_add(args: argparse.Namespace, registry: dict[str, Any]) -> None:
    key = parse_public_key(args.public_key)
    ipv4, ipv6 = parse_client_addresses(args)
    existing = next((peer for peer in registry["peers"] if peer["public_key"] == key), None)
    if existing is not None:
        if existing["ipv4"] != ipv4 or existing["ipv6"] != ipv6:
            raise PeerCtlError("existing peer public key is assigned different addresses")
        if args.dry_run:
            print(f"Would ensure peer {key} is active")
            return
        existing["status"] = "active"
        save_registry(args.registry, registry)
        run_wg(args, "set", args.interface, "peer", key, "allowed-ips", f"{ipv4},{ipv6}")
        return

    if any(peer["ipv4"] == ipv4 or peer["ipv6"] == ipv6 for peer in registry["peers"]):
        raise PeerCtlError("one or more client addresses are already assigned")
    if len(registry["peers"]) >= MAX_PEERS:
        raise PeerCtlError("peer registry has reached its maximum peer count")

    peer = {"public_key": key, "ipv4": ipv4, "ipv6": ipv6, "status": "active"}
    if args.dry_run:
        print(f"Would add peer {key} with {ipv4} and {ipv6}")
        return

    registry["peers"].append(peer)
    save_registry(args.registry, registry)
    run_wg(args, "set", args.interface, "peer", key, "allowed-ips", f"{ipv4},{ipv6}")


def command_remove(args: argparse.Namespace, registry: dict[str, Any]) -> None:
    key = parse_public_key(args.public_key)
    peer = next((item for item in registry["peers"] if item["public_key"] == key), None)
    if args.dry_run:
        print(f"Would ensure peer {key} is absent")
        return

    if peer is not None:
        peer["status"] = "revoked"
        save_registry(args.registry, registry)

    if key in current_peers(args):
        run_wg(args, "set", args.interface, "peer", key, "remove")

    if peer is not None:
        registry["peers"] = [item for item in registry["peers"] if item["public_key"] != key]
        save_registry(args.registry, registry)


def command_sync(args: argparse.Namespace, registry: dict[str, Any]) -> None:
    if args.dry_run:
        for peer in registry["peers"]:
            if peer["status"] == "active":
                print(f"Would apply active peer {peer['public_key']}")
            else:
                print(f"Would remove revoked peer {peer['public_key']}")
        return

    revoked: list[str] = []
    active_keys = current_peers(args)
    for peer in registry["peers"]:
        if peer["status"] == "active":
            run_wg(
                args,
                "set",
                args.interface,
                "peer",
                peer["public_key"],
                "allowed-ips",
                f"{peer['ipv4']},{peer['ipv6']}",
            )
        else:
            if peer["public_key"] in active_keys:
                run_wg(args, "set", args.interface, "peer", peer["public_key"], "remove")
            revoked.append(peer["public_key"])

    if revoked:
        registry["peers"] = [
            peer for peer in registry["peers"] if peer["public_key"] not in set(revoked)
        ]
        save_registry(args.registry, registry)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage public-key-only FREEDOM gateway peers")
    parser.add_argument("--registry", type=Path, default=Path("/etc/freedom-gateway/peers.json"))
    parser.add_argument("--interface", default="wg0")
    parser.add_argument("--wg-binary", default="/usr/bin/wg")
    parser.add_argument("--ipv4-network", default="10.8.0.0/24")
    parser.add_argument("--ipv6-network", default="fd00:8::/64")
    parser.add_argument("--server-ipv4", default="10.8.0.1")
    parser.add_argument("--server-ipv6", default="fd00:8::1")
    parser.add_argument("--dry-run", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("add")
    add.add_argument("--public-key", required=True)
    add.add_argument("--ipv4", required=True)
    add.add_argument("--ipv6", required=True)

    remove = commands.add_parser("remove")
    remove.add_argument("--public-key", required=True)

    commands.add_parser("sync")
    commands.add_parser("list")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if not INTERFACE_RE.fullmatch(args.interface):
        raise PeerCtlError("invalid WireGuard interface name")
    registry = load_registry(args.registry, args)

    if args.command == "list":
        for peer in registry["peers"]:
            print(f"{peer['status']}\t{peer['public_key']}\t{peer['ipv4']}\t{peer['ipv6']}")
        return 0

    require_root()
    if not Path(args.wg_binary).is_file():
        raise PeerCtlError("wg executable is missing")
    if args.command == "add":
        command_add(args, registry)
    elif args.command == "remove":
        command_remove(args, registry)
    elif args.command == "sync":
        command_sync(args, registry)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (PeerCtlError, OSError, ValueError) as error:
        print(f"freedom-peerctl: {error}", file=sys.stderr)
        raise SystemExit(1)
