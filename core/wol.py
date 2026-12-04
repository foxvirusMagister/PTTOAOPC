"""Wake-on-LAN: build and send magic packets."""

from __future__ import annotations

import ipaddress
import socket

from .model import parse_mac

DEFAULT_PORT = 9
GLOBAL_BROADCAST = "255.255.255.255"


def magic_packet(mac: str) -> bytes:
    hardware = bytes.fromhex(parse_mac(mac).replace(":", ""))
    return b"\xff" * 6 + hardware * 16


def wake(
    mac: str,
    broadcast: str = GLOBAL_BROADCAST,
    port: int = DEFAULT_PORT,
    tries: int = 3,
) -> None:
    packet = magic_packet(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(tries):
            sock.sendto(packet, (broadcast, port))


def broadcast_for(ip: str, prefix: int = 24) -> str:
    network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return str(network.broadcast_address)
