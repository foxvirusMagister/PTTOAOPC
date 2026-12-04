"""Find agents on the local network."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

from . import agent_client, status

DEFAULT_PORT = 47100
MAX_HOSTS = 4096


def local_ip(destination: str = "8.8.8.8") -> str:
    """Primary LAN address, without sending any traffic."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((destination, 80))
        return sock.getsockname()[0]


def guess_subnet(prefix: int = 24) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(f"{local_ip()}/{prefix}", strict=False)


def scan(
    network: str | None = None,
    port: int = DEFAULT_PORT,
    workers: int = 128,
    timeout: float = 0.35,
) -> list[dict]:
    net = ipaddress.ip_network(network, strict=False) if network else guess_subnet()
    if net.num_addresses > MAX_HOSTS:
        raise ValueError(f"refusing to scan {net}: {net.num_addresses} addresses")

    def probe(ip) -> dict | None:
        address = str(ip)
        if not status.tcp_open(address, port, timeout):
            return None
        try:
            found = agent_client.info(address, port, timeout)
        except OSError:
            return None
        found["ip"] = address
        return found

    with ThreadPoolExecutor(max_workers=workers) as pool:
        hosts = pool.map(probe, net.hosts())
        return [item for item in hosts if item]
