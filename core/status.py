"""Best-effort reachability checks."""

from __future__ import annotations

import os
import socket
import subprocess

DEVNULL = subprocess.DEVNULL
ONLINE = "online"
REACHABLE = "reachable"
OFFLINE = "offline"


def ping(ip: str, timeout: float = 1.0) -> bool:
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), ip]
    try:
        result = subprocess.run(cmd, stdout=DEVNULL, stderr=DEVNULL, timeout=timeout + 2)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def tcp_open(ip: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def check(pc) -> str:
    """online: agent answers. reachable: only ICMP. offline: nothing."""
    if tcp_open(pc.ip, pc.port):
        return ONLINE
    if ping(pc.ip):
        return REACHABLE
    return OFFLINE
