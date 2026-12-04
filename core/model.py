"""Inventory model for managed PCs."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass

FIELDS = ("name", "mac", "ip", "token", "os", "port", "last_seen")


def parse_mac(value: str) -> str:
    """Normalise aa:bb:cc:dd:ee:ff, aabbccddeeff and aa-bb-... to one form."""
    raw = re.sub(r"[^0-9a-fA-F]", "", str(value)).lower()
    if len(raw) != 12:
        raise ValueError(f"invalid MAC address: {value!r}")
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


@dataclass
class PC:
    name: str
    mac: str
    ip: str
    token: str = ""
    os: str = "windows"
    port: int = 47100
    last_seen: float = 0.0

    def __post_init__(self) -> None:
        self.name = str(self.name).strip()
        if not self.name:
            raise ValueError("PC name must not be empty")
        self.mac = parse_mac(self.mac)
        self.ip = str(ipaddress.IPv4Address(str(self.ip).strip()))
        self.token = str(self.token or "")
        self.os = str(self.os or "windows").lower()
        self.port = int(self.port)
        if not 1 <= self.port <= 65535:
            raise ValueError(f"invalid port: {self.port}")

    @property
    def id(self) -> str:
        return self.mac

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "PC":
        missing = [name for name in ("name", "mac", "ip") if not data.get(name)]
        if missing:
            raise ValueError(f"PC entry missing fields: {', '.join(missing)}")
        return cls(**{name: data[name] for name in FIELDS if name in data})
