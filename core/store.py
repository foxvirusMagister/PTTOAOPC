"""JSON inventory: schema-checked, atomic writes."""

from __future__ import annotations

import json
import os
from pathlib import Path

from .model import PC

SCHEMA = 1


def load(path) -> list[PC]:
    path = Path(path)
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "pcs" not in data:
        raise ValueError(f"{path}: not a PTTOAOPC inventory")
    if data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: unsupported schema {data.get('schema')!r}, expected {SCHEMA}")
    return [PC.from_dict(item) for item in data["pcs"]]


def save(path, pcs: list[PC]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema": SCHEMA, "pcs": [pc.to_dict() for pc in pcs]}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def upsert(pcs: list[PC], pc: PC) -> list[PC]:
    """Replace the entry with the same MAC, keeping the rest."""
    return [item for item in pcs if item.mac != pc.mac] + [pc]


def merge(pcs: list[PC], pc: PC) -> list[PC]:
    """Upsert, keeping the stored token when the incoming entry has none."""
    if not pc.token:
        for item in pcs:
            if item.mac == pc.mac:
                pc.token = item.token
                break
    return upsert(pcs, pc)
