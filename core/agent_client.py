"""Signed HTTP client for the target agent."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request

TIMEOUT = 3.0


class AgentError(RuntimeError):
    pass


def sign(token: str, body: bytes) -> str:
    return hmac.new(token.encode(), body, hashlib.sha256).hexdigest()


def build_body(cmd: str, **args) -> bytes:
    payload = {"cmd": cmd, "args": args, "nonce": secrets.token_hex(16), "ts": time.time()}
    return json.dumps(payload, separators=(",", ":")).encode()


def command(pc, cmd: str, timeout: float = TIMEOUT, **args) -> dict:
    if not pc.token:
        raise AgentError(f"{pc.name}: no token configured")
    body = build_body(cmd, **args)
    request = urllib.request.Request(
        f"http://{pc.ip}:{pc.port}/cmd",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "X-Sig": sign(pc.token, body)},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raise AgentError(f"{pc.name}: agent returned HTTP {exc.code}") from exc
    except OSError as exc:
        raise AgentError(f"{pc.name}: {exc}") from exc


def info(ip: str, port: int, timeout: float = 1.0) -> dict:
    with urllib.request.urlopen(f"http://{ip}:{port}/info", timeout=timeout) as response:
        return json.loads(response.read().decode())
