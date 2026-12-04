"""PTTOAOPC target agent: HTTP + HMAC, firewall and power commands."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import subprocess
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import firewall

VERSION = "0.2.0"
MAX_BODY = 64 * 1024
MAX_CLOCK_SKEW = 30.0
NONCE_TTL = 120.0

SEEN_NONCES: dict[str, float] = {}


class CommandError(RuntimeError):
    pass


def sign(token: str, body: bytes) -> str:
    return hmac.new(token.encode(), body, hashlib.sha256).hexdigest()


def verify(token: str, body: bytes, signature: str) -> bool:
    return hmac.compare_digest(sign(token, body), signature or "")


def local_mac() -> str:
    node = uuid.getnode()
    return ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in (40, 32, 24, 16, 8, 0))


def _probe(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def dispatch(cmd: str, args: dict, dry_run: bool) -> dict:
    if cmd == "ping":
        return {"pong": True, "time": time.time()}
    if cmd == "status":
        current = firewall.state()
        return {
            "dry_run": dry_run,
            "web_blocked": current["web_blocked"],
            "firewall_profiles": current["profiles"],
            "internet_443": _probe("1.1.1.1", 443),
        }
    if cmd in ("web_off", "web_on"):
        if os.name != "nt" and not dry_run:
            raise CommandError("firewall commands are Windows-only; restart with --dry-run")
        commands = firewall.web_off(not dry_run) if cmd == "web_off" else firewall.web_on(not dry_run)
        if dry_run:
            print(f"[agent] dry-run {cmd}: {commands}", flush=True)
            return {"commands": commands, "executed": False, "web_blocked": None}
        current = firewall.state()
        return {
            "commands": commands,
            "executed": True,
            "web_blocked": current["web_blocked"],
            "firewall_profiles": current["profiles"],
        }
    if cmd in ("shutdown", "reboot"):
        if os.name != "nt" and not dry_run:
            raise CommandError("power commands are Windows-only; restart with --dry-run")
        flag = "/s" if cmd == "shutdown" else "/r"
        if dry_run:
            print(f"[agent] dry-run {cmd}: shutdown {flag} /t 0", flush=True)
            return {"executed": False, "dry_run": True}
        subprocess.run(["shutdown", flag, "/t", "0"], check=True)
        return {"executed": True, "dry_run": False}
    raise CommandError(f"unknown command: {cmd}")


def make_handler(token: str, dry_run: bool, name: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"PTTOAOPC-Agent/{VERSION}"

        def _reply(self, code: int, payload: dict) -> None:
            blob = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise ValueError("bad body size")
            return self.rfile.read(length)

        def do_GET(self) -> None:
            if self.path != "/info":
                self._reply(404, {"error": "not found"})
                return
            self._reply(200, {
                "name": name,
                "mac": local_mac(),
                "os": "windows" if os.name == "nt" else os.name,
                "version": VERSION,
            })

        def do_POST(self) -> None:
            if self.path != "/cmd":
                self._reply(404, {"error": "not found"})
                return
            try:
                body = self._read_body()
            except ValueError as exc:
                self._reply(413, {"error": str(exc)})
                return
            if not verify(token, body, self.headers.get("X-Sig", "")):
                self._reply(401, {"error": "bad signature"})
                return
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                self._reply(400, {"error": "bad json"})
                return
            if abs(time.time() - float(payload.get("ts", 0))) > MAX_CLOCK_SKEW:
                self._reply(401, {"error": "stale request"})
                return
            nonce = str(payload.get("nonce", ""))
            now = time.time()
            for key, seen in list(SEEN_NONCES.items()):
                if now - seen > NONCE_TTL:
                    del SEEN_NONCES[key]
            if not nonce or nonce in SEEN_NONCES:
                self._reply(401, {"error": "replayed request"})
                return
            SEEN_NONCES[nonce] = now
            try:
                result = dispatch(str(payload.get("cmd", "")), payload.get("args") or {}, dry_run)
            except (CommandError, RuntimeError, subprocess.SubprocessError) as exc:
                self._reply(400, {"error": str(exc)})
                return
            self._reply(200, {"ok": True, **result})

        def log_message(self, fmt: str, *args) -> None:
            print(f"[agent] {self.address_string()} {fmt % args}", flush=True)

    return Handler


def serve(
    port: int = 47100,
    token: str = "",
    name: str | None = None,
    bind: str = "0.0.0.0",
    dry_run: bool = False,
) -> None:
    if not token:
        raise SystemExit("agent requires --token")
    hostname = name or socket.gethostname()
    httpd = ThreadingHTTPServer((bind, port), make_handler(token, dry_run, hostname))
    mode = " (dry-run)" if dry_run else ""
    print(f"[agent] {hostname} listening on {bind}:{port}{mode}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("[agent] stopped", flush=True)
    finally:
        httpd.server_close()
