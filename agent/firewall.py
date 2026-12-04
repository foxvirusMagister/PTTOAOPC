"""Windows Firewall control for the agent. Non-Windows runs are dry-run only."""

from __future__ import annotations

import os
import subprocess

NETSH = "netsh"
POWERSHELL = "powershell"

RULE_PREFIX = "PTTOAOPC-WebBlock-"
PORTS = (("TCP", 80), ("TCP", 443), ("UDP", 443))
RULES = tuple(f"{RULE_PREFIX}{proto}{port}" for proto, port in PORTS)


def block_commands() -> list[list[str]]:
    return [
        [NETSH, "advfirewall", "firewall", "add", "rule", f"name={name}",
         "dir=out", "action=block", f"protocol={proto}", f"remoteport={port}",
         "profile=any", "enable=yes"]
        for name, (proto, port) in zip(RULES, PORTS)
    ]


def unblock_commands() -> list[list[str]]:
    return [
        [NETSH, "advfirewall", "firewall", "delete", "rule", f"name={rule}"]
        for rule in RULES
    ]


def _run(commands: list[list[str]], execute: bool) -> list[str]:
    rendered = [" ".join(cmd) for cmd in commands]
    if not execute:
        return rendered
    if os.name != "nt":
        raise RuntimeError("firewall rules are Windows-only; use --dry-run elsewhere")
    for cmd in commands:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"{' '.join(cmd)}: {exc}") from exc
        if result.returncode != 0:
            output = (result.stdout + result.stderr).strip()
            # Deleting a rule that is already absent is not a failure.
            if "No rules match" in output:
                continue
            raise RuntimeError(f"{' '.join(cmd)}: {output or 'exit ' + str(result.returncode)}")
    return rendered


def web_off(execute: bool = True) -> list[str]:
    return _run(block_commands(), execute)


def web_on(execute: bool = True) -> list[str]:
    return _run(unblock_commands(), execute)


def _powershell(script: str, timeout: float = 20.0) -> str:
    """Run PowerShell and return stdout. Property names stay English under any locale."""
    try:
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def state() -> dict:
    """Rules present and firewall profile state, in one PowerShell call."""
    if os.name != "nt":
        return {"web_blocked": False, "profiles": []}
    script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$r=@(Get-NetFirewallRule -DisplayName 'PTTOAOPC-WebBlock-*').Count; "
        "'RULES=' + $r; "
        "Get-NetFirewallProfile | ForEach-Object { 'PROFILE=' + $_.Name + ':' + $_.Enabled }"
    )
    blocked = False
    profiles: list[dict] = []
    for line in _powershell(script).splitlines():
        line = line.strip()
        if line.startswith("RULES="):
            try:
                blocked = int(line[len("RULES="):]) >= len(RULES)
            except ValueError:
                blocked = False
        elif line.startswith("PROFILE="):
            name, _, enabled = line[len("PROFILE="):].partition(":")
            if name:
                profiles.append({"profile": name, "enabled": enabled.lower() == "true"})
    return {"web_blocked": blocked, "profiles": profiles}


def web_blocked() -> bool:
    return state()["web_blocked"]
