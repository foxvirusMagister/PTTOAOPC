"""Windows Firewall control for the agent. Non-Windows runs are dry-run only."""

from __future__ import annotations

import os
import subprocess

RULE_TCP = "PTTOAOPC-WebBlock-TCP"
RULE_UDP = "PTTOAOPC-WebBlock-UDP443"
RULES = (RULE_TCP, RULE_UDP)

NETSH = "netsh"


def block_commands() -> list[list[str]]:
    return [
        [NETSH, "advfirewall", "firewall", "add", "rule", f"name={RULE_TCP}",
         "dir=out", "action=block", "protocol=TCP", "remoteport=80,443", "profile=any"],
        [NETSH, "advfirewall", "firewall", "add", "rule", f"name={RULE_UDP}",
         "dir=out", "action=block", "protocol=UDP", "remoteport=443", "profile=any"],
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


def web_blocked() -> bool:
    if os.name != "nt":
        return False
    try:
        result = subprocess.run(
            [NETSH, "advfirewall", "firewall", "show", "rule", f"name={RULE_TCP}"],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return RULE_TCP in result.stdout
