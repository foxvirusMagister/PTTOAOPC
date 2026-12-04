#!/usr/bin/env python3
"""PTTOAOPC command line."""

from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path

from core import agent_client, discovery, status, store, wol
from core.model import PC

DEFAULT_CONFIG = Path(__file__).with_name("pcs.json")
DEFAULT_PORT = 47100


def load(args) -> list[PC]:
    return store.load(args.config)


def save(args, pcs: list[PC]) -> None:
    store.save(args.config, pcs)


def find(pcs: list[PC], key: str) -> PC:
    key = key.lower()
    for pc in pcs:
        if key in (pc.name.lower(), pc.mac, pc.ip):
            return pc
    raise SystemExit(f"unknown PC: {key}")


def cmd_list(args) -> None:
    pcs = load(args)
    if not pcs:
        print("no PCs configured. add one:")
        print('  app.py add "DESKTOP-1" AA:BB:CC:DD:EE:01 192.168.1.10 --token s3cret')
        return
    for pc in pcs:
        state = status.check(pc) if args.check else ""
        print(f"{pc.name:<14} {pc.ip:<16} {pc.mac:<18} {state}".rstrip())


def cmd_add(args) -> None:
    pc = PC(name=args.name, mac=args.mac, ip=args.ip, token=args.token or "", port=args.port)
    save(args, store.merge(load(args), pc))
    print(f"saved {pc.name} ({pc.ip}, {pc.mac})")


def cmd_token(args) -> None:
    pcs = load(args)
    pc = find(pcs, args.key)
    pc.token = args.token
    save(args, store.upsert(pcs, pc))
    print(f"token set for {pc.name}")


def cmd_remove(args) -> None:
    pcs = load(args)
    pc = find(pcs, args.key)
    save(args, [item for item in pcs if item.mac != pc.mac])
    print(f"removed {pc.name}")


def cmd_wake(args) -> None:
    pcs = load(args)
    targets = pcs if args.all else [find(pcs, key) for key in args.keys]
    if not targets:
        raise SystemExit("nothing to wake")
    for pc in targets:
        wol.wake(pc.mac)
        directed = wol.broadcast_for(pc.ip)
        if directed != wol.GLOBAL_BROADCAST:
            wol.wake(pc.mac, broadcast=directed)
        print(f"wol -> {pc.name} ({pc.mac})")


def cmd_status(args) -> None:
    for pc in load(args):
        print(f"{pc.name:<14} {status.check(pc)}")


def cmd_scan(args) -> None:
    found = discovery.scan(args.subnet, port=args.port)
    if not found:
        print("no agents found")
        return
    for item in found:
        print(f"{item['ip']:<16} {item.get('mac', '?'):<18} {item.get('name', '?')}")
    if args.add:
        pcs = load(args)
        added = 0
        for item in found:
            if not item.get("mac"):
                continue
            pcs = store.merge(pcs, PC(
                name=item.get("name") or item["ip"],
                mac=item["mac"],
                ip=item["ip"],
                token=args.token,
                port=args.port,
            ))
            added += 1
        save(args, pcs)
        print(f"added {added} PC(s) to {args.config}")
        missing = [pc.name for pc in pcs if not pc.token]
        if missing:
            print(f"no token yet: {', '.join(missing)}. set it: app.py token <name> <token>")


def cmd_web(args) -> None:
    pc = find(load(args), args.key)
    want_off = args.state == "off"
    result = agent_client.command(pc, "web_off" if want_off else "web_on")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if not result.get("executed", True):
        print("warning: agent runs in dry-run, nothing was changed")
    elif want_off and not result.get("web_blocked"):
        print("warning: block rules not found after applying, run diag")
    elif not want_off and result.get("web_blocked"):
        print("warning: block rules still present after removal")


def cmd_diag(args) -> None:
    pc = find(load(args), args.key)
    print(json.dumps(agent_client.command(pc, "status"), indent=2, ensure_ascii=False))


def cmd_power(args) -> None:
    pc = find(load(args), args.key)
    print(agent_client.command(pc, args.state))


def cmd_export(args) -> None:
    pcs = load(args)
    store.save(args.path, pcs)
    print(f"exported {len(pcs)} PC(s) to {args.path}")


def cmd_import(args) -> None:
    pcs = load(args)
    incoming = store.load(args.path)
    for pc in incoming:
        pcs = store.merge(pcs, pc)
    save(args, pcs)
    print(f"imported {len(incoming)} PC(s), {len(pcs)} total")


def cmd_agent(args) -> None:
    from agent import server
    server.serve(port=args.port, token=args.token, name=args.name, dry_run=args.dry_run)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="app.py", description="Power and network control for LAN PCs")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help=f"inventory file (default: {DEFAULT_CONFIG.name})")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="show configured PCs")
    p.add_argument("--check", action="store_true", help="probe each PC")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("add", help="add or update a PC")
    p.add_argument("name")
    p.add_argument("mac")
    p.add_argument("ip")
    p.add_argument("--token", default="")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("remove", help="remove a PC by name, MAC or IP")
    p.add_argument("key")
    p.set_defaults(func=cmd_remove)

    p = sub.add_parser("wake", help="send Wake-on-LAN")
    p.add_argument("keys", nargs="*")
    p.add_argument("--all", action="store_true")
    p.set_defaults(func=cmd_wake)

    p = sub.add_parser("status", help="probe every PC")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("scan", help="find agents on the LAN")
    p.add_argument("--subnet", help="CIDR, default: local /24")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--add", action="store_true", help="add found PCs to the inventory")
    p.add_argument("--token", default="", help="agent token to store for added PCs")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("token", help="set the agent token for a PC")
    p.add_argument("key")
    p.add_argument("token")
    p.set_defaults(func=cmd_token)

    p = sub.add_parser("web", help="cut or restore internet access")
    p.add_argument("state", choices=("on", "off"))
    p.add_argument("key")
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("power", help="shut down or reboot a PC")
    p.add_argument("state", choices=("shutdown", "reboot"))
    p.add_argument("key")
    p.set_defaults(func=cmd_power)

    p = sub.add_parser("diag", help="agent firewall and network state")
    p.add_argument("key")
    p.set_defaults(func=cmd_diag)

    p = sub.add_parser("export", help="write the inventory to another file")
    p.add_argument("path", type=Path)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("import", help="merge PCs from another inventory file")
    p.add_argument("path", type=Path)
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("agent", help="run the target agent")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--token", required=True)
    p.add_argument("--name", default=None)
    p.add_argument("--dry-run", action="store_true", help="log commands instead of executing them")
    p.set_defaults(func=cmd_agent, config=DEFAULT_CONFIG)

    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        args.func(args)
    except (agent_client.AgentError, ValueError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
