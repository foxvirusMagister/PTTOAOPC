# PTTOAOPC

Program That Turns On And Off PCs. One controller PC ("King PC") manages Windows machines in
a single LAN: turn them on (Wake-on-LAN), turn them off, and cut their internet access while
keeping the local network reachable.

## Deployment model

- Targets: Windows only.
- King PC: runs this app; final build is a Windows desktop GUI.
- Each target runs the agent, installed as a Windows service under SYSTEM (needs admin rights
  for firewall and shutdown).
- WoL powers on a switched-off target; the agent does everything else once it is running.

## Development environment

- Development happens on **Linux**. Windows-only code paths cannot run here. They are guarded
  by `os.name == "nt"` and exercised with `--dry-run`.
- Real WoL, firewall and shutdown checks are done by the user on Windows machines.
- Never import `pywin32` at module import time; only inside Windows-only code.
- A Windows exe cannot be built from Linux. PyInstaller runs on Windows or CI.
- `core/` and `agent/` use the standard library only, zero third-party deps.
  PySide6 is UI-only and is introduced in the UI phase.
- Tests: `python3 -m unittest discover -s tests -v` (pass on Linux).

## Technical reality (settled, do not re-litigate)

- WoL is a magic packet: `6 x 0xFF + 16 x MAC`, UDP broadcast, port 9. There is no web-based WoL.
  A NIC's IPv6 address is irrelevant; only the MAC matters.
- WoL needs: enabled in BIOS/UEFI, enabled on the NIC, wired Ethernet, standby power.
  A target on another subnet will not wake without directed broadcast/relay.
- Windows Firewall cannot be changed remotely without credentials, which is why the agent
  exists and runs as SYSTEM.
- "Internet off, LAN on" is implemented as outbound block rules:
  TCP 80,443 and UDP 443. This blocks HTTP, HTTPS and QUIC while local traffic is untouched.
  Limits: apps on other ports still work; a VPN on a non-standard port bypasses it.
  Never disable the NIC: that kills LAN reachability too.
- No ARP spoofing, no MITM tricks.
- ICMP can be blocked on targets, so a failed ping means "unknown", not "off".
  Status = agent answers -> `online`; else ICMP -> `reachable`; else `offline`.

## Layout

```
app.py                  CLI entry point
core/                   no UI imports, no OS-specific side effects
  model.py              PC dataclass, MAC/IP validation
  store.py              pcs.json load/save, schema 1, atomic writes
  wol.py                magic packet + broadcast helpers
  status.py             agent TCP probe, ICMP ping
  agent_client.py       signed HTTP client for the agent
  discovery.py          scan the LAN for agents
agent/
  server.py             HTTP + HMAC server, command dispatch
  firewall.py           Windows Firewall rules, dry-run capable
ui/                     PySide6 GUI (later phase)
tests/                  unittest suite, runs on Linux
pcs.json                local inventory (not committed if tokens are real)
```

## Agent protocol

HTTP, default port `47100`.

- `GET /info` (no auth) -> `{name, mac, os, version}`. Used for discovery; an agent answers
  this so a scan also yields the MAC needed for WoL.
- `POST /cmd` with body `{"cmd", "args", "nonce", "ts"}` and header
  `X-Sig = HMAC-SHA256(token, raw body)`.
  Rejected: bad signature, `|now - ts| > 30s`, reused nonce.
- Commands: `ping`, `status`, `web_off`, `web_on`, `shutdown`, `reboot`.
- Token is a per-PC shared secret stored in `pcs.json`. Never store plaintext passwords.

## Inventory file (`pcs.json`)

```json
{"schema": 1, "pcs": [{"name": "...", "mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.10",
                       "token": "...", "os": "windows", "port": 47100, "last_seen": 0.0}]}
```

Writes are atomic (temp file + `os.replace`). Unknown schema is refused, not guessed.
Import merges by MAC.

## Firewall rules

Names: `PTTOAOPC-WebBlock-TCP80`, `-TCP443`, `-UDP443`, outbound block, `profile=any`,
`enable=yes`. `web_on` deletes them by name.
After applying, the agent re-reads the rules and firewall profile state and returns
`executed` + `web_blocked` + `firewall_profiles`, so a false "success" is visible.
Rule state is re-checked on agent start so a crash cannot leave a machine permanently offline.

## Roadmap

1. Done: core inventory, WoL, status, discovery, agent (HMAC, commands), CLI, tests.
2. Windows agent install as a service + real firewall verification on Windows.
3. UI on PySide6: PC cards, status with text and icon, bulk On/Off, JSON import/export.
4. Packaging: PyInstaller exe + service installer.

## Quick start

```bash
python3 app.py add "DESKTOP-1" AA:BB:CC:DD:EE:01 192.168.1.10 --token s3cret
python3 app.py list --check
python3 app.py wake "DESKTOP-1"
python3 app.py scan --add --token s3cret
python3 app.py token "DESKTOP-1" s3cret
python3 app.py agent --token s3cret --dry-run
python3 -m unittest discover -s tests -v
```

## Conventions

- Commit after every working feature, not at the end of a session. One commit = one feature
  or fix, tests green before committing.
- Message format: `feat:`, `fix:`, `test:`, `docs:`, `chore:` + short imperative summary.
- `pcs.json` stays untracked (tokens). Never commit real secrets.
- `README.md` is user-facing: update it in the same commit as any user-visible change
  (new command, flag, behaviour). `AGENTS.md` is for agents and design decisions.
- `core/` and `agent/` never import the UI.
- Every subprocess call gets a timeout.
- No silent exception swallowing in CLI paths; `-v` style detail is not a goal, clear errors are.
- Keep diffs small. No new dependency without a reason recorded in this file.
