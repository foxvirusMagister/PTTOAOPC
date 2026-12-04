"""Tests that run on Linux."""

from __future__ import annotations

import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from agent import firewall, server
from core import agent_client, store
from core.model import PC, parse_mac


class MacTests(unittest.TestCase):
    def test_normalises_common_forms(self) -> None:
        for value in ("AA:BB:CC:DD:EE:FF", "aabbccddeeff", "aa-bb-cc-dd-ee-ff"):
            self.assertEqual(parse_mac(value), "aa:bb:cc:dd:ee:ff")

    def test_rejects_garbage(self) -> None:
        with self.assertRaises(ValueError):
            parse_mac("nope")
        with self.assertRaises(ValueError):
            parse_mac("aa:bb:cc")


class WolTests(unittest.TestCase):
    def test_magic_packet_shape(self) -> None:
        packet = wol_packet("aa:bb:cc:dd:ee:ff")
        self.assertEqual(len(packet), 6 + 16 * 6)
        self.assertEqual(packet[:6], b"\xff" * 6)
        self.assertEqual(packet[6:12], bytes.fromhex("aabbccddeeff"))
        self.assertEqual(packet[6:], bytes.fromhex("aabbccddeeff") * 16)

    def test_broadcast_for(self) -> None:
        from core import wol
        self.assertEqual(wol.broadcast_for("192.168.1.50"), "192.168.1.255")
        self.assertEqual(wol.broadcast_for("10.0.5.7", prefix=16), "10.0.255.255")


def wol_packet(mac: str) -> bytes:
    from core import wol
    return wol.magic_packet(mac)


class StoreTests(unittest.TestCase):
    def test_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "pcs.json"
            pc = PC(name="King", mac="AA:BB:CC:DD:EE:01", ip="192.168.1.10", token="s3cret")
            store.save(path, [pc])
            loaded = store.load(path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].token, "s3cret")
            self.assertEqual(loaded[0].mac, "aa:bb:cc:dd:ee:01")
            self.assertEqual(json.loads(path.read_text())["schema"], 1)

    def test_missing_file_is_empty(self) -> None:
        self.assertEqual(store.load(pathlib.Path("/nonexistent/pcs.json")), [])

    def test_schema_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bad.json"
            path.write_text(json.dumps({"schema": 99, "pcs": []}))
            with self.assertRaises(ValueError):
                store.load(path)

    def test_upsert_replaces_by_mac(self) -> None:
        first = PC(name="a", mac="aa:bb:cc:dd:ee:01", ip="10.0.0.1")
        second = PC(name="a2", mac="aa:bb:cc:dd:ee:01", ip="10.0.0.2")
        result = store.upsert([first], second)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].ip, "10.0.0.2")

    def test_merge_keeps_stored_token(self) -> None:
        stored = PC(name="a", mac="aa:bb:cc:dd:ee:01", ip="10.0.0.1", token="tok")
        incoming = PC(name="a", mac="aa:bb:cc:dd:ee:01", ip="10.0.0.9")
        self.assertEqual(store.merge([stored], incoming)[0].token, "tok")

    def test_merge_accepts_new_token(self) -> None:
        stored = PC(name="a", mac="aa:bb:cc:dd:ee:01", ip="10.0.0.1", token="old")
        incoming = PC(name="a", mac="aa:bb:cc:dd:ee:01", ip="10.0.0.1", token="new")
        self.assertEqual(store.merge([stored], incoming)[0].token, "new")

    def test_rejects_bad_ip(self) -> None:
        with self.assertRaises(ValueError):
            PC(name="x", mac="aa:bb:cc:dd:ee:01", ip="192.168.1.999")


class FirewallTests(unittest.TestCase):
    def test_block_commands(self) -> None:
        commands = firewall.web_off(execute=False)
        self.assertEqual(len(commands), 3)
        self.assertTrue(all("action=block" in cmd for cmd in commands))
        self.assertTrue(any("remoteport=80 " in cmd for cmd in commands))
        self.assertTrue(any("remoteport=443" in cmd and "protocol=TCP" in cmd for cmd in commands))
        self.assertTrue(any("remoteport=443" in cmd and "protocol=UDP" in cmd for cmd in commands))

    def test_unblock_commands(self) -> None:
        commands = firewall.web_on(execute=False)
        self.assertEqual(len(commands), 3)
        self.assertTrue(all("delete" in cmd for cmd in commands))

    def test_rule_names(self) -> None:
        self.assertEqual(
            firewall.RULES,
            ("PTTOAOPC-WebBlock-TCP80", "PTTOAOPC-WebBlock-TCP443", "PTTOAOPC-WebBlock-UDP443"),
        )


class AuthTests(unittest.TestCase):
    def test_signature_roundtrip(self) -> None:
        body = b'{"cmd":"ping"}'
        signature = server.sign("token", body)
        self.assertTrue(server.verify("token", body, signature))
        self.assertFalse(server.verify("other", body, signature))
        self.assertFalse(server.verify("token", b'{"cmd":"reboot"}', signature))
        self.assertFalse(server.verify("token", body, ""))


class AgentIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.httpd = ThreadingHTTPServer(
            ("127.0.0.1", 0), server.make_handler("tok", dry_run=True, name="test-pc")
        )
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def pc(self, token: str = "tok") -> PC:
        return PC(name="test", mac="aa:bb:cc:dd:ee:01", ip="127.0.0.1", token=token, port=self.port)

    def test_ping_command(self) -> None:
        result = agent_client.command(self.pc(), "ping")
        self.assertTrue(result["ok"])
        self.assertTrue(result["pong"])

    def test_info_is_open(self) -> None:
        info = agent_client.info("127.0.0.1", self.port)
        self.assertEqual(info["name"], "test-pc")
        self.assertEqual(len(info["mac"].replace(":", "")), 12)

    def test_web_off_dry_run(self) -> None:
        result = agent_client.command(self.pc(), "web_off")
        self.assertFalse(result["executed"])
        self.assertIsNone(result["web_blocked"])
        self.assertEqual(len(result["commands"]), 3)

    def test_status_reports_diagnostics(self) -> None:
        result = agent_client.command(self.pc(), "status")
        for key in ("dry_run", "web_blocked", "firewall_profiles", "internet_443"):
            self.assertIn(key, result)
        self.assertTrue(result["dry_run"])

    def test_wrong_token_rejected(self) -> None:
        with self.assertRaises(agent_client.AgentError):
            agent_client.command(self.pc(token="wrong"), "ping")

    def test_replayed_request_rejected(self) -> None:
        body = agent_client.build_body("ping")
        headers = {
            "Content-Type": "application/json",
            "X-Sig": agent_client.sign("tok", body),
        }
        url = f"http://127.0.0.1:{self.port}/cmd"

        def post() -> int:
            request = urllib.request.Request(url, data=body, method="POST", headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=3):
                    return 200
            except urllib.error.HTTPError as exc:
                return exc.code

        self.assertEqual(post(), 200)
        self.assertEqual(post(), 401)

    def test_unknown_command_fails(self) -> None:
        with self.assertRaises(agent_client.AgentError):
            agent_client.command(self.pc(), "format_disk")


if __name__ == "__main__":
    unittest.main()
