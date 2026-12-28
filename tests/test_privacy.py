"""Check the information exposed by published templates and per-device profiles."""

import json
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import generate
import release


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(
            domain="unit.example.org",
            label="Gateway",
            ipv4="192.0.2.1",
            ipv6="2001:db8::1",
            interface="test0",
            ssh_ports=[22],
            lanes=6,
            lane_mbps=162,
            client_bytes=800_000_000_000,
            wire_bytes=1_800_000_000_000,
            test_bytes=200_000_000_000,
            cert_chain="/test/chain",
            cert_key="/test/key",
        )
        self.owner = generate.credentials()
        self.guest = generate.credentials()
        self.files, self.front, raw = generate.rendered(
            self.cfg, self.owner, {"phone": self.guest}
        )
        self.server = json.loads(raw)

    def test_landing_page_and_controller_are_separate(self):
        page = self.files["index.html"]
        local = self.server["experimental"]["clash_api"]
        self.assertEqual(local["external_controller"], "127.0.0.1:16083")
        self.assertTrue(self.server["log"]["disabled"])
        self.assertEqual(self.server["inbounds"][1]["listen"], "127.0.0.1")
        self.assertIn("private, no-store", self.front)
        self.assertIn("strict-sni", self.front)
        self.assertIn("no-referrer", self.front)
        for hidden in [
            self.cfg["domain"], self.cfg["ipv4"], self.cfg["ipv6"],
            *self.owner.values(), *self.guest.values(), local["secret"],
        ]:
            self.assertNotIn(hidden, page)
        for name, data in self.files.items():
            if isinstance(data, bytes):
                data = data.decode()
            self.assertNotIn(local["secret"], data, name)
            self.assertNotIn(self.owner["TOKEN"], data, name)
            self.assertNotIn(self.guest["TOKEN"], data, name)

    def test_clients_verify_tls_and_do_not_share_passwords(self):
        for prefix, cred in [("", self.owner), ("device-phone-", self.guest)]:
            for name in ("profile.yaml", "lite.yaml"):
                profile = yaml.safe_load(self.files[prefix + name])
                self.assertFalse(profile["allow-lan"])
                self.assertEqual(profile["bind-address"], "127.0.0.1")
                for node in profile["proxies"]:
                    self.assertFalse(node["skip-cert-verify"])
                    self.assertEqual(node["sni"], self.cfg["domain"])
                    key = "HY" if node["type"] == "hysteria2" else "AT"
                    self.assertEqual(node["password"], cred[key])
            for name in ("mixed.json", "native.json"):
                profile = json.loads(self.files[prefix + name])
                for node in profile["outbounds"]:
                    if node["type"] in ("hysteria2", "anytls"):
                        self.assertTrue(node["tls"]["enabled"])
                        self.assertFalse(node["tls"].get("insecure", False))
                        self.assertEqual(node["tls"]["server_name"], self.cfg["domain"])

    def test_distribution_uses_only_static_files(self):
        package = set(release.FILES)
        self.assertEqual({p for p in package if "/" not in p}, {"install.sh", "LICENSE"})
        for p in package:
            self.assertNotIn("..", p)
            self.assertFalse(p.startswith("/"))
            self.assertNotIn("\\", p)
            self.assertFalse(p.endswith((".pem", ".key", ".db", ".yaml", ".log")))
            if "/" in p:
                self.assertIn(p.split("/", 1)[0], {"src", "units", "assets"})
        for bad in ("credentials.json", "settings.json", "devices.json", "ledger.json"):
            self.assertFalse(any(Path(p).name == bad for p in package))


if __name__ == "__main__":
    unittest.main()
