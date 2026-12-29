"""Check the information exposed by published templates and per-device profiles."""

import base64
import json
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import generate
import release
import privacy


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
            lane_mbps=153,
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
        for prefix, cred in [("", self.owner), ("device-phone.", self.guest)]:
            for name in ("profile.yaml", "lite.yaml", "private.yaml", "private-lite.yaml"):
                profile = yaml.safe_load(self.files[prefix + name])
                self.assertFalse(profile["allow-lan"])
                self.assertEqual(profile["bind-address"], "127.0.0.1")
                lanes = [n for p in profile["proxy-providers"].values() for n in p["payload"]]
                for node in profile["proxies"] + lanes:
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
                self.assertIn(p.split("/", 1)[0], {"src", "units", "assets", "tlsfront"})
        for bad in ("credentials.json", "settings.json", "devices.json", "ledger.json"):
            self.assertFalse(any(Path(p).name == bad for p in package))

    def test_ech_key_separation_and_validation(self):
        # Format test only. The integration suite also negotiates real keys.
        secret = bytes(range(32))
        domain = self.cfg["domain"].encode()
        record = bytes(range(48, 92)) + bytes([len(domain)]) + domain + b"\0\0"
        param = b"\xfe\r" + len(record).to_bytes(2, "big") + record
        public = len(param).to_bytes(2, "big") + param
        body = base64.b64encode(b"\0 " + secret + public)
        key = b"-----BEGIN ECH KEYS-----\n" + body + b"\n-----END ECH KEYS-----\n"
        ctx = privacy.context(self.cfg, key)
        self.assertEqual(base64.b64decode(ctx["_ech_public"]), public)
        self.assertNotIn("_ech_private", self.cfg)
        files, front, raw = generate.rendered(ctx, self.owner, {"tablet": self.guest})
        self.assertIn("in.sock", front)
        self.assertIn("edge-v1.sock backup", front)
        self.assertIn("ECH KEYS", raw)
        for n, v in files.items():
            v = v.encode() if isinstance(v, str) else v
            self.assertNotIn(body, v, n)
            self.assertNotIn(b"ECH KEYS", v, n)
            if n.endswith(".yaml"):
                for node in yaml.safe_load(v)["proxies"]:
                    self.assertTrue(node["ech-opts"]["enable"])
                    self.assertEqual(base64.b64decode(node["ech-opts"]["config"]), public)
                    self.assertFalse(node["skip-cert-verify"])
            if n.endswith(("native.json", "mixed.json")):
                for node in json.loads(v)["outbounds"]:
                    if node["type"] in ("anytls", "hysteria2"):
                        self.assertEqual(node["tls"]["min_version"], "1.3")
                        self.assertTrue(node["tls"]["ech"]["enabled"])
                        self.assertFalse(node["tls"]["insecure"])
        for bad in [key[:-19], key.replace(b"ECH KEYS", b"ECH CONFIGS"), b""]:
            with self.assertRaises(ValueError):
                privacy.context(self.cfg, bad)
        with self.assertRaises(ValueError):
            privacy.context({**self.cfg, "domain": "other.example.org"}, key)

    def test_device_names_cannot_overlap_format_suffixes(self):
        devices = {"phone": self.guest, "phone-private": generate.credentials()}
        files, front, _ = generate.rendered(self.cfg, self.owner, devices)
        labels = [k for k in files if k.startswith("device-")]
        self.assertEqual(len(labels), 14)
        for name, identity in devices.items():
            own = [s for s in labels if s.startswith("device-" + name + ".")]
            self.assertEqual(len(own), 7)
            for key in own:
                body = files[key]
                if isinstance(body, bytes):
                    body = base64.b64decode(body).decode()
                for kind in ["HY", "AT"]:
                    self.assertIn(identity[kind], body)
                    self.assertNotIn(self.owner[kind], body)
                    for other, c in devices.items():
                        if other != name:
                            self.assertNotIn(c[kind], body)
                self.assertEqual(front.count("file /etc/edge-proxy/" + key + " "), 1)
        bad = {**self.guest, "HY": "bad"}
        with self.assertRaises(ValueError):
            generate.rendered(self.cfg, self.owner, {"phone": bad})

    def test_device_order_and_dispatch(self):
        users = {"tablet": self.guest, "laptop": generate.credentials()}
        initial = privacy.dispatch(self.owner, users)
        self.assertEqual(initial, privacy.dispatch(self.owner, dict(sorted(users.items()))))
        self.assertEqual(len(set(initial.splitlines())), 3)
        self.assertNotIn(self.guest["AT"], initial)


if __name__ == "__main__":
    unittest.main()
