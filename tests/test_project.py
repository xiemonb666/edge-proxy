import base64
import hashlib
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from decisions import Cache, approved, decide
from fetch import urlcheck
from firewall import rules
from generate import credentials, device_id, rendered, validate
from profiles import make, native
from smart import plan

CFG = dict(
    domain="edge.example.org",
    ipv4="192.0.2.45",
    ipv6="2001:db8::45",
    label="Lab",
    interface="eth0",
    lanes=6,
    lane_mbps=153,
    ssh_ports=[22],
    cert_chain="/ca/chain",
    cert_key="/ca/key",
    client_bytes=800_000_000_000,
    test_bytes=200_000_000_000,
    wire_bytes=1_800_000_000_000,
)


class ProfileTest(unittest.TestCase):
    def test_v4_and_v6(self):
        for cfg in [CFG, {**CFG, "ipv6": ""}]:
            for lite in [True, False]:
                obj = make(cfg, lite)
                names = {n["name"] for n in obj["proxies"]}
                names.update(g["name"] for g in obj["proxy-groups"])
                self.assertEqual(len(names), len(obj["proxies"]) + len(obj["proxy-groups"]))
                pools = obj["proxy-providers"]
                self.assertEqual(set(pools), {"DLPool", "Standby"} | (set() if lite else {"AutoPool"}))
                for group in obj["proxy-groups"]:
                    if group["type"] == "load-balance":
                        self.assertIn(group["use"], (["DLPool"], ["AutoPool"]))
                        self.assertIn(group["empty-fallback"], names)
                    else:
                        self.assertTrue(group["proxies"] and set(group["proxies"]) <= names)
                        if group["type"] == "fallback":
                            self.assertEqual(group["use"], ["Standby"])
                        else:
                            self.assertNotIn("use", group)
                    self.assertTrue(set(group.get("use", [])) <= pools.keys())
                for node in [*obj["proxies"], *(n for pool in pools.values() for n in pool["payload"])]:
                    self.assertTrue(node["server"] and not node["skip-cert-verify"])
                    self.assertEqual(node["sni"], cfg["domain"])
                providers = obj["rule-providers"]
                self.assertEqual(set(providers), {"IPCN", "SitesCN", "SitesWorld", "SitesPrivate"})
                self.assertEqual(providers["IPCN"]["behavior"], "ipcidr")
                for provider in providers.values():
                    self.assertEqual(provider["format"], "mrs")
                    self.assertEqual(provider["interval"], 604800)
                    self.assertEqual(provider["proxy"], "AnyTLS · Dual")
                    self.assertTrue(provider["url"].startswith("https://raw.githubusercontent.com/MetaCubeX/"))
                sync = next(x for x in obj["proxies"] if x["name"] == "AnyTLS · Dual")
                self.assertEqual(sync["type"], "anytls")
                self.assertEqual(sync["server"], cfg["domain"])
                self.assertIn("rule-set:SitesCN", obj["dns"]["nameserver-policy"])
                self.assertEqual(obj["hosts"][cfg["domain"]], [cfg["ipv4"], cfg["ipv6"]] if cfg["ipv6"] else cfg["ipv4"])
                self.assertFalse(obj["allow-lan"])
                self.assertEqual(obj["rules"][-1], "MATCH,Lab")
                self.assertIn("RULE-SET,IPCN,DIRECT", obj["rules"])
                self.assertIn("RULE-SET,SitesCN,DIRECT", obj["rules"])
                self.assertNotIn("IP-CIDR6,/128,DIRECT,no-resolve", obj["rules"])

    def test_credentials(self):
        primary = credentials()
        guest = credentials()
        out, front, sb = rendered(CFG, primary, {"phone": guest})
        self.assertNotIn(primary["AT"], front)
        self.assertNotIn(primary["HY"], front)
        self.assertIn(hashlib.sha256(guest["AT"].encode()).hexdigest(), front)
        self.assertIn(primary["TOKEN"], front)
        self.assertNotIn(primary["TOKEN"], out["index.html"])
        self.assertNotIn(primary["HY"], out["device-phone.profile.yaml"])
        self.assertNotIn(guest["HY"], out["profile.yaml"])
        self.assertIn(guest["HY"], out["device-phone.native.json"])
        self.assertEqual(len(base64.b64decode(out["urls.txt"]).splitlines()), 4)
        self.assertEqual(len(json.loads(sb)["inbounds"][0]["users"]), 2)
        with self.assertRaises(ValueError):
            rendered(CFG, primary, {"new": primary})

    def test_native_avoids_waiting_on_known_names(self):
        for tun in (True, False):
            p = native(CFG, credentials(), tun)
            path = p["route"]["rules"]
            self.assertEqual(path[0], dict(port=53, action="hijack-dns"))
            inspect = next(r for r in path if r.get("action") == "sniff")
            self.assertEqual(inspect["timeout"], "80ms")
            self.assertEqual(inspect["mode"], "and")
            self.assertTrue(
                any(r.get("invert") and r.get("domain_regex") for r in inspect["rules"])
            )
            self.assertTrue(all(not n.get("tls", {}).get("insecure") for n in p["outbounds"]))
            self.assertNotIn("clash_api", p.get("experimental", {}))
            direct = next(x for x in p["outbounds"] if x["type"] == "direct")
            self.assertEqual(direct["domain_resolver"]["server"], "local-dns")
            self.assertEqual(sum(bool(x.get("race")) for x in p["dns"]["rules"]), 2)
            self.assertEqual(p["dns"]["rules"][-5]["server"], "cn-reserve")
            for rule in p["dns"]["rules"]:
                if rule.get("server", "").startswith("remote-"):
                    self.assertTrue(rule["remove_client_subnet"])
            self.assertEqual(p["dns"]["rules"][-1]["server"], "remote-backup")
            for server in p["dns"]["servers"]:
                if server["tag"].startswith("remote-"):
                    self.assertEqual(server["detour"], "Proxy")
                    self.assertTrue(server["tls"]["enabled"])

    def test_bad_settings(self):
        for k, v in [
            ("interface", "lo"),
            ("domain", "edge.example.org\nbind *:80"),
            ("label", "a/b"),
            ("lanes", 99),
            ("lanes", 2.1),
            ("lane_mbps", True),
            ("auto_lanes", "false"),
            ("memory_mib", 0),
            ("memory_mib", False),
            ("ipv4", 12345),
            ("ipv6", "2001:db8::9%zone"),
            ("wire_bytes", 100),
            ("ssh_ports", [443]),
            ("cert_key", "relative"),
        ]:
            with self.assertRaises(ValueError):
                validate({**CFG, k: v})
        with self.assertRaises(ValueError):
            device_id("../../etc")
        with self.assertRaises(ValueError):
            device_id("owner")

    def test_isolation(self):
        cfg = make(CFG)
        cfg.update(
            {
                "tun": {"enable": True},
                "allow-lan": True,
                "external-ui": "unwanted",
                "listeners": [{"port": 443}],
            }
        )
        new, g, main, ports = plan(cfg, ["https://example.org/"], 37977, None)
        self.assertNotIn("tun", new)
        self.assertNotIn("external-ui", new)
        self.assertFalse(new["allow-lan"])
        self.assertTrue(all(x["listen"] == "127.0.0.1" for x in new["listeners"]))
        self.assertEqual(new["proxy-groups"][-1]["proxies"][0], main)
        self.assertEqual(new["rule-providers"], cfg["rule-providers"])
        cfg["rule-providers"]["IPCN"]["url"] = "file:///bad"
        with self.assertRaises(ValueError):
            plan(cfg, ["https://example.org/"], 37977, None)

    def test_filter(self):
        text = rules(CFG, 888, dict(client=8000, wire=18000), dict(client=0, wire=0))
        self.assertNotIn("flush ruleset", text)
        self.assertIn("type filter hook input", text)
        self.assertIn("169.254.0.0/16", text)
        self.assertIn("fc00::/7", text)
        with self.assertRaises(ValueError):
            rules(CFG, 0, {}, {})


class DecisionTest(unittest.TestCase):
    def test_policy(self):
        for url in [
            "http://example.org/",
            "https://localhost/",
            "https://admin.example.org/",
            "https://127.0.0.1/",
            "https://test.net/x?a=b",
            "https://x:y@host.net/",
            "https://chatgpt.com/",
            "https://[::1]/",
            "https://test.net:8443/",
        ]:
            with self.assertRaises(ValueError):
                approved(url)
        self.assertEqual(approved("https://example.org/a.txt"), ("example.org", "/a.txt"))
        with self.assertRaises(ValueError):
            urlcheck("http://insecure.example.org/")
        with self.assertRaises(ValueError):
            urlcheck("https://169.254.169.254/")

    def test_download_origin_rejects_ambiguous_local_names(self):
        for host in (
            "local", "localhost.", "localHost", "example.lan.", "host.home.arpa",
            "host\u3002local", "100.64.0.1", "224.0.0.1", "[ff02::1]", "127.1",
            "0177.0.0.1", "2130706433", "0x7f.0.0.1", "127.0.0.1.",
            "127%2e0%2e0%2e1", "@files.example.com", "host.local\\@files.example.org",
            "files.example.org\r", "[fe80::1%25wlan0]", "[::ffff:127.0.0.1]",
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                urlcheck("https://" + host + "/file")
        for host in ("files.example.org", "files.example.org.", "cdn.example.net:443",
                     "1.1.1.1", "[2606:4700:4700::1111]"):
            url = "https://" + host + "/path%20with%20space?token=123"
            self.assertEqual(urlcheck(url), url)

    def test_comparison(self):
        pair = (("same", 40), ("same", 110))
        self.assertEqual(decide([pair] * 3), (True, "fast"))
        self.assertEqual(decide([pair] * 2), (False, "failure"))
        self.assertFalse(decide([pair, pair, (("same", 120), ("same", 90))])[0])
        self.assertFalse(decide([(("same", 90), ("same", 110))] * 3)[0])
        self.assertFalse(decide([(("bad", 10), ("ok", 150))] * 3)[0])
        self.assertFalse(decide([((None, "blocked"), ("ok", 150))] * 3)[0])

    def test_cache(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cache.sqlite3"
            c = Cache(path)
            h = "https://example.org/file.txt"
            k = c.key(b"home", h)
            k2 = c.key(b"cell", h)
            t = int(time.time())
            c.put(k, True, "fast", t)
            self.assertEqual(c.get(k, t + 2)[0], 1)
            self.assertIsNone(c.get(k2, t))
            self.assertIsNone(c.get(k, t + 1800))
            v = c.put(k, False, "failure", t)
            self.assertGreater(c.put(k, False, "failure", t), v)
            c.close()
            self.assertNotIn(h.encode(), path.read_bytes())
            c = Cache(path)
            self.assertEqual(c.key(b"home", h), k)
            self.assertEqual(c.get(k, t + 2)[0], 0)
            c.close()


if __name__ == "__main__":
    unittest.main()
