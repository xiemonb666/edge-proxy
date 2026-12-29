"""Local policy and profile invariants. No target is contacted."""

import json
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from generate import credentials, rendered
from profiles import AUTH_RESOURCES, BULK, CONNECTIVITY, INTERACTIVE, make, native

CFG = dict(
    label="Lab", domain="edge.example.org", ipv4="192.0.2.25", ipv6="2001:db8::43",
    interface="eth0", ssh_ports=[22], lanes=6, lane_mbps=153, client_bytes=800_000_000_000,
    wire_bytes=1_800_000_000_000, test_bytes=200_000_000_000,
    cert_chain="/test/chain", cert_key="/test/key",
)


class Regional(unittest.TestCase):
    def test_exact_connectivity_direct(self):
        for private in (True, False):
            p = make(CFG, private=private)
            rules = p["rules"]
            policy = p["dns"]["nameserver-policy"]
            for h in CONNECTIVITY:
                self.assertIn(h, p["dns"]["fake-ip-filter"])
                self.assertEqual(policy[h], ["system"])
                self.assertLess(rules.index(f"DOMAIN,{h},DIRECT"), rules.index("RULE-SET,SitesWorld,Lab"))
            for root in ["apple.com", "gstatic.com", "google.com", "microsoft.com"]:
                self.assertNotIn(f"DOMAIN-SUFFIX,{root},DIRECT", rules)

    def test_unclassified_and_service_precedence(self):
        for lite in (True, False):
            a = make(CFG, lite)
            b = make(CFG, lite, private=True)
            self.assertEqual(a["rules"], b["rules"])
            self.assertEqual(a["proxies"], b["proxies"])
            self.assertEqual(a["dns"]["fallback"], b["dns"]["nameserver"])
            self.assertNotIn("fallback", b["dns"])
            self.assertIs(a["dns"]["fallback-lazy-query"], True)
            self.assertIs(a["dns"]["fallback-filter"]["geoip"], False)
            self.assertTrue(all(u.startswith("https://") and u.endswith("#DIRECT")
                                for u in a["dns"]["nameserver"]))
            self.assertNotIn("direct-nameserver", a["dns"])
            for profile in [a, b]:
                dns = profile["dns"]
                policy = dns["nameserver-policy"]
                self.assertTrue(all(u.startswith("https://") for u in dns["default-nameserver"]))
                self.assertTrue(all(u.endswith("#Lab") for u in policy["rule-set:SitesWorld"]))
                self.assertEqual(policy["rule-set:SitesCN"], a["dns"]["nameserver"])
                rules = profile["rules"]
                for host in INTERACTIVE + AUTH_RESOURCES + BULK:
                    self.assertEqual(policy["+." + host], policy["rule-set:SitesWorld"])
                for host in BULK:
                    self.assertLess(list(policy).index("rule-set:SitesCN"), list(policy).index("+." + host))
                domestic = rules.index("RULE-SET,SitesPrivate,DIRECT")
                for host in INTERACTIVE + AUTH_RESOURCES:
                    self.assertLess(rules.index(f"DOMAIN-SUFFIX,{host},Lab"), domestic)
                self.assertEqual(rules[domestic:], [
                    "RULE-SET,SitesPrivate,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT",
                    "RULE-SET,SitesCN,DIRECT", "RULE-SET,IPCN,DIRECT,no-resolve",
                    *(f"DOMAIN-SUFFIX,{host},Download" for host in BULK),
                    "RULE-SET,SitesWorld,Lab", "RULE-SET,IPCN,DIRECT", "MATCH,Lab",
                ])

    def test_mixed_origins_and_media_follow_geographic_rules(self):
        profile = make(CFG)
        rules = profile["rules"]
        policy = profile["dns"]["nameserver-policy"]
        for host in ("huggingface.co", "hf.co", "github.com", "registry.npmjs.org",
                     "storage.googleapis.com", "registry-1.docker.io", "redis.io",
                     "googlevideo.com", "youtube.com", "youtubei.googleapis.com", "ytimg.com",
                     "youtu.be", "x.com", "twitter.com", "twimg.com", "video.twimg.com", "t.co"):
            with self.subTest(host=host):
                self.assertNotIn("+." + host, policy)
                self.assertNotIn(host, policy)
                self.assertFalse(any(f",{host}," in r or f",{host})" in r for r in rules))
        for host in BULK:
            self.assertFalse(any(host == s or host.endswith("." + s)
                                 for s in INTERACTIVE + AUTH_RESOURCES), host)

    def test_native_domestic_rules_precede_downloads(self):
        for tun in (False, True):
            p = native(CFG, credentials(), tun)
            rules = p["route"]["rules"]
            protected = rules.index(dict(domain_suffix=INTERACTIVE + AUTH_RESOURCES, outbound="Proxy"))
            domestic = next(i for i, r in enumerate(rules) if r.get("outbound") == "Direct"
                            and dict(rule_set="geosite-cn") in r.get("rules", []))
            self.assertIn(dict(domain_suffix=[".cn"]), rules[domestic]["rules"])
            self.assertLess(protected, domestic)
            self.assertLess(domestic, rules.index(dict(domain_suffix=BULK, outbound="Download")))
            services = next(r for r in p["dns"]["rules"] if r.get("tag") == "services")
            self.assertEqual(services["domain_suffix"], INTERACTIVE + AUTH_RESOURCES)

    def test_uniform_valid_private_bodies(self):
        for cfg in [CFG, {**CFG, "ipv6": "", "lanes": 2},
                    {**CFG, "label": "A" * 27, "lanes": 10, "_ech_public": "A" * 192}]:
            owner, guest = credentials(), credentials()
            files, front, _ = rendered(cfg, owner, {"tablet": guest})
            self.assertIn("wants_private_lite", front)
            self.assertIn("wants_private", front)
            sizes = set()
            for prefix, cred in [("", owner), ("device-tablet.", guest)]:
                for name in ("profile.yaml", "lite.yaml", "private.yaml", "private-lite.yaml",
                             "mixed.json", "native.json"):
                    label = prefix + name
                    body = files[label]
                    self.assertIn("file /etc/edge-proxy/" + label + " ", front)
                    self.assertIn(cred["AT"], body)
                    self.assertIn(cred["HY"], body)
                    sizes.add(len(body.encode("utf8")))
                    if name.endswith(".json"):
                        json.loads(body)
                    else:
                        profile = yaml.safe_load(body)
                        self.assertEqual(name.startswith("private"), "fallback" not in profile["dns"])
                        self.assertEqual(len(profile["proxies"]), 7 if cfg["ipv6"] else 5)
                        pool = profile["proxy-providers"]["DLPool"]
                        self.assertEqual(len(pool["payload"]), 2 if "lite" in name else cfg["lanes"])
            self.assertEqual(len(sizes), 1)
            self.assertLessEqual(sizes.pop(), 28672)

    def test_shared_tcp_backups_are_separate_from_latency_ranking(self):
        for ipv6 in (CFG["ipv6"], ""):
            for lite in (False, True):
                for private in (False, True):
                    p = make({**CFG, "ipv6": ipv6}, lite=lite, private=private)
                    nodes = {n["name"]: n for n in p["proxies"]}
                    backups = [g for g in p["proxy-groups"] if g["type"] == "fallback"]
                    self.assertCountEqual([g["name"] for g in backups], ["Auto", "Adaptive transfer"])
                    second = "AnyTLS · IPv6 优先" if ipv6 else "AnyTLS · Dual"
                    for group in backups:
                        self.assertEqual(len(group["proxies"]), 1)
                        self.assertEqual(group["use"], ["Standby"])
                    pool = p["proxy-providers"]["Standby"]
                    self.assertEqual(pool["type"], "inline")
                    self.assertEqual(pool["payload"], [
                        {**nodes[second], "name": "Standby 1"},
                        {**nodes["AnyTLS · IPv4"], "name": "Standby 2"},
                    ])
                    self.assertTrue(all(node["type"] == "anytls" for node in pool["payload"]))
                    self.assertEqual(nodes[second]["server"], CFG["domain"])
                    self.assertEqual(nodes[second]["ip-version"], "ipv6-prefer" if ipv6 else "dual")
                    self.assertEqual(nodes["AnyTLS · IPv4"]["server"], CFG["ipv4"])
                    low = next(g for g in p["proxy-groups"] if g["name"] == "Low latency")
                    self.assertEqual(low["proxies"], ["Hysteria 2 · IPv4 优先", "Hysteria 2 · IPv6 优先"]
                                     if ipv6 else ["Hysteria 2 · IPv4"])
                    if ipv6:
                        self.assertNotIn(second, low["proxies"])
                    for label in (second, "AnyTLS · IPv4", "AnyTLS · Dual"):
                        self.assertEqual(nodes[label]["sni"], CFG["domain"])
                        self.assertIs(nodes[label]["skip-cert-verify"], False)

    def test_only_active_path_groups_use_the_short_interval(self):
        for lite in (False, True):
            for private in (False, True):
                for ipv6 in (CFG["ipv6"], ""):
                    p = make({**CFG, "ipv6": ipv6}, lite=lite, private=private)
                    groups = {g["name"]: g for g in p["proxy-groups"] if "url" in g}
                    self.assertEqual({k: g["interval"] for k, g in groups.items()}, {
                        "Auto": 5, "Low latency": 17 if ipv6 else 90, "Adaptive transfer": 5,
                    })
                    self.assertEqual(groups["Auto"]["proxies"][0], "Low latency")
                    self.assertEqual(groups["Low latency"]["tolerance"], 15)
                    for group in groups.values():
                        self.assertIs(group["lazy"], True)
                        self.assertEqual(group["timeout"], 2200 if ipv6 or group["type"] == "fallback" else 2700)
                        self.assertEqual(group["max-failed-times"], 2)
                        self.assertEqual(group["expected-status"], 204)
                        self.assertEqual(group["url"], "https://www.gstatic.com/generate_204")
                    for name, pool in p["proxy-providers"].items():
                        expected = {"enable": False}
                        if name == "Standby":
                            expected = {"enable": True, "url": groups["Auto"]["url"], "expected-status": 204,
                                        "interval": 24, "timeout": 2700, "lazy": True}
                        self.assertEqual(pool["health-check"], expected)
                    self.assertIs(p["unified-delay"], False)

    def test_download_modes(self):
        for v in (CFG, {**CFG, "ipv6": ""}):
            for lite in (False, True):
                for private in (False, True):
                    p = make(v, lite, private=private)
                    g = {n["name"]: n for n in p["proxy-groups"]}
                    nodes = {n["name"]: n for n in p["proxies"]}
                    self.assertEqual(g["Download"]["type"], "select")
                    self.assertEqual(g["Download"]["proxies"], [
                        "Adaptive transfer", "DL · Adaptive", "DL · Gentle 3 Mbps", "AnyTLS · Dual",
                    ])
                    self.assertNotIn("Fast transfer", g)
                    self.assertEqual(g["Adaptive transfer"]["proxies"], ["Parallel" if lite else "Transfer mode"])
                    self.assertEqual(g["Adaptive transfer"]["use"], ["Standby"])
                    if lite:
                        self.assertNotIn("Transfer mode", g)
                        self.assertNotIn("On demand", g)
                        self.assertNotIn("AutoPool", p["proxy-providers"])
                    else:
                        self.assertEqual(g["Transfer mode"], {
                            "name": "Transfer mode", "type": "select", "proxies": ["On demand", "Parallel"],
                        })
                        self.assertEqual(g["On demand"]["use"], ["AutoPool"])
                    primary = "Parallel" if lite else "On demand"
                    pool = p["proxy-providers"][g[primary]["use"][0]]
                    self.assertEqual(len(pool["payload"]), 2 if lite else v["lanes"])
                    for i, node in enumerate(pool["payload"]):
                        self.assertNotIn("down", node)
                        self.assertEqual(node["type"], "hysteria2")
                        expected = "dual" if lite or not v["ipv6"] else ("ipv6-prefer" if i % 2 else "ipv4-prefer")
                        self.assertEqual(node["ip-version"], expected)
                    self.assertEqual(nodes["DL · Gentle 3 Mbps"]["down"], "3 Mbps")
                    self.assertEqual(g["Parallel"]["use"], ["DLPool"])
                    self.assertNotIn("url", g["Parallel"])
                    pool = p["proxy-providers"]["DLPool"]
                    self.assertEqual(pool["type"], "inline")
                    self.assertEqual(pool["health-check"], {"enable": False})
                    self.assertIs(p["unified-delay"], False)
                    for lane in pool["payload"]:
                        self.assertEqual(lane.get("down"), None if lite else "153 Mbps")
                        self.assertEqual(lane["ip-version"], "dual")
                        self.assertEqual(lane["server"], v["domain"])
            native_nodes = {n["tag"]: n for n in native(v, credentials(), True)["outbounds"]}
            self.assertEqual(native_nodes["Download"]["outbounds"][0], "Adaptive transfer")
            for n in native_nodes["Adaptive transfer"]["outbounds"]:
                self.assertNotIn("down_mbps", native_nodes[n])

    def test_native_private_resolution(self):
        for tun in [False, True]:
            p = native(CFG, credentials(), tun)
            dns = p["dns"]
            self.assertEqual(dns["rules"][0]["server"], "device-dns")
            self.assertIn("captive.apple.com", dns["rules"][0]["domain"])
            self.assertEqual(p["route"]["rules"][1]["outbound"], "Local")
            self.assertTrue(dns["rules"][1]["remove_client_subnet"])
            backup = next(s for s in dns["servers"] if s["tag"] == "cn-backup")
            self.assertEqual(backup["server"], "doh.pub")
            self.assertEqual(backup["domain_resolver"]["server"], "cn-reserve")
            self.assertNotIn("120.53.53.53", json.dumps(p))


if __name__ == "__main__":
    unittest.main()
