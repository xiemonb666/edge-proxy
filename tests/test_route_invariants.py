"""Offline checks for generated Mihomo profiles, including IPv4-only gateways."""

import sys
import unittest
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from profiles import AUTH_RESOURCES, BULK, INTERACTIVE, make


class RouteInvariants(unittest.TestCase):
    def test_variants(self):
        for dual, lite, private in product((False, True), repeat=3):
            with self.subTest(dual=dual, lite=lite, private=private):
                cfg = dict(label="Office", domain="edge.example.org", ipv4="192.0.2.11",
                           ipv6="2001:db8::11" if dual else "", lanes=4, lane_mbps=80)
                profile = make(cfg, lite, private=private)
                self.check_precedence(profile, cfg["label"])
                self.check_endpoints(profile, cfg)

    def check_precedence(self, profile, gateway):
        dns, rules = profile["dns"], profile["rules"]
        policy = dns["nameserver-policy"]
        self.assertTrue(dns["enable"])
        for name in ("localhost", "+.lan", "+.local", "+.home.arpa"):
            self.assertIn(name, dns["fake-ip-filter"])
            self.assertEqual(policy[name], ["system"])
        self.assertEqual(policy["rule-set:SitesPrivate"], ["system"])
        keys = list(policy)
        for host in INTERACTIVE + AUTH_RESOURCES:
            self.assertLess(keys.index("+." + host), keys.index("rule-set:SitesPrivate"))
            self.assertLess(rules.index(f"DOMAIN-SUFFIX,{host},{gateway}"),
                            rules.index("RULE-SET,SitesPrivate,DIRECT"))

        # A resolving IP rule anywhere before SitesWorld would stall known names.
        world = rules.index(f"RULE-SET,SitesWorld,{gateway}")
        ip_sets = {k for k, v in profile["rule-providers"].items() if v["behavior"] == "ipcidr"}
        self.assertIn("IPCN", ip_sets)
        for rule in rules[:world]:
            kind, key, *_ = rule.split(",")
            if kind in ("IP-CIDR", "IP-CIDR6", "GEOIP") or (kind == "RULE-SET" and key in ip_sets):
                self.assertTrue(rule.endswith(",no-resolve"), rule)
        catch_all = next(i for i, r in enumerate(rules) if r.startswith("MATCH,"))
        self.assertIn("RULE-SET,IPCN,DIRECT", rules[world + 1:catch_all])

    def check_endpoints(self, profile, cfg):
        domain, ip4 = cfg["domain"], cfg["ipv4"]
        self.assertTrue(profile["dns"]["use-hosts"])
        hosts = profile["hosts"][domain]
        self.assertCountEqual(hosts if isinstance(hosts, list) else [hosts],
                              filter(None, (ip4, cfg["ipv6"])))
        pool = [n for p in profile["proxy-providers"].values() for n in p["payload"]]
        nodes = {n["name"]: n for n in [*profile["proxies"], *pool]}
        self.assertEqual(len(nodes), len(profile["proxies"]) + len(pool))
        groups = {g["name"]: g for g in profile["proxy-groups"]}
        for node in nodes.values():
            self.assertIn(node["server"], (domain, ip4))
            self.assertIn(node.get("ip-version", "dual"), ("dual", "ipv4-prefer", "ipv6-prefer"))
            self.assertEqual(node["sni"], domain)
            self.assertIs(node["skip-cert-verify"], False)
        for group in groups.values():
            self.assertFalse(set(group.get("proxies", [])) - nodes.keys() - groups.keys())

        download = next(r.split(",")[2] for r in profile["rules"]
                        if r.startswith(f"DOMAIN-SUFFIX,{BULK[0]},"))
        choices = groups[download]["proxies"]
        modes = [groups[name] for name in choices if name in groups]
        # Both single-session and parallel downloads need automatic TCP recovery.
        primaries = [mode["proxies"][0] for mode in modes]
        self.assertTrue(primaries)
        self.assertTrue(all(groups.get(name, {}).get("type") == "load-balance" for name in primaries))
        for mode in modes:
            self.assertEqual(mode["type"], "fallback")
            backups = {nodes[n]["server"] for n in mode["proxies"][1:]
                       if n in nodes and nodes[n]["type"] == "anytls"}
            self.assertEqual(backups, {domain, ip4})
