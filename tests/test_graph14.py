"""Offline regression checks for Mihomo names and pre-provider route graphs."""

import copy
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "client"), str(ROOT / "src")]
import generate
import smart
from profiles import make


CFG = dict(label="Lab", domain="edge.example.org", ipv4="192.0.2.1", ipv6="2001:db8::1",
           lanes=6, lane_mbps=153, interface="eth0", ssh_ports=[22], client_bytes=10,
           wire_bytes=20, test_bytes=1, cert_chain="/test/chain", cert_key="/test/key")
HOST = "static.example.org"
URL = "https://" + HOST + "/check.txt"
TAG = "opt-" + hashlib.sha256(HOST.encode()).hexdigest()[:12]


def explicit(adaptive=False):
    # v1.1/v1.2 used a fallback Download group. v1.2.1 added a selector
    # above two fallback groups. All three used individual, named lanes.
    groups = [
        dict(name="Lab", type="select", proxies=["Auto", "HY4", "AT4"]),
        dict(name="Auto", type="fallback", proxies=["Low latency", "HY4", "AT4"]),
        dict(name="Low latency", type="url-test", proxies=["Dual", "HY4"]),
        dict(name="Parallel", type="load-balance", proxies=["DL1", "DL2"]),
    ]
    fast = ["Parallel", "DL2", "DL1", "Dual", "AT4"]
    names = ["AT4", "HY4", "Dual", "DL1", "DL2"]
    if adaptive:
        names.extend(["Adaptive", "Gentle"])
        groups.extend([
            dict(name="Download", type="select", proxies=["Adaptive transfer", "Fast transfer", "Gentle", "Dual"]),
            dict(name="Adaptive transfer", type="fallback", proxies=["Adaptive", "Dual", "AT4"]),
            dict(name="Fast transfer", type="fallback", proxies=fast),
        ])
    else:
        groups.append(dict(name="Download", type="fallback", proxies=fast))
    return {
        "mode": "rule", "dns": {}, "proxy-groups": groups,
        "rules": ["DOMAIN-SUFFIX,huggingface.co,Download", "MATCH,Lab"],
        "proxies": [
            {"name": n, "type": "anytls" if n in ("Dual", "AT4") else "hysteria2",
             "server": CFG["ipv4"], "port": 443, "sni": CFG["domain"],
             "password": "fixture", "skip-cert-verify": False}
            for n in names
        ],
    }


class GraphTest(unittest.TestCase):
    def plan(self, profile):
        with patch.object(smart, "port", side_effect=[10101, 10102, 10103]):
            return smart.plan(profile, [URL], 10100, None)

    def test_pass_is_reserved_at_generation_and_calibration(self):
        for label in ("PASS", "Pass", "pass"):
            cfg = dict(CFG, label=label)
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "Invalid label"):
                    generate.validate(cfg)
                with self.assertRaisesRegex(ValueError, "gateway selector"):
                    self.plan(make(cfg))
        generate.validate(dict(CFG, label="Passage"))

    def test_opt_collision_preserves_original_gateway_and_rules(self):
        for legacy in (False, True):
            source = make(dict(CFG, label=TAG), _legacy=legacy)
            before = copy.deepcopy(source)
            cfg, tags, gateway, _ = self.plan(source)
            self.assertEqual(source, before)
            self.assertEqual(gateway, TAG)
            self.assertNotEqual(tags[HOST], gateway)
            self.assertEqual(cfg["proxy-groups"][-1], {
                "name": tags[HOST], "type": "select", "proxies": [gateway, "DIRECT"]
            })
            self.assertEqual(cfg["rules"][-1], "MATCH," + gateway)
            added = [r for r in cfg["rules"] if HOST in r]
            self.assertEqual(len(added), 2)
            self.assertTrue(all(r.endswith("," + tags[HOST]) for r in added))
        # A legacy node or group can occupy more than one candidate name.
        source = explicit()
        for name in (TAG, TAG + "-2"):
            source["proxies"].append({**source["proxies"][0], "name": name})
            source["proxy-groups"][0]["proxies"].append(name)
        self.assertNotIn(self.plan(source)[1][HOST], (TAG, TAG + "-2"))

    def test_both_explicit_layouts_keep_their_backups(self):
        for adaptive in (False, True):
            source = explicit(adaptive)
            cfg, tags, _, _ = self.plan(source)
            self.assertEqual(cfg["proxy-groups"][:-1], source["proxy-groups"])
            self.assertEqual(tags[HOST], TAG)

    def test_invalid_explicit_graphs(self):
        changes = {
            "duplicate group": lambda p, g: p["proxy-groups"].append(g["Download"].copy()),
            "duplicate node": lambda p, g: p["proxies"].append(p["proxies"][0].copy()),
            "shadowed group": lambda p, g: p["proxies"][0].update(name="Auto"),
            "invalid name": lambda p, g: p["proxies"][0].update(name=[]),
            "self loop": lambda p, g: g["Download"]["proxies"].append("Download"),
            "indirect cycle": lambda p, g: g["Low latency"]["proxies"].append("Auto"),
            "dangling standby": lambda p, g: g["Auto"]["proxies"].append("Standby 1"),
            "invalid branch": lambda p, g: g["Auto"]["proxies"].append({}),
            "duplicate branch": lambda p, g: g["Auto"]["proxies"].append("AT4"),
            "unknown type": lambda p, g: g["Auto"].update(type="unknown"),
            "reserved name": lambda p, g: g["Parallel"]["proxies"].append("PASS"),
            "shared group": lambda p, g: g["Download"]["proxies"].insert(0, "Auto"),
            "shared primary": lambda p, g: g["Download"]["proxies"].insert(0, "HY4"),
            "orphan": lambda p, g: p["proxies"].append({**p["proxies"][0], "name": "Orphan"}),
        }
        for problem, change in changes.items():
            for adaptive in (False, True):
                source = explicit(adaptive)
                groups = {g["name"]: g for g in source["proxy-groups"]}
                change(source, groups)
                with self.subTest(problem=problem, adaptive=adaptive):
                    with self.assertRaises(ValueError):
                        self.plan(source)


if __name__ == "__main__":
    unittest.main()
