"""Offline checks for the domestic DoH race in native sing-box profiles."""

import sys
import unittest
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from generate import credentials
from profiles import native


class NativeDNS(unittest.TestCase):
    def test_dnspod_can_bootstrap_without_primary(self):
        for tun, ipv6 in product((False, True), ("", "2001:db8::11")):
            with self.subTest(tun=tun, ipv6=ipv6):
                cfg = dict(domain="edge.example.org", ipv4="192.0.2.11", ipv6=ipv6, lane_mbps=80)
                dns = native(cfg, credentials(), tun)["dns"]
                servers = {s["tag"]: s for s in dns["servers"]}
                probes = {r["tag"]: r for r in dns["rules"] if r.get("action") == "evaluate"}
                primary = servers[probes["primary"]["server"]]
                backup = servers[probes["secondary"]["server"]]
                bootstrap = servers[backup["domain_resolver"]["server"]]

                self.assertEqual(primary["server"], "223.5.5.5")
                self.assertEqual(backup["server"], "doh.pub")
                self.assertEqual(bootstrap["server"], "223.6.6.6")
                self.assertNotIn("domain_resolver", bootstrap)
                for server in (primary, backup, bootstrap):
                    self.assertEqual(server["type"], "https")
                    self.assertNotIn("detour", server)
                    self.assertIs(server["tls"]["enabled"], True)
                    self.assertFalse(server["tls"].get("insecure"))
                    name = "doh.pub" if server is backup else "dns.alidns.com"
                    self.assertEqual(server["tls"]["server_name"], name)

                self.assertIs(probes["secondary"]["speculative"], True)
                for tag in ("primary", "secondary"):
                    self.assertEqual(probes[tag]["timeout"], "350ms")
                    self.assertIs(probes[tag]["remove_client_subnet"], True)
                    self.assertIn(dict(match_response=tag, response_rcode="NOERROR",
                                       action="respond", race=True), dns["rules"])
                    self.assertIn(dict(match_response=tag, response_rcode="NXDOMAIN",
                                       action="respond"), dns["rules"])


if __name__ == "__main__":
    unittest.main()
