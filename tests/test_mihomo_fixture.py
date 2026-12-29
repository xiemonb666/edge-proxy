"""Synthetic Mihomo checks without starting a core or opening a socket."""

import ipaddress
import queue
import socket
import sys
import unittest
from contextlib import contextmanager
from itertools import product
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mihomo


class FixtureTests(unittest.TestCase):
    def test_fallback_graph_is_offline_and_fails_closed(self):
        ports = [5501, 5502, 5503]
        with patch.object(mihomo, "mixed_port", return_value=5510):
            for dual, tcp in product((True, False), ("Standby 1", "Standby 2")):
                for lite, parallel in ((True, False), (False, False), (False, True)):
                    cfg = mihomo.fallback_profile(dual, lite, tcp, ports, parallel=parallel)
                    self.assertEqual(cfg["bind-address"], "127.0.0.1")
                    self.assertFalse(cfg["allow-lan"] or cfg["tun"]["enable"] or cfg["dns"]["enable"])
                    self.assertEqual(cfg["rules"][-1], "MATCH,REJECT")
                    self.assertEqual(len(cfg["rules"]), 4)
                    targets = ("Lab", "Download", "Adaptive transfer")
                    for port, line, name in zip(ports, cfg["rules"][:-1], targets, strict=True):
                        self.assertEqual(line, f"AND,((IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{port})),{name}")
                    nodes = list(cfg["proxies"])
                    groups = {g["name"]: g for g in cfg["proxy-groups"]}
                    if lite:
                        self.assertNotIn("Transfer mode", groups)
                    else:
                        self.assertEqual(groups["Transfer mode"]["proxies"][0],
                                         "Parallel" if parallel else "On demand")
                    checks = list(groups.values())
                    for provider in cfg["proxy-providers"].values():
                        nodes.extend(provider["payload"])
                        checks.append(provider["health-check"])
                    self.assertEqual([n["name"] for n in nodes if n["type"] != "reject"], [tcp])
                    self.assertIn({"name": tcp, "type": "direct"}, cfg["proxy-providers"]["Standby"]["payload"])
                    self.assertTrue(all(set(n) == {"name", "type"} for n in nodes))
                    self.assertEqual([c["url"] for c in checks if "url" in c],
                                     ["http://127.0.0.1:5501/health"] * 4)
            with self.assertRaises(ValueError):
                mihomo.fallback_profile(False, True, "AnyTLS · IPv6 优先", ports)
            with self.assertRaises(ValueError):
                mihomo.fallback_profile(True, False, "AnyTLS · IPv4", ports)
            with self.assertRaises(ValueError):
                mihomo.fallback_profile(True, True, "Standby 1", [1, 2, 2])
            with self.assertRaises(ValueError):
                mihomo.fallback_profile(True, True, "Standby 1", ports, parallel=True)

    def test_compilation_checks_use_only_loopback_urls(self):
        for dual, lite, private in product((False, True), repeat=3):
            cfg = mihomo.lab_profile(dual, lite, private)
            checks = [*cfg["proxy-groups"], *(p["health-check"] for p in cfg["proxy-providers"].values())]
            self.assertEqual([c["url"] for c in checks if "url" in c], ["https://127.0.0.1:1/generate_204"] * 4)

    def test_mixed_port_retries_both_protocols_and_releases_sockets(self):
        active = set()
        candidates = iter([51001, 51002, 51003])
        udp_attempts = []

        @contextmanager
        def fake_socket(family, kind):
            self.assertEqual(family, socket.AF_INET)
            self.assertNotIn(kind, active)
            active.add(kind)
            try:
                sock = Mock()
                if kind == socket.SOCK_STREAM:
                    sock.getsockname.return_value = ("127.0.0.1", next(candidates))
                else:
                    self.assertEqual(kind, socket.SOCK_DGRAM)
                    self.assertIn(socket.SOCK_STREAM, active)
                    if not udp_attempts:
                        sock.bind.side_effect = OSError("occupied")
                    elif len(udp_attempts) == 1:
                        sock.bind.side_effect = PermissionError("excluded")
                    udp_attempts.append(sock)
                yield sock
                if kind == socket.SOCK_STREAM:
                    sock.bind.assert_called_once_with(("127.0.0.1", 0))
            finally:
                active.remove(kind)

        with patch.object(socket, "socket", fake_socket):
            self.assertEqual(mihomo.mixed_port(), 51003)
        self.assertFalse(active)
        self.assertEqual(len(udp_attempts), 3)
        for port, sock in enumerate(udp_attempts, 51001):
            sock.bind.assert_called_once_with(("127.0.0.1", port))

    def test_contiguous_udp_exclusions_do_not_exhaust_retries(self):
        offered = []
        checked = []

        @contextmanager
        def fake_socket(family, kind):
            sock = Mock()
            if kind == socket.SOCK_STREAM:
                sock.bind.side_effect = lambda address: offered.append(address[1])
                sock.getsockname.side_effect = lambda: ("127.0.0.1", offered[-1] or 52000 + len(offered))
            else:
                def test(address):
                    checked.append(address[1])
                    if address[1] > 52000:
                        raise PermissionError("UDP range unavailable")
                sock.bind.side_effect = test
            yield sock

        with patch.object(socket, "socket", fake_socket), patch.object(
            mihomo.secrets, "randbelow", return_value=1234
        ):
            self.assertEqual(mihomo.mixed_port(), 21234)
        self.assertEqual(offered, [0, 0, 0, 0, 21234])
        self.assertEqual(checked, [52001, 52002, 52003, 52004, 21234])

    def test_port_failure_is_bounded(self):
        with patch.object(socket, "socket", side_effect=OSError("unavailable")) as create:
            with self.assertRaisesRegex(RuntimeError, r"TCP/UDP.*127\.0\.0\.1.*16 attempts"):
                mihomo.mixed_port()
        self.assertEqual(create.call_count, 16)

    def test_rejected_connection_still_requires_correct_policy(self):
        rows = queue.Queue()
        rows.put("--> www.youtube.com:443 match DomainSuffix(youtube.com) using Test-Download[REJECT]")
        with patch.object(socket, "create_connection") as connect:
            with self.assertRaisesRegex(RuntimeError, r"www\.youtube\.com.*Lab.*Download"):
                mihomo.exercise(51003, {"www.youtube.com": "Lab"}, rows)
        connect.assert_called_once_with(("127.0.0.1", 51003), timeout=2)

    def test_no_live_outbound_or_unmapped_domain(self):
        with patch.object(mihomo, "mixed_port", return_value=51003):
            cfg, cases = mihomo.fixture()
        self.assertEqual(len(cases), 57)
        for host in ("www.youtube.com", "video.twimg.com", "rr1---sn-lab.googlevideo.com",
                     "github.com", "api.github.com", "huggingface.co", "registry.npmjs.org",
                     "bucket.storage.googleapis.com", "comments.example.net", "redis.io",
                     "voice.chatgpt.com", "antigravity.google"):
            self.assertEqual(cases[host], "Lab")
        for host in ("us.aws.cdn.hf.co", "cas-bridge.xethub.hf.co", "transfer.xethub-eu.hf.co", "cdn-lfs.hf.co",
                     "codeload.github.com", "release-assets.githubusercontent.com", "files.pythonhosted.org"):
            self.assertEqual(cases[host], "Download")
        self.assertEqual(cfg["mixed-port"], 51003)
        self.assertEqual(cfg["bind-address"], "127.0.0.1")
        self.assertFalse(cfg["allow-lan"] or cfg["tun"]["enable"] or cfg["dns"]["enable"])
        self.assertFalse(cfg["proxies"])
        groups = {g["name"]: g["proxies"] for g in cfg["proxy-groups"]}
        self.assertEqual(groups, {"Test-" + k: ["REJECT"] for k in ("DIRECT", "Lab", "Download")})
        for rule in cfg["rules"]:
            self.assertIn(rule.removesuffix(",no-resolve").split(",")[-1], groups)
        for provider in cfg["rule-providers"].values():
            self.assertEqual(provider["type"], "file")
            self.assertNotIn("url", provider)
        for host in cases:
            ipaddress.ip_address(cfg["hosts"].get(host, host))
        for name in ("corp-v4.example.net", "corp-v6.example.net",
                     "abroad.example.net", "abroad-v6.example.net"):
            answer = cfg["hosts"][name]
            self.assertEqual(cases[name], cases[answer])
            self.assertEqual(ipaddress.ip_address(answer).version, 6 if "-v6." in name else 4)
        for name, expected in (("api-inference.huggingface.co", "Lab"), ("dl.google.com", "DIRECT")):
            self.assertEqual(cases[name], expected)
            self.assertEqual(cases[cfg["hosts"][name]], "DIRECT")

    def test_resolver_paths_in_compile_profiles_only(self):
        # Runtime routing uses the fixture's static hosts. Check the DNS
        # policies separately without passing any resolver to a live core.
        for private in (False, True):
            dns = mihomo.lab_profile(private=private)["dns"]
            policy = dns["nameserver-policy"]
            local, remote = policy["rule-set:SitesCN"], policy["rule-set:SitesWorld"]
            self.assertTrue(local and all(u.endswith("#DIRECT") for u in local))
            self.assertTrue(remote and all(u.endswith("#Lab") for u in remote))
            self.assertEqual(policy["+.cn"], local)
            for key in ("+.lan", "+.home.arpa", "rule-set:SitesPrivate", "connectivitycheck.gstatic.com"):
                self.assertEqual(policy[key], ["system"])
            for key in ("+.chatgpt.com", "+.dl.google.com", "+.api-inference.huggingface.co",
                        "+.cdn-lfs.hf.co", "+.codeload.github.com"):
                self.assertEqual(policy[key], remote)
            self.assertEqual(dns["nameserver"], remote if private else local)
            if private:
                self.assertNotIn("fallback", dns)
            else:
                self.assertEqual(dns["fallback"], remote)
                self.assertIs(dns["fallback-lazy-query"], True)


if __name__ == "__main__":
    unittest.main()
