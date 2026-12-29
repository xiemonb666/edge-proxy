"""Synthetic Mihomo checks without starting a core or opening a socket."""

import ipaddress
import queue
import socket
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mihomo


class FixtureTests(unittest.TestCase):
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
        self.assertTrue(30 <= len(cases) <= 48)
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
        for name, expected in (("api-inference.huggingface.co", "Lab"), ("dl.google.com", "Download")):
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
            for key in ("+.googlevideo.com", "+.dl.google.com", "+.api-inference.huggingface.co"):
                self.assertEqual(policy[key], remote)
            self.assertEqual(dns["nameserver"], remote if private else local)
            if private:
                self.assertNotIn("fallback", dns)
            else:
                self.assertEqual(dns["fallback"], remote)
                self.assertIs(dns["fallback-lazy-query"], True)


if __name__ == "__main__":
    unittest.main()
