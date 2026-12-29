"""Verify that cache refresh and dial failures only update future route choices."""

import concurrent.futures
import copy
import http.client
import io
import queue
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from itertools import product
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import smart
import decisions
from profiles import make, render


HOST = "static.example.org"
URL = "https://" + HOST + "/check.txt"


class PoolTest(unittest.TestCase):
    settings = dict(
        domain="edge.example.org", ipv4="192.0.2.1", ipv6="2001:db8::1",
        label="Lab", lanes=6, lane_mbps=153, _ech_public="synthetic",
    )

    def plan(self, source):
        with patch.object(smart, "port", side_effect=[10101, 10102, 10103]):
            return smart.plan(source, [URL], 10100, None)[0]

    def test_generated_inline_pool_roundtrip(self):
        for lite, private, changes in (
            (True, False, dict(ipv6="", _ech_public="")),
            (True, True, {}),
            (False, False, {}),
            (False, False, dict(lanes=2, lane_mbps=1, ipv6="")),
            (False, True, dict(lanes=10, lane_mbps=1000)),
            (False, False, dict(lanes=6, pool_lanes=3, pool_mbps=300)),
            (False, True, dict(lanes=4, pool_lanes=2, pool_mbps=70, ipv6="")),
        ):
            with self.subTest(lite=lite, private=private, changes=changes):
                raw = render(make({**self.settings, **changes}, lite=lite, private=private))
                source = smart.yaml.safe_load(
                    raw.replace("@HY@", "H" * 43).replace("@AT@", "A" * 43)
                )
                before = copy.deepcopy(source)
                cfg = self.plan(source)
                self.assertEqual(source, before)
                self.assertEqual(cfg["proxy-providers"], before["proxy-providers"])
                self.assertEqual(cfg["proxy-groups"][:-1], before["proxy-groups"])
                self.assertEqual(cfg["proxies"], before["proxies"])
                lane = cfg["proxy-providers"]["DLPool"]["payload"][0]
                self.assertEqual(lane["password"], "H" * 43)
                lane["password"] = "other"
                self.assertEqual(source, before)

    def test_dual_stack_ranking_requires_a_complete_release(self):
        fields = ("interval", "timeout", "tolerance")
        v14 = (90, 2700, 15)
        v141 = (17, 2200, 15)
        for lite, changes in ((True, {}), (False, {}), (False, dict(pool_lanes=3, pool_mbps=300))):
            source = make({**self.settings, **changes}, lite=lite)
            rank = next(g for g in source["proxy-groups"] if g["name"] == "Low latency")
            current = tuple(rank[k] for k in fields)
            self.assertEqual(current, v141)
            releases = (current, v14)
            for values in product(*(sorted(set(column)) for column in zip(*releases))):
                with self.subTest(lite=lite, changes=changes, values=values):
                    rank.update(zip(fields, values))
                    if values in releases:
                        before = copy.deepcopy(source)
                        cfg = self.plan(source)
                        expected = copy.deepcopy(before["proxy-groups"])
                        next(g for g in expected if g["name"] == "Low latency").update(zip(fields, current))
                        self.assertEqual(cfg["proxy-groups"][:-1], expected)
                        self.assertEqual(source, before)
                    else:
                        with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                            self.plan(source)
            for values in releases:
                rank.update(zip(fields, values))
                for override in (
                    {"interval": float(rank["interval"])}, {"timeout": float(rank["timeout"])},
                    {"tolerance": float(rank["tolerance"])}, {"tolerance": False},
                    {"url": "https://other.example.org/"}, {"lazy": False},
                ):
                    with self.subTest(values=values, override=override):
                        bad = copy.deepcopy(source)
                        next(g for g in bad["proxy-groups"] if g["name"] == "Low latency").update(override)
                        with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                            self.plan(bad)

    def test_new_ranking_excludes_single_stack_and_classic_profiles(self):
        current = next(g for g in make(self.settings)["proxy-groups"] if g["name"] == "Low latency")
        for settings, flags in (
            ({**self.settings, "ipv6": ""}, {}),
            (self.settings, {"_legacy": True}),
            (self.settings, {"_v132": True}),
        ):
            source = make(settings, **flags)
            self.assertEqual(self.plan(source)["proxy-groups"][:-1], source["proxy-groups"])
            rank = next(g for g in source["proxy-groups"] if g["name"] == "Low latency")
            rank.update({k: current[k] for k in ("interval", "timeout", "tolerance")})
            with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                self.plan(source)

    def test_standby_and_legacy_routes_cannot_be_mixed(self):
        for lite in (True, False):
            for ipv6 in ("", self.settings["ipv6"]):
                settings = {**self.settings, "label": "Home_2", "ipv6": ipv6}
                current = make(settings, lite=lite)
                previous = make(settings, lite=lite, _legacy=True)
                self.assertNotIn("Standby", previous["proxy-providers"])
                self.assertIn("Standby", current["proxy-providers"])
                for src, other in ((current, previous), (previous, current)):
                    with self.subTest(lite=lite, ipv6=bool(ipv6), old=src is previous):
                        bad = {**src, "proxy-groups": other["proxy-groups"]}
                        with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                            self.plan(bad)
                        bad = copy.deepcopy(src)
                        other_auto = next(g for g in other["proxy-groups"] if g["name"] == "Auto")
                        bad["proxy-groups"][1] = other_auto
                        with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                            self.plan(bad)

    def test_standby_check_and_tcp_targets_are_verified(self):
        for part, overrides in (
            ("health-check", (
                {"url": "https://other.example.org/"}, {"enable": 1}, {"lazy": False},
                {"interval": 12.0}, {"timeout": 9000}, {"expected-status": "204"}, {"extra": 1},
            )),
            ("node", (
                {"server": "other.example.org"}, {"sni": "other.example.org"},
                {"password": "other"}, {"dialer-proxy": "DIRECT"}, {"skip-cert-verify": True},
                {"type": "direct"}, {"ip-version": "ipv4-prefer"},
            )),
            ("provider", (
                {"type": "http"}, {"url": "https://other.example.org/"}, {"payload": []},
                {"override": {"skip-cert-verify": True}},
            )),
        ):
            for override in overrides:
                with self.subTest(part=part, override=override):
                    source = make(self.settings)
                    pool = source["proxy-providers"]["Standby"]
                    target = {"provider": pool, "node": pool["payload"][0],
                              "health-check": pool["health-check"]}[part]
                    target.update(override)
                    with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                        self.plan(source)
        source = make(self.settings)
        source["proxy-providers"]["Standby"]["payload"].reverse()
        with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
            self.plan(source)

    def test_standby_consumers_and_transfer_mode_are_verified(self):
        for name, override in (
            ("Auto", {"use": ["AutoPool"]}),
            ("Adaptive transfer", {"proxies": ["Parallel"]}),
            ("Adaptive transfer", {"use": ["Standby", "DLPool"]}),
            ("Adaptive transfer", {"url": "https://other.example.org/"}),
            ("Transfer mode", {"proxies": ["Parallel", "On demand"]}),
            ("Transfer mode", {"interval": 12}),
        ):
            with self.subTest(name=name, override=override):
                source = make(self.settings)
                next(g for g in source["proxy-groups"] if g["name"] == name).update(override)
                with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                    self.plan(source)

    def test_inline_schedule_must_match_one_complete_version(self):
        for lite in (True, False):
            for v6 in ("", self.settings["ipv6"]):
                raw = render(make({**self.settings, "ipv6": v6}, lite=lite, _legacy=True))
                old = smart.yaml.safe_load(raw.replace("@HY@", "H" * 43).replace("@AT@", "A" * 43))
                planned = self.plan(old)
                self.assertEqual(planned["proxy-groups"][:-1], old["proxy-groups"])
                self.assertEqual(planned["proxy-providers"], old["proxy-providers"])
                self.assertEqual(planned["proxies"], old["proxies"])
                hybrid = copy.deepcopy(old)
                next(g for g in hybrid["proxy-groups"] if g["name"] == "Auto")["interval"] = 300
                with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                    self.plan(hybrid)
                if v6:
                    mixed = copy.deepcopy(old)
                    auto = next(g for g in mixed["proxy-groups"] if g["name"] == "Auto")
                    auto["proxies"][1] = "AnyTLS · Dual"
                    with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                        self.plan(mixed)
                    for group in old["proxy-groups"]:
                        if group["type"] == "fallback":
                            group["proxies"][1] = "AnyTLS · Dual"
                    self.assertEqual(self.plan(old)["proxy-groups"][:-1], old["proxy-groups"])
                for group in old["proxy-groups"]:
                    if group["name"] == "Auto":
                        group["proxies"].remove("AnyTLS · Dual")
                    if "interval" in group:
                        group["interval"] = 300
                planned = self.plan(old)
                self.assertEqual(planned["proxy-groups"][:-1], old["proxy-groups"])
                interim = copy.deepcopy(old)
                for group in interim["proxy-groups"]:
                    if group["name"] == "Low latency":
                        group["interval"] = 20
                    elif group["name"] in ("Adaptive transfer", "Fast transfer"):
                        group["interval"] = 12
                self.assertEqual(self.plan(interim)["proxy-groups"][:-1], interim["proxy-groups"])
                for override in ({"interval": 12}, {"interval": 300.0}, {"interval": True},
                                 {"interval": 1}, {"lazy": False}, {"hidden-hook": "reject"}):
                    bad = copy.deepcopy(old)
                    target = next(g for g in bad["proxy-groups"] if g["name"] == "Adaptive transfer")
                    target.update(override)
                    with self.assertRaisesRegex(ValueError, "Unexpected proxy pool"):
                        self.plan(bad)

    def test_legacy_explicit_lanes(self):
        source = make(self.settings, _legacy=True)
        source["proxy-groups"] = [g for g in source["proxy-groups"] if g["name"] != "On demand"]
        next(g for g in source["proxy-groups"] if g["name"] == "Adaptive transfer")["proxies"][0] = "DL · Adaptive"
        lanes = source.pop("proxy-providers")["DLPool"]["payload"]
        for i, lane in enumerate(lanes):
            version = 6 if i % 2 == 0 else 4
            lane.update({
                "name": f"DL{i + 1} · Hysteria 2 · IPv{version} 优先",
                "ip-version": f"ipv{version}-prefer", "handshake-timeout": 1,
            })
        source["proxies"].extend(lanes)
        parallel = next(g for g in source["proxy-groups"] if g["name"] == "Parallel")
        del parallel["use"], parallel["empty-fallback"]
        parallel["proxies"] = [n["name"] for n in lanes]
        self.assertNotIn("proxy-providers", self.plan(source))
        del source["rule-providers"]
        self.assertNotIn("rule-providers", self.plan(source))
        for field, value in (("use", ["hidden"]), ("empty-fallback", "DIRECT")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                parallel[field] = value
                self.plan(source)
            del parallel[field]
        source["proxies"][0]["dialer-proxy"] = "DIRECT"
        with self.assertRaises(ValueError):
            self.plan(source)
        del source["proxies"][0]["dialer-proxy"]
        source["proxies"][0]["ech-opts"]["path"] = "./local"
        with self.assertRaises(ValueError):
            self.plan(source)

    def test_no_remote_provider_or_extra_hooks(self):
        for field, value in (
            ("type", "http"), ("type", "file"), ("url", "https://example.org/data"),
            ("path", "./nodes.yaml"), ("override", {"skip-cert-verify": True}),
            ("health-check", {"enable": True}), ("health-check", {"enable": 0}),
            ("health-check", {"enable": False, "url": "https://example.org/"}),
            ("header", {}), ("payload", None), ("payload", []), ("payload", [None] * 2),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                source = make(self.settings)
                source["proxy-providers"]["DLPool"][field] = value
                self.plan(source)
        for count in (1, 11):
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.plan(make({**self.settings, "lanes": count}))
        for providers in (None, {}, {"extra": {"type": "inline"}}):
            with self.subTest(providers=providers), self.assertRaises(ValueError):
                source = make(self.settings)
                if providers:
                    source["proxy-providers"].update(providers)
                else:
                    source["proxy-providers"] = providers
                self.plan(source)
        source = make(self.settings)
        del source["proxy-providers"]
        with self.assertRaises(ValueError):
            self.plan(source)

    def test_only_generated_lanes_and_groups(self):
        for field, value in (
            ("type", "anytls"), ("name", "DL1 · Hysteria 2 · Dual"),
            ("password", "other"), ("sni", "other.example.org"), ("port", 8443),
            ("server", "192.0.2.2"), ("ip-version", "ipv4-prefer"),
            ("skip-cert-verify", True), ("skip-cert-verify", 0),
            ("handshake-timeout", 1), ("alpn", ["h2"]), ("udp", 1),
            ("down", "154 Mbps"), ("dialer-proxy", "DIRECT"), ("ca", "./extra.pem"),
            ("ech-opts", {"enable": False}), ("ech-opts", {"enable": True, "config": "other"}),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                source = make(self.settings)
                source["proxy-providers"]["DLPool"]["payload"][1][field] = value
                self.plan(source)
        for down in ("0 Mbps", "1001 Mbps", "1 Mbps\n", "1.5 Mbps", "1 mbps", 1, None):
            with self.subTest(down=down), self.assertRaises(ValueError):
                source = make(self.settings)
                for lane in source["proxy-providers"]["DLPool"]["payload"]:
                    lane["down"] = down
                self.plan(source)
        for field, value in (
            ("empty-fallback", "DIRECT"), ("proxies", []), ("use", ["DLPool", "other"]),
            ("strategy", "consistent-hashing"), ("url", "https://example.org/"),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                source = make(self.settings)
                parallel = next(g for g in source["proxy-groups"] if g["name"] == "Parallel")
                parallel[field] = value
                self.plan(source)
        source = make(self.settings)
        source["proxy-groups"][0]["use"] = ["DLPool"]
        with self.assertRaises(ValueError):
            self.plan(source)

    def test_cloned_unsafe_templates_are_rejected(self):
        for field, value in (
            ("dialer-proxy", "DIRECT"), ("skip-cert-verify", True),
            ("ech-opts", {"enable": True, "config": "synthetic", "path": "local"}),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                source = make(self.settings)
                for node in source["proxies"] + source["proxy-providers"]["DLPool"]["payload"]:
                    node[field] = value
                self.plan(source)


class PolicyTest(unittest.TestCase):
    def test_approved_objects(self):
        self.assertEqual(decisions.approved(URL), (HOST, "/check.txt"))
        for location in (
            "cdn.login.example.org/check.txt",
            "sso-us.example.org/check.txt",
            "assets.example.org/oauth2/a.css",
            "files.example.org/pay/ok.png",
            "static.example.org/checkout",
            "static.example.org/login.txt",
            "static.example.org/subscription/key.txt",
            "static.example.org/get.php",
            "static.example.org/video.json",
            "static.example.org/check.txt?",
            "static.example.org/check.txt#",
            "static.example.org/\na.txt",
            "static.example.org/./check.txt",
            "static.example.org//check.txt",
            "static.example.org/check.txt?k=test",
            "static.example.org:443/a.txt",
            "foo.example.cn/check.txt",
            "static.local/a.txt",
        ):
            with self.subTest(location=location), self.assertRaises(ValueError):
                decisions.approved("https://" + location)

    def test_exact_tcp443_only_after_protected_rules(self):
        source = make(dict(domain="edge.example.org", ipv4="192.0.2.1", label="Lab"), lite=True)
        source["rules"].insert(0, "DOMAIN-SUFFIX,special.example.org,Lab")
        before = source["rules"].copy()
        with patch.object(smart, "port", side_effect=[10101, 10102, 10103]):
            cfg, groups, gw, _ = smart.plan(source, [URL], 10100, None)
        extra = [rule for rule in cfg["rules"] if rule not in before]
        self.assertEqual(source["rules"], before)
        self.assertEqual([rule for rule in cfg["rules"] if rule not in extra], before)
        self.assertEqual(cfg["rule-providers"], smart.rulesets())
        self.assertEqual(cfg["proxy-groups"][-1]["proxies"], [gw, "DIRECT"])
        self.assertEqual(len(extra), 2)
        for rule in extra:
            self.assertIn(f"(DOMAIN,{HOST}),(NETWORK,TCP),(DST-PORT,443)", rule)
            self.assertTrue(rule.endswith(")," + groups[HOST]))
        self.assertIn("(RULE-SET,SitesWorld)", extra[0])
        self.assertLess(cfg["rules"].index("RULE-SET,SitesCN,DIRECT"), cfg["rules"].index(extra[0]))
        self.assertLess(cfg["rules"].index("RULE-SET,IPCN,DIRECT"), cfg["rules"].index(extra[1]))
        for host in (
            "edge.example.org",
            "assets.special.example.org",
            "perplexity.ai",
            "files.pythonhosted.org",
            "claude.com",
            "cdn.huggingface.co",
            "hf.co",
            "github.com",
            "raw.githubusercontent.com",
            "bucket.storage.googleapis.com",
            "registry.npmjs.org",
            "registry-1.docker.io",
            "voice.chatgpt.com",
        ):
            with (
                self.subTest(host=host),
                patch.object(smart, "port", side_effect=[10101, 10102, 10103]),
                self.assertRaises(ValueError),
            ):
                smart.plan(source, ["https://" + host + "/check.txt"], 10100, None)

    def test_observer_ignores_non_target_traffic_and_probe_success(self):
        failed, used = queue.Queue(), queue.Queue()
        event = (
            b'level=info msg="[TCP] local --> static.example.org:443 match AND using opt-a[Lab]"'
        )
        error = b'level=warning msg="[TCP] dial opt-a (match AND) local --> static.example.org:443 error: refused"'
        smart._observe(
            [
                event,
                error,
                event.replace(b"opt-a", b"DIRECT"),
                event.replace(b"static.", b"sub.static."),
                event.replace(b"TCP", b"UDP"),
                error.replace(b"443", b"4430"),
                error.replace(b"opt-a", b"Lab"),
            ],
            {HOST: "opt-a"},
            failed,
            used,
        )
        self.assertEqual(list(smart._events(used)), [HOST])
        self.assertEqual(list(smart._events(failed)), [HOST])

    def test_unknown_network(self):
        with (
            patch.object(decisions.socket, "socket", side_effect=OSError),
            patch.object(decisions.subprocess, "check_output") as route,
        ):
            self.assertIsNone(decisions.network_key("same tag"))
            route.assert_not_called()


class ProbeTest(unittest.TestCase):
    @staticmethod
    def response(data=b"public", status=200, **headers):
        fields = {"Content-Length": str(len(data)), "Content-Type": "text/plain", **headers}
        response = Mock(status=status)
        response.getheader.side_effect = fields.get
        response.read.side_effect = io.BytesIO(data).read
        return response

    def test_static_only(self):
        for headers in (
            {"Content-Type": "text/html"},
            {"Content-Type": "application/json"},
            {"Content-Length": "0"},
            {"Content-Length": "7"},
            {"Content-Length": "-1"},
            {"Content-Length": "6, 6"},
            {"Content-Length": None},
            {"Content-Length": "8193"},
            {"Transfer-Encoding": "chunked"},
            {"Set-Cookie": "id=example"},
            {"Location": "/login"},
            {"Refresh": "0"},
            {"cf-mitigated": "challenge"},
            {"Content-Encoding": "gzip"},
            {"Cache-Control": "private"},
            {"Cache-Control": "public, no-store"},
            {"Vary": "Cookie"},
        ):
            with self.subTest(headers=headers):
                response = self.response(**headers)
                self.assertIsNone(decisions._read_object(response)[0])
                if headers.get("Content-Length") == "8193":
                    response.read.assert_not_called()
        for status in (206, 302, 401, 403, 404, 429, 451, 503):
            self.assertIsNone(decisions._read_object(self.response(status=status))[0])
        for data in (b"<HTML>OK", b"ACCESS DENIED", b"Please SIGN IN", "所在地区".encode()):
            self.assertIsNone(decisions._read_object(self.response(data))[0])
        self.assertEqual(decisions._read_object(self.response())[0][:2], (200, "text/plain"))
        self.assertEqual(decisions._read_object(self.response(b"", 204))[0][0], 204)
        self.assertIsNone(decisions._read_object(self.response(b"body", 204))[0])

    def test_three_parallel_pairs_or_early_stop(self):
        for values, expected, rounds in (
            ([("one", 40, 110)] * 3, (True, "fast"), 3),
            ([("one", 110, 110)], (False, "slow"), 1),
            ([("one", 40, 110), ("two", 40, 110)], (False, "mismatch"), 2),
        ):
            calls = {1: 0, 2: 0}
            barrier = threading.Barrier(2, timeout=2)

            def reply(port, host, path, ctx):
                barrier.wait()
                index = calls[port]
                calls[port] += 1
                return values[index][0], values[index][port]

            with (
                patch.object(decisions, "probe", side_effect=reply),
                patch.object(decisions.ssl, "create_default_context"),
            ):
                self.assertEqual(decisions.measure(URL, 1, 2), expected)
            self.assertEqual(calls, {1: rounds, 2: rounds})

    def test_cancel_during_pair(self):
        stop = threading.Event()

        def reply(port, host, path, ctx):
            stop.set()
            return "same", 40 if port == 1 else 110

        with (
            patch.object(decisions, "probe", side_effect=reply) as probe,
            patch.object(decisions.ssl, "create_default_context"),
        ):
            self.assertEqual(decisions.measure(URL, 1, 2, stop), (False, "failure"))
            self.assertEqual(probe.call_count, 2)

    def test_no_approval_for_dynamic_or_invalid_results(self):
        ok = (("one", 40), ("one", 110))
        changed = (("two", 40), ("two", 110))
        self.assertEqual(decisions.decide([ok, changed, ok]), (False, "mismatch"))
        self.assertFalse(decisions.decide([(("one", -1), ("one", 150))] * 3)[0])

    def test_anonymous_get_and_timeout(self):
        with (
            patch.object(decisions.http.client, "HTTPSConnection") as connect,
            patch.object(decisions.threading, "Timer") as timer,
        ):
            client = connect.return_value
            client.getresponse.return_value.__enter__.return_value = self.response()
            context = object()
            obj, elapsed = decisions.probe(10001, HOST, "/check.txt", context)
            self.assertEqual(obj[:2], (200, "text/plain"))
            self.assertGreaterEqual(elapsed, 0)
            connect.assert_called_once_with("127.0.0.1", 10001, timeout=4, context=context)
            client.set_tunnel.assert_called_once_with(HOST, 443)
            self.assertEqual(client.request.call_args.args, ("GET", "/check.txt"))
            self.assertEqual(
                set(client.request.call_args.kwargs["headers"]),
                {"Accept-Encoding", "User-Agent", "Connection"},
            )
            timer.return_value.cancel.assert_called_once()
            client.close.assert_called_once()
            client.getresponse.side_effect = TimeoutError()
            self.assertEqual(decisions.probe(10001, HOST, "/check.txt", context), (None, "failure"))
            self.assertEqual(client.close.call_count, 2)


class SupervisorTest(unittest.TestCase):
    """Deterministic clock and futures. No sockets, actual sleeps or subprocesses."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "routes.sqlite3"
        self.cache = smart.Cache(self.db)
        self.addCleanup(self.cache.close)
        self.clock = 0
        self.start = int(time.time())
        self.net = b"network-A"
        self.key = self.cache.key(self.net, URL)
        self.activity = queue.Queue()
        self.failures = queue.Queue()
        self.jobs = []
        self.choices = []
        self.updates = []
        self.select = Mock()

    def warm(self, remaining=30):
        self.cache.put(self.key, True, "fast", self.start - 1800 + remaining)

    def run_ticks(self, steps, urls=(URL,), active_only=False, once=False):
        groups = {smart.approved(url)[0]: f"opt-{i}" for i, url in enumerate(urls)}
        core = Mock()
        core.poll.side_effect = [None] * len(steps) + [0]
        actions = iter(steps)
        clock = Mock()
        clock.monotonic.side_effect = lambda: self.clock
        clock.time.side_effect = lambda: self.start + self.clock

        def submit(fn, url, direct, proxy, cancel):
            self.assertIs(fn, smart.measure)
            self.assertTrue(all(job[3].done() for job in self.jobs))
            result = concurrent.futures.Future()
            self.jobs.append((self.clock, url, cancel, result))
            return result

        def sleep(delay):
            advance, action = next(actions)
            self.clock += advance
            if action:
                action()

        def update(controller, secret, tag, choice):
            self.choices.append(choice)
            self.updates.append((self.clock, tag, choice))
            self.select(tag, choice)

        clock.sleep.side_effect = sleep
        with (
            patch.object(smart, "time", clock),
            patch.object(smart, "network_key", side_effect=lambda label: self.net),
            patch.object(smart, "select", side_effect=update),
            patch.object(smart.cf, "ThreadPoolExecutor") as pool,
            patch("builtins.print"),
        ):
            pool.return_value.__enter__.return_value.submit.side_effect = submit

            def run():
                smart.supervise(
                    core,
                    {"secret": "test"},
                    groups,
                    "Lab",
                    (1, 2, 3),
                    urls,
                    self.failures,
                    self.cache,
                    "auto",
                    once,
                    self.activity if active_only else None,
                )

            if once:
                run()
            else:
                with self.assertRaisesRegex(RuntimeError, "Core exited"):
                    run()
                self.assertEqual(core.poll.call_count, len(steps) + 1)
                core.terminate.assert_not_called()
                core.kill.assert_not_called()

    def finish(self):
        self.jobs[-1][3].set_result((True, "fast"))

    def test_expired_inflight_cannot_overwrite_actual_failure(self):
        self.warm(remaining=1)
        self.run_ticks(
            [(2, None), (1, lambda: self.failures.put(HOST)), (1, self.finish), (1, None)]
        )
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertTrue(self.jobs[0][2].is_set())
        self.assertEqual(self.cache.get(self.key, self.start + 5)[0], 0)

    def test_completion_and_failure_same_tick(self):
        def conflict():
            self.finish()
            self.failures.put(HOST)
            self.failures.put(HOST)

        self.warm()
        self.run_ticks([(1, conflict), (1, None)])
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertEqual(self.cache.get(self.key, self.start + 2)[2], 1)

    def test_leave_and_return_to_same_network_discards_pending(self):
        original = self.net
        other = self.cache.key(b"network-B", URL)
        self.cache.put(other, True, "fast", self.start)
        self.warm()
        for _ in range(2):
            self.activity.put(HOST)
        self.run_ticks(
            [
                (10, lambda: setattr(self, "net", b"network-B")),
                (10, lambda: setattr(self, "net", original)),
                (1, self.finish),
                (1, None),
            ],
            active_only=True,
        )
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertTrue(self.jobs[0][2].is_set())
        self.assertEqual(len(self.jobs), 1)
        for key in (self.key, other):
            self.assertIsNone(self.cache.get(key, self.start + self.clock))

    def test_network_change_before_regular_poll(self):
        def swap():
            self.net = b"network-B"
            self.finish()

        self.run_ticks([(1, swap), (1, None)])
        self.assertFalse(self.choices)
        self.assertTrue(self.jobs[0][2].is_set())
        self.assertIsNone(self.cache.get(self.key, self.start + 2))

    def test_missing_network_has_no_active_probe_or_cache_hit(self):
        self.warm()
        self.net = None
        self.run_ticks([(1, None)], once=True)
        self.assertFalse(self.jobs)
        self.assertFalse(self.choices)

    def test_idle_expiry_and_no_renewal(self):
        self.warm(remaining=2)
        self.activity.put("unrelated.example.org")
        self.activity.put(HOST)
        self.run_ticks(
            [(3, None), (301, lambda: self.activity.put(HOST)), (1, None)], active_only=True
        )
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertFalse(self.jobs)

    def test_two_recent_connections_trigger_once(self):
        self.activity.put(HOST)
        self.run_ticks(
            [(1, lambda: self.activity.put(HOST)), (1, self.finish), (1, None)], active_only=True
        )
        self.assertEqual([job[0] for job in self.jobs], [1])
        self.assertEqual(self.choices, ["DIRECT"])
        for text in (HOST, URL, "/check.txt", "network-A"):
            self.assertNotIn(text.encode(), self.db.read_bytes())

    def test_cold_hosts_not_queued_rate_limit(self):
        urls = (URL, "https://asset.example.org/a.txt", "https://asset2.example.org/b.txt")
        self.run_ticks(
            [
                (1, self.finish),
                (3, None),
                (1, None),
                (8, None),
                (1, self.finish),
                (1, self.finish),
                (1, None),
            ],
            urls=urls,
            once=True,
        )
        self.assertEqual([job[0] for job in self.jobs], [0, 5, 14])
        self.assertEqual(self.choices, ["DIRECT"] * 3)

    def test_probe_exception_degrades_and_backs_off(self):
        def error():
            self.jobs[-1][3].set_exception(OSError("unavailable"))

        self.warm()
        self.run_ticks([(1, error), (7, None), (3, None)])
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertEqual(len(self.jobs), 1)
        self.assertEqual(self.cache.get(self.key, self.start + 10)[0], 0)

    def test_lost_direct_ack_forces_gateway_even_when_previously_off(self):
        self.warm()
        self.select.side_effect = [TimeoutError(), None]
        self.run_ticks([(1, None)] * 5)
        self.assertEqual(self.updates, [(0, "opt-0", "DIRECT"), (0, "opt-0", "Lab")])
        self.assertFalse(self.jobs)

    def test_unreachable_selector_does_not_block_other_rollbacks(self):
        second = "https://asset.example.org/a.txt"
        self.warm()
        self.cache.put(self.cache.key(self.net, second), True, "fast", self.start)

        def controller(tag, choice):
            if tag == "opt-1" and choice == "DIRECT":
                raise RuntimeError("Local selector update failed")
            if tag == "opt-0" and choice == "Lab":
                raise http.client.BadStatusLine("unavailable")

        self.select.side_effect = controller
        self.run_ticks([(1, self.finish)] + [(1, None)] * 61, urls=(URL, second))
        self.assertEqual(self.choices[:2], ["DIRECT", "DIRECT"])
        self.assertEqual(
            [t for t, tag, c in self.updates if c == "Lab" and tag == "opt-0"],
            [0, 1, 3, 7, 15, 31, 61],
        )
        self.assertEqual([t for t, tag, c in self.updates if c == "Lab" and tag == "opt-1"], [0])
        self.assertEqual(len(self.jobs), 1)
        self.assertTrue(self.jobs[0][2].is_set())

    def test_cache_read_error_cancels_pending_and_never_reuses_direct(self):
        self.warm()
        responses = [(1, self.start + 30, 0), sqlite3.OperationalError("database is locked")]
        with patch.object(self.cache, "get", side_effect=responses) as read:
            self.run_ticks([(1, None), (1, self.finish)] + [(1, None)] * 6)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertEqual(len(self.jobs), 1)
        self.assertTrue(self.jobs[0][2].is_set())

    def test_cache_write_error_on_completed_probe_reverts_existing_direct(self):
        self.warm()
        with patch.object(self.cache, "put", side_effect=sqlite3.OperationalError("disk full")):
            self.run_ticks([(1, self.finish), (1, None), (1, None)])
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertTrue(self.jobs[0][2].is_set())

    def test_failed_gateway_ack_on_expiry_is_retried(self):
        self.warm(remaining=1)
        self.select.side_effect = [None, ConnectionResetError(), TimeoutError(), None]
        self.run_ticks([(1, None)] * 5, active_only=True)
        self.assertEqual(self.choices, ["DIRECT", "Lab", "Lab", "Lab"])
        self.assertFalse(self.jobs)

    def test_network_change_with_locked_cache_does_not_revive_direct(self):
        self.warm()
        other = b"network-B"
        self.cache.put(self.cache.key(other, URL), True, "fast", self.start)
        with patch.object(
            self.cache, "invalidate_direct", side_effect=sqlite3.OperationalError("locked")
        ):
            self.run_ticks([(10, lambda: setattr(self, "net", other)), (1, self.finish), (10, None)])
        self.assertEqual(self.choices, ["DIRECT", "Lab"])
        self.assertEqual(len(self.jobs), 1)
        self.assertTrue(self.jobs[0][2].is_set())

    def test_once_reports_cache_fault_without_waiting_for_core(self):
        with (
            patch.object(self.cache, "get", side_effect=sqlite3.OperationalError("locked")),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.run_ticks([(1, None)], once=True)


class BackgroundTest(unittest.TestCase):
    def test_scope_includes_host_overrides_but_not_credentials(self):
        def scope(ipv6, password):
            cfg = {
                "secret": "controller-secret",
                "proxies": [dict(server="edge.example.org", port=443, password=password)],
                "hosts": {"edge.example.org": ["192.0.2.1", ipv6]},
            }
            proc, cache = Mock(), Mock()
            proc.poll.return_value = None
            cache.get.return_value = (1, 0, 0)
            with (
                patch.object(smart, "network_key", return_value=b"network") as identify,
                patch.object(smart, "select"),
                patch("builtins.print"),
            ):
                smart.supervise(
                    proc, cfg, {HOST: "opt"}, "Lab", (1, 2, 3), [URL],
                    queue.Queue(), cache, "auto", True,
                )
            return identify.call_args.args[0]

        original = scope("2001:db8::1", "first-password")
        self.assertNotIn("controller-secret", original)
        self.assertNotIn("first-password", original)
        self.assertEqual(original, scope("2001:db8::1", "second-password"))
        self.assertNotEqual(original, scope("2001:db8::2", "first-password"))

    def test_hot_cache_no_probe(self):
        source = "https://static.example.org/check.txt"
        host = "static.example.org"
        net = b"test"
        with tempfile.TemporaryDirectory() as d, closing(smart.Cache(Path(d) / "cache")) as c:
            c.put(c.key(net, source), True, "fast", int(time.time()))
            proc = Mock()
            proc.poll.return_value = None
            with (
                patch.object(smart, "network_key", return_value=net),
                patch.object(smart, "measure") as probe,
                patch.object(smart, "select") as choose,
            ):
                smart.supervise(
                    proc,
                    {"secret": "test"},
                    {host: "opt"},
                    "Proxy",
                    (1, 2, 3),
                    [source],
                    queue.Queue(),
                    c,
                    "auto",
                    True,
                )
                probe.assert_not_called()
                choose.assert_called_once_with(3, "test", "opt", "DIRECT")

    def test_prefetch_and_actual_failure(self):
        source = "https://static.example.org/check.txt"
        host = "static.example.org"
        net = b"test"
        with tempfile.TemporaryDirectory() as d:
            c = smart.Cache(Path(d) / "cache")
            try:
                cache_key = c.key(net, source)
                c.put(cache_key, True, "fast", int(time.time()) - 1770)
                failures = queue.Queue()
                proc = Mock()
                proc.poll.side_effect = [None, None, None, None, 0]
                calls = []

                class Future:
                    def done(self):
                        return True

                    def result(self):
                        return True, "fast"

                class Pool:
                    def __init__(self, *args):
                        pass

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        pass

                    def submit(self, fn, *args):
                        calls.append("scheduled")
                        return Future()

                def tick(delay):
                    if calls == ["DIRECT", "scheduled"]:
                        calls.append("tick")
                    elif calls[-1] == "tick":
                        calls.append("fail")
                        failures.put(host)

                with (
                    patch.object(smart, "network_key", return_value=net),
                    patch.object(smart.cf, "ThreadPoolExecutor", Pool),
                    patch.object(smart.time, "sleep", side_effect=tick),
                    patch.object(smart, "select", side_effect=lambda *args: calls.append(args[-1])),
                    self.assertRaisesRegex(RuntimeError, "Core exited"),
                ):
                    smart.supervise(
                        proc,
                        {"secret": "test"},
                        {host: "opt"},
                        "Proxy",
                        (1, 2, 3),
                        [source],
                        failures,
                        c,
                        "auto",
                        False,
                    )
                self.assertEqual(calls, ["DIRECT", "scheduled", "tick", "fail", "Proxy"])
                self.assertFalse(c.get(cache_key, int(time.time()))[0])
            finally:
                c.close()


if __name__ == "__main__":
    unittest.main()
