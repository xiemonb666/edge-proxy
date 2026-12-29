"""Offline regressions for optional route calibration."""

import queue
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import decisions
import smart


HOST = "static.example.org"
URL = "https://" + HOST + "/check.txt"


class NetworkTest(unittest.TestCase):
    def identity(self, device="lab-a", mac=b"02-00-00-00-00-01", route=None):
        socket = MagicMock()
        socket.return_value.__enter__.return_value.getsockname.return_value = ("192.0.2.5", 0)
        sample = b"0.0.0.0    0.0.0.0    192.0.2.1     192.0.2.5    25"
        with (
            patch.object(decisions, "os", SimpleNamespace(name="nt", environ={"SystemRoot": "X:"})),
            patch.object(decisions.socket, "socket", socket),
            patch.object(decisions.socket, "gethostname", return_value=device),
            patch.object(decisions.subprocess, "CREATE_NO_WINDOW", 0, create=True),
            patch.object(
                decisions.subprocess,
                "check_output",
                side_effect=[sample if route is None else route, b"192.0.2.1    " + mac],
            ) as command,
        ):
            net = decisions.network_key("auto")
            if route is None:
                self.assertEqual(
                    command.call_args.args[0][1:], ["-a", "192.0.2.1", "-N", "192.0.2.5"]
                )
            return net

    def test_device_and_router_changes_on_identical_subnet(self):
        initial = self.identity()
        self.assertEqual(len(initial), 32)
        self.assertEqual(initial, self.identity())
        self.assertNotEqual(initial, self.identity(device="lab-b"))
        self.assertNotEqual(initial, self.identity(mac=b"02-00-00-00-00-02"))

    def test_no_source_only_approvals(self):
        self.assertIsNone(self.identity(route=OSError()))
        self.assertIsNone(self.identity(route=b"   "))

    def test_lease_countdown_does_not_trash_cache(self):
        socket = MagicMock()
        sock6 = MagicMock()
        sock6.__enter__.return_value.getsockname.return_value = ("2001:db8::5", 0)
        socket.side_effect = [OSError(), sock6] * 3
        routes = [
            b"default via fe80::1 dev eth0 proto ra expires 1440sec",
            b"default via fe80::1 dev eth0 proto ra expires 1430sec",
            b"default via fe80::2 dev eth0 proto ra expires 1420sec",
        ]
        with (
            patch.object(decisions, "os", SimpleNamespace(name="posix")),
            patch.object(decisions.sys, "platform", "linux"),
            patch.object(decisions.socket, "socket", socket),
            patch.object(decisions.socket, "gethostname", return_value="lab-a"),
            patch.object(decisions.subprocess, "check_output", side_effect=routes) as command,
        ):
            initial = decisions.network_key("auto")
            self.assertEqual(initial, decisions.network_key("auto"))
            self.assertNotEqual(initial, decisions.network_key("auto"))
            self.assertIn("-6", command.call_args.args[0])

    def test_unix_neighbor_tables(self):
        mac = b"02:00:00:00:00:01"
        source = b"192.0.2.5"
        with (
            patch.object(decisions, "os", SimpleNamespace(name="posix")),
            patch.object(decisions.sys, "platform", "linux"),
            patch.object(Path, "read_bytes", return_value=b"192.0.2.1 0x1 0x2 " + mac + b" * eth0"),
        ):
            self.assertEqual(
                decisions._gateway_mac(b"default via 192.0.2.1 dev eth0", source, {}, 1), mac
            )
            self.assertEqual(decisions._gateway_mac(b"default dev ppp0", source, {}, 1), b"")
        with (
            patch.object(decisions, "os", SimpleNamespace(name="posix")),
            patch.object(decisions.sys, "platform", "darwin"),
            patch.object(
                decisions.subprocess, "check_output", return_value=b"? (192.0.2.1) at " + mac
            ) as command,
        ):
            self.assertEqual(decisions._gateway_mac(b" gateway: 192.0.2.1", source, {}, 1), mac)
            self.assertEqual(command.call_args.args[0], ["arp", "-n", "192.0.2.1"])


class CalibrationTest(unittest.TestCase):
    def test_outlier_and_thresholds(self):
        def decision(*latencies):
            return decisions.decide([(("same", d), ("same", p)) for d, p in latencies])

        self.assertEqual(decision((40, 41), (60, 180), (159, 160)), (False, "slow"))
        self.assertTrue(decision((85, 110), (85, 110), (109, 110))[0])
        self.assertTrue(decision((170, 200), (170, 200), (199, 200))[0])
        self.assertFalse(decision((170, 200), (171, 200), (171, 200))[0])

    def test_two_small_wins_skip_last_pair(self):
        def reply(port, host, path, context):
            return "same", 100 if port == 1 else 110

        with (
            patch.object(decisions, "probe", side_effect=reply) as probe,
            patch.object(decisions.ssl, "create_default_context"),
        ):
            self.assertEqual(decisions.measure(URL, 1, 2), (False, "slow"))
            self.assertEqual(probe.call_count, 4)

    def test_corrupt_row_is_a_miss_and_recoverable(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as tmp, closing(smart.Cache(Path(tmp) / "db")) as cache:
            key = cache.key(b"net", URL)
            for errors in (None, "bad", -1, 4, 1000):
                with cache.db:
                    cache.db.execute(
                        "REPLACE INTO choices VALUES (?,1,?,?)", (key, now + 5, errors)
                    )
                self.assertIsNone(cache.get(key, now))
                self.assertGreater(cache.put(key, False, "failure", now), 0)
                self.assertFalse(cache.get(key, now)[0])

    def test_batch_one_query_expiry_and_peer_invalidation(self):
        now = int(time.time())
        with (
            tempfile.TemporaryDirectory() as tmp,
            closing(smart.Cache(Path(tmp) / "db")) as cache,
            closing(smart.Cache(Path(tmp) / "db")) as peer,
        ):
            keys = [cache.key(b"net", URL + str(i)) for i in range(16)]
            for key in keys[:-2]:
                cache.put(key, True, "fast", now)
            cache.put(keys[-2], False, "failure", now)
            log = []
            cache.db.set_trace_callback(log.append)
            hits = cache.get_many(keys, now)
            self.assertEqual(len(log), 1)
            self.assertEqual([hits.get(k) for k in keys], [cache.get(k, now) for k in keys])
            peer.invalidate_direct([keys[0]])
            hits = cache.get_many(keys, now + 600)
            self.assertIsNone(hits.get(keys[0]))
            self.assertIsNone(hits.get(keys[-2]))
            self.assertEqual(hits.get(keys[1]), (1, now + 1800, 0))

    def test_bad_salt_disables_cache_without_overwriting_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db"
            with closing(smart.Cache(path)) as cache, cache.db:
                cache.db.execute("UPDATE keyinfo SET secret=NULL")
            with self.assertRaises(sqlite3.DatabaseError):
                smart.Cache(path)
            with closing(sqlite3.connect(path)) as db:
                self.assertIsNone(db.execute("SELECT secret FROM keyinfo").fetchone()[0])

    def test_no_cached_direct_after_failed_rollback(self):
        now = int(time.time())
        failures = queue.Queue()
        proc = Mock()
        proc.poll.side_effect = [None, None, 0]

        def select(controller, secret, tag, choice):
            if choice == "DIRECT":
                failures.put(HOST)
            else:
                raise TimeoutError()

        with (
            tempfile.TemporaryDirectory() as tmp,
            closing(smart.Cache(Path(tmp) / "db")) as cache,
            patch.object(smart, "network_key", return_value=b"net"),
            patch.object(smart, "select", side_effect=select),
            patch.object(smart.time, "sleep"),
            patch("builtins.print"),
        ):
            key = cache.key(b"net", URL)
            cache.put(key, True, "fast", now)
            with self.assertRaisesRegex(RuntimeError, "Core exited"):
                smart.supervise(
                    proc,
                    {"secret": "lab"},
                    {HOST: "opt"},
                    "Lab",
                    (1, 2, 3),
                    [URL],
                    failures,
                    cache,
                    "auto",
                    False,
                )
            self.assertIsNone(cache.get(key, now))

    def test_cache_startup_error_keeps_forwarding_without_probes(self):
        proc = Mock()
        args = ["smart", "--core", "stub", "--profile", "stub", "--site", URL]
        with (
            patch.object(sys, "argv", args),
            patch.object(smart.socket, "socket"),
            patch.object(Path, "read_text", return_value="{}"),
            patch.object(smart, "plan", return_value=({}, {HOST: "opt"}, "Lab", (1, 2, 3))),
            patch.object(smart, "Cache", side_effect=sqlite3.DatabaseError()),
            patch.object(smart, "engine", return_value=nullcontext(proc)) as engine,
            patch.object(smart, "supervise") as supervise,
            patch("builtins.print"),
        ):
            with self.assertRaisesRegex(RuntimeError, "Core exited"):
                smart.main()
            proc.wait.assert_called_once_with()
            self.assertIsNone(engine.call_args.args[5])
            supervise.assert_not_called()
            args.append("--once")
            with self.assertRaises(sqlite3.DatabaseError):
                smart.main()
            self.assertEqual(engine.call_count, 1)


if __name__ == "__main__":
    unittest.main()
