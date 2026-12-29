"""Offline supervisor regressions with a real, reopenable SQLite cache."""

import queue
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import smart


HOST = "static.example.org"
URL = "https://" + HOST + "/check.txt"
SECOND = "https://asset.example.org/check.txt"


class SwitchTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(tmp) / "routes.sqlite3"
        self.cache = self.enterContext(closing(smart.Cache(self.path)))
        self.start = int(time.time())
        self.tick = 0
        self.failures = queue.Queue()
        self.activity = queue.Queue()
        self.network = Mock(return_value=b"A")
        self.select = Mock()

    def warm(self, network, url=URL):
        self.cache.put(self.cache.key(network, url), True, "fast", self.start)

    def sleep(self, seconds):
        self.tick += seconds

    def lose_network_during_update(self, *_):
        self.tick += smart.CHECK_INTERVAL
        self.network.return_value = None

    def supervise(self, urls=(URL,), once=False):
        groups = {smart.approved(u)[0]: f"opt-{i}" for i, u in enumerate(urls)}
        clock = SimpleNamespace(
            time=lambda: self.start + self.tick, monotonic=lambda: self.tick, sleep=self.sleep,
        )
        core = Mock()
        core.poll.side_effect = [None] * 15 + [0]
        with (
            patch.object(smart, "time", clock),
            patch.object(smart, "network_key", self.network),
            patch.object(smart, "select", self.select),
            patch.object(smart.cf, "ThreadPoolExecutor") as pool,
            patch("builtins.print"),
        ):
            args = (
                core, {"secret": "test"}, groups, "Lab", (1, 2, 3), urls,
                self.failures, self.cache, "auto", once, None if once else self.activity,
            )
            if once:
                smart.supervise(*args)
            else:
                with self.assertRaisesRegex(RuntimeError, "Core exited"):
                    smart.supervise(*args)
            pool.return_value.__enter__.return_value.submit.assert_not_called()
        return [call.args[-2:] for call in self.select.call_args_list]

    def test_lost_rollback_ack_revokes_both_networks_on_restart(self):
        for net in (b"A", b"B", b"unrelated"):
            self.warm(net)
        self.network.side_effect = lambda _: b"A" if self.tick < smart.CHECK_INTERVAL else b"B"
        self.select.side_effect = [None, TimeoutError(), None]
        self.assertEqual(
            self.supervise(), [("opt-0", "DIRECT"), ("opt-0", "Lab"), ("opt-0", "Lab")]
        )
        with closing(smart.Cache(self.path)) as peer:
            for net in (b"A", b"B"):
                self.assertIsNone(peer.get(peer.key(net, URL), self.start + self.tick))
            self.assertTrue(peer.get(peer.key(b"unrelated", URL), self.start + self.tick)[0])

    def test_interrupt_during_switch_still_revokes_both_networks(self):
        self.warm(b"A")
        self.warm(b"B")
        self.network.side_effect = lambda _: b"A" if self.tick < smart.CHECK_INTERVAL else b"B"
        self.select.side_effect = [None, KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            self.supervise()
        with closing(smart.Cache(self.path)) as peer:
            for net in (b"A", b"B"):
                self.assertIsNone(peer.get(peer.key(net, URL), self.start + self.tick))

    def test_ordinary_interrupt_preserves_valid_cache(self):
        self.warm(b"A")
        self.sleep = Mock(side_effect=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.supervise()
        with closing(smart.Cache(self.path)) as peer:
            self.assertTrue(peer.get(peer.key(b"A", URL), self.start + self.tick)[0])

    def test_locked_failure_write_retries_revocation_after_gateway_restored(self):
        self.warm(b"A")
        self.cache.db.execute("PRAGMA busy_timeout=0")
        with closing(sqlite3.connect(self.path)) as writer:
            def controller(*args):
                if args[-1] == "DIRECT":
                    writer.execute("BEGIN IMMEDIATE")
                    self.failures.put(HOST)

            def advance(seconds):
                self.tick += seconds
                if self.tick >= 3:
                    writer.rollback()

            self.select.side_effect = controller
            self.sleep = advance
            self.assertEqual(self.supervise(), [("opt-0", "DIRECT"), ("opt-0", "Lab")])
        with closing(smart.Cache(self.path)) as peer:
            self.assertIsNone(peer.get(peer.key(b"A", URL), self.start + self.tick))

    def test_once_reports_database_fault_and_revokes_old_direct(self):
        self.warm(b"A")
        with (
            patch.object(self.cache, "get", side_effect=sqlite3.OperationalError("busy")),
            self.assertRaises(sqlite3.OperationalError),
        ):
            self.supervise(once=True)
        self.select.assert_not_called()
        with closing(smart.Cache(self.path)) as peer:
            self.assertIsNone(peer.get(peer.key(b"A", URL), self.start + self.tick))

    def test_stalled_selector_does_not_start_refresh_on_unknown_network(self):
        self.cache.put(self.cache.key(b"A", URL), True, "fast", self.start - 1770)
        self.activity.put(HOST)
        self.activity.put(HOST)
        self.select.side_effect = self.lose_network_during_update
        self.assertEqual(self.supervise(), [("opt-0", "DIRECT"), ("opt-0", "Lab")])

    def test_slow_batch_rechecks_network_before_next_direct_or_exit(self):
        self.select.side_effect = self.lose_network_during_update
        for urls in ((URL,), (URL, SECOND)):
            with self.subTest(urls=urls):
                self.network.return_value = b"A"
                self.select.reset_mock()
                for url in urls:
                    self.warm(b"A", url)
                self.assertEqual(
                    self.supervise(urls, once=True), [("opt-0", "DIRECT"), ("opt-0", "Lab")]
                )
                with closing(smart.Cache(self.path)) as peer:
                    for url in urls:
                        self.assertIsNone(peer.get(peer.key(b"A", url), self.start + self.tick))


if __name__ == "__main__":
    unittest.main()
