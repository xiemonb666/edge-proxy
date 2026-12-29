"""Offline regressions for the optional HTTPS calibration cache."""

import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import decisions


URL = "https://static.example.org/check.txt"
NOW = 1_800_000_000


class CacheTest(unittest.TestCase):
    def setUp(self):
        self.tick = 100.0
        clock = SimpleNamespace(time=lambda: NOW, monotonic=lambda: self.tick)
        self.enterContext(patch.object(decisions, "time", clock))
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(tmp) / "cache.sqlite3"
        self.cache = self.enterContext(closing(decisions.Cache(self.path)))
        self.key = self.cache.key(b"lab", URL)

    def test_wall_rollback_cannot_extend_or_revive_direct(self):
        cache, key = self.cache, self.key
        cache.put(key, True, "fast", NOW)
        self.tick += 1790
        self.assertEqual(cache.get(key, NOW + 1700), (1, NOW + 1710, 0))
        self.tick += 10
        self.assertIsNone(cache.get_many([key, b"other"], NOW + 1710).get(key))
        self.assertIsNone(cache.get(key, NOW + 1000))
        cache.put(key, True, "fast", NOW + 1000)
        self.assertEqual(cache.get(key, NOW + 1000), (1, NOW + 2800, 0))

    def test_old_rows_obey_remaining_lifetime_and_peer_invalidation(self):
        with self.cache.db:
            self.cache.db.execute("INSERT INTO choices VALUES (?,1,?,0)", (self.key, NOW + 10))
        with closing(decisions.Cache(self.path)) as peer:
            self.assertEqual(peer.key(b"lab", URL), self.key)
            self.assertEqual(peer.get_many([self.key, b"other"], NOW)[self.key], (1, NOW + 10, 0))
            self.tick += 10
            self.assertIsNone(peer.get(self.key, NOW + 1))
            self.cache.put(self.key, True, "fast", NOW + 10)
            self.assertEqual(peer.get(self.key, NOW + 10), (1, NOW + 1810, 0))
            self.cache.invalidate_direct([self.key])
            self.assertIsNone(peer.get(self.key, NOW + 10))

    def test_clock_correction_cannot_revive_an_expired_or_future_approval(self):
        for invalid, corrected in ((NOW + 1800, NOW + 1799), (NOW - 1, NOW + 1)):
            with self.subTest(invalid=invalid):
                self.cache.put(self.key, True, "fast", NOW)
                self.assertIsNone(self.cache.get(self.key, invalid))
                self.assertIsNone(self.cache.get(self.key, corrected))

    def test_only_consecutive_temporary_failures_accumulate(self):
        now = NOW
        for reason, pause in (("blocked", 21600), ("mismatch", 21600), ("slow", 3600)):
            for expected in (600, 1200, 2400, 4800, 9600, 9600):
                self.assertEqual(self.cache.put(self.key, False, "failure", now), expected)
                now += expected
            self.assertEqual(self.cache.put(self.key, False, reason, now), pause)
            with closing(decisions.Cache(self.path)) as peer:
                self.assertEqual(peer.get(self.key, now + pause - 1), (0, now + pause, 0))
                self.assertIsNone(peer.get(self.key, now + pause))
            now += pause
        self.assertEqual(self.cache.put(self.key, False, "failure", now), 600)

    def test_network_change_revokes_direct_in_one_statement(self):
        keys = [self.cache.key(bytes([i]), URL) for i in range(33)]
        for key in keys:
            self.cache.put(key, True, "fast", NOW)
        self.cache.put(keys[0], False, "failure", NOW)
        trace = []
        self.cache.db.set_trace_callback(trace.append)
        self.cache.invalidate_direct([])
        self.cache.invalidate_direct(iter(keys[:32]))
        self.assertEqual(sum(stmt.startswith("DELETE") for stmt in trace), 1)
        hits = self.cache.get_many(keys, NOW)
        self.assertEqual(hits, {keys[0]: (0, NOW + 600, 1), keys[-1]: (1, NOW + 1800, 0)})


class MeasureTest(unittest.TestCase):
    def test_cancellation_during_last_pair_vetoes_fast_result(self):
        stop = threading.Event()
        calls = {1: 0, 2: 0}

        def reply(port, host, path, context):
            calls[port] += 1
            if calls[port] == 3:
                stop.set()
            return "same", 40 if port == 1 else 110

        with (
            patch.object(decisions, "probe", side_effect=reply),
            patch.object(decisions.ssl, "create_default_context"),
        ):
            self.assertEqual(decisions.measure(URL, 1, 2, stop), (False, "failure"))
            self.assertEqual(calls, {1: 3, 2: 3})


if __name__ == "__main__":
    unittest.main()
