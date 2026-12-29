"""Offline polling with a virtual clock, in-memory grants and a suspended push."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
if sys.platform == "win32":
    with patch.dict(sys.modules, pwd=SimpleNamespace()):
        import meter as m
else:
    import meter as m


MIB = 1024**2


class StopPolling(Exception):
    pass


class PollingTest(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(client_bytes=800_000_000_000, wire_bytes=1_800_000_000_000)
        self.period = "2026-12"
        self.caps = m.limits(self.cfg, "live")
        self.used = dict(client=0, wire=0, up=0)
        self.state = m.prepare("live", self.period, self.used, self.caps)
        self.now = 0
        self.sample_cost = 0
        self.samples = []
        self.workers = []
        self.interval = 1
        self.rate = 0
        self.denied = 0
        self.put = Mock()
        self.nft = Mock()
        self.push = Mock()
        clock = SimpleNamespace(time=lambda: self.now, monotonic=lambda: self.now, sleep=self.sleep)
        self.reserve = m.reserve
        self.enterContext(
            patch.multiple(
                m,
                time=clock,
                initialize=lambda cfg: self.state,
                month=lambda: self.period,
                counters=self.counters,
                reserve=self.refill,
                put=self.put,
                nft=self.nft,
                push=self.push,
            )
        )
        self.enterContext(patch.object(m, "Thread", self.worker))

    def worker(self, *, target, args, daemon):
        self.assertTrue(daemon)
        task = SimpleNamespace(alive=True)

        def finish():
            target(*args)
            task.alive = False

        task.finish = finish
        task.is_alive = lambda: task.alive
        task.start = lambda: self.workers.append(task)
        return task

    def counters(self):
        self.samples.append(self.now)
        snapshot = dict(self.used, grants=self.state["grants"].copy())
        self.advance(self.sample_cost)
        return snapshot

    def refill(self, cfg, state, used):
        self.state = self.reserve(cfg, state, used)
        return self.state

    def advance(self, seconds):
        self.assertGreaterEqual(seconds, 0)
        elapsed = min(seconds, self.interval - self.now)
        offered = round(self.rate * elapsed)
        remaining = min(
            self.state["grants"]["client"] - self.used["client"],
            (self.state["grants"]["wire"] - self.used["wire"]) // 2,
        )
        accepted = min(offered, remaining)
        self.used["client"] += accepted
        self.used["wire"] += 2 * accepted
        self.denied += offered - accepted
        self.now += elapsed

    def sleep(self, seconds):
        self.advance(seconds)
        if self.now >= self.interval:
            raise StopPolling()

    def run_for(self, seconds, rate_mib=0):
        self.interval = seconds
        self.rate = rate_mib * MIB
        with self.assertRaises(StopPolling):
            m.run(self.cfg)

    def test_stalled_push_cannot_queue_jobs_or_block_snapshots_and_refills(self):
        self.used.update(client=127 * MIB, wire=254 * MIB)
        self.sample_cost = 0.02
        self.run_for(10, 320)
        self.assertEqual(self.denied, 0)
        self.assertEqual(self.used["client"], (127 + 3200) * MIB)
        self.assertGreater(self.nft.call_count, 0)
        snapshots = [c for c in self.put.call_args_list if c.args[0] == m.LIVE]
        self.assertEqual(len(snapshots), 4)
        self.assertEqual(len(self.workers), 1)
        self.push.assert_not_called()
        self.push.side_effect = TimeoutError()
        self.workers[0].finish()
        self.push.assert_called_once()
        self.assertEqual(self.push.call_args.args[0]["client"], 127 * MIB)

    def test_next_publication_uses_latest_snapshot_after_timeout(self):
        self.push.side_effect = [TimeoutError(), None]

        def tick(seconds):
            if self.workers and self.workers[-1].alive:
                self.workers[-1].finish()
            self.sleep(seconds)

        with patch.object(m.time, "sleep", tick):
            self.run_for(4, 100)
        self.assertEqual(len(self.workers), 2)
        self.assertEqual(self.push.call_count, 2)
        first, second = (c.args[0]["client"] for c in self.push.call_args_list)
        self.assertEqual(first, 0)
        self.assertGreaterEqual(second, 300 * MIB)
        self.assertEqual(self.denied, 0)

    def test_worker_start_failure_does_not_stop_meter(self):
        failed = Mock()
        failed.start.side_effect = RuntimeError("cannot start thread")
        with patch.object(m, "Thread", return_value=failed):
            self.run_for(4, 100)
        self.assertEqual(failed.start.call_count, 2)
        self.assertGreater(self.nft.call_count, 0)
        self.assertEqual(self.denied, 0)

    def test_idle_period_accounts_for_sample_time(self):
        self.sample_cost = 0.1
        self.run_for(1)
        self.assertEqual(len(self.samples), 3)
        self.assertAlmostEqual(self.samples[1], 0.35)
        self.assertAlmostEqual(self.samples[2], 0.80)
        self.nft.assert_not_called()

    def test_wire_alone_can_require_faster_polling(self):
        self.used.update(wire=254 * MIB)
        self.run_for(0.40)
        self.assertAlmostEqual(self.samples[1], 0.25)
        self.nft.assert_not_called()

    def test_refresh_restores_regular_polling(self):
        self.used.update(client=128 * MIB)
        self.run_for(0.4)
        self.assertAlmostEqual(self.samples[1], 0.35)
        self.nft.assert_called_once()

    def test_cap_remains_hard(self):
        self.cfg["client_bytes"] = self.caps["client"] = 256 * MIB
        self.used.update(client=127 * MIB, wire=254 * MIB)
        self.run_for(1, 200)
        self.assertEqual(self.denied, 71 * MIB)
        self.assertEqual(self.used["client"], self.caps["client"])
        self.assertEqual(self.state["grants"]["client"], self.caps["client"])

    def test_status_failure_is_independent_of_ledger(self):
        self.put.side_effect = OSError("status unavailable")
        self.run_for(0.1)
        self.assertEqual(self.put.call_args.args[0], m.LIVE)
        self.nft.assert_not_called()
        self.workers[0].finish()
        self.push.assert_called_once()

    def test_ledger_failure_still_stops_before_kernel_update(self):
        self.used.update(client=128 * MIB)
        self.put.side_effect = OSError("ledger unavailable")
        with self.assertRaisesRegex(OSError, "ledger unavailable"):
            m.run(self.cfg)
        self.assertEqual(self.put.call_args.args[0], m.LEDGER)
        self.nft.assert_not_called()
        self.assertFalse(self.workers)


if __name__ == "__main__":
    unittest.main()
