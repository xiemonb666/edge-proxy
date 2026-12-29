"""Synthetic counter timelines. No controller, subprocess, or host reads."""

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import telemetry as t


class CounterIntervals(unittest.TestCase):
    def setUp(self):
        self.app = t.Sample({"interface": "edge0"})
        self.usage = dict(up=100, down=200, month="2026-12", phase="live")
        self.nic = dict(rx_bytes=200, tx_bytes=400)
        self.cpu = (200, 80)
        self.units, self.queue, self.ena = (Mock(return_value={}) for _ in range(3))
        self.enterContext(patch.object(t.time, "monotonic", return_value=0))
        self.enterContext(patch.object(Path, "is_file", return_value=False))
        self.enterContext(patch.object(t.certificates, "status", return_value={}))
        self.enterContext(
            patch.multiple(
                t,
                sessions=lambda: t.totals({"connections": []}),
                roster=lambda: ["owner"],
                read_usage=lambda: self.usage.copy(),
                nic=lambda _: self.nic.copy(),
                load_cpu=lambda: self.cpu,
                system=dict,
                unit_state=self.units,
                memory_current=lambda _: None,
                ethtool=self.ena,
                queue_state=self.queue,
            )
        )

    def test_brief_failure_breaks_only_the_affected_interval(self):
        self.app.refresh(0)
        with patch.object(t, "read_usage", side_effect=TimeoutError()):
            self.assertEqual(self.app.refresh(0.05)["unavailable"], ["usage"])
        self.usage.update(up=450)
        self.nic.update(rx_bytes=300)
        self.cpu = (300, 120)
        report = self.app.refresh(1)
        self.assertIsNone(report["rates_Bps"]["up"])
        self.assertEqual(report["rates_Bps"]["rx_bytes"], 100)
        self.assertEqual(report["cpu_percent"], 60)
        self.usage.update(up=480)
        self.assertEqual(self.app.refresh(1.5)["rates_Bps"]["up"], 60)

    def test_short_reset_is_seen_even_if_new_counters_overtake_old_values(self):
        self.app.refresh(0)
        self.nic.update(rx_bytes=0, tx_bytes=0)
        self.cpu = (0, 0)
        self.app.refresh(0.1)
        self.nic.update(rx_bytes=240, tx_bytes=480)
        self.cpu = (300, 90)
        self.usage.update(up=170)
        report = self.app.refresh(0.7)
        self.assertEqual(report["rates_Bps"]["rx_bytes"], 400)
        self.assertEqual(report["rates_Bps"]["tx_bytes"], 800)
        self.assertEqual(report["rates_Bps"]["up"], 100)
        self.assertEqual(report["cpu_percent"], 70)

    def test_clock_rewind_after_short_poll_clears_cache_and_rates(self):
        self.app.refresh(0)
        self.app.refresh(0.1)
        self.app.refresh(0.05)
        self.assertEqual(self.units.call_count, 2)
        self.usage.update(up=200)
        self.assertIsNone(self.app.refresh(0.18)["rates_Bps"]["up"])
        self.assertEqual(self.app.refresh(0.55)["rates_Bps"]["up"], 200)

    def test_slow_accounting_does_not_shift_nic_sampling(self):
        clock = 0

        def accounting():
            nonlocal clock
            clock += 0.5
            return self.usage.copy()

        with patch.object(t, "nic", lambda _: dict(rx_bytes=100 * clock, tx_bytes=0)):
            with patch.object(t, "read_usage", accounting):
                self.app.refresh(0)
            clock = 1
            self.assertEqual(self.app.refresh(1)["rates_Bps"]["rx_bytes"], 100)

    def test_cache_frequencies_are_unchanged(self):
        for tick in range(61):
            self.app.refresh(tick / 2)
        self.assertEqual(self.units.call_count, 6)
        self.assertEqual(self.queue.call_count, 6)
        self.assertEqual(self.ena.call_count, 3)


if __name__ == "__main__":
    unittest.main()
