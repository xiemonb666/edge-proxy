"""Synthetic counter timelines. No controller, subprocess, or host reads."""

import json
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


class PerfSample(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.enterContext(patch.object(t.time, "monotonic", lambda: self.now))
        self.enterContext(patch.object(t.time, "sleep", self.advance))
        self.enterContext(patch.object(t, "sessions", side_effect=AssertionError))
        self.load = self.enterContext(patch.object(t, "load", side_effect=FileNotFoundError()))
        self.connect = self.enterContext(patch.object(t.http.client, "HTTPConnection"))
        self.enterContext(patch.object(t, "nic", lambda _: dict(
            rx_bytes=int(self.now * 125000), tx_bytes=int(self.now * 250000))))
        self.enterContext(patch.object(t, "load_cpu", lambda: (
            int(self.now * 100), int(self.now * 40))))
        self.ena = self.enterContext(patch.object(t, "ethtool", side_effect=[
            dict(pps_allowance_exceeded=100, bw_in_allowance_exceeded=5),
            dict(pps_allowance_exceeded=101, bw_in_allowance_exceeded=3,
                 private_allowance_exceeded=4),
        ]))
        self.tc = self.enterContext(patch.object(t.sp, "check_output", side_effect=self.queue))
        self.enterContext(patch.object(t.sp, "run", side_effect=AssertionError))
        self.enterContext(patch.object(Path, "read_text", lambda path: self.snmp(path)))

    def advance(self, delay):
        self.now += delay

    def snmp(self, path):
        if path.name == "snmp6":
            return f"Udp6RcvbufErrors 0\nUdp6SndbufErrors {int(self.now * 4)}\n"
        self.assertEqual(path.name, "snmp")
        return f"Tcp: X\nUdp: SndbufErrors X RcvbufErrors\nUdp: 2 33 {int(self.now * 8)}\n"

    def queue(self, args, **kwargs):
        self.assertEqual(args, ["tc", "-j", "-s", "qdisc", "show", "dev", "edge0"])
        tick = int(self.now * 4)
        return json.dumps([
            dict(kind="tbf", handle="14:", root=True, options=dict(rate=12500000),
                 drops=50 + tick, backlog=12500 * tick),
            dict(kind="fq_codel", parent="14:1", drops=tick, backlog=12500 * tick),
        ])

    @staticmethod
    def flow(key, up, down, kind="AnyTLS/tcp"):
        return dict(id="hidden-id-" + key, upload=up, download=down, chains=["account-hidden"],
                    metadata=dict(type=kind, sourceIP="192.0.2.1", host="hidden.invalid"))

    def controller(self, *snapshots):
        self.load.side_effect = None
        self.load.return_value = dict(experimental=dict(clash_api=dict(
            external_controller="127.0.0.1:16083", secret="synthetic-token")))
        response = self.connect.return_value.getresponse.return_value
        response.status = 200
        response.read.side_effect = [
            s if isinstance(s, Exception) else json.dumps(dict(connections=s)).encode()
            for s in snapshots
        ]

    def test_flow_activity_counts_only_matched_deltas(self):
        increments = [(12000, 1000), (10000, 55536), (120000, 40000), (0, 1 << 20),
                      (60000, 60000), (0, 0)]
        snapshots = [
            [self.flow(str(i), 10**7 + tick * up, 10**7 + tick * down,
                       "Hysteria2/quic" if i % 2 else "AnyTLS/tcp")
             for i, (up, down) in enumerate(increments)] + [self.flow("other", tick, 0, "direct")]
            for tick in range(3)
        ]
        self.controller(*snapshots)
        report = t.sample_perf("edge0", 5)
        activity = report["flow_activity"]
        self.assertEqual((activity["period_seconds"], activity["samples"], activity["valid_windows"]),
                         (2, 3, 2))
        self.assertEqual(activity["connection_intervals"], dict(
            active=10, sparse_small=4, upload_dominant=4, sustained_download=1, mixed=3, idle=2))
        self.assertEqual(activity["upload_bytes"], 2 * sum(up for up, _ in increments))
        self.assertEqual(activity["download_bytes"], 2 * sum(down for _, down in increments))
        self.assertEqual(self.connect.call_count, 3)
        self.connect.assert_called_with("127.0.0.1", 16083, timeout=0.08)
        self.assertEqual(self.connect.return_value.close.call_count, 3)
        for value in ("hidden", "192.0.2.1", "synthetic-token", "127.0.0.1"):
            self.assertNotIn(value, json.dumps(report))

    def test_flow_reset_and_disappearance_break_continuity_per_connection(self):
        snapshots = [[self.flow("bulk", up, i << 20)] for i, up in enumerate([20, 20, 0, 0, 0])]
        for i in (1, 3, 4):
            snapshots[i].append(self.flow("returned", 1000 if i == 1 else 2000, 1000))
        self.controller(*snapshots)
        activity = t.sample_perf("edge0", 9)["flow_activity"]
        self.assertEqual(activity["counter_resets"], 1)
        self.assertEqual(activity["valid_windows"], 4)
        self.assertEqual(activity["upload_bytes"], 0)
        self.assertEqual(activity["download_bytes"], 3 << 20)
        self.assertEqual(activity["connection_intervals"], dict(
            active=3, sparse_small=0, upload_dominant=0, sustained_download=1, mixed=2, idle=1))

    def test_unavailable_or_malformed_flow_sample_requires_new_baseline(self):
        row = self.flow("x", 0, 0)
        self.controller([row], TimeoutError("hidden.invalid"), [self.flow("x", 2000, 1)],
                        [row, row], [self.flow("x", True, 1)], [row], [self.flow("x", 44, 0)])
        result = t.sample_perf("edge0", 12)
        self.assertEqual(result["samples"], 49)
        self.assertEqual(result["tc_root_drops_delta"], 48)
        activity = result["flow_activity"]
        self.assertEqual((activity["attempts"], activity["samples"], activity["valid_windows"]),
                         (7, 4, 1))
        self.assertEqual(activity["upload_bytes"], 44)
        self.assertEqual(activity["download_bytes"], 0)
        self.assertNotIn("hidden", json.dumps(result))

    def test_missed_schedule_slot_breaks_download_streak(self):
        self.controller(*[[self.flow("bulk", 0, n << 20)] for n in (0, 2, 6, 8)])
        probe = t._FlowActivity(8)
        for second in (0, 2, 6, 8):
            self.now = second
            probe.sample(second * 4)
        activity = probe.report()
        self.assertEqual(activity["valid_windows"], 2)
        self.assertEqual(activity["download_bytes"], 4 << 20)
        self.assertEqual(activity["connection_intervals"]["sustained_download"], 0)

    def test_flow_unavailable_is_distinct_from_empty(self):
        empty = t._FlowActivity(5)
        self.controller(None, [])
        empty.sample(0)
        self.advance(2)
        empty.sample(8)
        self.assertEqual(empty.report()["connection_intervals"]["active"], 0)
        self.load.side_effect = FileNotFoundError()
        result = t.sample_perf("edge0", 120)
        self.assertEqual(result["samples"], 481)
        activity = result["flow_activity"]
        self.assertEqual((activity["attempts"], activity["samples"]), (13, 0))
        self.assertIsNone(activity["connection_intervals"])
        self.assertIsNone(activity["upload_bytes"])
        self.assertIsNone(activity["download_bytes"])

    def test_summary_and_units(self):
        result = t.sample_perf("edge0", 5)
        self.assertEqual(result["samples"], 21)
        self.assertEqual(result["seconds"], 5)
        self.assertEqual(result["backlog_bytes"], dict(n=21, p95=237500, peak=250000))
        self.assertEqual(result["estimated_full_queue_drain_ms"], dict(n=21, p95=19, peak=20))
        self.assertIn("not per-user RTT", result["estimate_scope"])
        self.assertEqual(result["host_cpu_percent"], dict(n=20, p95=60, peak=60))
        self.assertEqual(result["nic_rx_mbps"]["peak"], 1)
        self.assertEqual(result["nic_tx_mbps"]["peak"], 2)
        self.assertEqual(result["tc_root_drops_delta"], 20)
        self.assertEqual(result["udp_buffer_errors_delta"], {
            "ipv4": dict(RcvbufErrors=40, SndbufErrors=0),
            "ipv6": dict(RcvbufErrors=0, SndbufErrors=20),
        })
        self.assertEqual(result["ena_delta"], dict(pps_allowance_exceeded=1,
                                                   bw_in_allowance_exceeded=None))
        for item in ("edge0", "private", "14:"):
            self.assertNotIn(item, json.dumps(result))

    def test_resets_missing_and_unshaped(self):
        def read(*args, **kwargs):
            if self.now == 1:
                return '[{"root":true,"kind":"mq","handle":"1:","drops":0}]'
            return '[{"root":true,"kind":"mq","handle":"1:","drops":15,"backlog":99}]'

        self.tc.side_effect = read
        self.ena.side_effect = FileNotFoundError()
        with patch.object(t, "_udp6", side_effect=OSError()), patch.object(
            t, "nic", lambda _: dict(rx_bytes=0 if self.now == 1 else 20)
        ):
            result = t.sample_perf("edge0", 5)
        self.assertIsNone(result["tc_root_drops_delta"])
        self.assertEqual(result["backlog_bytes"]["n"], 20)
        self.assertIsNone(result["estimated_full_queue_drain_ms"]["peak"])
        self.assertEqual(result["nic_rx_mbps"]["n"], 19)
        self.assertIsNone(result["nic_tx_mbps"]["peak"])
        self.assertIsNone(result["ena_delta"])
        self.assertIsNone(result["udp_buffer_errors_delta"]["ipv6"]["RcvbufErrors"])

    def test_slow_probe_skips_ticks(self):
        def slow(*args, **kwargs):
            self.advance(1)
            raise TimeoutError("private")

        self.tc.side_effect = slow
        result = t.sample_perf("edge0", 5)
        self.assertEqual(result["samples"], 6)
        self.assertIsNone(result["tc_root_drops_delta"])
        self.assertEqual(result["nic_rx_mbps"], dict(n=5, p95=1, peak=1))
        self.assertNotIn("private", json.dumps(result))

    def test_cli_skips_lock_and_rejects_invalid_arguments(self):
        if sys.platform == "win32":
            self.enterContext(patch.dict(sys.modules, pwd=Mock(), fcntl=Mock(), grp=Mock()))
        import proxyctl as pc

        self.enterContext(patch.object(pc, "os", Mock(geteuid=lambda: 0, environ={})))
        self.enterContext(patch.object(pc, "load", return_value=dict(interface="edge0")))
        self.enterContext(patch.object(Path, "open", side_effect=AssertionError))
        argv = ["proxyctl", "perf", "--sample"]
        self.enterContext(patch.object(sys, "argv", argv))
        for args in ([], ["4"], ["121"], ["5", "extra"], ["5.1"]):
            argv[3:] = args
            with self.assertRaises(ValueError):
                pc.main()
        self.ena.assert_not_called()
        argv[3:] = ["5"]
        with patch("builtins.print") as output:
            pc.main()
        self.assertEqual(json.loads(output.call_args.args[0])["samples"], 21)


if __name__ == "__main__":
    unittest.main()
