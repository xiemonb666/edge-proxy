"""Synthetic traffic, timing and SSH terminal fixtures. Never poll the host."""

import errno
import io
import sys
import unittest
from unittest.mock import Mock, patch

from test_dashboard import CFG, dashboard, display, sample


class DashboardRatesTest(unittest.TestCase):
    def test_bit_and_byte_rates_share_one_counter(self):
        s = sample()
        s["rates_Bps"].update(up=125_000_000, down=3_500_000)
        view = display(s)
        self.assertIn("客户端累计  上传 10.123 GB  下载 400 GB", view)
        self.assertRegex(view, r"上传 +1\.00 Gbps +125\.00 MB/s")
        self.assertRegex(view, r"下载 +28\.00 Mbps +3\.50 MB/s")
        self.assertEqual(dashboard.rate(124_999_999), "1.00 Gbps")
        self.assertEqual(dashboard.rate(999_999, as_bytes=True), "1.00 MB/s")

    def test_idle_tiny_and_missing_are_distinct(self):
        s = sample()
        s["rates_Bps"].update(up=0, down=0.1)
        view = display(s)
        self.assertRegex(view, r"上传 +0 bps +0 B/s")
        self.assertRegex(view, r"下载 +0\.8 bps +0\.1 B/s")
        s["rates_Bps"].update(up=None, down=None)
        view = display(s)
        self.assertEqual(view.count("采样中"), 2)
        self.assertNotIn("B/s", view)
        self.assertIn("收 28.80 Mbps", view)

    def test_narrow_rates_retain_both_directions_and_units(self):
        s = sample()
        s["rates_Bps"].update(rx_bytes=124_999_000, tx_bytes=124_999_000)
        view = display(s, w=24, h=16)
        self.assertIn("累计↑10.123GB ↓400GB", view)
        self.assertIn("收999.99Mbps发999.99Mbps", view)
        self.assertIn("未归属 1", view)
        self.assertIn("512.0MiB", view)
        self.assertNotIn("…", view)
        s["nic"]["rx_bytes"] = 999 * (1 << 30) + (1 << 29)
        view = display(s, page=3, w=24, h=16)
        self.assertIn("速率 / 累计", view)
        self.assertIn("接收 999.99Mbps 999.5GiB", view)


class DashboardLoopTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(dashboard.os.environ, {"TERM": "xterm"}))
        c = dashboard.Console(
            file=io.StringIO(), width=80, height=24, force_terminal=True, legacy_windows=False
        )
        self.enterContext(patch.object(dashboard, "Console", return_value=c))
        self.enterContext(patch.object(sys, "stdin", Mock(isatty=Mock(return_value=True))))
        self.poll = self.enterContext(patch.object(dashboard, "Sample")).return_value.refresh
        self.poll.return_value = sample()

    def test_poll_duration_counts_toward_interval_without_catchup_burst(self):
        now = 0
        costs = iter([0.25, 2.25, 0.5])

        def refresh(start, force):
            nonlocal now
            now += next(costs)
            return sample()

        def wait(timeout):
            nonlocal now
            now += timeout
            return "q" if self.poll.call_count == 3 else ""

        self.poll.side_effect = refresh
        with (
            patch.object(dashboard.time, "monotonic", lambda: now),
            patch.object(dashboard, "keypress", side_effect=wait) as keys,
        ):
            dashboard.main(CFG, [])
        self.assertEqual([x.args[0] for x in self.poll.call_args_list], [0, 1, 3.25])
        self.assertEqual([x.args[0] for x in keys.call_args_list], [0.75, 0, 0.5])

    def test_disconnected_terminal_stops_sampling(self):
        for failure in (OSError(errno.EIO, "PTY closed"), BrokenPipeError()):
            self.poll.reset_mock()
            with patch.object(dashboard, "keypress", side_effect=failure):
                dashboard.main(CFG, [])
            self.poll.assert_called_once()
        with (
            patch.object(dashboard, "keypress", side_effect=OSError(errno.EINVAL, "other")),
            self.assertRaises(OSError),
        ):
            dashboard.main(CFG, [])

    def test_eof_and_hangup_during_terminal_restore(self):
        class TerminalError(Exception):
            pass

        terminal = Mock(error=TerminalError, TCSANOW=0, TCSADRAIN=1)
        tty = Mock()
        with (
            patch.dict(sys.modules, termios=terminal, tty=tty),
            patch.object(dashboard.select, "select", return_value=([0], [], [])),
            patch.object(dashboard.os, "read", side_effect=[b"", b"r"]),
        ):
            self.assertEqual(dashboard.keypress(1), "q")
            tty.setcbreak.assert_called_once_with(sys.stdin.fileno(), terminal.TCSANOW)
            terminal.tcsetattr.side_effect = TerminalError()
            self.assertEqual(dashboard.keypress(1), "q")


if __name__ == "__main__":
    unittest.main()
