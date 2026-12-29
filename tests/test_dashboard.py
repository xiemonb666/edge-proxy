"""Offline dashboard checks. Never query counters, services or the terminal."""

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
try:
    from rich.cells import cell_len
    from rich.console import Console
except ModuleNotFoundError as exc:
    if exc.name != "rich":
        raise
    raise unittest.SkipTest("The server dashboard requires python3-rich") from exc

import dashboard

CFG = {"label": "Lab", "interface": "eth0", "domain": "edge.example.org"}
HIST = {"up": [None, 0, 80, 50], "down": [None, 180, 240, 90]}


def sample():
    return dict(
        sampled_at=1_735_689_600,
        interface="eth0",
        unavailable=[],
        roster=["owner", "phone", "work-laptop", "x" * 24],
        sessions=dict(
            accounts={"phone": dict(hysteria2=2, anytls=1)},
            hysteria2=2,
            anytls=2,
            unknown=1,
        ),
        recent_seconds={"work-laptop": 12},
        usage=dict(
            phase="live",
            month="2025-01",
            client=410_123_000_000,
            wire=900_500_000_000,
            up=10_123_000_000,
            down=400_000_000_000,
            caps=dict(client=800_000_000_000, wire=1_800_000_000_000),
            rate_drop=12,
            invalid=20,
            private_block=450,
            refused=0,
        ),
        units=dict.fromkeys(dashboard.UNITS, "active"),
        certificate=dict(
            tcp_tls="match",
            days=65,
            synchronized=True,
            renewal=True,
            managed_by="certbot",
            expires="2025-03-07 11:35 UTC",
        ),
        system=dict(
            cc="bbr",
            uptime=8150,
            cores=2,
            load1=0.09,
            used=512 << 20,
            memory=1 << 30,
            disk_available=8 << 30,
        ),
        rates_Bps=dict(up=150_000, down=3_500_000, rx_bytes=3_600_000, tx_bytes=300_000),
        nic=dict(
            rx_bytes=1 << 37,
            tx_bytes=1 << 36,
            rx_dropped=12,
            tx_dropped=0,
            rx_errors=0,
            tx_errors=0,
        ),
        queue=dict(root="mq", fq_codel=4, drops=1),
        cpu_percent=12.2,
        ena=dict(
            bw_in_allowance_exceeded=100, bw_out_allowance_exceeded=0, pps_allowance_exceeded=1
        ),
        distribution=False,
        service_memory=dict.fromkeys(dashboard.UNITS, 5 << 20),
    )


def display(s, page=1, w=80, h=24, index=0, offset=0):
    out = io.StringIO()
    c = Console(
        file=out, width=w, height=h, color_system=None, force_terminal=False, legacy_windows=False
    )
    c.print(dashboard.render(CFG, s, HIST, page, index, w, h, offset=offset))
    return out.getvalue()


class DashboardTest(unittest.TestCase):
    def test_network_page_shows_fresh_ena_deltas_and_preserves_totals(self):
        s = sample()
        self.assertNotIn("增量  入", display(s, page=3, h=29))
        s["ena_change"] = dict(seconds=15.0, counts=dict(
            bw_in_allowance_exceeded=2, bw_out_allowance_exceeded=0, pps_allowance_exceeded=1
        ))
        out = display(s, page=3, h=29)
        self.assertIn("入 100  出 0  PPS 1", out)
        self.assertIn("15s 增量  入 2  出 0  PPS 1", out)
        for width in (24, 32, 38, 66):
            self.assertLessEqual(len(display(s, page=3, h=15, w=width).splitlines()), 15)

    def test_overview(self):
        view = display(sample())
        for label in (
            "[1 总览]",
            "运行正常",
            "2025-01 UTC",
            "剩余 389.877 GB",
            "限额 800 GB",
            "剩余 899.5 GB",
            "限额 1800 GB",
            "410.123 GB",
            "900.5 GB",
            "51.3%",
            "上传 10.123 GB",
            "下载 400 GB",
            "1.20 Mbps",
            "28.00 Mbps",
            "在线身份 1/4",
            "连接 4",
            "HY2 2",
            "AnyTLS 2",
            "未归属 1",
        ):
            self.assertIn(label, view)
        self.assertNotIn(CFG["domain"], view)
        self.assertNotIn("phone", view)

    def test_budget_boundaries(self):
        s = sample()
        m = s["usage"]
        cap = m["caps"]["wire"]
        m["wire"] = cap * 9 // 10
        self.assertIn("公网口余量≤10%", display(s))
        m["wire"] = cap - 1
        view = display(s)
        self.assertIn("剩余 1 B", view)
        self.assertIn("99.9%", view)
        self.assertNotIn("100.0%", view)
        for value in (cap, cap + 1500):
            m["wire"] = value
            view = display(s)
            self.assertIn("公网口额度已用尽", view)
            self.assertIn("剩余 0 GB", view)
            self.assertIn("100.0%", view)
        self.assertEqual(dashboard.traffic(1_500_000_000), "1.5 GB")
        self.assertEqual(dashboard.traffic(750_000), "750 kB")

    def test_no_color_and_narrow_screens(self):
        s = sample()
        for w, h in [(128, 40), (80, 24), (64, 20), (48, 18), (40, 16), (32, 12), (24, 9)]:
            for page in range(1, 5):
                with self.subTest(width=w, height=h, page=page):
                    view = display(s, page, w, h)
                    self.assertNotIn("\x1b", view)
                    self.assertLessEqual(len(view.splitlines()), h)
                    self.assertLessEqual(max(map(cell_len, view.splitlines())), w)
                    self.assertIn("Q 退出", view.splitlines()[-1])
                    if w >= 32:
                        self.assertIn("[" + str(page), view)
                        if page == 1:
                            for label in ("800 GB", "1800 GB", "上传", "下载", "在线身份"):
                                self.assertIn(label, view)
        self.assertIn("↑↓ 翻页", display(s, 3, 32, 12))
        self.assertIn("内网拦截", display(s, 3, 32, 12, offset=1))
        self.assertIn("轮换全部凭据", display(s, 4, 32, 12, offset=-1))

    def test_missing_samples_are_not_zeros(self):
        s = sample()
        for name in dashboard.SOURCES:
            s[name] = None
        s["unavailable"] = list(dashboard.SOURCES)
        s["rates_Bps"] = dict.fromkeys(s["rates_Bps"])
        for page in range(1, 5):
            view = display(s, page)
            self.assertNotIn("运行正常", view)
            self.assertNotIn("0.0 Kbps", view)
            self.assertIn("暂不可用", view)
        self.assertIn("计量不可用", display(s))
        self.assertIn("身份列表不可用", display(s, 2))
        self.assertNotIn("owner", display(s, 2))
        self.assertNotIn("已关闭", display(s, 4))
        self.assertEqual(dashboard.spark([0, None, 2], 3), "▁ █")

    def test_critical_failures(self):
        s = sample()
        s["units"]["haproxy"] = "failed"
        self.assertIn("haproxy 异常", display(s))
        s = sample()
        s["certificate"]["days"] = -1
        self.assertIn("证书已过期", display(s))
        s["certificate"]["tcp_tls"] = "mismatch"
        self.assertIn("证书不匹配", display(s, 4))

    def test_devices_and_selection(self):
        s = sample()
        self.assertIn("12 秒前", display(s, 2))
        s["roster"].extend("user-" + str(i) for i in range(61))
        view = display(s, 2, 40, 14, 64)
        self.assertIn("65/65", view)
        self.assertIn("> user-60", view)
        self.assertIn("选中 " + "x" * 24, display(s, 2, 32, 12, 3))
        s["sessions"] = None
        view = display(s, 2)
        self.assertIn("未知", view)
        self.assertNotIn("无连接", view)

    @patch.dict(dashboard.os.environ, {"TERM": "xterm"})
    def test_incremental_refresh(self):
        out = io.StringIO()
        c = Console(file=out, width=80, height=24, force_terminal=True, legacy_windows=False)
        s = sample()
        with c.screen():
            view = dashboard.render(CFG, s, HIST, 1, 0, 80, 24)
            before = dashboard.paint(c, view, None, 80, 24)
            initial = out.getvalue()
            dashboard.paint(c, view, before, 80, 24)
            self.assertEqual(out.getvalue(), initial)
            s["sampled_at"] += 1
            view = dashboard.render(CFG, s, HIST, 1, 0, 80, 24)
            dashboard.paint(c, view, before, 80, 24)
            change = out.getvalue()[len(initial) :]
            self.assertIn("00:00:01", change)
            self.assertNotIn("客户端", change)
            narrow = dashboard.render(CFG, s, HIST, 2, 0, 40, 16)
            updated = dashboard.paint(c, narrow, before, 40, 16)
            self.assertEqual(len(updated[2]), 16)
            self.assertIn("phone", out.getvalue()[len(initial) :])

    def test_json_unchanged(self):
        s = sample()
        out = io.StringIO()
        with (
            patch.object(dashboard, "Sample") as sampler,
            patch.object(dashboard.time, "sleep"),
            redirect_stdout(out),
        ):
            sampler.return_value.refresh.return_value = s
            dashboard.main(CFG, ["--json", "--interval", "0.5"])
        self.assertEqual(json.loads(out.getvalue()), s)
        self.assertEqual(sampler.return_value.refresh.call_count, 2)

    @patch.dict(dashboard.os.environ, {"TERM": "xterm"})
    def test_refresh_keeps_the_selected_identity(self):
        first = sample()
        updated = sample()
        updated["roster"].insert(1, "other")
        c = Console(
            file=io.StringIO(), width=80, height=24, force_terminal=True, legacy_windows=False
        )
        with (
            patch.object(dashboard, "Sample") as sampler,
            patch.object(dashboard, "Console", return_value=c),
            patch.object(dashboard.sys, "stdin", Mock(isatty=Mock(return_value=True))),
            patch.object(dashboard, "keypress", side_effect=["down", "r", "l", "q"]),
            patch.object(dashboard, "operation") as op,
            patch.object(dashboard.time, "monotonic", return_value=1),
        ):
            sampler.return_value.refresh.side_effect = [first, updated, updated]
            dashboard.main(CFG, ["--page", "2"])
        op.assert_called_once_with(c, "l", "phone", updated)

    def test_unsafe_fallbacks_and_unconfirmed_changes(self):
        s = sample()
        s["distribution"] = None
        c = Mock()
        c.input.return_value = ""
        with patch.object(dashboard.sp, "run") as run:
            for key, who in (
                ("d", "owner"),
                ("l", None),
                ("x", None),
                ("x", "phone"),
                ("k", "owner"),
            ):
                dashboard.operation(c, key, who, s)
            run.assert_not_called()

    def test_private_failure_redacts_output(self):
        c = Mock()
        c.input.return_value = ""
        error = "https://edge.example.org/fake-token \x1b[31m" + "Z" * 40
        with patch.object(dashboard.sp, "run", return_value=Mock(returncode=1, stderr=error)):
            dashboard.operation(c, "l", "owner", sample())
        failure = c.print.call_args.args[0].plain
        self.assertIn("[hidden]", failure)
        self.assertNotIn("fake-token", failure)
        self.assertNotIn("\x1b", failure)
        self.assertNotIn("Z" * 40, failure)


if __name__ == "__main__":
    unittest.main()
