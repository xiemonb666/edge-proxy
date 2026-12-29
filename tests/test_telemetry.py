"""Synthetic panel snapshots. No network, system commands, or host counters."""

import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import telemetry as t


def stream(transport, *tags):
    return {
        "metadata": {"type": transport, "sourceIP": "192.0.2.1", "host": "private.invalid"},
        "chains": list(tags),
    }


class ProbeTest(unittest.TestCase):
    def test_controller(self):
        auth = dict(external_controller="127.0.0.1:16083", secret="synthetic-credential")
        cfg = {"experimental": {"clash_api": auth}}
        with (
            patch.object(t, "load", return_value=cfg),
            patch.object(t.http.client, "HTTPConnection") as connect,
        ):
            client = connect.return_value
            response = client.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"connections": null}'
            self.assertEqual(t.sessions()["accounts"], {})
            connect.assert_called_once_with("127.0.0.1", 16083, timeout=0.55)
            response.read.assert_called_once_with(t.MAX_RESPONSE + 1)
            for body in (b"x" * (t.MAX_RESPONSE + 1), b"{}", b"private.invalid"):
                response.read.return_value = body
                with self.assertRaises(RuntimeError) as error:
                    t.sessions()
                self.assertNotIn("private.invalid", str(error.exception))
            response.status = 401
            with self.assertRaises(RuntimeError):
                t.sessions()
            self.assertEqual(client.close.call_count, 5)
            connect.reset_mock()
            auth["secret"] = "synthetic-credential\n"
            with self.assertRaises(ValueError):
                t.sessions()
            auth.update(secret="synthetic", external_controller="192.0.2.1:16083")
            with self.assertRaises(ValueError):
                t.sessions()
            connect.assert_not_called()

    def test_nic_reads_and_drop_semantics(self):
        for combined in (0, 23):
            row = f"eth:1: 901 2 3 {combined} 5 6 7 8 909 10 11 12 13 14 15 16\n"
            proc = "header\nheader\n" + row.replace("eth:1:", "eth:10:") + row
            with patch.object(Path, "read_text", side_effect=[proc, "17"]) as read:
                self.assertEqual(
                    t.nic("eth:1"),
                    dict(
                        rx_bytes=901,
                        tx_bytes=909,
                        rx_dropped=17 if combined else 0,
                        tx_dropped=12,
                        rx_errors=3,
                        tx_errors=11,
                    ),
                )
                self.assertEqual(read.call_count, 2 if combined else 1)
        with patch.object(Path, "read_text", side_effect=[OSError(), *range(6)]):
            self.assertEqual(t.nic("eth0")["rx_bytes"], 1)

    def test_cpu_reads_only_aggregate(self):
        data = io.StringIO("cpu  1 2 3 4 5 6 7 8 9 10\ncpu0 0 0 0 0\n")
        with patch.object(Path, "open", return_value=data):
            self.assertEqual(t.load_cpu(), (36, 9))

    def test_service_output(self):
        result = SimpleNamespace(stdout="active\n" * 4 + "inactive\n", returncode=3)
        with patch.object(t.sp, "run", return_value=result):
            self.assertEqual(t.unit_state()["vnstat"], "inactive")
            result.stdout = "active\n" * 3
            with self.assertRaises(RuntimeError):
                t.unit_state()

    def test_registry(self):
        for members in (["token"], {"owner": {}}, {"user": {}}, {"private.invalid": {}}):
            with patch.object(t, "load", return_value=members), self.assertRaises(ValueError):
                t.roster()
        with patch.object(t, "load", side_effect=FileNotFoundError()):
            self.assertEqual(t.roster(), ["owner"])
        with patch.object(t, "load", return_value={"phone": {"TOKEN": "unlisted"}}):
            self.assertEqual(t.roster(), ["owner", "phone"])

    def test_live_usage_is_read_only(self):
        if sys.platform == "win32":
            self.enterContext(patch.dict(sys.modules, pwd=SimpleNamespace()))
        import meter

        caps = dict(client=500, wire=1000)
        live = dict(client=110, wire=200, up=50, down=59, grants=caps)
        record = meter.prepare("live", "2026-12", live, caps)
        self.enterContext(patch.object(t, "load", return_value=record))
        self.enterContext(patch.object(meter, "counters", return_value=live))
        write = self.enterContext(patch.object(meter, "put"))
        period = self.enterContext(patch.object(meter, "month", return_value="2026-12"))
        self.assertEqual(t.read_usage()["down"], 60)
        period.return_value = "2027-01"
        with self.assertRaises(ValueError):
            t.read_usage()
        period.return_value = "2026-12"
        record.update(pending=True)
        with self.assertRaises(ValueError):
            t.read_usage()
        write.assert_not_called()


class SamplingTest(unittest.TestCase):
    def setUp(self):
        self.app = t.Sample({"interface": "edge0"})
        self.raw = {"connections": []}
        self.usage = dict(up=50, down=60, month="2026-12", phase="trial")
        self.iface = dict(rx_bytes=100, tx_bytes=200)
        self.cpu = (100, 50)
        self.units = Mock(return_value={"edge-meter": "active"})
        self.members = ["owner", "phone"]
        self.enterContext(patch.object(t.time, "monotonic", return_value=0))
        self.enterContext(patch.object(Path, "is_file", return_value=False))
        self.enterContext(patch.object(t.certificates, "status", return_value={}))
        self.enterContext(
            patch.multiple(
                t,
                sessions=lambda: t.totals(self.raw),
                roster=lambda: self.members.copy(),
                read_usage=lambda: self.usage.copy(),
                nic=lambda _: self.iface.copy(),
                load_cpu=lambda: self.cpu,
                system=dict,
                unit_state=self.units,
                memory_current=lambda _: None,
                ethtool=lambda _: {},
                queue_state=lambda _: {},
            )
        )

    def test_ena_interval_uses_only_fresh_samples(self):
        get = Mock(side_effect=[{"pps": 10}, {"pps": 25}, {"pps": 28}, {"pps": 30}])
        with patch.object(t, "ethtool", get):
            self.assertIsNone(self.app.refresh(0)["ena_change"])
            self.assertIsNone(self.app.refresh(14)["ena_change"])
            delta = {"seconds": 15, "counts": {"pps": 15}}
            self.assertEqual(self.app.refresh(15)["ena_change"], delta)
            self.assertEqual(self.app.refresh(29)["ena_change"], delta)
            self.assertEqual(get.call_count, 2)
            self.assertEqual(self.app.refresh(34)["ena_change"], {"seconds": 19, "counts": {"pps": 3}})
            self.assertIsNone(self.app.refresh(1)["ena_change"])

    def test_ena_recovery_and_counter_reset_require_a_new_baseline(self):
        get = Mock(side_effect=[
            {"rx": 20}, {"rx": 19}, {"rx": 21, "tx": 9}, RuntimeError("controller"),
            {"rx": 21, "tx": 18}, {"rx": 22, "tx": 18},
        ])
        with patch.object(t, "ethtool", get):
            for instant in (0, 15, 30, 45, 46):
                self.assertIsNone(self.app.refresh(instant)["ena_change"])
            self.assertEqual(self.app.refresh(61)["ena_change"], {
                "seconds": 15, "counts": {"rx": 1, "tx": 0},
            })

    def test_one_identity_multiple_streams_and_expiry(self):
        self.raw["connections"] = [
            stream("AnyTLS/tcp", "account-phone"),
            stream("hysteria2/quic", "account-phone", "account-phone"),
            stream("anytls", "account-retired"),
            stream("anytls", "account-owner", "account-phone"),
            stream("anytls", None, "private.invalid"),
            stream("direct", "account-owner"),
        ]
        snap = self.app.refresh(0)
        self.assertEqual(
            snap["sessions"],
            dict(
                accounts={"phone": {"hysteria2": 1, "anytls": 1}}, hysteria2=1, anytls=4, unknown=3
            ),
        )
        for private in ("retired", "192.0.2.1", "private.invalid"):
            self.assertNotIn(private, json.dumps(snap) + repr(vars(self.app)))
        self.raw["connections"].clear()
        self.assertEqual(self.app.refresh(59.5)["recent_seconds"], {"phone": 59})
        self.assertEqual(self.app.refresh(60)["recent_seconds"], {})

    def test_slow_probes_retry_without_stale_values_or_private_errors(self):
        self.app.refresh(0)
        self.units.side_effect = TimeoutError("private.invalid")
        self.units.reset_mock()
        for i in range(24):
            snap = self.app.refresh(6 + i / 2)
            self.assertIsNone(snap["units"])
            self.assertEqual(snap["unavailable"], ["units"])
            self.assertNotIn("private.invalid", json.dumps(snap) + repr(vars(self.app)))
        self.assertEqual(self.units.call_count, 6)
        self.units.side_effect = None
        self.assertEqual(self.app.refresh(18, force=True)["unavailable"], [])
        self.assertTrue(self.app.refresh(20)["units"])
        self.assertEqual(self.units.call_count, 7)

    def test_retry_delay_starts_after_timeout_and_recovery_is_automatic(self):
        self.raw["connections"] = [stream("anytls", "account-phone")]
        self.app.refresh(0)
        with (
            patch.object(t, "sessions", side_effect=TimeoutError()),
            patch.object(t.time, "monotonic", side_effect=[1, 1.5]),
        ):
            self.assertIsNone(self.app.refresh(1)["sessions"])
        self.assertEqual(self.app.refresh(1.75)["unavailable"], ["sessions"])
        self.assertEqual(self.app.refresh(2)["sessions"]["unknown"], 0)
        self.members.remove("phone")
        revoked = self.app.refresh(4)
        self.assertEqual(revoked["sessions"]["unknown"], 1)
        self.assertNotIn("phone", json.dumps(revoked))

    def test_failed_read_requires_new_baseline(self):
        self.app.refresh(0)
        with patch.object(t, "read_usage", side_effect=ValueError()):
            self.assertIsNone(self.app.refresh(1)["usage"])
        self.usage.update(up=300)
        self.assertIsNone(self.app.refresh(2)["rates_Bps"]["up"])
        self.usage.update(up=312)
        self.assertEqual(self.app.refresh(2.5)["rates_Bps"]["up"], 24)

    def test_rate_resets_are_independent(self):
        self.app.refresh(2)
        self.usage.update(up=100, down=90, month="2027-01")
        self.iface.update(rx_bytes=110, tx_bytes=220)
        self.cpu = (140, 60)
        snap = self.app.refresh(2.5)
        self.assertEqual(snap["rates_Bps"], dict(up=None, down=None, rx_bytes=20, tx_bytes=40))
        self.assertEqual(snap["cpu_percent"], 75)
        self.usage.update(up=130, down=150)
        self.iface.update(rx_bytes=0, tx_bytes=300)
        self.cpu = (180, 59)
        snap = self.app.refresh(3)
        self.assertEqual(snap["rates_Bps"], dict(up=60, down=120, rx_bytes=None, tx_bytes=None))
        self.assertIsNone(snap["cpu_percent"])
        self.usage.update(phase="live", up=200)
        self.assertIsNone(self.app.refresh(4)["rates_Bps"]["up"])
        self.assertIsNone(self.app.refresh(1)["rates_Bps"]["up"])
        self.assertEqual(self.app.refresh(2)["rates_Bps"]["up"], 0)


if __name__ == "__main__":
    unittest.main()
