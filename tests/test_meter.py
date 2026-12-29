"""Offline state transitions. No real firewall, interfaces, clocks or credentials."""

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
if sys.platform == "win32":
    with patch.dict(sys.modules, pwd=SimpleNamespace()):
        import meter as m
else:
    import meter as m


def write_file(path, data):
    path.write_text(data, encoding="utf-8")


class MeterTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.state = Path(td.name)
        self.path = self.state / "ledger.json"
        self.present = False
        self.period = "2026-12"
        self.cfg = dict(
            interface="edge0",
            ssh_ports=[22],
            test_bytes=2048,
            client_bytes=800_000_000_000,
            wire_bytes=1_800_000_000_000,
        )
        self.caps = m.limits(self.cfg, "live")
        self.used = dict(client=1024, wire=3030, up=400)
        self.record = m.prepare("live", self.period, self.used, self.caps)
        self.live = dict(**self.used, grants=self.record["grants"])
        self.nft_calls = []
        self.blocked = False
        patches = patch.multiple(
            m,
            STATE=self.state,
            LEDGER=self.path,
            month=lambda: self.period,
            pwd=SimpleNamespace(getpwnam=lambda _: SimpleNamespace(pw_uid=800)),
            put=write_file,
            baseline=lambda _: 55,
            existing=lambda: self.present,
            counters=lambda: self.live,
            nft=self.fake_nft,
        )
        patches.start()
        self.addCleanup(patches.stop)

    def save(self, **changes):
        write_file(self.path, m.dump({**self.record, **changes}))

    def fake_nft(self, text, check=False):
        self.nft_calls.append(text)
        if text == f"list chain inet {m.TABLE} input":
            rules = [{"rule": {"comment": "edge-meter-seal"}}] if self.blocked else []
            return m.dump(dict(nftables=rules))
        if check:
            return
        if text.startswith("insert rule "):
            self.assertFalse(self.blocked, "stacked duplicate seal rules")
            self.assertEqual(text.count("insert rule "), 4)
            self.assertIn('comment "edge-meter-seal"', text)
            self.blocked = True
        elif text.startswith(f"delete table inet {m.TABLE}\n"):
            self.assertTrue(m.load(self.path)["pending"])
            self.blocked = False

    def test_seal_intent_must_be_durable_before_insert(self):
        self.save()
        self.present = True
        with patch.object(m, "put", side_effect=OSError), self.assertRaises(OSError):
            m.seal()
        self.assertEqual(m.load(self.path), self.record)
        self.assertFalse(self.nft_calls)
        self.assertEqual(m.initialize(self.cfg), self.record)

    def test_interrupted_seal_rebuilds_table_with_live_usage(self):
        for failure in ("before_insert", "after_insert", "read", "write"):
            with self.subTest(failure=failure):
                self.save()
                self.present = True
                self.live.update(client=2000, wire=5000, up=500)

                def insert(text, check=False):
                    self.assertTrue(m.load(self.path)["sealing"])
                    if failure == "before_insert":
                        raise OSError("batch rejected")
                    self.fake_nft(text, check)
                    if failure == "after_insert":
                        raise OSError("commit result lost")

                def read():
                    if failure == "read":
                        raise OSError("counters unavailable")
                    return self.live

                def write(path, data):
                    if failure == "write" and '"sealed"' in data:
                        raise OSError("checkpoint failed")
                    write_file(path, data)

                with patch.multiple(m, nft=insert, counters=read, put=write):
                    with self.assertRaises(OSError):
                        m.seal()
                self.assertTrue(m.load(self.path)["sealing"])
                self.assertEqual(self.blocked, failure != "before_insert")
                self.live.update(wire=7000)
                if not self.blocked:
                    self.live.update(client=2100)

                def snapshot():
                    self.assertTrue(self.blocked, "client path still open at snapshot")
                    return self.live

                with patch.object(m, "counters", snapshot):
                    record = m.initialize(self.cfg)
                self.assertFalse(self.blocked)
                self.assertEqual(record["last"], {k: self.live[k] for k in m.KEYS})
                self.assertEqual(record["up"], 500)
                self.assertNotIn("sealing", m.load(self.path))
                self.assertEqual(record["caps"], self.caps)
                self.nft_calls.clear()
                self.assertEqual(m.initialize(self.cfg), record)
                self.assertFalse(self.nft_calls)

    def test_sealing_retry_and_repeated_read_failure(self):
        self.save()
        self.present = True
        with patch.object(m, "counters", side_effect=OSError):
            for action in (m.seal, lambda: m.initialize(self.cfg), m.seal):
                with self.assertRaises(OSError):
                    action()
                self.assertTrue(m.load(self.path)["sealing"])
                self.assertTrue(self.blocked)
        m.seal()
        record = m.load(self.path)
        self.assertNotIn("sealing", record)
        self.assertEqual(record["sealed"], self.record["last"])
        m.initialize(self.cfg)
        self.assertFalse(self.blocked)

    def test_interrupted_seal_loss_or_rollback_uses_upper_bound(self):
        self.save(sealing=True)
        self.assertEqual(m.initialize(self.cfg)["last"], self.record["grants"])
        self.save(sealing=True)
        self.present = True
        self.live.update(client=0, wire=9999)
        self.assertEqual(
            m.initialize(self.cfg)["last"], dict(client=self.record["grants"]["client"], wire=9999)
        )
        self.assertFalse(self.blocked)

    def test_seal_preserves_exhausted_caps(self):
        self.record = m.prepare("live", self.period, {**self.caps, "up": 2}, self.caps)
        self.save(sealing=True)
        self.present = self.blocked = True
        self.live.update(**self.caps, grants=self.caps, up=2)
        record = m.initialize(self.cfg)
        self.assertEqual(record["last"], self.caps)
        self.assertEqual(record["grants"], self.caps)
        self.assertFalse(self.blocked)

    def test_interrupted_seal_crossing_month_does_not_reuse_old_counters(self):
        self.save(sealing=True)
        self.present = self.blocked = True
        self.period = "2027-01"
        with patch.object(m, "counters", side_effect=AssertionError):
            fresh = m.initialize(self.cfg)
        self.assertFalse(self.blocked)
        self.assertEqual(fresh["last"], dict(client=0, wire=0))
        self.assertEqual(fresh["month"], self.period)
        self.assertNotIn("sealing", fresh)
        self.live.update(grants=fresh["grants"])
        self.nft_calls.clear()
        self.assertEqual(m.initialize(self.cfg), fresh)
        self.assertFalse(self.nft_calls)

    def test_recreated_state_directory_is_not_a_first_install(self):
        with self.assertRaises(RuntimeError):
            m.initialize(self.cfg)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.nft_calls)

    def test_explicit_first_install_only_once(self):
        for trial in (True, False):
            with self.subTest(trial=trial):
                m.bootstrap(self.cfg, trial, write_file)
                record = m.initialize(self.cfg)
                self.assertEqual(record["phase"], "trial" if trial else "live")
                self.assertEqual(record["last"], dict(client=0, wire=55))
                with self.assertRaises(RuntimeError):
                    m.bootstrap(self.cfg, trial, write_file)
                self.path.unlink()
                with self.assertRaises(RuntimeError):
                    m.initialize(self.cfg)
                (self.state / "commissioned").unlink()

    def test_legacy_active_restart_keeps_live_table(self):
        self.save()
        self.present = True
        self.live.update(wire=8000, client=2000)
        self.assertEqual(m.initialize(self.cfg), self.record)
        self.assertFalse(self.nft_calls)

    def test_sealed_restart_includes_maintenance_traffic_once(self):
        self.save()
        self.present = True
        m.seal()
        self.live.update(wire=8030)
        record = m.initialize(self.cfg)
        self.assertEqual(record["last"], dict(client=1024, wire=8030))
        self.assertNotIn("sealed", record)

    def test_failed_repeated_stop_cannot_lower_checkpoint(self):
        sealed = dict(client=1200, wire=12000)
        self.save(sealed=sealed)
        self.present = True
        m.seal()
        self.assertEqual(m.load(self.path)["sealed"], sealed)
        self.assertEqual(m.initialize(self.cfg)["last"], sealed)

    def test_reboot_with_and_without_seal(self):
        self.save(sealed=dict(client=1234, wire=3500))
        self.assertEqual(m.initialize(self.cfg)["last"], dict(client=1234, wire=3500))
        self.save()
        self.assertEqual(m.initialize(self.cfg)["last"], self.record["grants"])

    def test_failed_kernel_commit_retains_durable_upper_bound(self):
        def fail_apply(text, check=False):
            if not check:
                raise OSError("simulated failure")

        with patch.object(m, "nft", fail_apply), self.assertRaises(OSError):
            m.reset(self.cfg, "live", self.period, self.used, False)
        self.assertTrue(m.load(self.path)["pending"])
        self.present = True
        self.assertEqual(m.initialize(self.cfg)["last"], self.record["grants"])

    def test_rejected_recovery_does_not_spend_a_new_grant_per_attempt(self):
        self.save(sealed=self.record["last"])
        self.present = True

        def reject(text, check=False):
            if not check:
                raise OSError("rejected")

        for attempt in range(3):
            with patch.object(m, "nft", reject), self.assertRaises(OSError):
                m.initialize(self.cfg)
            self.assertEqual(m.load(self.path)["grants"], self.record["grants"])
        recovered = m.initialize(self.cfg)
        self.assertEqual(recovered["last"], self.record["grants"])
        self.assertEqual(recovered["grants"], recovered["last"])
        self.assertTrue(m.needs_credit({**recovered["last"], "grants": recovered["grants"]},
                                       recovered["caps"]))

    def test_stale_durable_state_never_replaces_a_higher_kernel_grant(self):
        self.save()
        self.present = True
        self.live["grants"] = dict(self.record["grants"])
        self.live["grants"]["client"] += 4096
        self.live["client"] = self.record["grants"]["client"] + 2048
        with self.assertRaises(RuntimeError):
            m.initialize(self.cfg)
        self.assertEqual(m.load(self.path), self.record)
        self.assertFalse(self.nft_calls)

    def test_disk_failure_never_increases_kernel_grant(self):
        with patch.object(m, "put", side_effect=OSError), self.assertRaises(OSError):
            m.reserve(self.cfg, self.record, self.used)
        self.assertFalse(self.nft_calls)

    def test_bad_period_or_phase_does_not_reissue_allowance(self):
        for fields in (
            dict(month=""),
            dict(month="2026-00"),
            dict(month="2025-13"),
            dict(phase="unknown", month="2026-11"),
            dict(month="2027-01"),
        ):
            with self.subTest(fields=fields):
                self.save(**fields)
                before = self.path.read_bytes()
                with self.assertRaises(RuntimeError):
                    m.initialize(self.cfg)
                self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.nft_calls)

    def test_in_month_limit_change_rejected(self):
        self.save()
        with self.assertRaises(RuntimeError):
            m.initialize(dict(self.cfg, client_bytes=900_000_000_000))
        self.assertFalse(self.nft_calls)

    def test_corrupted_checkpoints_cannot_reduce_prior_usage(self):
        for fields in (
            dict(sealed=dict(client=0, wire=3030)),
            dict(grants=dict(client=1024, wire=0)),
            dict(sealed=dict(client=1024, wire=3030), pending=True),
            dict(sealed=dict(client=1024, wire=3030), sealing=True),
            dict(pending=True, sealing=True),
            dict(sealing="yes"),
            dict(up=1025),
            dict(last=dict(client=False, wire=3030)),
        ):
            with self.subTest(fields=fields):
                self.save(**fields)
                before = self.path.read_bytes()
                with self.assertRaises(RuntimeError):
                    m.initialize(self.cfg)
                self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.nft_calls)

    def test_year_boundary_restarts_both_caps_once(self):
        self.save(sealed=self.record["last"])
        self.period = "2027-01"
        self.present = True
        fresh = m.initialize(self.cfg)
        self.assertEqual(fresh["month"], self.period)
        self.assertEqual(fresh["last"], dict(client=0, wire=0))
        self.live.update(grants=fresh["grants"])
        self.nft_calls.clear()
        self.assertEqual(m.initialize(self.cfg), fresh)
        self.assertFalse(self.nft_calls)


if __name__ == "__main__":
    unittest.main()
