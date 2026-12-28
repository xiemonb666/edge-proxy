"""Regression tests for failure and concurrency guards. No service or network access."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
if os.name == "posix":
    import proxyctl as pc


@unittest.skipUnless(os.name == "posix", "server CLI uses POSIX account facilities")
class RefreshTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.etc = root / "etc"
        self.etc.mkdir()
        tls = root / "tls"
        tls.mkdir()
        patches = {
            "HA": root / "haproxy.cfg", "ETC": self.etc, "TLS": tls,
            "CREDS": self.etc / "creds", "DEVICES": self.etc / "devices",
            "SB": root / "transport.json",
        }
        stack.enter_context(patch.multiple(pc, **patches))
        stack.enter_context(patch.multiple(pc.privacy, HOST=tls / "hostname",
                                           KEY=tls / "ech.pem", DISPATCH=tls / "dispatch"))
        self.commands = stack.enter_context(patch.object(pc, "cmd", return_value=""))
        self.check = stack.enter_context(patch.object(pc, "check"))
        self.webpid = stack.enter_context(patch.object(pc, "web_pid", side_effect=range(100, 150)))
        self.sleep = stack.enter_context(patch.object(pc.time, "sleep"))
        self.cert = stack.enter_context(patch.object(pc.certificates, "require_live"))
        self.push = stack.enter_context(patch.object(pc.meter, "push"))
        stack.enter_context(patch.object(pc.meter, "LEDGER", self.etc / "ledger"))
        stack.enter_context(patch.object(pc.meter, "publish", return_value={}))
        stack.enter_context(patch.object(pc.meter, "counters", return_value={}))
        self.profile = self.etc / "profile.yaml"
        self.extra = self.etc / "private.yaml"
        self.usage = self.etc / "usage.map"
        self.obsolete = self.etc / "release-part-old"
        self.pinned = {
            pc.CREDS: "{}", pc.DEVICES: "{}", pc.privacy.HOST: "example.org",
            pc.privacy.KEY: b"example-key", pc.privacy.DISPATCH: b"dispatch",
            tls / "fullchain.pem": b"chain", tls / "privkey.pem": b"example",
            self.etc / "tls.pem": b"test",
        }
        self.old_api = {"experimental": {"clash_api": {"secret": "initial"}}}
        self.prefix = "global\n    maxconn 40\nfrontend web\n    mode http\n    bind 127.0.0.1:16081\n    "
        self.before = {**self.pinned, self.usage: "up 8", self.profile: "old", self.obsolete: "old",
                       pc.HA: self.prefix + "prior", pc.SB: json.dumps(self.old_api), pc.meter.LEDGER: "{}"}
        for path, value in self.before.items():
            path.write_bytes(value.encode() if isinstance(value, str) else value)
        self.patch = {
            **self.pinned, self.profile: "new", self.extra: "new", self.usage: "up 0",
            self.obsolete: None, pc.HA: self.prefix + "updated",
            pc.SB: json.dumps({"experimental": {"clash_api": {"secret": "unused"}}}),
        }

    def unchanged(self):
        for p, value in self.before.items():
            self.assertEqual(p.read_bytes(), value.encode() if isinstance(value, str) else value)
        self.assertFalse(self.extra.exists())

    def test_reload_only_web_and_idempotent(self):
        saved = {p: p.stat().st_ino for p in self.pinned}
        self.assertTrue(pc.refresh_web({}, self.patch.copy()))
        self.assertFalse(pc.refresh_web({}, self.patch.copy()))
        for p in self.pinned:
            self.assertEqual(p.stat().st_ino, saved[p])
        self.assertEqual(self.profile.read_text(), "new")
        self.assertEqual(self.extra.read_text(), "new")
        self.assertFalse(self.obsolete.exists())
        self.assertEqual(self.usage.read_text(), "up 8")
        self.assertEqual(pc.load(pc.SB), self.old_api)
        self.assertEqual([x.args for x in self.commands.call_args_list if x.args[0] == "systemctl"],
                         [("systemctl", "reload", "haproxy")])
        self.push.assert_called_once()
        self.cert.assert_called_once()

    def test_active_session_before_or_during_staging(self):
        for returns in (["busy"], ["", "busy"]):
            with self.subTest(returns=returns):
                self.commands.side_effect = returns
                with self.assertRaisesRegex(RuntimeError, "Active TCP"):
                    pc.refresh_web({}, self.patch.copy())
                self.unchanged()
        self.cert.assert_not_called()

    def test_quiet_drain_opt_in(self):
        def pretend(*a):
            if a[0] == "ss":
                return "0 20 a b\nESTAB 10 3 c d"
            return ""

        self.commands.side_effect = pretend
        with patch("telemetry.nic", return_value={"rx_bytes": 20, "tx_bytes": 30}) as sample:
            self.assertTrue(pc.refresh_web({"interface": "eth0"}, self.patch.copy(), drain=True))
            self.assertEqual(sample.call_count, 12)
        self.cert.assert_called_once()

    def test_drain_refuses_load_rollback_and_bad_queues(self):
        def at(n):
            return {"rx_bytes": n, "tx_bytes": 10}

        for readings, answer in (([at(0), at(65537)], ""), ([at(10), at(0)], ""),
                                 ([at(0)] * 6, "40 32768 x y"), ([at(0)] * 6, "error"),
                                 ([at(0)] * 7 + [at(70000)], "")):
            self.commands.return_value = answer
            with patch("telemetry.nic", side_effect=readings), self.assertRaises(RuntimeError):
                pc.refresh_web({"interface": "eth0"}, self.patch.copy(), drain=True)
            self.unchanged()
        self.cert.assert_not_called()
        with self.assertRaises(ValueError):
            pc.apply({}, drain=True)

    def test_invalid_config_is_never_loaded(self):
        self.check.side_effect = RuntimeError("validation")
        with self.assertRaisesRegex(RuntimeError, "validation"):
            pc.refresh_web({}, self.patch.copy())
        self.unchanged()
        self.cert.assert_not_called()

    def test_failed_reload_reinstates_old_frontend(self):
        self.cert.side_effect = [RuntimeError("mismatch"), None]
        with self.assertRaisesRegex(RuntimeError, "mismatch"):
            pc.refresh_web({}, self.patch.copy())
        self.unchanged()
        self.assertEqual(self.cert.call_count, 2)
        self.push.assert_called_once()
        self.assertEqual([x.args for x in self.commands.call_args_list if x.args[0] == "systemctl"],
                         [("systemctl", "reload", "haproxy")] * 2)

    def test_listener_change_refused(self):
        for text in ["maxconn 40", "127.0.0.1:16081"]:
            with self.assertRaisesRegex(RuntimeError, "Listener"):
                pc.refresh_web({}, {**self.patch, pc.HA: self.prefix.replace(text, "changed")})
            self.unchanged()
        self.commands.assert_not_called()

    def test_recover_old_format_without_collision(self):
        names = ["device-phone-private-lite.yaml", "device-phone.private-lite.yaml",
                 "device-phone-private.lite.yaml", "device-phone-profile.yaml"]
        for name in names:
            (pc.ETC / name).write_bytes(b"old")
        keep = pc.ETC / names[1]
        updates = {keep: "new"}
        pc.clean_devices(updates, ("phone", "phone-private"))
        self.assertEqual(updates[keep], "new")
        for i in (0, 2, 3):
            self.assertIsNone(updates[pc.ETC / names[i]])

    def test_no_restart_when_certificate_current(self):
        with (patch.object(pc, "verified_chain", return_value={self.profile: b"old"}),
              patch.object(pc, "replace") as replace):
            pc.certificate_update({})
            replace.assert_not_called()
            self.cert.assert_called_once()

    def test_transient_header_push_does_not_trigger_reload(self):
        self.push.side_effect = [OSError(), OSError(), None]
        self.assertTrue(pc.refresh_web({}, self.patch.copy()))
        self.assertEqual(self.push.call_count, 3)
        self.assertEqual([x.args for x in self.commands.call_args_list if x.args[0] == "systemctl"],
                         [("systemctl", "reload", "haproxy")])

    def test_identity_and_protocol_drift(self):
        for p, content in [(pc.CREDS, '{"key":"changed"}'), (pc.privacy.KEY, b"changed"),
                           (pc.SB, json.dumps({**self.old_api, "changed": True}))]:
            with self.assertRaises(RuntimeError):
                pc.refresh_web({}, {**self.patch, p: content})
            self.unchanged()
        self.commands.assert_not_called()


if __name__ == "__main__":
    unittest.main()
