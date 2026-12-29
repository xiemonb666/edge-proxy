"""The optional shared shaper must be verifiable, reversible and quiet by default."""

import contextlib
import copy
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import network
import proxyctl
from test_regional import CFG
from generate import validate
from profiles import make


def shared(mbps=900):
    return (
        dict(root=True, handle="14:", kind="tbf", options=dict(rate=125000 * mbps, burst=163832)),
        [dict(parent="14:1", handle="15:", kind="fq_codel",
              options=dict(target=29999, interval=139999, limit=12000, flows=1024, ecn=True,
                           quantum=1514, memory_limit=32 << 20))],
    )


class QueueTests(unittest.TestCase):
    def test_ubuntu_fq_defaults(self):
        opts = dict(limit=10000, flow_limit=100, buckets=1024, orphan_mask=1023,
                    quantum=3028, initial_quantum=15140, low_rate_threshold=68750,
                    refill_delay=40000, timer_slack=10000, horizon=10000000, horizon_drop=None)
        def standard(**overrides):
            q = dict(handle="8186:", kind="fq", options={**opts, **overrides})
            return network._stock_or_managed(q, 1500)
        self.assertTrue(standard())
        self.assertFalse(standard(low_rate_threshold=60000))
        self.assertFalse(standard(timer_slack=4000))
        self.assertFalse(standard(horizon_drop=False))
        self.assertFalse(standard(horizon_cap=None))

    def setUp(self):
        self.cfg = dict(interface="eth0", memory_mib=910)
        self.original = (dict(root=True, handle="1:", kind="mq"),
                         [dict(parent=f"1:{i}", handle=f"800{i}:", kind="fq_codel") for i in (1, 2)])

    def test_recognition(self):
        self.assertEqual(network._managed_rate(*shared(975)), 975)
        for key, other in [("limit", 10240), ("ecn", False), ("quantum", 9001),
                           ("memory_limit", 16 << 20), ("ce_threshold", 8000), ("target", 5000)]:
            root, children = shared()
            children[0]["options"][key] = other
            self.assertEqual(network._managed_rate(root, children), 0)
        for key, other in [("burst", 1000), ("peakrate", 300000), ("rate", 112500001)]:
            root, children = shared()
            root["options"][key] = other
            self.assertEqual(network._managed_rate(root, children), 0)

    def test_invalid_never_executes_tc(self):
        with patch.object(network, "_queues") as get:
            for value in (-1, True, "900", 49, 900.0, 2001):
                with self.assertRaises(ValueError):
                    network.set_rate(self.cfg, value)
            get.assert_not_called()

    def test_guards(self):
        own = shared()
        active = copy.deepcopy(self.original)
        active[1][1]["backlog"] = 25000
        with patch.object(network, "_change") as change, \
                patch.object(network, "_physical_mib", return_value=1000), \
                patch.object(network.sp, "check_output", return_value=b'[{"kind":"u32"}]'):
            for state in (self.original, active, ({"kind":"cake"}, []), (own[0], [])):
                with patch.object(network, "_queues", return_value=state):
                    with self.assertRaises(RuntimeError):
                        network.set_rate(self.cfg, 910)
            with patch.object(network, "_queues", return_value=own):
                self.assertEqual(network.set_rate(self.cfg, 900), 900)
                with self.assertRaises(RuntimeError):
                    network.set_rate({**self.cfg, "memory_mib": 300}, 910)
            change.assert_not_called()

    def test_failed_child_rolls_back_only_our_root(self):
        partial = (shared()[0], [])
        foreign = ({"kind": "cake"}, [])
        for state, expected in ((partial, [900, 0]), (foreign, [900])):
            with patch.object(network, "_queues", side_effect=[self.original, state]), \
                    patch.object(network, "_physical_mib", return_value=1000), \
                    patch.object(network, "_check_filters"), \
                    patch.object(network, "_change", side_effect=[RuntimeError("test"), None]) as change:
                with self.assertRaises(RuntimeError):
                    network.set_rate(self.cfg, 900)
                self.assertEqual([a.args[1] for a in change.call_args_list], expected)

    def test_config_write_failure_reverts_both_states(self):
        old = {**self.cfg, "queue_mbps": 900}
        new = {**self.cfg, "queue_mbps": 925}
        with patch.object(proxyctl, "validate", side_effect=lambda x: x), \
                patch.object(proxyctl, "require_quiet_link") as quiet, \
                patch.object(proxyctl, "load", return_value=new), \
                patch.object(proxyctl, "put", side_effect=[OSError("test"), None]) as write, \
                patch.object(network, "set_rate", side_effect=[900, 925]) as change:
            with self.assertRaises(OSError):
                proxyctl.manage_queue(old, ["925"])
            quiet.assert_called_once()
            self.assertEqual([c.args[1] for c in change.call_args_list], [925, 900])
            self.assertEqual(json.loads(write.call_args.args[1]), old)

    def test_unavailable_queue_does_not_block_boot(self):
        with patch.object(network, "set_rate", side_effect=RuntimeError("test")), \
                contextlib.redirect_stderr(io.StringIO()) as output:
            network.apply({**self.cfg, "queue_mbps": 900})
        self.assertIn("unavailable", output.getvalue())

    def boot(self, *snapshots, filters=None, failure=None):
        replies = iter(snapshots)
        seen = []

        def read(cmd, *, timeout):
            self.assertEqual(timeout, 4)
            if "filter" in cmd:
                seen.append(cmd[-1])
                return json.dumps((filters or {}).get(cmd[-1], []))
            self.assertIn("-s", cmd)
            snapshot = next(replies)
            if isinstance(snapshot, Exception):
                raise snapshot
            root, leaves = snapshot
            return json.dumps([root, *leaves])

        with (patch.object(network, "_physical_mib", return_value=910),
              patch.object(network, "_read", return_value="1500"),
              patch.object(network.sp, "check_output", side_effect=read),
              patch.object(network.sp, "run", side_effect=failure) as run,
              contextlib.redirect_stdout(io.StringIO()),
              contextlib.redirect_stderr(io.StringIO()) as stderr):
            network.apply(self.cfg)
        for call in run.call_args_list:
            self.assertEqual(call.kwargs, dict(check=True, timeout=4))
        return [call.args[0] for call in run.call_args_list], seen, stderr.getvalue()

    def test_default_skips_busy_or_custom_hierarchy(self):
        for position, fields in [(0, dict(backlog=1)), (1, dict(qlen=1)), (2, dict(backlog=25000)),
                                 (0, dict(options={"custom": True})), (2, dict(handle="4:")),
                                 (2, dict(parent="1:1")), (1, dict(parent="15:1")),
                                 (1, dict(kind="pfifo_fast", options={"bands": 4})),
                                 (2, dict(options={"ce_threshold_selector": 3}))]:
            with self.subTest(position=position, fields=fields):
                root, children = copy.deepcopy(self.original)
                [root, *children][position].update(fields)
                self.assertEqual(self.boot((root, children)), ([], [], ""))
        self.assertEqual(self.boot(shared()), ([], [], ""))

    def test_default_checks_all_filters_before_first_change(self):
        for parent in ("root", "8001:", "8002:"):
            commands, seen, error = self.boot(self.original, filters={parent: [{"kind": "u32"}]})
            self.assertEqual((commands, seen[-1], error), ([], parent, ""))
        self.assertEqual(self.boot(self.original, filters={"8001:": None})[0], [])

    def test_default_rechecks_new_mq_before_changing_leaves(self):
        root, children = copy.deepcopy(self.original)
        root["handle"] = "0:"
        for child in children:
            child["parent"] = child["parent"][1:]
            child["handle"] = "0:"
        boot = (root, children)
        busy = copy.deepcopy(self.original)
        busy[1][1]["qlen"] = 1
        for state, filters in [(busy, None), (self.original, {"8002:": [{"kind": "bpf"}]}),
                               (boot, None), (shared(), None)]:
            commands, _, error = self.boot(boot, state, filters=filters)
            self.assertEqual(commands, [["tc", "qdisc", "replace", "dev", "eth0", "root", "handle", "1:", "mq"]])
            self.assertFalse(error)
        for child in children:
            child["options"] = dict(quantum=1514, memory_limit=8 << 20)
        self.assertEqual(self.boot(boot), ([], [], ""))

    def test_default_only_replaces_pending_leaves(self):
        self.original[1][0]["options"] = dict(quantum=1514, memory_limit=8 << 20)
        commands, seen, error = self.boot(self.original)
        self.assertEqual(seen, ["root", "8001:", "8002:"])
        self.assertFalse(error)
        self.assertEqual([cmd[5:] for cmd in commands if "replace" in cmd],
                         [["parent", "1:2", "fq_codel", "target", "5ms", "interval", "100ms",
                           "quantum", "1514", "memory_limit", "8mb"]])

    def test_default_queue_failures_do_not_block_boot(self):
        for failure in (FileNotFoundError(), network.sp.TimeoutExpired("tc", 4),
                        network.sp.CalledProcessError(2, "tc"), ValueError("bad JSON"),
                        (self.original[0], [self.original[0]]), (None, [])):
            commands, _, error = self.boot(failure)
            self.assertFalse(commands)
            self.assertIn("unavailable", error)
        commands, _, error = self.boot(self.original, failure=network.sp.TimeoutExpired("tc", 4))
        self.assertEqual(len(commands), 1)
        self.assertIn("unavailable", error)


class PoolTests(unittest.TestCase):
    def test_calibration_only_applies_to_the_full_automatic_pool(self):
        conf = validate(dict(CFG, pool_lanes=3, pool_mbps=290, queue_mbps=940))
        original, latest = make(CFG), make(conf)
        self.assertEqual(original["rules"], latest["rules"])
        self.assertEqual(original["proxies"], latest["proxies"])
        self.assertEqual(make(CFG, lite=True), make(conf, lite=True))
        pools = latest["proxy-providers"]
        for name in ("Standby", "DLPool"):
            self.assertEqual(original["proxy-providers"][name], pools[name])
        lanes = pools["AutoPool"]["payload"]
        self.assertEqual([r["down"] for r in lanes], ["290 Mbps"] * 3)
        self.assertEqual([r["ip-version"] for r in lanes], ["ipv4-prefer", "ipv6-prefer", "ipv4-prefer"])

    def test_missing_or_invalid_calibration(self):
        for lanes, rate in [(0, 10), (3, 0), (1, 10), (3, -1), (3, 1001), (7, 20),
                            (True, 1), (4, False), (3, 80.5), ("3", 100)]:
            with self.assertRaises(ValueError):
                validate(dict(CFG, pool_lanes=lanes, pool_mbps=rate))
        for rate in [1, True, "900", 2001]:
            with self.assertRaises(ValueError):
                validate(dict(CFG, queue_mbps=rate))

    def test_management_preserves_other_settings(self):
        tuned = {**CFG, "pool_lanes": 3, "pool_mbps": 275}
        with patch.object(proxyctl, "apply") as apply, contextlib.redirect_stdout(io.StringIO()):
            proxyctl.manage_pool(CFG, ["3", "275", "--drain"])
            apply.assert_called_once_with(tuned, web_only=True, persist_pool=True, drain=True)
            apply.reset_mock()
            proxyctl.manage_pool(tuned, ["auto"])
            apply.assert_called_once_with(CFG, web_only=True, persist_pool=True, drain=False)
            apply.reset_mock()
            for args in (["3", "-1"], ["7", "100"], ["auto", "4"], ["--drain"]):
                with self.assertRaises(ValueError):
                    proxyctl.manage_pool(CFG, args)
            apply.assert_not_called()
        with patch.object(proxyctl, "load", return_value=CFG):
            with self.assertRaises(ValueError):
                proxyctl.apply(dict(tuned, client_bytes=500), web_only=True, persist_pool=True)


if __name__ == "__main__":
    unittest.main()
