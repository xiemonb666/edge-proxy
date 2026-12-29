"""Synthetic host probes and tc responses. No network or host inspection."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import network


class Capacity(unittest.TestCase):
    def test_reference_guest(self):
        guest = dict(cpu_count=2, memory_mib=909, queue_count=2)
        for speed in (None, -1, 0, 100, 10000, 100000):
            p = network.recommend("eth0", probe={**guest, "link_mbps": speed})
            self.assertEqual(p["lanes"], 6)
            self.assertEqual(p["lane_mbps"], 153)
            self.assertTrue(p["lane_mbps_manual_only"])
            self.assertEqual(p["queue_memory_mib"], 8)
            self.assertEqual(p["socket_max_mib"], 16)
            self.assertEqual(p["link_mbps"], speed if speed and speed > 0 else None)
            self.assertTrue(p["link_mbps_nominal_only"])
            self.assertIsNone(p["available_mbps"])
            self.assertEqual(len(p["sysctl"]), 4)
            for value in p["sysctl"].values():
                self.assertEqual(int(value.split()[-1]), 16 << 20)

    def test_limits_and_scaling(self):
        host = dict(cpu_count=32, memory_mib=16384, queue_count=8)
        for limits, expected in [({}, 10), (dict(cpu_count=1), 2), (dict(queue_count=1), 4),
                                 (dict(memory_mib=512), 4), (dict(memory_mib=128), 2)]:
            self.assertEqual(network.recommend("ens5", probe={**host, **limits})["lanes"], expected)
        for memory in (128, 256, 512, 768, 909, 2048, 4096, 16384):
            for queues in (1, 2, 4, 16, 32):
                p = network.recommend("ens5", probe=dict(memory_mib=memory, queue_count=queues))
                self.assertLessEqual(p["queue_memory_mib"] * queues, memory / 48)
                self.assertLessEqual(p["queue_memory_mib"], 8)
                self.assertGreaterEqual(p["queue_memory_mib"], 1 / 16)
                self.assertTrue(4 <= p["socket_max_mib"] <= 32)

    def synthetic(self, files, affinity=8):
        names = [Path(x) for x in ("tx-0", "tx-1", "rx-0", "tx-invalid")]
        with (patch.object(network, "_read", side_effect=lambda path: files.get(path, "")),
              patch.object(network.os, "sched_getaffinity", create=True, return_value=set(range(affinity))),
              patch.object(Path, "iterdir", return_value=names)):
            return network.recommend("eth0")

    def test_nested_v2(self):
        files = {
            "/proc/meminfo": "MemTotal: 8388608 kB",
            "/proc/self/cgroup": "0::/group/session.scope",
            "/sys/fs/cgroup/group/cpu.max": "290000 100000",
            "/sys/fs/cgroup/group/session.scope/cpu.max": "max 100000",
            "/sys/fs/cgroup/group/memory.max": str(909 << 20),
            "/sys/fs/cgroup/group/session.scope/memory.max": "max",
            "/sys/class/net/eth0/speed": "10000",
        }
        p = self.synthetic(files)
        self.assertEqual((p["cpu_count"], p["memory_mib"], p["queue_count"]), (2, 909, 2))
        self.assertEqual(p["link_mbps"], 10000)
        self.assertEqual(p["lanes"], 6)
        self.assertEqual(self.synthetic(files, 1)["cpu_count"], 1)
        files["/sys/fs/cgroup/group/session.scope/cpu.max"] = "25000 100000"
        files["/sys/fs/cgroup/group/session.scope/memory.max"] = str(256 << 20)
        p = self.synthetic(files)
        self.assertEqual((p["cpu_count"], p["memory_mib"], p["lanes"]), (1, 256, 2))

    def test_v1_and_physical_bound(self):
        files = {
            "/proc/meminfo": "MemTotal: 1048576 kB",
            "/proc/self/cgroup": "3:cpu,cpuacct:/guest\n4:memory:/guest",
            "/sys/fs/cgroup/cpu,cpuacct/guest/cpu.cfs_quota_us": "150000",
            "/sys/fs/cgroup/cpu,cpuacct/guest/cpu.cfs_period_us": "50000",
            "/sys/fs/cgroup/memory/guest/memory.limit_in_bytes": str(512 << 20),
        }
        p = self.synthetic(files)
        self.assertEqual((p["cpu_count"], p["memory_mib"]), (3, 512))
        files["/sys/fs/cgroup/cpu,cpuacct/guest/cpu.cfs_quota_us"] = "-1"
        files["/sys/fs/cgroup/memory/guest/memory.limit_in_bytes"] = str(2**63 - 4096)
        p = self.synthetic(files)
        self.assertEqual((p["cpu_count"], p["memory_mib"]), (8, 1024))

    def test_missing_files(self):
        with (patch.object(Path, "read_text", side_effect=OSError),
              patch.object(Path, "iterdir", side_effect=OSError),
              patch.object(network.os, "sched_getaffinity", create=True, side_effect=OSError)):
            p = network.recommend("eth0")
        self.assertEqual(p, network.recommend("eth0", probe={}))
        self.assertEqual((p["cpu_count"], p["queue_count"], p["lanes"]), (1, 1, 2))
        with self.assertRaises(ValueError):
            network.recommend("../eth0")


class Scheduling(unittest.TestCase):
    def commands(self, *snapshots, budget=909, physical=909, mtu=1500):
        replies = iter(map(json.dumps, snapshots))

        def read(args, **kwargs):
            return b"[]" if "filter" in args else next(replies)

        with (patch.object(network, "_physical_mib", return_value=physical),
              patch.object(network, "_read", return_value=str(mtu)),
              patch.object(network.sp, "check_output", side_effect=read),
              patch.object(network.sp, "run") as run, patch("builtins.print")):
            network.apply(dict(interface="eth0", memory_mib=budget))
        return [args[0][0] for args in run.call_args_list if "replace" in args[0][0]]

    def test_boot_and_budget(self):
        def mq(major, count):
            return [dict(kind="mq", root=True, handle=major + ":"),
                    *(dict(kind="fq", parent=f"{major}:{i+1}", handle=f"{0x8001+i:x}:",
                           options=dict(quantum=3028, initial_quantum=15140, limit=10000,
                                        buckets=1024, flow_limit=100, orphan_mask=1023,
                                        horizon=10000000, refill_delay=40000))
                      for i in range(count))]

        commands = self.commands(mq("", 2), mq("1", 2))
        self.assertEqual(commands[0][-3:], ["handle", "1:", "mq"])
        self.assertEqual([c[-1] for c in commands[1:]], ["8mb", "8mb"])
        self.assertEqual([c[-1] for c in self.commands(mq("1", 4), budget=512)], ["2mb"] * 4)
        self.assertEqual([c[-1] for c in self.commands(mq("1", 8), physical=256)], ["512kb"] * 8)
        jumbo = [dict(kind="fq_codel", root=True, options=dict(quantum=9015, memory_limit=32 << 20))]
        self.assertEqual(self.commands(jumbo, mtu=9001)[0][-1], "8mb")

    def test_preserve_custom_and_unchanged(self):
        for kind, opts in [("cake", {}), ("htb", {}), ("fq", {"maxrate": 10000}),
                           ("fq_codel", {"target": 2000}), ("fq_codel", {"flows": 128}),
                           ("fq_codel", {"memory_limit": 8 << 20, "quantum": 1514})]:
            self.assertFalse(self.commands([dict(kind=kind, root=True, options=opts)]))
        for handle in ("0:", "1:"):
            queues = [dict(kind="mq", root=True, handle=handle), dict(kind="fq", parent=handle+"1"),
                      dict(kind="cake", parent=handle+"2")]
            self.assertFalse(self.commands(queues))
        self.assertFalse(self.commands([dict(kind="fq_codel", root=True, handle="7:")]))
        self.assertFalse(self.commands([dict(kind="mq", root=True, handle="3:"),
                                        dict(kind="pfifo_fast", parent="3:1")]))


if __name__ == "__main__":
    unittest.main()
