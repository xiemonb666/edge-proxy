"""Offline capacity probes for the installation profile."""

import sys
import unittest
from itertools import product
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import network


def estimate(files, *, cpu=8, ram=16384, tx=4):
    data = {"/proc/meminfo": f"MemTotal: {ram * 1024} kB", **files}
    entries = [Path(f"tx-{i}") for i in range(tx)]
    entries += [Path("rx-0"), Path("tx-1-extra")]
    with patch.object(network, "_read", side_effect=lambda p: data.get(p, "")), \
            patch.object(network.os, "sched_getaffinity", create=True, return_value=set(range(cpu))), \
            patch.object(network.Path, "iterdir", return_value=entries):
        return network.recommend("eth0")


class NetworkCapacityTests(unittest.TestCase):
    def test_lightsail_and_large_host(self):
        profile = estimate({"/sys/class/net/eth0/speed": "10000"}, cpu=2, ram=973, tx=2)
        self.assertEqual((profile["queue_count"], profile["lanes"]), (2, 6))
        self.assertEqual((profile["queue_memory_mib"], profile["socket_max_mib"]), (8, 16))
        self.assertEqual(profile["link_mbps"], 10000)
        self.assertTrue(profile["link_mbps_nominal_only"])
        self.assertIsNone(profile["available_mbps"])
        self.assertTrue(profile["lane_mbps_manual_only"])
        self.assertEqual(estimate({})["lanes"], 10)

    def test_v1_reversed_controller_mount(self):
        profile = estimate({
            "/proc/self/cgroup": "3:cpu,cpuacct:/app\n4:memory:/app",
            "/proc/self/mountinfo":
                "26 21 0:34 / /sys/fs/cgroup/cpuacct,cpu rw - cgroup cgroup rw,cpu,cpuacct",
            "/sys/fs/cgroup/cpuacct,cpu/app/cpu.cfs_quota_us": "200000",
            "/sys/fs/cgroup/cpuacct,cpu/app/cpu.cfs_period_us": "100000",
            "/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712",
            "/sys/fs/cgroup/memory/app/memory.limit_in_bytes": str(973 * network.MIB),
        })
        self.assertEqual((profile["cpu_count"], profile["memory_mib"], profile["lanes"]), (2, 973, 6))

    def test_v2_subtree_mount_parent_limits(self):
        profile = estimate({
            "/proc/self/cgroup": "0::/my slice/job/app",
            "/proc/self/mountinfo":
                r"26 21 0:34 /my\040slice /sys/fs/cgroup rw - cgroup2 cgroup rw",
            "/sys/fs/cgroup/cpu.max": "400000 100000",
            "/sys/fs/cgroup/job/cpu.max": "200000 100000",
            "/sys/fs/cgroup/job/memory.max": str(973 * network.MIB),
            "/sys/fs/cgroup/job/app/cpu.max": "max 100000",
            "/sys/fs/cgroup/job/app/memory.max": "max",
        })
        self.assertEqual((profile["cpu_count"], profile["memory_mib"], profile["lanes"]), (2, 973, 6))

    def test_v2_standard_mount_without_mountinfo(self):
        profile = estimate({
            "/proc/self/cgroup": "0::/job/app",
            "/sys/fs/cgroup/cpu.max": "600000 100000",
            "/sys/fs/cgroup/memory.max": str(2048 * network.MIB),
            "/sys/fs/cgroup/job/memory.max": str(512 * network.MIB),
            "/sys/fs/cgroup/job/app/cpu.max": "max 100000",
        }, cpu=2)
        self.assertEqual((profile["cpu_count"], profile["memory_mib"], profile["lanes"]), (2, 512, 4))

    def test_unknown_nic_speed_and_one_tx(self):
        for speed in ("", "-1", "65535", "4294967295"):
            with self.subTest(speed=speed):
                profile = estimate({"/sys/class/net/eth0/speed": speed}, tx=1)
                self.assertIsNone(profile["link_mbps"])
                self.assertEqual((profile["queue_count"], profile["lanes"]), (1, 4))

    def test_more_capacity_never_removes_lanes(self):
        def lanes(cpu, ram, tx, speed=None):
            probe = dict(cpu_count=cpu, memory_mib=ram, queue_count=tx, link_mbps=speed)
            return network.recommend("eth0", probe=probe)["lanes"]

        for cpu, ram, tx in product((1, 2, 3, 4, 8), (256, 512, 767, 768, 973, 2048), (1, 2, 3, 4)):
            current = lanes(cpu, ram, tx)
            self.assertLessEqual(current, lanes(cpu + 1, ram, tx))
            self.assertLessEqual(current, lanes(cpu, ram + 128, tx))
            self.assertLessEqual(current, lanes(cpu, ram, tx + 1))
            self.assertEqual(current, lanes(cpu, ram, tx, 10000))


if __name__ == "__main__":
    unittest.main()
