#!/usr/bin/python3 -I
"""Estimate local capacity and budget fair scheduling across transmit queues."""

import json
import os
import re
import subprocess as sp
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from base import CONFIG, load
from firewall import QUANTUM, valid_device

MIB = 1 << 20
CGROUP = "/sys/fs/cgroup"
QUEUE_LIMITS = {1 << n for n in range(16, 24)}


def _read(path):
    try:
        return Path(path).read_text(encoding="utf8").strip()
    except (OSError, UnicodeError):
        return ""


def _positive(value, default=0):
    try:
        n = int(value)
    except (ValueError, TypeError, OverflowError):
        return default
    return n if n > 0 else default


def _physical_mib():
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB", _read("/proc/meminfo"), re.M)
    return _positive(match[1]) // 1024 if match else 0


def _limits():
    # Standard Ubuntu mounts. A child can say "max" while its parent has
    # a hard limit. Include the visible mount root in cgroup namespaces.
    groups = {"": "/", "cpu": "/", "memory": "/"}
    for line in _read("/proc/self/cgroup").splitlines():
        fields = line.split(":", 2)
        if len(fields) != 3 or not fields[2].startswith("/"):
            continue
        for controller in fields[1].split(","):
            if controller in groups and ".." not in fields[2].split("/"):
                groups[controller] = fields[2]

    def ancestors(controller, mount=""):
        base = CGROUP + mount
        yield base
        for part in groups[controller].strip("/").split("/"):
            if part:
                base += "/" + part
                yield base

    cpus, memory = [], []
    for path in ancestors(""):
        fields = _read(path + "/cpu.max").split()
        if len(fields) == 2:
            cpus.append(tuple(map(_positive, fields)))
        memory.append(_positive(_read(path + "/memory.max")))
    for mount in ("/cpu", "/cpu,cpuacct"):
        for path in ancestors("cpu", mount):
            cpus.append((_positive(_read(path + "/cpu.cfs_quota_us")),
                         _positive(_read(path + "/cpu.cfs_period_us"))))
    for path in ancestors("memory", "/memory"):
        memory.append(_positive(_read(path + "/memory.limit_in_bytes")))
    # Ignore v1's near-LONG_MAX sentinel for unlimited memory.
    return ([max(1, quota // period) for quota, period in cpus if quota and period],
            [max(1, size // MIB) for size in memory if 0 < size < 1 << 60])


def _resources(nic):
    cpus, memory = _limits()
    try:
        # Includes any cpuset restrictions on the installing process.
        cpus.append(len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        cpus.append(1)
    memory.append(_physical_mib() or 256)
    base = "/sys/class/net/" + nic
    try:
        queues = sum(1 for p in Path(base + "/queues").iterdir() if re.fullmatch(r"tx-\d+", p.name))
    except OSError:
        queues = 0
    return dict(cpu_count=min(cpus), memory_mib=min(memory), queue_count=queues,
                link_mbps=_read(base + "/speed"))


def _queue_bytes(memory_mib, count):
    # Share roughly 2% of RAM across TX queues with a 64 KiB floor.
    # Power-of-two steps avoid churn from minor changes in boot overhead.
    share = memory_mib * MIB // (48 * count)
    return 1 << max(16, min(23, share.bit_length() - 1))


def recommend(interface, *, probe=None):
    """Return a deployment estimate. A probe mapping replaces all host reads."""
    nic = valid_device(interface)
    if nic in {".", ".."}:
        raise ValueError("Invalid public interface")
    data = _resources(nic) if probe is None else probe
    cpu = _positive(data.get("cpu_count"), 1)
    memory = _positive(data.get("memory_mib"), 256)
    queues = _positive(data.get("queue_count"), 1)
    link = _positive(data.get("link_mbps"))
    # These are concurrency heuristics. NIC speed says nothing about the
    # available WAN rate. Only manual profiles use the legacy per-lane rate.
    lanes = max(2, min(10, cpu * 3 if cpu > 1 else 2, 2 + queues * 2, memory // 128))
    socket_mib = 1 << max(2, min(5, (memory // 48).bit_length() - 1))
    maximum = str(socket_mib * MIB)
    return dict(
        cpu_count=cpu, memory_mib=memory, queue_count=queues,
        link_mbps=link if 0 < link < 0xffffffff and link != 65535 else None,
        link_mbps_nominal_only=True, available_mbps=None,
        lanes=lanes, lane_mbps=153, lane_mbps_manual_only=True,
        queue_memory_mib=_queue_bytes(memory, queues) / MIB, socket_max_mib=socket_mib,
        sysctl={
            "net.core.rmem_max": maximum,
            "net.core.wmem_max": maximum,
            "net.ipv4.tcp_rmem": "4096 524288 " + maximum,
            "net.ipv4.tcp_wmem": "4096 16384 " + maximum,
        },
    )


def _stock_or_managed(q, mtu):
    """Leave explicitly numbered and tuned disciplines in place."""
    # Automatically allocated queue handles occupy 8000: through fffe:.
    handle = q.get("handle", "0:").lower()
    if not re.fullmatch(r"(?:0|[8-f][0-9a-f]{3})?:", handle) or handle == "ffff:":
        return False
    opts = q.get("options") or {}
    if q["kind"] == "pfifo_fast":
        return True
    if q["kind"] == "fq":
        return (not {"maxrate", "defrate", "ce_threshold", "horizon_cap"}.intersection(opts)
                and opts.get("pacing", True) and opts.get("limit", 10000) == 10000
                and opts.get("flow_limit", 100) == 100
                and opts.get("buckets", 1024) == 1024 and opts.get("orphan_mask", 1023) == 1023
                and opts.get("refill_delay", 40000) == 40000
                and opts.get("horizon", 10000000) == 10000000
                and opts.get("quantum", 2 * mtu) in (2 * mtu, 2 * (mtu + 14))
                and opts.get("initial_quantum", 10 * mtu) in (10 * mtu, 10 * (mtu + 14)))
    if q["kind"] != "fq_codel":
        return False
    # Kernel CoDel time values may round down by a microsecond.
    return (opts.get("target", 5000) in (4999, 5000)
            and opts.get("interval", 100000) in (99999, 100000)
            and opts.get("quantum", QUANTUM) in (mtu, mtu + 14, QUANTUM)
            and opts.get("limit", 10240) == 10240 and opts.get("flows", 1024) == 1024
            and opts.get("ecn", True) and opts.get("drop_batch", 64) == 64
            and "ce_threshold" not in opts
            and (opts.get("memory_limit", 32 * MIB) == 32 * MIB
                 or opts.get("memory_limit") in QUEUE_LIMITS))


def apply(cfg):
    nic = valid_device(cfg["interface"])
    mtu = _positive(_read("/sys/class/net/" + nic + "/mtu"), 1500)

    def inspect():
        queues = json.loads(sp.check_output(["tc", "-j", "qdisc", "show", "dev", nic]))
        root = next((q for q in queues if q.get("root")), None)
        leaves = [q for q in queues if "parent" in q and q["kind"] not in {"clsact", "ingress"}]
        return root, leaves

    root, children = inspect()
    if not root:
        return
    if root["kind"] == "mq":
        if (root.get("handle", "0:") not in {"0:", ":", "1:"}
                or not children or not all(_stock_or_managed(q, mtu) for q in children)):
            print("Preserving custom child queues")
            return
        # A kernel-created mq root may have a zero major number. That
        # parent cannot reliably be addressed by tc on a fresh boot.
        if root.get("handle", "0:") in {"0:", ":"}:
            sp.run(["tc", "qdisc", "replace", "dev", nic, "root", "handle", "1:", "mq"], check=True)
            root, children = inspect()
            if (not root or root["kind"] != "mq" or not children
                    or not all(_stock_or_managed(q, mtu) for q in children)):
                return
    elif _stock_or_managed(root, mtu) and not children:
        children = [root]
    else:
        print("Preserving custom root queue discipline", root["kind"])
        return
    # The meter's own MemoryMax applies to this boot helper. Use the
    # installation budget, capped by current physical RAM, for the NIC.
    physical = _physical_mib()
    budget = _positive(cfg.get("memory_mib"), physical or 256)
    size = _queue_bytes(min(budget, physical or budget), len(children))
    limit = f"{size // MIB}mb" if size >= MIB else f"{size // 1024}kb"
    for q in children:
        opts = q.get("options") or {}
        if (q["kind"] == "fq_codel" and opts.get("memory_limit") == size
                and opts.get("quantum") == QUANTUM):
            continue
        parent = ["root"] if q.get("root") else ["parent", q["parent"]]
        sp.run(
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                nic,
                *parent,
                "fq_codel",
                "target",
                "5ms",
                "interval",
                "100ms",
                "quantum",
                str(QUANTUM),
                "memory_limit",
                limit,
            ],
            check=True,
        )
    sp.run(["tc", "qdisc", "show", "dev", nic], check=True)


if __name__ == "__main__":
    apply(load(CONFIG))
