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

    # A container may mount only a subtree of the hierarchy. mountinfo
    # field 4 names the cgroup exposed at the mount point in field 5.
    roots = {}
    for line in _read("/proc/self/mountinfo").splitlines():
        prefix, _, fs = line.partition(" - ")
        if not fs.startswith(("cgroup ", "cgroup2 ")):
            continue
        fields = prefix.split()
        if len(fields) >= 5:
            roots[fields[4]] = re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), fields[3])

    def ancestors(controller, mount=""):
        base = CGROUP + mount
        yield base
        path = groups[controller]
        root = roots.get(base, "/").rstrip("/")
        if root and (path == root or path.startswith(root + "/")):
            path = path[len(root):]
        for part in path.strip("/").split("/"):
            if part:
                base += "/" + part
                yield base

    cpus, memory = [], []
    for path in ancestors(""):
        fields = _read(path + "/cpu.max").split()
        if len(fields) == 2:
            cpus.append(tuple(map(_positive, fields)))
        memory.append(_positive(_read(path + "/memory.max")))
    for mount in ("/cpu", "/cpu,cpuacct", "/cpuacct,cpu"):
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
        return (opts.keys() <= {"bands", "priomap", "multiqueue"}
                and opts.get("bands", 3) == 3 and not opts.get("multiqueue")
                and ("priomap" not in opts or opts["priomap"] == [1, 2, 2, 2, 1, 2, 0, 0] + [1] * 8))
    if q["kind"] == "fq":
        return (opts.keys() <= {"pacing", "limit", "flow_limit", "buckets", "orphan_mask",
                                "refill_delay", "horizon", "quantum", "initial_quantum",
                                "low_rate_threshold", "timer_slack", "horizon_drop"}
                # Ubuntu tc exposes the default drop flag as JSON null.
                and opts.get("horizon_drop") is None
                and opts.get("low_rate_threshold", 68750) == 68750
                and opts.get("timer_slack", 10000) == 10000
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
    return (opts.keys() <= {"target", "interval", "quantum", "limit", "flows", "ecn",
                            "drop_batch", "memory_limit"}
            and opts.get("target", 5000) in (4999, 5000)
            and opts.get("interval", 100000) in (99999, 100000)
            and opts.get("quantum", QUANTUM) in (mtu, mtu + 14, QUANTUM)
            and opts.get("limit", 10240) == 10240 and opts.get("flows", 1024) == 1024
            and opts.get("ecn", True) and opts.get("drop_batch", 64) == 64
            and (opts.get("memory_limit", 32 * MIB) == 32 * MIB
                 or opts.get("memory_limit") in QUEUE_LIMITS))


def _queues(nic):
    rows = json.loads(sp.check_output(["tc", "-j", "-s", "qdisc", "show", "dev", nic], timeout=4))
    if not isinstance(rows, list) or any(
            not isinstance(q, dict) or not q.get("kind")
            or not isinstance(q.get("options", {}), dict) for q in rows):
        raise ValueError("Invalid queue snapshot")
    roots = [q for q in rows if q.get("root")]
    if len(roots) > 1:
        raise ValueError("Ambiguous transmit queue root")
    root = roots[0] if roots else {}
    children = [q for q in rows if "parent" in q and q["kind"] not in {"clsact", "ingress"}]
    return root, children


def _managed_rate(root, children):
    """Recognize just this application's TBF and child. Rates from tc are bytes/s."""
    if not (root.get("kind") == "tbf" and root.get("handle") == "14:" and len(children) == 1):
        return 0
    c = children[0]
    t = root.get("options") or {}
    o = c.get("options") or {}
    rate, frac = divmod(t.get("rate", 0), 125000)
    if (frac or not 50 <= rate <= 2000 or not 163700 <= t.get("burst", 0) <= 163840
            or t.get("lat", 80000) not in (79999, 80000, 80001)
            or t.get("peakrate") or t.get("overhead", 0) or t.get("mpu", 0)
            or c.get("parent") != "14:1" or c.get("handle") != "15:" or c.get("kind") != "fq_codel"
            or o.get("target") not in (29999, 30000) or o.get("interval") not in (139999, 140000)
            or o.get("limit") != 12000 or o.get("flows") != 1024 or o.get("quantum") != QUANTUM
            or o.get("memory_limit") != 32 * MIB or not o.get("ecn")
            or o.get("drop_batch", 64) != 64 or "ce_threshold" in o):
        return 0
    return int(rate)


def _ordinary(nic, root, children):
    mtu = _positive(_read("/sys/class/net/" + nic + "/mtu"), 1500)
    if not root:
        return False
    if root.get("kind") == "mq":
        handle = root.get("handle")
        if handle not in {"0:", ":", "1:"} or root.get("options") or not children:
            return False
        # Only direct, distinct TX leaves are safe to replace by parent.
        prefix = "1:" if handle == "1:" else "0?:"
        slots = set()
        for child in children:
            match = re.fullmatch(prefix + r"([0-9a-fA-F]{1,4})", child.get("parent", ""))
            if not match or not _stock_or_managed(child, mtu):
                return False
            slots.add(int(match[1], 16))
        return 0 not in slots and len(slots) == len(children)
    return not children and _stock_or_managed(root, mtu)


def queue_status(cfg):
    nic = valid_device(cfg["interface"])
    root, children = _queues(nic)
    return {"configured_mbps": cfg.get("queue_mbps", 0),
            "active_mbps": _managed_rate(root, children),
            "root": root.get("kind", "unknown")}


def _check_filters(nic, children):
    # Replacing a root discards classifiers bound to it or its children.
    # clsact/ingress hooks are independent of the transmit hierarchy.
    parents = [["root"]]
    for q in children:
        if q.get("handle", "0:") not in {":", "0:"}:
            parents.append(["parent", q["handle"]])
    for parent in parents:
        filters = sp.check_output(["tc", "-j", "filter", "show", "dev", nic, *parent], timeout=4)
        if json.loads(filters) != []:
            raise RuntimeError("Preserving existing traffic classifiers")


def _change(cfg, mbps):
    nic = valid_device(cfg["interface"])
    base = ["tc", "qdisc", "replace", "dev", nic]
    if not mbps:
        sp.run(["tc", "qdisc", "del", "dev", nic, "root"], check=True, timeout=4)
        root, leaves = _queues(nic)
        if root.get("kind") == "noqueue" and not leaves:
            # Virtual Ethernet defaults to noqueue after removing the root.
            # Restore finite queues on the previously managed interface.
            link, = json.loads(sp.check_output(["ip", "-d", "-j", "link", "show", "dev", nic], timeout=4))
            if link.get("num_tx_queues", 1) > 1:
                sp.run([*base, "root", "handle", "1:", "mq"], check=True, timeout=4)
                root, leaves = _queues(nic)
                for child in leaves:
                    if child["kind"] == "noqueue":
                        sp.run([*base, "parent", child["parent"], "fq_codel"], check=True, timeout=4)
            else:
                sp.run([*base, "root", "fq_codel"], check=True, timeout=4)
        _fair_queues(cfg)
        if not _ordinary(nic, *_queues(nic)):
            raise RuntimeError("Unable to restore standard queues")
        return
    sp.run([*base, "root", "handle", "14:", "tbf", "rate", f"{mbps}Mbit",
            "burst", "160kb", "latency", "80ms"], check=True, timeout=4)
    sp.run([*base, "parent", "14:1", "handle", "15:", "fq_codel", "limit", "12000",
            "target", "30ms", "interval", "140ms", "quantum", str(QUANTUM),
            "memory_limit", "32mb"], check=True, timeout=4)
    if _managed_rate(*_queues(nic)) != mbps:
        raise RuntimeError("Could not verify the shared transmit queue")


def set_rate(cfg, mbps):
    """Configure the aggregate egress budget only on an explicitly selected host."""
    if type(mbps) is not int or (mbps != 0 and not 50 <= mbps <= 2000):
        raise ValueError("Choose off or an integer between 50 and 2000 Mbps")
    nic = valid_device(cfg["interface"])
    root, children = _queues(nic)
    before = _managed_rate(root, children)
    if mbps == before:
        return before
    if not before and not _ordinary(nic, root, children):
        raise RuntimeError("Preserving custom transmit queues")
    if mbps and min(_physical_mib() or 256, _positive(cfg.get("memory_mib"), 1024)) < 768:
        raise RuntimeError("Shared queue requires at least 768 MiB")
    if any(q.get("backlog", 0) > 8192 for q in [root, *children]):
        raise RuntimeError("Transmit queue busy. Retry later.")
    _check_filters(nic, children)
    try:
        _change(cfg, mbps)
    except BaseException:
        current, leaves = _queues(nic)
        if (current.get("kind") == "tbf" and current.get("handle") == "14:"
                and (current.get("options") or {}).get("rate") == mbps * 125000):
            _change(cfg, before)
        elif before and _ordinary(nic, current, leaves):
            _change(cfg, before)
        raise
    return before


def apply(cfg):
    rate = cfg.get("queue_mbps", 0)
    try:
        if not rate:
            return _fair_queues(cfg)
        set_rate(cfg, rate)
    except (ValueError, RuntimeError, OSError, sp.SubprocessError, TypeError, KeyError, AttributeError) as exc:
        # A missing kernel module must not prevent quota recovery or boot.
        print(f"Shared transmit queue unavailable ({type(exc).__name__}). Check proxyctl queue.", file=sys.stderr)


def _fair_queues(cfg):
    nic = valid_device(cfg["interface"])
    # The meter's own MemoryMax applies to this boot helper. Use the
    # installation budget, capped by current physical RAM, for the NIC.
    physical = _physical_mib()
    budget = _positive(cfg.get("memory_mib"), physical or 256)
    # Replacing a zero-handle mq creates new leaves. Recheck the entire
    # hierarchy before touching any of them, including their classifiers.
    for rebuilt in (False, True):
        root, children = _queues(nic)
        if rebuilt and (root.get("kind") != "mq" or root.get("handle") != "1:"):
            return
        if not _ordinary(nic, root, children):
            print("Preserving custom transmit queues")
            return
        if any(q.get("backlog", 0) or q.get("qlen", 0) for q in [root, *children]):
            print("Preserving busy transmit queues")
            return
        leaves = children or [root]
        size = _queue_bytes(min(budget, physical or budget), len(leaves))
        pending = []
        for q in leaves:
            opts = q.get("options") or {}
            if (q["kind"] != "fq_codel" or opts.get("memory_limit") != size
                    or opts.get("quantum") != QUANTUM):
                pending.append(q)
        if not pending:
            return
        try:
            _check_filters(nic, children)
        except RuntimeError as exc:
            print(exc)
            return
        if root["kind"] != "mq" or root["handle"] == "1:":
            break
        sp.run(["tc", "qdisc", "replace", "dev", nic, "root", "handle", "1:", "mq"],
               check=True, timeout=4)

    limit = f"{size // MIB}mb" if size >= MIB else f"{size // 1024}kb"
    for q in pending:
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
            timeout=4,
        )
    sp.run(["tc", "qdisc", "show", "dev", nic], check=True, timeout=4)


if __name__ == "__main__":
    apply(load(CONFIG))
