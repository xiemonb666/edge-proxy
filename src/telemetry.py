"""Read-only, on-demand counters. Never persist source or destination addresses."""

import collections
import http.client
import json
import os
import re
import subprocess as sp
import time
from pathlib import Path

import certificates
from base import ETC, load
from firewall import valid_device

SB = Path("/etc/sing-box/config.json")
UNITS = ("edge-meter", "sing-box", "edge-tls", "haproxy", "vnstat")
ALIAS = re.compile(r"[a-z0-9][a-z0-9_-]{0,23}")
ACCOUNT = re.compile(r"account-(" + ALIAS.pattern + ")")
MAX_RESPONSE = 4 * 1024 * 1024


def totals(raw):
    if not isinstance(raw, dict) or "connections" not in raw:
        raise ValueError("Invalid connection list")
    entries = raw["connections"]
    if entries is not None and not isinstance(entries, list):
        raise ValueError("Invalid connection list")
    counts = collections.Counter()
    per = {}
    for item in entries or ():
        meta = item.get("metadata") if isinstance(item, dict) else None
        if not isinstance(meta, dict) or not isinstance(meta.get("type"), str):
            raise ValueError("Invalid connection metadata")
        typ = meta["type"].split("/", 1)[0].lower()
        if typ not in ("hysteria2", "anytls"):
            continue
        chains = item.get("chains")
        key = None
        for tag in chains if isinstance(chains, list) else ():
            found = ACCOUNT.fullmatch(tag) if isinstance(tag, str) else None
            if found:
                if key is not None and key != found.group(1):
                    key = None  # Conflicting tags do not identify an account.
                    break
                key = found.group(1)
        if key is None:
            # A missing attribution must never become a made-up device.
            counts["unknown"] += 1
        else:
            per.setdefault(key, {"hysteria2": 0, "anytls": 0})[typ] += 1
        counts[typ] += 1
    return dict(
        accounts=per,
        hysteria2=counts["hysteria2"],
        anytls=counts["anytls"],
        unknown=counts["unknown"],
    )


def sessions(path=SB):
    auth = load(path)["experimental"]["clash_api"]
    if auth["external_controller"] != "127.0.0.1:16083":
        raise ValueError("Local-only controller expected")
    secret = auth.get("secret")
    if not isinstance(secret, str) or not re.fullmatch(r"[!-~]+", secret):
        raise ValueError("Invalid local controller credential")
    c = http.client.HTTPConnection("127.0.0.1", 16083, timeout=0.55)
    try:
        c.request(
            "GET",
            "/connections",
            headers={"Authorization": "Bearer " + secret, "Connection": "close"},
        )
        r = c.getresponse()
        if r.status != 200:
            raise RuntimeError("Local statistics not available")
        data = r.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise RuntimeError("Connection list too large")
        return totals(json.loads(data))
    except (ValueError, http.client.HTTPException):
        # The standalone health check prints the exception message too.
        raise RuntimeError("Invalid local statistics response") from None
    finally:
        c.close()


def nic(dev):
    d = Path("/sys/class/net") / valid_device(dev) / "statistics"
    # Each sysfs read requests the full stats structure. Read both directions
    # together, preserving the old rx_dropped field (procfs adds missed errors).
    try:
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
            name, _, stats = line.rpartition(":")
            if name.strip() == dev:
                fields = stats.split()
                return dict(
                    tx_bytes=int(fields[8]),
                    rx_bytes=int(fields[0]),
                    tx_dropped=int(fields[11]),
                    rx_dropped=int((d / "rx_dropped").read_text()) if int(fields[3]) else 0,
                    tx_errors=int(fields[10]),
                    rx_errors=int(fields[2]),
                )
    except (OSError, ValueError, IndexError):
        pass
    return {
        name: int((d / name).read_text())
        for name in ("tx_bytes", "rx_bytes", "tx_dropped", "rx_dropped", "tx_errors", "rx_errors")
    }


def load_cpu():
    with Path("/proc/stat").open(encoding="ascii") as stat:
        numbers = [int(s) for s in stat.readline().split()[1:9]]
    return sum(numbers), numbers[3] + numbers[4]


def system():
    m = {
        line.split(":")[0]: int(line.split()[1]) * 1024
        for line in Path("/proc/meminfo").read_text().splitlines()
        if line.startswith(("MemTotal:", "MemAvailable:"))
    }
    drive = os.statvfs("/")
    return dict(
        memory=m["MemTotal"],
        used=m["MemTotal"] - m["MemAvailable"],
        disk_available=drive.f_frsize * drive.f_bavail,
        disk_total=drive.f_frsize * drive.f_blocks,
        load1=round(os.getloadavg()[0], 2),
        cores=len(os.sched_getaffinity(0)),
        uptime=int(float(Path("/proc/uptime").read_text().split()[0])),
        cc=Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip(),
    )


def unit_state():
    p = sp.run(["systemctl", "is-active", *UNITS], capture_output=True, text=True, timeout=3)
    states = p.stdout.splitlines()
    if len(states) != len(UNITS) or any(not re.fullmatch("[a-z-]+", s) for s in states):
        raise RuntimeError("Incomplete service status")
    return dict(zip(UNITS, states))


def memory_current(name):
    base = Path("/sys/fs/cgroup/system.slice") / (name + ".service")
    try:
        return int((base / "memory.current").read_text())
    except (ValueError, OSError):
        return None


def ethtool(dev):
    args = ["ethtool", "-S", valid_device(dev)]
    raw = sp.run(args, capture_output=True, text=True, timeout=2)
    return {
        k: int(v) for k, v in re.findall(r"(?m)^\s*(\w+_allowance_exceeded):\s*(\d+)", raw.stdout)
    }


def queue_state(dev):
    raw = sp.check_output(
        ["tc", "-j", "-s", "qdisc", "show", "dev", valid_device(dev)],
        text=True,
        timeout=2,
        stderr=sp.DEVNULL,
    )
    entries = json.loads(raw)
    root = next((q for q in entries if q.get("root")), {})
    leaves = [q for q in entries if q.get("kind") == "fq_codel"]
    return dict(
        root=root.get("kind", "unknown"),
        fq_codel=len(leaves),
        rate_mbps=((root.get("options") or {}).get("rate", 0) / 125000
                   if root.get("kind") == "tbf" else None),
        drops=root.get("drops", 0),
        backlog_bytes=root.get("backlog", 0),
    )


def read_usage():
    import meter

    # Keep the live kernel counters. The periodically published file may
    # represent several panel refreshes, which would distort the rate.
    record = load(meter.LEDGER)
    meter.validate_record(record)
    if any(record.get(k) for k in ("pending", "sealing", "sealed")) or any(
        record["caps"][k] <= 0 for k in meter.KEYS
    ):
        raise ValueError("Inactive accounting checkpoint")
    used = meter.counters()
    if record["month"] != meter.month():
        raise ValueError("Accounting period changing")
    data = meter.publish(used, record, False)
    data["caps"] = {key: data["caps"][key] for key in meter.KEYS}
    return data


def roster():
    try:
        members = load(ETC / "devices.json")
    except FileNotFoundError:
        return ["owner"]
    if (
        not isinstance(members, dict)
        or len(members) > 64
        or any(not ALIAS.fullmatch(name) or name in ("owner", "user") for name in members)
    ):
        raise ValueError("Invalid device registry")
    return ["owner", *sorted(members)]


class Sample:
    def __init__(self, cfg):
        self.cfg = cfg
        self.dev = cfg["interface"]
        self.last = {}
        self.times = {}
        self.cached = {}
        self.retry = {}
        self.recent = {}
        self.ena_change = None

    def refresh(self, now, force=False):
        if self.last and now < self.last["time"]:
            self.last.clear()
            self.times.clear()
            self.cached.clear()
            self.retry.clear()
            self.recent.clear()
            self.ena_change = None
        warnings = []
        report = {}
        started = time.monotonic()
        sampled_at = int(time.time())

        def query(name, method, ttl=0):
            delay = self.retry.get(name, ttl)
            if force or name not in self.times or now - self.times[name] >= delay:
                self.times[name] = now
                try:
                    value = method()
                except Exception:
                    # Never present stale data as current or retain exception
                    # text. Retry transient failures quickly, cap repeated work.
                    self.cached.pop(name, None)
                    self.times[name] = now + (time.monotonic() - started)
                    self.retry[name] = min(4, self.retry.get(name, 0.25) * 2)
                else:
                    self.retry.pop(name, None)
                    if ttl:
                        self.cached[name] = value
                    report[name] = value
                    return value
            if name in self.retry:
                warnings.append(name)
            report[name] = self.cached.get(name)
            return report[name]

        def service_memory():
            return {k: memory_current(k) for k in UNITS}

        # Read procfs before the accounting subprocess. Its latency can vary
        # considerably between polls, shifting the apparent NIC rates.
        iface = query("nic", lambda: nic(self.dev))
        cpu = query("cpu", load_cpu)
        current = query("usage", read_usage)
        active = query("sessions", sessions)
        query("system", system)
        query("units", unit_state, 6)
        query("service_memory", service_memory, 2)
        query("certificate", lambda: certificates.status(self.cfg), 60)
        query("roster", roster, 4)
        query("queue", lambda: queue_state(self.dev), 6)
        # A cached refresh is not another counter sample. Retain the most
        # recent real interval until the next poll, without new subprocesses.
        previous = self.cached.get("ena")
        previous_time = self.times.get("ena")
        ena = query("ena", lambda: ethtool(self.dev), 15)
        if not ena:
            self.ena_change = None
        elif force or self.times["ena"] != previous_time:
            self.ena_change = None
            if (previous and previous_time is not None and now - previous_time >= 1
                    and previous.keys() == ena.keys() and all(ena[k] >= previous[k] for k in ena)):
                self.ena_change = {
                    "seconds": round(now - previous_time, 1),
                    "counts": {k: n - previous[k] for k, n in ena.items()},
                }
        report["ena_change"] = self.ena_change
        query("distribution", lambda: (ETC / "distribution.json").is_file(), 4)
        known = set(report["roster"] or ["owner"])
        if active is not None:
            # A controller may still report a revoked identity during reload.
            # Keep protocol counts intact without exposing unknown aliases.
            accounts = {k: v for k, v in active["accounts"].items() if k in known}
            unknown = (
                active["anytls"]
                + active["hysteria2"]
                - sum(v["anytls"] + v["hysteria2"] for v in accounts.values())
            )
            report["sessions"] = dict(active, accounts=accounts, unknown=unknown)
            for name in accounts:
                self.recent[name] = now
        self.recent = {name: t for name, t in self.recent.items() if now - t < 60 and name in known}
        report["recent_seconds"] = {name: int(now - t) for name, t in self.recent.items()}
        self.last["time"] = now

        def interval(group, raw, keys, identity=()):
            then, prior = self.last.get(group, (now, None))
            elapsed = now - then
            reset = (
                raw is None
                or prior is None
                or any(raw[k] != prior[k] for k in identity)
                or any(raw[k] < prior[k] for k in keys)
            )
            # Even a very short poll can observe a failure or reset. Keep
            # unrelated baselines so their intervals can still accumulate.
            ready = elapsed >= 0.15
            if reset or force or ready:
                self.last[group] = (now, raw)
            return (prior if ready and not reset else None), elapsed

        def deltas(group, raw, keys, identity=()):
            prior, elapsed = interval(group, raw, keys, identity)
            if prior is None:
                return dict.fromkeys(keys)
            return {k: round((raw[k] - prior[k]) / elapsed, 1) for k in keys}

        rates = deltas("nic", iface, ("rx_bytes", "tx_bytes"))
        rates.update(deltas("usage", current, ("up", "down"), ("month", "phase")))
        pcpu, _ = interval("cpu", cpu, (0, 1))
        report.pop("cpu")
        report["cpu_percent"] = None
        if pcpu is not None:
            total, idle = cpu[0] - pcpu[0], cpu[1] - pcpu[1]
            if total > 0 and 0 <= idle <= total:
                report["cpu_percent"] = round(100 * (1 - idle / total), 1)
        report.update(
            rates_Bps=rates, interface=self.dev, unavailable=warnings, sampled_at=sampled_at
        )
        return report
