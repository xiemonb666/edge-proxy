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
ACCOUNT = re.compile(r"account-([a-z0-9][a-z0-9_-]{0,23})")


def totals(raw):
    counts = collections.Counter()
    per = {}
    for item in raw.get("connections") or ():
        typ = item.get("metadata", {}).get("type", "").split("/", 1)[0].lower()
        if typ not in ("hysteria2", "anytls"):
            continue
        key = None
        for tag in item.get("chains") or []:
            found = ACCOUNT.fullmatch(tag)
            if found:
                key = found.group(1)
                break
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
    c = http.client.HTTPConnection("127.0.0.1", 16083, timeout=0.55)
    try:
        c.request(
            "GET",
            "/connections",
            headers={"Authorization": "Bearer " + auth["secret"], "Connection": "close"},
        )
        r = c.getresponse()
        if r.status != 200:
            raise RuntimeError("Local statistics not available")
        data = r.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise RuntimeError("Connection list too large")
        return totals(json.loads(data))
    finally:
        c.close()


def nic(dev):
    d = Path("/sys/class/net") / valid_device(dev) / "statistics"
    return {
        name: int((d / name).read_text())
        for name in ("tx_bytes", "rx_bytes", "tx_dropped", "rx_dropped", "tx_errors", "rx_errors")
    }


def load_cpu():
    numbers = [int(s) for s in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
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
    return dict(zip(UNITS, p.stdout.strip().splitlines()))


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
        ["tc", "-j", "-s", "qdisc", "show", "dev", valid_device(dev)], text=True, timeout=2
    )
    entries = json.loads(raw)
    root = next((q for q in entries if q.get("root")), {})
    leaves = [q for q in entries if q.get("kind") == "fq_codel"]
    return dict(
        root=root.get("kind", "unknown"),
        fq_codel=len(leaves),
        drops=root.get("drops", 0),
        backlog_bytes=root.get("backlog", 0),
    )


class Sample:
    def __init__(self, cfg):
        self.cfg = cfg
        self.dev = cfg["interface"]
        self.last = {}
        self.times = {}
        self.cached = {}
        self.recent = {}

    def refresh(self, now, force=False):
        warnings = []
        report = {}

        def query(name, method, ttl=0):
            if force or now - self.times.get(name, -1e9) >= ttl:
                try:
                    self.cached[name] = method()
                    self.times[name] = now
                except Exception:
                    # Do not print exceptions that may contain private configuration.
                    warnings.append(name)
                    self.cached.pop(name, None)
                    self.times.pop(name, None)
            report[name] = self.cached.get(name)
            return report[name]

        def read_usage():
            import meter

            record = load(meter.LEDGER)
            return meter.publish(meter.counters(), record, False)

        def roster():
            p = ETC / "devices.json"
            return ["owner"] + sorted(load(p) if p.is_file() else {})

        def service_memory():
            return {k: memory_current(k) for k in UNITS}

        active = query("sessions", sessions)
        current = query("usage", read_usage)
        iface = query("nic", lambda: nic(self.dev))
        cpu = query("cpu", load_cpu)
        query("system", system)
        query("units", unit_state, 6)
        query("service_memory", service_memory, 2)
        query("certificate", lambda: certificates.status(self.cfg), 60)
        query("roster", roster, 4)
        query("queue", lambda: queue_state(self.dev), 6)
        query("ena", lambda: ethtool(self.dev), 15)
        query("distribution", lambda: (ETC / "distribution.json").is_file(), 4)
        if active is not None:
            for name in active["accounts"]:
                self.recent[name] = now
        self.recent = {
            name: t
            for name, t in self.recent.items()
            if now - t < 60 and name in (report["roster"] or ())
        }
        report["recent_seconds"] = {name: int(now - t) for name, t in self.recent.items()}
        rates = {}
        elapsed = now - self.last.get("time", now)

        def delta(group, raw, key):
            prior = self.last.get(group)
            if elapsed < 0.15 or raw is None or prior is None or raw[key] < prior[key]:
                return None
            return round((raw[key] - prior[key]) / elapsed, 1)

        for k in ("rx_bytes", "tx_bytes"):
            rates[k] = delta("nic", iface, k)
        for k in ("up", "down"):
            rates[k] = delta("usage", current, k)
        pcpu = self.last.get("cpu")
        report.pop("cpu")
        report["cpu_percent"] = None
        if pcpu and cpu and cpu[0] > pcpu[0]:
            report["cpu_percent"] = round(
                max(0, min(100, 100 * (1 - (cpu[1] - pcpu[1]) / (cpu[0] - pcpu[0])))), 1
            )
        if not self.last or elapsed >= 0.15 or force:
            self.last = {"time": now, "cpu": cpu, "usage": current, "nic": iface}
        report.update(
            rates_Bps=rates, interface=self.dev, unavailable=warnings, sampled_at=int(time.time())
        )
        return report
