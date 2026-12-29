#!/usr/bin/python3 -I
"""HTTPS receive scheduling with no public API, no fixed addresses or device logs."""

import argparse
import fcntl
import json
import os
import pwd
import select
import signal
import socket
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
from flow import (  # noqa: E402
    LEASE,
    MODE,
    PERIOD,
    Scheduler,
    check,
    link,
    output,
    qdisc,
)


def managed_rate(dev):
    # Never change a physical queue or guess capacity on a custom one.
    rows = qdisc(dev)
    r = [q for q in rows if q.get("root")]
    c = [q for q in rows if q.get("parent") == "14:1"]
    check(len(r) == len(c) == 1 and len(rows) == 2, "Unrecognized physical queue")
    root, child = r[0], c[0]
    check(
        root["kind"] == "tbf"
        and root["handle"] == "14:"
        and child["kind"] == "fq_codel"
        and child["handle"] == "15:",
        "Expected Edge Proxy TBF and FQ-CoDel",
    )
    rate, remainder = divmod(root["options"]["rate"], 125000)
    check(50 <= rate <= 2000 and not remainder, "Cannot establish physical pacing rate")
    # Approximate tunnel overhead. A pacing reference only, never a hard cap.
    return (rate * 98 // 500) * 5


def installed():
    settings = Path("/etc/edge-proxy/settings.json")
    check(
        settings.resolve() == settings
        and settings.stat().st_uid == 0
        and not settings.stat().st_mode & 0o022,
        "Untrusted gateway settings",
    )
    dev = json.loads(settings.read_text(encoding="utf-8"))["interface"]
    defaults = json.loads(output("ip", "-j", "-4", "route", "show", "default"))
    check(len(defaults) == 1 and defaults[0].get("dev") == dev, "Check gateway route")
    check(
        output("systemctl", "show", "-p", "User", "--value", "sing-box").strip()
        == "sing-box",
        "The gateway must have its own dedicated service account",
    )
    return dev, managed_rate(dev)


def validate_device(dev, allow_attached=False, *, checked=False, expected=None):
    main = link(dev)
    check(
        main.get("link_type") == "ether"
        and "UP" in main["flags"]
        and "LOWER_UP" in main["flags"]
        and not main.get("master")
        and not main.get("xdp"),
        "Need a standalone, up Ethernet interface",
    )
    check(
        all(row.get("kind") not in ("ingress", "clsact") for row in qdisc(dev)),
        "Foreign ingress or egress filters",
    )
    blocks = json.loads(output("bpftool", "-j", "net", "list"))
    # System-wide list-by-ID requires CAP_SYS_ADMIN on these kernels.
    # The restricted process can still inspect the complete tcx chain by
    # ifindex and compare IDs to its own open program file descriptors.
    nf = blocks[0].get("netfilter") if blocks else None
    restricted = checked and nf == [
        {"error": "can't get next link: Operation not permitted (id 0)"}
    ]
    check(
        len(blocks) == 1
        and "tc" in blocks[0]
        and (nf == [] or restricted)
        and blocks[0].get("xdp") == [],
        "Check existing BPF programs",
    )
    tc = blocks[0]["tc"]
    if allow_attached:
        check(
            len(tc) == 2
            and (
                expected == {x.get("kind"): x.get("prog_id") for x in tc}
                if expected
                else {entry.get("name") for entry in tc}
                == {"origin_request", "origin_reply"}
            )
            and all(entry["ifindex"] == main["ifindex"] for entry in tc),
            "BPF links changed",
        )
    else:
        check(not tc, "Check existing TC programs")
    check(
        not output("tc", "filter", "show", "dev", dev, "ingress").strip()
        and not output("tc", "filter", "show", "dev", dev, "egress").strip(),
        "Unknown tc filters",
    )
    tables = json.loads(output("nft", "-j", "list", "ruleset"))["nftables"]
    for entry in tables:
        check(
            "flowtable" not in entry
            and entry.get("chain", {}).get("hook") not in ("ingress", "egress"),
            "Check existing netdev hooks",
        )
    kernel = Path("/boot/config-" + os.uname().release).read_text().splitlines()
    check("CONFIG_NET_CLS_ACT=y" in kernel, "IFB with tc re-entry unsupported")


def describe(s):
    q = s.inspect()
    stats = s.read()
    (dev,) = json.loads(output("ip", "-j", "-s", "link", "show", "dev", s.ifb))
    check(dev["ifindex"] == s.ifid and dev.get("ifalias") == s.alias, "IFB replaced")
    counters = dev.get("stats64") or dev["stats"]
    stats.update(
        mode=s.last,
        queue_bytes=q.get("backlog"),
        qdrops=q.get("drops"),
        queue_packets=q.get("qlen"),
        qsent=q.get("bytes"),
        fq_wait=q.get("throttled", 0),
        fq_late_ns=q.get("latency", 0),
        rx_dropped=counters["rx"]["dropped"],
        tx_dropped=counters["tx"]["dropped"],
    )
    return stats


def drain(s):
    last = s.read()["redirected"]
    quiet = 0
    end = time.monotonic() + 5
    while time.monotonic() < end:
        s.renew("drain")
        time.sleep(0.14)
        q = s.inspect()
        n = s.read()["redirected"]
        quiet = quiet + 1 if n == last and not q["backlog"] and not q["qlen"] else 0
        if quiet >= 3:
            return True
        last = n
    return False


def serial(data):
    return json.dumps(data, separators=(",", ":"))


def print_result(data):
    print(serial(data), flush=True)


def persist(path, data):
    temp = path.with_name(path.name + ".new")
    with temp.open("w", encoding="ascii") as out:
        out.write(serial(data) + "\n")
    os.replace(temp, path)


def run_controller(a):
    check(os.getuid() == 0, "Root required")
    if a.installed:
        check(
            not a.pipe
            and not a.seconds
            and not a.user
            and not a.device
            and not a.uid
            and not a.rate
            and not a.udp,
            "Unexpected service overrides",
        )
        a.device, a.rate = installed()
        a.user = "sing-box"
    else:
        check(a.device and a.rate and (a.uid or a.user), "Missing device, rate, or UID")
    check(
        0 <= a.seconds <= 3600 and (a.seconds or not a.pipe), "Test needs a time bound"
    )
    check(a.mode in ("active", "shadow", "off"), "Initial mode")
    uid = pwd.getpwnam(a.user).pw_uid if a.user else a.uid
    check(
        uid
        and uid > 0
        and uid != int(Path("/proc/sys/kernel/overflowuid").read_text()),
        "Expected a dedicated non-root service UID",
    )
    st = Path("/run/edge-flow")
    st.mkdir(mode=0o700, exist_ok=True)
    check(
        st.resolve() == st
        and st.stat().st_uid == 0
        and (st.stat().st_mode & 0o077) == 0,
        "Runtime directory ownership",
    )
    keep_running = True

    def stop(*_):
        nonlocal keep_running
        keep_running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    mode = a.mode
    with (st / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if a.installed:
            marker = st / "admission"
            check(
                marker.is_file()
                and not marker.is_symlink()
                and marker.stat().st_uid == 0
                and marker.read_text() == os.environ["INVOCATION_ID"]
                and 0 <= time.time() - marker.stat().st_mtime < 15,
                "Missing preflight authorization",
            )
            marker.unlink()
        s = Scheduler(
            a.device,
            uid,
            a.rate,
            udp=a.udp,
            hold_us=a.hold_us,
            light=a.light,
            bulk=a.bulk,
            idle=a.idle,
            minimum=a.minimum,
        )
        validate_device(s.dev, checked=a.installed)
        if s.ifb in dict(socket.if_nameindex()).values():
            info = link(s.ifb)
            check(
                a.recover
                and info.get("ifalias") == s.alias
                and info.get("linkinfo", {}).get("info_kind") == "ifb"
                and not info.get("master"),
                "An IFB already exists; refusing to replace it",
            )
            s.ifid = info["ifindex"]
            s.inspect()
            s.remove()
        now = time.monotonic()
        deadline = now + a.seconds if a.seconds else float("inf")
        with s:
            validate_device(s.dev, True, checked=a.installed, expected=s.prog_ids)
            s.renew(mode)
            start = describe(s)
            if a.pipe:
                print_result(start)
            else:
                persist(
                    st / "stats.json",
                    dict(
                        start,
                        rate=s.mbps,
                        ts=int(time.time()),
                        pid=os.getpid(),
                        hold_us=s.hold_us,
                        bulk_kib=a.bulk,
                    ),
                )
                print("Serving", mode, "rate", s.mbps, "Mbps", flush=True)
            last = now
            last_audit = now
            next_tick = now
            last_renew = time.monotonic()
            bad = 0
            while keep_running:
                now = time.monotonic()
                if now >= deadline:
                    break
                if now >= next_tick:
                    check(
                        now - last_renew < LEASE,
                        "Lease expired; not reactivating existing flows",
                    )
                    s.renew(mode)
                    last_renew = now
                    next_tick = now + PERIOD
                if now - last >= 2:
                    info = describe(s)
                    # A broken redirect or persistent overflow must not persist.
                    check(
                        not (
                            info["failed"]
                            or info["qdrops"]
                            or info["rx_dropped"]
                            or info["tx_dropped"]
                        ),
                        "Unexpected IFB drops",
                    )
                    stalled = (
                        info["redirected"] > start["redirected"] + 64
                        and info["qsent"] <= start["qsent"]
                    )
                    bad = bad + 1 if stalled else 0
                    check(bad < 2, "IFB stopped making progress")
                    start = info
                    if not a.pipe:
                        persist(
                            st / "stats.json",
                            dict(
                                info,
                                rate=s.mbps,
                                ts=int(time.time()),
                                pid=os.getpid(),
                                hold_us=s.hold_us,
                                bulk_kib=a.bulk,
                            ),
                        )
                    last = now
                if now - last_audit >= 15:
                    validate_device(
                        s.dev, True, checked=a.installed, expected=s.prog_ids
                    )
                    if a.installed:
                        same_dev, rate = installed()
                        check(
                            same_dev == s.dev and pwd.getpwnam(a.user).pw_uid == uid,
                            "Gateway interface or service user changed",
                        )
                        s.mbps = rate
                    last_audit = now
                ready = select.select(
                    [sys.stdin] if a.pipe else [],
                    [],
                    [],
                    max(
                        0,
                        min(
                            0.5,
                            next_tick - time.monotonic(),
                            deadline - time.monotonic(),
                        ),
                    ),
                )[0]
                if ready:
                    line = sys.stdin.readline(20)
                    if not line or line.strip() == "stop":
                        break
                    cmd = line.strip()
                    check(cmd in MODE or cmd == "stats", "Invalid controller command")
                    if cmd in MODE:
                        check(time.monotonic() - last_renew < LEASE, "Lease expired")
                        mode = cmd
                        s.renew(mode)
                    print_result(describe(s))
            if mode in ("active", "drain") and time.monotonic() - last_renew < LEASE:
                if not drain(s):
                    print(
                        "Drain time limit; returning to the native path",
                        file=sys.stderr,
                        flush=True,
                    )
            s.renew("off")
        if a.pipe:
            print_result(dict(detached=True))
        elif (st / "stats.json").exists():
            (st / "stats.json").unlink()


def arguments():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--installed", action="store_true")
    p.add_argument("--device")
    p.add_argument("--rate", type=int, help="Estimated downstream service rate in Mbps")
    which = p.add_mutually_exclusive_group()
    which.add_argument("--user")
    which.add_argument("--uid", type=int)
    p.add_argument("--mode", choices=["active", "shadow", "off"], default="shadow")
    p.add_argument("--seconds", type=int, default=0)
    p.add_argument("--recover", action="store_true")
    p.add_argument("--pipe", action="store_true")
    p.add_argument("--udp", action="store_true")
    p.add_argument("--hold-us", type=int, default=800)
    p.add_argument("--light", type=int, default=128)
    p.add_argument("--bulk", type=int, default=4096)
    p.add_argument("--idle", type=int, default=350)
    p.add_argument("--minimum", type=int, default=80)
    return p.parse_args()


if __name__ == "__main__":
    os.umask(0o077)
    run_controller(arguments())
