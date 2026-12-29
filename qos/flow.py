#!/usr/bin/python3 -I
"""Scoped, fail-open HTTPS receive scheduler. The kernel handles all packets."""

import contextlib
import ctypes as c
import fcntl
import json
import os
import re
import socket
import struct
import subprocess as sp
import time
from pathlib import Path

DEFAULT_IFB = "epdata18"
PERIOD = 0.5
LEASE = 2.5
MODE = dict(off=0, shadow=1, active=2, drain=3)
METRICS = (
    "new_tcp",
    "new_udp",
    "pressure",
    "wrong_owner",
    "promote",
    "stream",
    "bulk",
    "shadow",
    "redirected",
    "stale",
    "v4",
    "v6",
    "udp",
    "unused_bytes",
    "bulk_bytes",
    "stream_bytes",
    "light_bytes",
    "unused_packets",
    "bulk_packets",
    "stream_packets",
    "light_packets",
    "timed",
    "time_ns",
    "bounded",
    "ahead",
    "failed",
    "reserved",
    "contested",
    "protected_flows",
    "unopposed",
    "foreground",
    "grant_light",
    "grant_stream",
)


def check(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def output(*args):
    return sp.check_output(args, text=True, timeout=4)


def run(*args):
    sp.run(args, check=True, timeout=5)


def link(name):
    (info,) = json.loads(output("ip", "-j", "-d", "link", "show", "dev", name))
    return info


def qdisc(name):
    return json.loads(output("tc", "-j", "-s", "qdisc", "show", "dev", name))


def bind():
    lib = c.CDLL("libbpf.so.1", use_errno=True)
    ptr, num, txt = c.c_void_p, c.c_int, c.c_char_p

    def declare(fn, answer, *args):
        func = getattr(lib, fn)
        func.restype, func.argtypes = answer, args

    declare("bpf_object__open_file", ptr, txt, ptr)
    declare("bpf_object__load", num, ptr)
    declare("bpf_object__find_map_fd_by_name", num, ptr, txt)
    declare("bpf_object__find_map_by_name", ptr, ptr, txt)
    declare("bpf_map__value_size", c.c_uint32, ptr)
    declare("bpf_map__key_size", c.c_uint32, ptr)
    declare("bpf_map__type", c.c_uint32, ptr)
    declare("bpf_object__find_program_by_name", ptr, ptr, txt)
    declare("bpf_program__fd", num, ptr)
    declare("bpf_program__attach_tcx", ptr, ptr, num, ptr)
    declare("bpf_link__destroy", num, ptr)
    declare("bpf_object__close", None, ptr)
    declare("bpf_map_lookup_elem", num, num, ptr, ptr)
    declare("bpf_map_update_elem", num, num, ptr, ptr, c.c_uint64)
    declare("libbpf_num_possible_cpus", num)
    return lib


class Scheduler:
    def __init__(
        self,
        device,
        uid,
        mbps,
        *,
        ifb=DEFAULT_IFB,
        udp=False,
        light=128,
        bulk=4096,
        idle=350,
        minimum=80,
        obj=None,
        hold_us=800,
    ):
        for name in (device, ifb):
            check(
                re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,14}", name)
                and name != "lo",
                "Invalid Ethernet device",
            )
        check(device != ifb and 0 < uid < 2**31, "Expected dedicated UID and IFB")
        check(
            5 <= mbps <= 10000
            and 16 <= light <= 512
            and 1024 <= bulk <= 32768
            and 180 <= idle <= 5000
            and 0 <= minimum < idle,
            "Invalid traffic policy",
        )
        self.dev, self.ifb, self.uid = device, ifb, uid
        self.mbps, self.udp = mbps, bool(udp)
        self.alias = f"edge-flow/1:{self.dev}:{self.uid}"
        self.light, self.bulk, self.idle, self.minimum = (
            light * 1024,
            bulk * 1024,
            idle,
            minimum,
        )
        check(100 <= hold_us <= 6000, "Invalid pacing budget")
        self.hold_us = hold_us
        self.objfile = obj or Path(__file__).with_name("flow.o")
        self.lib = bind()
        self.live = contextlib.ExitStack()
        self.zero = c.c_uint32(0)
        self.ncpu = self.lib.libbpf_num_possible_cpus()
        check(1 <= self.ncpu <= 16384, "Invalid CPU count")
        self.last = "off"
        self.ifid = 0
        self.prog_ids = {}

    def config(self, mode):
        expire = time.monotonic_ns() + int(LEASE * 1e9) if mode != "off" else 0
        data = struct.pack(
            "=10IQ",
            self.uid,
            self.ifid,
            MODE[mode],
            self.udp,
            self.light,
            self.bulk,
            self.idle,
            self.minimum,
            self.mbps,
            self.hold_us * 1000,
            expire,
        )
        check(
            not self.lib.bpf_map_update_elem(self.cfg, c.byref(self.zero), data, 0),
            "Cannot renew scheduler",
        )
        self.last = mode

    def read(self):
        row = (c.c_uint64 * (len(METRICS) * self.ncpu))()
        check(
            not self.lib.bpf_map_lookup_elem(
                self.metrics, c.byref(self.zero), c.byref(row)
            ),
            "Cannot read summary",
        )
        return {
            k: sum(row[i :: len(METRICS)])
            for i, k in enumerate(METRICS)
            if "unused" not in k
        }

    def check_ifb(self):
        check(self.dev_id == socket.if_nametoindex(self.dev), "WAN changed")
        check(self.ifid == socket.if_nametoindex(self.ifb), "IFB changed")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            info = fcntl.ioctl(
                s.fileno(), 0x8913, struct.pack("16s24x", self.ifb.encode())
            )
            check(struct.unpack_from("H", info, 16)[0] & 1, "IFB down")

    def inspect(self):
        (q,) = qdisc(self.ifb)
        check(
            q.get("kind") == "fq" and q.get("handle") == "18:" and q.get("root"),
            "Changed scheduler queue",
        )
        return q

    def remove(self):
        try:
            if self.ifid != socket.if_nametoindex(self.ifb):
                return
            info = link(self.ifb)
            if (
                info["linkinfo"]["info_kind"] != "ifb"
                or info.get("ifalias") != self.alias
            ):
                return
            for _ in range(40):
                if not any(
                    q.get("backlog", 0) or q.get("qlen", 0) for q in qdisc(self.ifb)
                ):
                    time.sleep(0.01)
                    if not any(
                        q.get("backlog", 0) or q.get("qlen", 0) for q in qdisc(self.ifb)
                    ):
                        break
                time.sleep(0.02)
            else:
                raise RuntimeError("Queue not drained, IFB retained")
            run("ip", "link", "del", "dev", self.ifb, "type", "ifb")
        except OSError:
            pass

    def __enter__(self):
        try:
            self.start()
        except BaseException:
            self.live.close()
            raise
        return self

    def __exit__(self, *exc):
        self.live.close()

    def start(self):
        dev = link(self.dev)
        check(
            dev["link_type"] == "ether"
            and "UP" in dev["flags"]
            and 1280 <= dev["mtu"] <= 9216,
            "Expected live Ethernet",
        )
        check(
            self.ifb not in dict(socket.if_nameindex()).values(), "IFB already exists"
        )
        self.dev_id = dev["ifindex"]
        lib = self.lib
        self.obj = lib.bpf_object__open_file(os.fsencode(self.objfile), None)
        check(self.obj, "Cannot open classifier")
        self.live.callback(lib.bpf_object__close, self.obj)
        check(not lib.bpf_object__load(self.obj), "Kernel rejected classifier")
        for name, kind, size in (
            (b"settings", 2, 48),
            (b"metrics", 6, 8 * len(METRICS)),
        ):
            m = lib.bpf_object__find_map_by_name(self.obj, name)
            check(
                m
                and lib.bpf_map__type(m) == kind
                and lib.bpf_map__key_size(m) == 4
                and lib.bpf_map__value_size(m) == size,
                "Classifier ABI mismatch",
            )
        self.cfg, self.metrics = [
            lib.bpf_object__find_map_fd_by_name(self.obj, n)
            for n in (b"settings", b"metrics")
        ]
        check(min(self.cfg, self.metrics) >= 0, "Missing scheduler maps")
        run("ip", "link", "add", "name", self.ifb, "type", "ifb")
        self.ifid = socket.if_nametoindex(self.ifb)
        try:
            run("ip", "link", "set", "dev", self.ifb, "alias", self.alias)
            check(link(self.ifb).get("ifalias") == self.alias, "Missing IFB alias")
        except BaseException:
            if self.ifid == socket.if_nametoindex(self.ifb):
                run("ip", "link", "del", "dev", self.ifb, "type", "ifb")
            raise
        self.live.callback(self.remove)
        run("ip", "link", "set", "dev", self.ifb, "addrgenmode", "none")
        run(
            "ip",
            "link",
            "set",
            "dev",
            self.ifb,
            "mtu",
            str(dev["mtu"]),
            "txqueuelen",
            "1024",
            "up",
        )
        run(
            "tc",
            "qdisc",
            "replace",
            "dev",
            self.ifb,
            "root",
            "handle",
            "18:",
            "fq",
            "limit",
            "8192",
            "flow_limit",
            "2048",
            "pacing",
            "horizon",
            "12ms",
            "horizon_cap",
            "timer_slack",
            "20us",
        )
        self.inspect()
        self.config("off")
        for name in (b"origin_request", b"origin_reply"):
            prog = lib.bpf_object__find_program_by_name(self.obj, name)
            check(prog, "Missing TCX program")
            fd = lib.bpf_program__fd(prog)
            info = Path(f"/proc/self/fdinfo/{fd}").read_text()
            found = re.search(r"^prog_id:\s*(\d+)$", info, re.MULTILINE)
            check(found, "Missing TCX program id")
            kind = "tcx/egress" if name == b"origin_request" else "tcx/ingress"
            self.prog_ids[kind] = int(found[1])
            handle = lib.bpf_program__attach_tcx(prog, self.dev_id, None)
            check(handle, "Cannot attach TCX")
            self.live.callback(lib.bpf_link__destroy, handle)
        self.live.callback(self.config, "off")

    def renew(self, mode):
        self.check_ifb()
        self.config(mode)
