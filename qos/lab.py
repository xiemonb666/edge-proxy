#!/usr/bin/python3 -I
"""Isolated scheduling tests. This process and its peer use fresh network namespaces."""

import concurrent.futures as cf
import json
import socket
import statistics
import struct
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from flow import Scheduler, check, output, run

IP = ("192.0.2.2", "2001:db8:18::2")
BLOB = bytes(range(256)) * 256


def receive(s, n):
    remaining = n
    while remaining:
        p = s.recv(min(remaining, 65536))
        if not p:
            raise EOFError()
        remaining -= len(p)
    return remaining == 0


def link_test(c):
    c.settimeout(8)
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with c:
        while raw := c.recv(4, socket.MSG_WAITALL):
            (size,) = struct.unpack("!I", raw)
            while size:
                n = min(size, len(BLOB))
                c.sendall(BLOB[:n])
                size -= n
            info = c.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
            c.sendall(info[100:104])


def listen(ip, port, udp):
    with socket.socket(
        socket.AF_INET6 if ":" in ip else socket.AF_INET,
        socket.SOCK_DGRAM if udp else socket.SOCK_STREAM,
    ) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((ip, port))
        if not udp:
            sock.listen(64)
        while True:
            if udp:
                data, addr = sock.recvfrom(4096)
                sock.sendto(data, addr)
            else:
                con, addr = sock.accept()
                threading.Thread(target=link_test, args=(con,), daemon=True).start()


def peer():
    print("ready", flush=True)
    if sys.stdin.readline().strip() != "GO":
        return
    run("ip", "link", "set", "iqpeer", "up")
    run("ip", "addr", "add", IP[0] + "/24", "dev", "iqpeer")
    run("ip", "-6", "addr", "add", IP[1] + "/64", "dev", "iqpeer", "nodad")
    for ip in IP:
        for port in [443, 8080]:
            for udp in [False, True]:
                threading.Thread(
                    target=listen, args=(ip, port, udp), daemon=True
                ).start()
    time.sleep(0.1)
    print("bound", flush=True)
    sys.stdin.read()


def connect(ip, port):
    c = socket.create_connection((ip, port), timeout=8)
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return c


def req(s, n):
    start = time.perf_counter()
    s.sendall(struct.pack("!I", n))
    receive(s, n)
    again = struct.unpack("I", s.recv(4, socket.MSG_WAITALL))[0]
    return [round((time.perf_counter() - start) * 1000, 2), again]


def client(op, ip, port):
    if op == "udp":
        with socket.socket(
            socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM
        ) as s:
            s.settimeout(1)
            for k in range(32):
                msg = struct.pack("I", k) + BLOB[:1024]
                s.sendto(msg, (ip, port))
                if s.recv(2048) != msg:
                    raise ValueError("UDP")
        return True
    if op == "mix":
        short = []

        def bulk(i):
            with connect(ip, port) as c:
                return req(c, 4 << 20)

        with cf.ThreadPoolExecutor(4) as ex, connect(ip, port) as c:
            jobs = [ex.submit(bulk, i) for i in range(4)]
            while not all(t.done() for t in jobs) and len(short) < 300:
                short.append(req(c, 8192)[0])
                time.sleep(0.013)
            files = [j.result() for j in jobs]
            return dict(
                large=files,
                small_n=len(short),
                p50=statistics.median(short),
                p95=sorted(short)[int(0.95 * len(short))],
                worst=max(short),
            )
    with connect(ip, port) as s:
        if op == "ping":
            return req(s, 12288)
        if op == "series":
            ans = [req(s, n) for n in [16384, 524288, 8 << 20]]
            time.sleep(0.42)
            return ans + [req(s, 16384)]
        if op == "contested":
            with connect(ip, port) as small:
                tiny = req(small, 8192)
                large = req(s, 8 << 20)
                return [tiny, large]
        raise ValueError(op)


def launch(op, ip=IP[0], port=443, uid=60618):
    # Use an isolated non-root socket UID. No credentials or application data.
    ch = sp.run(
        [
            sys.executable,
            "-IB",
            "-c",
            "import sys,os;sys.path.insert(0,os.getcwd()); import lab; "
            "os.setgroups([]); os.setgid(int(sys.argv[1]));os.setuid(int(sys.argv[1]));"
            "print(lab.json.dumps(lab.client(sys.argv[2],sys.argv[3],int(sys.argv[4]))))",
            str(uid),
            op,
            ip,
            str(port),
        ],
        text=True,
        stdout=sp.PIPE,
        timeout=20,
        check=True,
    )
    return json.loads(ch.stdout)


def main():
    check([n for i, n in socket.if_nameindex()] == ["lo"], "need fresh netns")
    with sp.Popen(
        [
            "unshare",
            "-n",
            sys.executable,
            "-IB",
            str(Path(__file__).resolve()),
            "--peer",
        ],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
    ) as src:
        check(src.stdout.readline().strip() == "ready", "peer")
        run("ip", "link", "add", "iqclient", "type", "veth", "peer", "name", "iqpeer")
        run("ip", "link", "set", "iqpeer", "netns", str(src.pid))
        run("ip", "link", "set", "iqclient", "up")
        run("ip", "addr", "add", "192.0.2.1/24", "dev", "iqclient")
        run("ip", "-6", "addr", "add", "2001:db8:18::1/64", "dev", "iqclient", "nodad")
        src.stdin.write("GO\n")
        src.stdin.flush()
        check(src.stdout.readline().strip() == "bound", "bind")
        sp.run(
            ["nft", "-f", "-"],
            input="""table inet lab18 {
 counter total { }
 counter physical { }
 chain input {
   type filter hook input priority -10; policy accept;
   tcp sport 443 counter name "total"
   tcp sport 443 iifname "iqclient" counter name "physical"
 }
}
""",
            text=True,
            check=True,
        )
        tests()
        src.stdin.close()
        src.wait(3)
    check(len(socket.if_nameindex()) == 1, "unexpected remaining link")


def tests():
    with Scheduler(
        "iqclient", 60618, 95, udp=True, bulk=2048, minimum=0, hold_us=800
    ) as s:
        s.renew("shadow")
        for ip in IP:
            launch("ping", ip)
        a = s.read()
        print("shadow", a)
        assert a["new_tcp"] == 2 and a["shadow"] and a["redirected"] == 0
        s.renew("active")
        for ip in IP:
            launch("ping", ip, 8080)
            launch("ping", ip, 443, 65533)
        assert s.read() == a
        launch("ping")
        assert (
            s.read()["light_bytes"] > a["light_bytes"] and s.read()["redirected"] == 0
        )
        for ip in IP:
            s.renew("active")
            assert launch("udp", ip)
            time.sleep(0.04)
            before = s.read()
            print("active", launch("series", ip))
            initial = s.read()
            assert initial["unopposed"] > before["unopposed"] + (5 << 20)
            assert initial["redirected"] == before["redirected"]
            print("contested", launch("contested", ip))
            assert s.read()["protected_flows"] > initial["protected_flows"]
        b = s.read()
        print("accounting", b)
        fq = s.inspect()
        print("fq", {k: v for k, v in fq.items() if k not in ["options"]})
        assert (
            b["promote"] >= 2 and b["bulk"] >= 2 and b["stream"] >= 2 and b["udp"] >= 64
        )
        assert (
            b["timed"] > 0 and not b["failed"] and fq["bytes"] > 0 and not fq["drops"]
        )
        assert b["time_ns"] <= s.hold_us * 1000 * b["timed"]
        # tc accounts for per-segment headers in a GRO batch.
        chosen = b["bulk_bytes"] - b["unopposed"]
        assert chosen <= fq["bytes"] <= chosen + 120 * fq["packets"]
        assert fq.get("throttled", 0) > 0 and 0 < b["redirected"] < b["bulk_packets"]
        stop = threading.Event()

        def renew():
            while not stop.wait(0.25):
                s.renew("active")

        th = threading.Thread(target=renew, daemon=True)
        th.start()
        try:
            print("mix", launch("mix"))
        finally:
            stop.set()
            th.join()
        c = s.read()
        s.renew("drain")
        launch("contested")
        assert (
            s.read()["redirected"] == c["redirected"]
            and s.read()["new_tcp"] == c["new_tcp"]
        )
        s.renew("active")
        time.sleep(2.75)
        launch("contested")
        assert (
            s.read()["redirected"] == c["redirected"]
            and s.read()["new_tcp"] == c["new_tcp"]
        )
        counters = json.loads(output("nft", "-j", "list", "table", "inet", "lab18"))[
            "nftables"
        ]
        counts = [row["counter"]["bytes"] for row in counters if "counter" in row]
        print("input accounting", counts)
        assert len(counts) == 2 and counts[0] == counts[1] > 32 << 20
    assert "epdata18" not in dict(socket.if_nameindex()).values()
    assert "tcx/" not in output("bpftool", "net", "list")
    print("detached", launch("ping"), flush=True)
    run("ip", "link", "del", "iqclient")


if __name__ == "__main__":
    if "--peer" in sys.argv:
        peer()
    else:
        main()
