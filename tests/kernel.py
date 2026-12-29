"""Run only under sudo unshare --net. Exercises real nft byte quotas."""

import os
import socket
import subprocess as sp
import sys
import tempfile
import json
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import meter as m
import network
from base import dump, put
from firewall import TABLE


def scheduler():
    dev = "qtest"

    def tc(*args):
        return sp.check_output(["tc", "qdisc", "replace", "dev", dev, *args])

    sp.run(
        ["ip", "link", "add", dev, "numtxqueues", "2", "numrxqueues", "2", "type", "dummy"],
        check=True,
    )
    sp.run(["ip", "link", "set", dev, "up"], check=True)
    tc("root", "handle", "2:", "mq")
    for p in ["2:1", "2:2"]:
        tc("parent", p, "fq")
    # A freshly created mq commonly appears as 0: on boot. Inject just that
    # initial display, then use the real kernel for all updates and checks.
    read = sp.check_output

    def first_read(args, *a, **kw):
        if first_read.once:
            first_read.once = False
            queues = json.loads(read(args, *a, **kw))
            for q in queues:
                if q.get("root"):
                    q["handle"] = "0:"
                if "parent" in q:
                    q["parent"] = q["parent"].replace("2:", ":")
            return json.dumps(queues).encode()
        return read(args, *a, **kw)

    first_read.once = True
    with patch.object(network.sp, "check_output", side_effect=first_read):
        network.apply(dict(interface=dev))
    qdisc = read(["tc", "qdisc", "show", "dev", dev], text=True)
    assert (
        "mq 1: root" in qdisc
        and qdisc.count("quantum 1514") == 2
        and qdisc.count("memory_limit 8Mb") == 2
    )
    print("PASS dual-queue scheduling with a simulated kernel-assigned root handle")
    cfg = dict(interface=dev, memory_mib=1024)
    with patch.object(network, "_physical_mib", return_value=1024):
        for previous, rate in [(0, 900), (900, 900), (900, 960), (960, 0)]:
            assert network.set_rate(cfg, rate) == previous
            assert network.queue_status(cfg)["active_mbps"] == rate
        restored = read(["tc", "qdisc", "show", "dev", dev], text=True)
        assert "mq 1: root" in restored and restored.count("memory_limit 8Mb") == 2
        print("PASS pacing, idempotent reapply, rate change and restoration of two queues")



def send(family, n, should_pass, port=49001):
    host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    with (
        socket.socket(family, socket.SOCK_DGRAM) as a,
        socket.socket(family, socket.SOCK_DGRAM) as b,
    ):
        b.bind((host, port))
        b.settimeout(0.1)
        try:
            a.sendto(b"Q" * n, (host, port))
        except PermissionError:
            if should_pass:
                raise
            return
        try:
            pkt, _ = b.recvfrom(n + 1)
            assert len(pkt) == n and should_pass
        except TimeoutError:
            assert not should_pass, "Premature packet drop"


def run():
    if (
        not __debug__
        or os.getuid() != 0
        or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net")
        or {x[1] for x in socket.if_nameindex()} != {"lo"}
    ):
        raise RuntimeError("Run only via sudo bash test.sh --kernel")
    sp.run(["ip", "link", "set", "lo", "up"], check=True)
    scheduler()
    sp.run(["ip", "link", "add", "edge0", "type", "dummy"], check=True)
    sp.run(["ip", "link", "set", "edge0", "up"], check=True)
    cfg = {
        "interface": "edge0",
        "ssh_ports": [22, 2222],
        "test_bytes": 2048,
        "client_bytes": 800_000_000_000,
        "wire_bytes": 1_800_000_000_000,
    }
    with tempfile.TemporaryDirectory() as td:
        m.STATE = Path(td)
        m.LEDGER = m.STATE / "ledger.json"
        m.bootstrap(cfg, True)
        st = m.initialize(cfg)
        assert m.existing() and m.counters()["client"] == 0
        with socket.socket() as ctrl:
            ctrl.bind(("127.0.0.1", 16083))
            ctrl.listen()
            ctrl.settimeout(1)
            probe = "import socket,sys;s=socket.socket();s.settimeout(2);sys.exit(int(s.connect_ex(('127.0.0.1',16083))==0))"
            sp.run(
                ["runuser", "-u", "nobody", "--", "/usr/bin/python3", "-IB", "-c", probe],
                check=True,
                cwd="/",
            )
            with socket.create_connection(ctrl.getsockname(), timeout=2):
                conn, _ = ctrl.accept()
                conn.close()
        print("PASS unprivileged access to loopback controller blocked, root access works")
        m.nft(
            f'insert rule inet {TABLE} output oifname "lo" udp dport 49001 jump from_client\n'
            f'insert rule inet {TABLE} output oifname "lo" udp dport 49002 jump to_client'
        )
        send(socket.AF_INET, 472, True)
        send(socket.AF_INET6, 452, True, 49002)
        v = m.counters()
        assert (v["client"], v["up"], v["down"]) == (1000, 500, 500), v
        send(socket.AF_INET6, 1000, True)
        assert m.counters()["client"] == 2048
        send(socket.AF_INET, 1, False)
        send(socket.AF_INET6, 1, False, 49002)
        send(socket.AF_INET6, 8, True, 49003)
        assert m.counters()["refused"] == 2
        print(
            "PASS exact byte boundary, mixed IPv4/IPv6 and both directions, independent control channel"
        )
        m.seal()
        assert m.initialize(cfg)["phase"] == "trial"
        assert m.counters()["client"] == 2048
        m.seal()
        st = m.reset(cfg, "live", m.month(), dict(client=0, wire=1234), True)
        assert m.counters()["client"] == 0 and m.counters()["wire"] == 1234
        with socket.socket() as listener, socket.socket() as client:
            listener.bind(("127.0.0.1", 16080))
            listener.listen()
            client.settimeout(1)
            client.connect(("127.0.0.1", 16080))
            peer, _ = listener.accept()
            with peer:
                client.sendall(b"x" * 1024)
                assert peer.recv(1024) == b"x" * 1024
                peer.sendall(b"y" * 2048)
                assert client.recv(2048) == b"y" * 2048
        v = m.counters()
        assert v["up"] >= 1024 and v["down"] >= 2048
        print("PASS clean restart, one-time commissioning, loopback TCP metering")
        old = m.counters()
        st = m.reserve(cfg, st, old)
        fresh = m.counters()
        assert (
            fresh["client"] == old["client"] and fresh["grants"]["client"] > old["grants"]["client"]
        )
        m.nft("delete table inet " + TABLE)
        recovered = m.initialize(cfg)
        assert m.counters()["client"] == st["grants"]["client"]
        assert recovered["last"]["client"] >= old["client"]
        print("PASS atomic top-up, conservative recovery after simulated kernel-state loss")
        put(m.LEDGER, dump({**recovered, "pending": True}))
        retry = m.initialize(cfg)
        assert m.counters()["grants"] == retry["last"] == recovered["grants"]
        assert m.needs_credit(m.counters(), retry["caps"])
        recovered = m.reserve(cfg, retry, m.adjusted(m.counters()))
        assert m.counters()["grants"] == recovered["grants"]
        assert m.counters()["client"] == retry["last"]["client"]
        print("PASS one conservative grant on repeated rebuild and verified live top-up")

        put(m.LEDGER, dump({**recovered, "month": "2001-01"}))
        assert m.initialize(cfg)["month"] == m.month()
        assert m.counters()["client"] == 0
        print("PASS UTC month rollover")
        assert m.counters()["wire"] == 0
        with patch.object(m, "counters", side_effect=OSError("interrupted seal")):
            try:
                m.seal()
            except OSError as exc:
                assert str(exc) == "interrupted seal"
            else:
                raise AssertionError("Expected seal interruption")
        assert m.load(m.LEDGER)["sealing"]
        input_list = f"list chain inet {TABLE} input"
        assert "edge-meter-seal" in m.nft(input_list)
        m.block_clients(retry=True)
        assert m.nft(input_list).count("edge-meter-seal") == 1
        m.initialize(cfg)
        assert "edge-meter-seal" not in m.nft(input_list)
        assert m.counters()["client"] == 0
        print("PASS interrupted seal, same kernel, single drop set removed on recovery")
        m.seal()
        st = m.reset(cfg, "live", m.month(), dict(client=0, wire=cfg["wire_bytes"] - 100), True)
        m.nft(
            f'insert rule inet {TABLE} output oifname "lo" udp dport 443 quota name "wire" jump wire_input_limit'
        )
        send(socket.AF_INET6, 52, True, 443)
        assert m.counters()["wire"] == cfg["wire_bytes"]
        send(socket.AF_INET, 5, False, 443)
        send(socket.AF_INET6, 5, False, 443)
        send(socket.AF_INET6, 5, True, 49003)
        print("PASS interface cap stops public 443 independently of the client allowance")


if __name__ == "__main__":
    try:
        run()
    except sp.CalledProcessError as exc:
        print(exc.stderr)
        raise
