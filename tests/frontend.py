"""Disposable network namespace, disposable certificates. No live credentials."""

import http.client
import grp
import os
import json
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import meter
from generate import credentials, rendered
import transport
import privacy

CFG = dict(
    domain="speed.example.org",
    label="Gateway",
    ipv4="192.0.2.2",
    ipv6="2001:db8::2",
    interface="edge0",
    ssh_ports=[22],
    lanes=6,
    lane_mbps=153,
    client_bytes=800000000000,
    wire_bytes=1800000000000,
    test_bytes=200000000000,
    cert_chain="/test/chain",
    cert_key="/test/key",
)


def run():
    transport.isolate()
    sp.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        os.umask(0o077)
        auth = credentials()
        members = {f"device{i}": credentials() for i in range(12)} if "--multi" in sys.argv else {}
        use_ech = "--ech" in sys.argv
        if use_ech:
            os.chown(d, 0, grp.getgrnam("haproxy").gr_gid)
            d.chmod(0o2710)
            secret = privacy.generate_key(CFG["domain"])
            CFG.update(privacy.context(CFG, secret))
            (d / "ech.pem").write_bytes(secret)
            (d / "hostname").write_text(CFG["domain"])
            (d / "dispatch").write_text(privacy.dispatch(auth,members))
        assets, front, sb = rendered(CFG, auth, members)
        if use_ech:
            for val in assets.values():
                if isinstance(val, str):
                    assert not any(x in val for x in CFG["_ech_private"][1:-1])
            assert CFG["_ech_public"] in assets["profile.yaml"]
            assert CFG["_ech_public"] in assets["lite.yaml"]
            assert "ECH CONFIGS" in assets["native.json"]
            front = front.replace("/run/edge-tls/", str(d) + "/").replace("/run/haproxy/edge-meter.sock", str(d) + "/admin.sock")
            front = front.replace("/run/haproxy/edge-", str(d) + "/edge-")
        for file, data in assets.items():
            (d / file).write_bytes(data if isinstance(data, bytes) else data.encode())
        sp.run(
            [
                "openssl",
                "req",
                "-nodes",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                d / "privkey.pem",
                "-out",
                d / "fullchain.pem",
                "-subj",
                "/CN=" + CFG["domain"],
                "-addext",
                "subjectAltName=DNS:" + CFG["domain"],
                "-days",
                "1",
            ],
            check=True,
            stderr=sp.DEVNULL,
        )
        (d / "tls.pem").write_bytes(
            (d / "fullchain.pem").read_bytes() + (d / "privkey.pem").read_bytes()
        )
        if members:
            sb = json.dumps(transport.local_fixture(json.loads(sb)))
        (d / "server.json").write_text(sb.replace("/etc/edge-proxy-tls/", str(d) + "/"))
        meter.SOCK = str(d / "admin.sock")
        meter.ETC = d
        (d / "haproxy.cfg").write_text(
            front.replace("/etc/edge-proxy/", str(d) + "/").replace(
                "/run/haproxy/edge-meter.sock", meter.SOCK
            )
        )
        for fname in ["server.json", "mixed.json", "native.json"]:
            sp.run(["sing-box", "check", "-c", d / fname], check=True)
        sp.run(["haproxy", "-c", "-f", d / "haproxy.cfg"], check=True)
        tls = None
        if use_ech:
            tls = sp.Popen([os.environ.get("EDGE_TLS_BINARY", str(privacy.BIN)), "-listen", d / "in.sock",
                            "-tls", d])
            for i in range(100):
                if (d / "in.sock").is_socket():
                    break
                assert tls.poll() is None
                time.sleep(.01)
        proc = sp.Popen(["haproxy", "-db", "-f", d / "haproxy.cfg"])
        backend = sp.Popen(["sing-box", "run", "-c", d / "server.json"])
        try:
            time.sleep(0.45)
            assert proc.poll() is None and backend.poll() is None
            meter.push({"up": 147, "down": 8800877777, "caps": {"client": 800000000000}})

            def get(path, agent="curl", code=200, host=CFG["domain"], ip="127.0.0.1"):
                ctx = ssl.create_default_context(cafile=str(d / "fullchain.pem"))
                c = http.client.HTTPSConnection(CFG["domain"], timeout=4, context=ctx)
                c._create_connection = lambda *a, **k: socket.create_connection(
                    (ip, 443), timeout=3
                )
                c.request(
                    "GET", path, headers={"User-Agent": agent, "Host": host, "Connection": "close"}
                )
                resp = c.getresponse()
                b = resp.read()
                c.close()
                assert resp.status == code, (code, resp.status)
                info = resp.headers.get("Subscription-Userinfo")
                if len(path) > 35 and code == 200:
                    assert (
                        info == "upload=147; download=8800877777; total=800000000000; expire=0"
                    ), info
                    assert resp.headers.get("Cache-Control") == "private, no-store"
                else:
                    assert info is None and not any(v.encode() in b for v in auth.values())
                return b

            path = "/" + auth["TOKEN"]
            assert get("/").startswith(b"<!doctype")
            get("/nearly-right", code=404)
            get(path, host="other.example.org", code=404)
            get(path + "x", code=404, ip="::1")
            variants = [
                ("clash-verge", "", "profile.yaml"),
                ("sing-box", "", "native.json"),
                ("SFA/1.14", "", "native.json"),
                ("Shadowrocket", "", "urls.txt"),
                ("curl", "?format=mixed", "mixed.json"),
                ("curl", "?format=lite", "lite.yaml"),
                ("Clash Mi", "?format=private", "private.yaml"),
                ("sing-box", "?format=private-lite", "private-lite.yaml"),
                ("sing-box", "?format=clash", "profile.yaml"),
                ("curl", "?format=singbox", "native.json"),
                ("curl", "?format=uri", "urls.txt"),
            ]
            for agent, suffix, file in variants:
                b = get(path + suffix, agent, ip="::1" if suffix else "127.0.0.1")
                assert b == (d / file).read_bytes(), file
            print(
                f"PASS disposable TLS, {len(variants)} formats / agents, both IP families, private headers, invalid host + token"
            )
            for idx, entry in members.items():
                suffix = "/" + entry["TOKEN"]
                member_variants = [
                    ("clash", "", "profile.yaml"),
                    ("SFI/1.14", "", "native.json"),
                    ("curl", "?format=uri", "urls.txt"),
                    ("curl", "?format=mixed", "mixed.json"),
                    ("clash", "?format=lite", "lite.yaml"),
                    ("SFI/1.14", "?format=private", "private.yaml"),
                    ("clash", "?format=private-lite", "private-lite.yaml"),
                ]
                for agent, fmt, key in member_variants:
                    content = get(suffix + fmt, agent)
                    assert (
                        content == assets["device-" + idx + "." + key]
                        if isinstance(assets["device-" + idx + "." + key], bytes)
                        else content == assets["device-" + idx + "." + key].encode()
                    )
                    assert auth["HY"].encode() not in content and auth["AT"].encode() not in content
            if members:
                print(f"PASS {len(members)} isolated member profiles and {len(member_variants)} representations per user")
                transport.prove(CFG, d, members)
        finally:
            for p in (backend, proc, tls):
                if p is None:
                    continue
                if p.poll() is None:
                    p.terminate()
                p.wait(4)


if __name__ == "__main__":
    run()
