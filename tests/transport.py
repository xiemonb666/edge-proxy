"""Reproducible 12-identity, 60-stream loopback test in an empty network namespace."""

import concurrent.futures as cf
import contextlib
import http.client
import http.server
import json
import os
import socket
import subprocess as sp
import threading
import time
from pathlib import Path

from generate import credentials
from profiles import native
import telemetry

PORT = 49183
DATA = os.urandom(32768)


def isolate():
    if (
        not __debug__
        or os.geteuid() != 0
        or os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net")
        or {name for _, name in socket.if_nameindex()} != {"lo"}
    ):
        raise RuntimeError("Use sudo bash test.sh --kernel in the project directory")


class Origin(http.server.ThreadingHTTPServer):
    request_queue_size = 128


class Response(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        self.wfile.write(DATA)

    def log_message(self, *args):
        pass


def local_fixture(server):
    isolate()
    # This single test-only exception points to the local fixed response below.
    # The namespace has no external link or route. Never alter a live file.
    rules = server["route"]["rules"]
    rules[:0] = [
        {**rule, "ip_cidr": "127.0.0.1/32", "port": PORT} for rule in rules if "auth_user" in rule
    ]
    return server


def prove(cfg, directory, members):
    isolate()
    assert len(members) == 12
    dialers = []
    listeners = []
    routes = []
    addresses = ("HY4", "HY6", "AT4", "AT6")
    for i, auth in enumerate([*members.values(), credentials(), credentials()]):
        tag = addresses[i % 4] if i < 12 else ("AT4" if i == 12 else "HY6")
        node = next(x for x in native(cfg, auth, False)["outbounds"] if x["tag"] == tag)
        node["tag"] = "node-" + str(i)
        node["server"] = "127.0.0.1" if tag[-1] == "4" else "::1"
        node["tls"]["certificate_path"] = str(directory / "fullchain.pem")
        dialers.append(node)
        listeners.append(
            dict(type="mixed", tag="user-" + str(i), listen="127.0.0.1", listen_port=49195 + i)
        )
        routes.append(dict(inbound=listeners[-1]["tag"], outbound=node["tag"]))
    settings = dict(
        log={"disabled": True},
        inbounds=listeners,
        outbounds=dialers,
        route=dict(rules=routes),
    )
    profile = Path(directory, "local-clients.json")
    profile.write_text(json.dumps(settings))
    sp.run(["sing-box", "check", "-c", profile], check=True)
    with Origin(("127.0.0.1", PORT), Response) as origin, contextlib.ExitStack() as cleanup:
        worker = threading.Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        cleanup.callback(worker.join, 1)
        cleanup.callback(origin.shutdown)
        client = sp.Popen(["sing-box", "run", "-c", profile])
        cleanup.callback(client.wait, 5)
        cleanup.callback(client.terminate)
        for _ in range(80):
            assert client.poll() is None
            try:
                with socket.create_connection(("127.0.0.1", 49195), 0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Test client did not start")

        def get(i, start=None):
            if start is not None:
                start.wait(timeout=12)
            c = http.client.HTTPConnection("127.0.0.1", 49195 + i, timeout=6)
            try:
                c.set_tunnel("127.0.0.1", PORT)
                c.request("GET", "/")
                response = c.getresponse()
                return response.status == 200 and response.read() == DATA
            except (OSError, http.client.HTTPException):
                return False
            finally:
                c.close()

        with cf.ThreadPoolExecutor(60) as pool:
            assert all(list(pool.map(get, range(12)))), "One or more transports failed"
            with contextlib.ExitStack() as stack:
                held = []
                for i in range(12):
                    handle = http.client.HTTPConnection("127.0.0.1", 49195 + i, timeout=6)
                    stack.callback(handle.close)
                    handle.set_tunnel("127.0.0.1", PORT)
                    handle.connect()
                    handle.send(b"GET / HTTP/1.1\r\n")
                    held.append(handle)
                time.sleep(0.5)
                stats = telemetry.sessions(Path(directory) / "server.json")
                assert set(stats["accounts"]) == set(members) and stats["unknown"] == 0, stats
                assert stats["hysteria2"] == 6 and stats["anytls"] == 6, stats
                assert "example.org" not in json.dumps(stats)
                for handle in held:
                    handle.send(b"Host: test.invalid\r\nConnection: close\r\n\r\n")
                    with http.client.HTTPResponse(handle.sock) as response:
                        response.begin()
                        assert response.status == 200 and response.read() == DATA
                print(
                    "PASS active credentials measured from twelve held streams without recording target metadata"
                )
            barrier = threading.Barrier(60)
            batch = [pool.submit(get, i % 12, barrier) for i in range(60)]
            done = sum(job.result(timeout=22) for job in batch)
            assert done == 60, f"{done}/60 requests passed"
            assert not any(list(pool.map(get, (12, 13)))), "Unauthorized data received"
            assert get(0) and get(2), "Service unavailable after unauthenticated requests"
        print("PASS 12 distinct identities, 60/60 loopback transfers, dual-stack HY2 + AnyTLS")
        print("PASS invalid credentials for both transports denied, legitimate paths still live")
