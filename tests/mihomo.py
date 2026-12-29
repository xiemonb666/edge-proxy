#!/usr/bin/env python3
"""Offline profile and route checks. Supply a trusted core and existing MRS files."""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import http.client
import http.server
import ipaddress
from itertools import product
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from profiles import make, render
from smart import lifetime


def lab_profile(dual=True, lite=False, private=False):
    # Keep the generated DNS, groups, inline nodes and rules intact. Even an
    # unintended probe should only find loopback endpoints in the lab.
    cfg = make(
        dict(label="Lab", domain="edge.invalid", ipv4="127.0.0.1",
             ipv6="::1" if dual else "", lanes=6, lane_mbps=153),
        lite=lite, private=private,
    )
    # Geo rules can fetch missing databases even while parsing a config.
    cfg["geo-auto-update"] = False
    dns = cfg["dns"]
    fallback = dns.get("fallback-filter", {})
    patterns = [*cfg["rules"], *dns.get("fake-ip-filter", []), *dns.get("nameserver-policy", {})]
    if (any(re.search(r"\b(?:GEOIP|GEOSITE|IP-ASN)[:,]", item, re.I) for item in patterns)
            or (dns.get("fallback") and (fallback.get("geoip", True) or fallback.get("geosite")))):
        raise ValueError("The lab requires local rule sets without geodata downloads")
    for name, provider in cfg["rule-providers"].items():
        path = provider["path"]
        if not re.fullmatch(r"\./rules/[\w-]+\.mrs", path) or provider["format"] != "mrs":
            raise ValueError("Expected a local MRS path under rules/")
        cfg["rule-providers"][name] = dict(type="file", path=path, behavior=provider["behavior"], format="mrs")
    checks = list(cfg["proxy-groups"])
    for provider in cfg.get("proxy-providers", {}).values():
        if provider["type"] != "inline" or "url" in provider:
            raise ValueError("Only inline proxy providers are allowed in the lab")
        checks.append(provider.get("health-check", {}))
    for check in checks:
        if "url" in check:
            check["url"] = "https://127.0.0.1:1/generate_204"
    return cfg


def compile_profiles(command, opts):
    # Only -t may receive these profiles. Never start the actual health checks.
    for dual, lite, private in product((True, False), (False, True), (False, True)):
        cfg = lab_profile(dual, lite, private)
        variant = f"dual={dual} lite={lite} private={private}"
        result = sp.run([*command, "-t"], input=render(cfg).encode(), timeout=15,
                        stdout=sp.PIPE, stderr=sp.STDOUT, **opts)
        if result.returncode:
            error = result.stdout.decode("utf8", "replace").strip()
            raise RuntimeError(f"Profile rejected ({variant})\n{error}")
    print("PASS 8 generated profiles (dual-stack/IPv4, full/lite, standard/private DNS)")


def mixed_port():
    """Probe both listener types before handing a loopback port to Mihomo."""
    attempts = 16
    for attempt in range(attempts):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                # Adjacent dynamic TCP ports can all be excluded for UDP.
                # Try dispersed loopback candidates after the OS suggestions.
                candidate = 0 if attempt < 4 else 20000 + secrets.randbelow(29152)
                tcp.bind(("127.0.0.1", candidate))
                address = tcp.getsockname()
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.bind(address)
                    return address[1]
        except OSError as exc:
            if attempt == attempts - 1:
                raise RuntimeError(
                    f"No shared TCP/UDP port available on 127.0.0.1 after {attempts} attempts ({exc})"
                ) from exc


def fixture():
    cfg = lab_profile()
    cases = {
        "223.5.5.5": "DIRECT", "2400:3200::1": "DIRECT",
        "1.1.1.1": "Lab", "2606:4700:4700::1111": "Lab",
        "192.168.23.42": "DIRECT", "fd00::90": "DIRECT",
        "printer.office.lan": "DIRECT", "nas.branch.home.arpa": "DIRECT",
        # Unknown business domains with synthetic A or AAAA answers.
        "corp-v4.example.net": "DIRECT", "corp-v6.example.net": "DIRECT",
        "abroad.example.net": "Lab", "abroad-v6.example.net": "Lab",
        "www.baidu.com": "DIRECT", "unlisted-small-site.cn": "DIRECT",
        "captive.apple.com": "DIRECT", "www.msftconnecttest.com": "DIRECT",
        "connectivitycheck.gstatic.com": "DIRECT", "ipv6.msftconnecttest.com": "DIRECT",
        "ios.chat.openai.com": "Lab", "api.anthropic.com": "Lab",
        "ws.chatgpt.com": "Lab", "auth.openai.com": "Lab",
        "register.appattest.apple.com": "Lab", "gemini.google.com": "Lab",
        "oauth2.googleapis.com": "Lab", "challenges.cloudflare.com": "Lab",
        "accounts.google.com": "Lab", "router.huggingface.co": "Lab",
        "api-inference.huggingface.co": "Lab", "voice.chatgpt.com": "Lab",
        "antigravity.google": "Lab", "comments.example.net": "Lab", "redis.io": "Lab",
        "github.com": "Lab", "huggingface.co": "Lab", "registry.npmjs.org": "Lab",
        "bucket.storage.googleapis.com": "Lab",
        # Former platform-specific routes should use the ordinary gateway.
        "www.youtube.com": "Lab", "rr1---sn-lab.googlevideo.com": "Lab", "video.twimg.com": "Lab",
        "us.aws.cdn.hf.co": "Download", "cdn-lfs.hf.co": "Download", "codeload.github.com": "Download",
        "files.pythonhosted.org": "Download",
        "cas-bridge.xethub.hf.co": "Download", "dl.google.com": "DIRECT",
        "release-assets.githubusercontent.com": "Download",
        "download.visualstudio.microsoft.com": "DIRECT",
        "vscode.download.prss.microsoft.com": "DIRECT",
        "download.docker.com": "Download", "download-cdn.jetbrains.com": "Download",
        "deb.debian.org": "Download", "static.rust-lang.org": "Download",
        "transfer.xethub-eu.hf.co": "Download", "github-cloud.s3.amazonaws.com": "Download",
        "api.github.com": "Lab", "production.cloudfront.docker.com": "Download",
    }
    hosts = {
        "corp-v4.example.net": "223.5.5.5", "corp-v6.example.net": "2400:3200::1",
        "abroad.example.net": "1.1.1.1", "abroad-v6.example.net": "2606:4700:4700::1111",
        # A static answer is distinct from a connection made to an IP literal.
        "api-inference.huggingface.co": "223.5.5.5", "dl.google.com": "2400:3200::1",
    }
    for name in cases:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            hosts.setdefault(name, "192.0.2.69")
    # There is no usable outbound. A policy mistake must still terminate locally.
    groups = [{"name": "Test-" + name, "type": "select", "proxies": ["REJECT"]}
              for name in sorted(set(cases.values()))]
    rules = []
    for line in cfg["rules"]:
        fields = line.split(",")
        idx = -2 if fields[-1] == "no-resolve" else -1
        if fields[idx] not in cases.values():
            raise ValueError("Unexpected outbound")
        fields[idx] = "Test-" + fields[idx]
        rules.append(",".join(fields))
    app = {
        "mixed-port": mixed_port(), "log-level": "info", "mode": "rule",
        "bind-address": "127.0.0.1", "allow-lan": False, "ipv6": True,
        "tun": {"enable": False}, "dns": {"enable": False}, "geo-auto-update": False,
        "hosts": hosts, "rule-providers": cfg["rule-providers"], "rules": rules,
        "proxies": [], "proxy-groups": groups,
    }
    return app, cases


def exercise(port, cases, rows):
    # Bound the number of short-lived loopback connections in one run.
    if len(cases) > 57:
        raise ValueError("Use a small representative set. Do not exhaust ephemeral ports.")
    seen = {}
    for h in cases:
        dest = ("[" + h + "]" if ":" in h else h) + ":443"
        with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
            conn.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n".encode("ascii"))
            try:
                conn.shutdown(socket.SHUT_WR)
                conn.recv(128)
            except ConnectionError:
                pass
    until = time.monotonic() + 3
    while len(seen) < len(cases) and time.monotonic() < until:
        try:
            row = rows.get(timeout=0.12)
        except queue.Empty:
            continue
        match = re.search(r"--> (\S+):443 match .+? using Test-([\w-]+)", row)
        if match:
            seen[match[1].strip("[]")] = match[2]
    errors = [(h, expected, seen.get(h)) for h, expected in cases.items() if seen.get(h) != expected]
    if errors:
        raise RuntimeError(f"Missing or different route decisions {errors}")
    print("PASS", len(cases), "local rule decisions", dict(Counter(seen.values())))


@contextmanager
def running(command, opts, cfg):
    proc = sp.Popen(command, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT, **opts)
    rows = queue.Queue(maxsize=256)
    startup = []

    def collect():
        for row in proc.stdout:
            if len(startup) < 16:
                startup.append(row.decode("utf8", "replace").strip()[:175])
            if b"using Test-" in row and not rows.full():
                rows.put_nowait(row.decode("utf8", "replace"))

    thread = threading.Thread(target=collect, daemon=True)
    try:
        thread.start()
        with lifetime(proc):
            proc.stdin.write(render(cfg).encode())
            proc.stdin.close()
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("Core exited before accepting local tests")
                try:
                    with socket.create_connection(("127.0.0.1", cfg["mixed-port"]), timeout=.1):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("Core did not start\n" + "\n".join(startup))
            yield rows
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)
        thread.join(2)
        proc.stdout.close()
        if not proc.stdin.closed:
            proc.stdin.close()


def fallback_profile(dual, lite, healthy, ports, *, parallel=False):
    """Keep the real selection graph. Only one TCP candidate can reach loopback."""
    original = lab_profile(dual, lite)
    providers = original["proxy-providers"]
    standby = providers["Standby"]
    if healthy not in {n["name"] for n in standby["payload"] if n["type"] == "anytls"}:
        raise ValueError("Expected a generated TCP standby")
    if parallel:
        if lite:
            raise ValueError("The lite profile has no mode selector")
        selector = next(g for g in original["proxy-groups"] if g["name"] == "Transfer mode")
        if selector["proxies"] != ["On demand", "Parallel"]:
            raise ValueError("Unexpected transfer mode choices")
        selector["proxies"].reverse()
    targets = ("Lab", "Download", "Adaptive transfer")
    if len(set(ports)) != 3 or len(ports) != 3 or not all(0 < p < 65536 for p in ports):
        raise ValueError("Expected three distinct test ports")
    url = f"http://127.0.0.1:{ports[0]}/health"
    for group in original["proxy-groups"]:
        if "url" in group:
            group["url"] = url
    for provider in providers.values():
        check = provider["health-check"]
        if "url" in check:
            check["url"] = url
        provider["payload"] = [
            {"name": n["name"], "type": "direct" if provider is standby and n["name"] == healthy else "reject"}
            for n in provider["payload"]
        ]
    return {
        "mixed-port": mixed_port(), "mode": "rule", "bind-address": "127.0.0.1",
        "allow-lan": False, "geo-auto-update": False, "tun": {"enable": False},
        "dns": {"enable": False}, "find-process-mode": "off",
        "proxies": [{"name": n["name"], "type": "reject"} for n in original["proxies"]],
        "proxy-groups": original["proxy-groups"], "proxy-providers": providers,
        "rules": [
            f"AND,((IP-CIDR,127.0.0.1/32,no-resolve),(DST-PORT,{port})),{name}"
            for port, name in zip(ports, targets, strict=True)
        ] + ["MATCH,REJECT"],
    }


def exercise_fallback(start):
    # Network access is limited to three local origins. No TLS secrets, public
    # endpoints or system routes are needed to verify the group decisions.
    token = secrets.token_bytes(16)
    checked = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_HEAD(self):
            if self.path == "/health":
                checked.set()
            self.send_response(204 if self.path == "/health" else 404)
            self.end_headers()

        def do_GET(self):
            if self.path != "/payload":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(token)))
            self.end_headers()
            self.wfile.write(token)

    class Origin(http.server.ThreadingHTTPServer):
        request_queue_size = 32

    def available(entrance, port):
        conn = http.client.HTTPConnection("127.0.0.1", entrance, timeout=1)
        try:
            conn.set_tunnel("127.0.0.1", port)
            conn.request("GET", "/payload")
            with conn.getresponse() as response:
                return response.status == 200 and response.read(len(token) + 1) == token
        except (OSError, http.client.HTTPException):
            return False
        finally:
            conn.close()

    count = 0
    with ExitStack() as stack:
        ports = []
        for _ in range(3):
            server = stack.enter_context(Origin(("127.0.0.1", 0), Handler))
            worker = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
            worker.start()
            stack.callback(worker.join, 2)
            stack.callback(server.shutdown)
            ports.append(server.server_port)
        for dual, tcp in product((False, True), ("Standby 1", "Standby 2")):
            for lite, parallel in ((True, False), (False, False), (False, True)):
                cfg = fallback_profile(dual, lite, tcp, ports, parallel=parallel)
                checked.clear()
                with start(cfg):
                    pending = set(ports)
                    until = time.monotonic() + 6
                    while pending and time.monotonic() < until:
                        time.sleep(.08)
                        pending = {p for p in pending if not available(cfg["mixed-port"], p)}
                    if pending or not checked.wait(1):
                        raise RuntimeError(f"Failed local fallback {dual=} {lite=} {parallel=} {tcp=} {pending=}")
                    count += len(ports)
    print("PASS", count, "loopback fallback connections using synthetic transports")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core", type=Path, required=True)
    p.add_argument("--rules", type=Path, required=True)
    p.add_argument("--compile-only", action="store_true", help="Run only -t checks, without a listener")
    p.add_argument("--dns", action="store_true", help="Also check resolver policies on loopback")
    p.add_argument("--failover", action="store_true", help="Check TCP backup selection on loopback")
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="edge-check-") as directory:
        tmp = Path(directory)
        (tmp / "rules").mkdir()
        for provider in lab_profile()["rule-providers"].values():
            dst = tmp / provider["path"]
            original = args.rules / dst.name
            if (not original.is_file() or original.is_symlink()
                    or not 0 < original.stat().st_size <= 16 * 1024**2):
                raise ValueError("Missing or unsafe rule file " + dst.name)
            shutil.copyfile(original, dst)
        # CLASH_CONFIG_STRING takes precedence over stdin in Mihomo.
        opts = {"env": {k: v for k, v in os.environ.items()
                        if not k.upper().startswith(("CLASH_", "MIHOMO_"))}}
        if os.name == "nt":
            opts["creationflags"] = sp.CREATE_NO_WINDOW
        command = [str(args.core.resolve(strict=True)), "-d", str(tmp), "-f", "-"]
        compile_profiles(command, opts)
        if args.compile_only:
            return
        cfg, cases = fixture()
        with running(command, opts, cfg) as rows:
            exercise(cfg["mixed-port"], cases, rows)
        if args.failover:
            exercise_fallback(lambda cfg: running(command, opts, cfg))
        if args.dns:
            from dns_fixture import exercise_dns
            for private, fake in product((False, True), repeat=2):
                exercise_dns(lab_profile(private=private), fixture()[0], mixed_port, private, fake,
                             lambda data: running(command, opts, data))


if __name__ == "__main__":
    main()
