#!/usr/bin/env python3
"""Offline rule smoke test. Pass a trusted core and a directory of existing MRS files."""

import argparse
from collections import Counter
import ipaddress
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "client")]
from profiles import make
from smart import lifetime


def fixture():
    cfg = make(
        dict(label="Lab", domain="edge.example.org", ipv4="192.0.2.40",
             ipv6="2001:db8::40", lanes=6, lane_mbps=153)
    )
    cases = {
        "223.5.5.5": "DIRECT", "2400:3200::1": "DIRECT",
        "1.1.1.1": "Lab", "2606:4700:4700::1111": "Lab",
        "192.168.23.42": "DIRECT", "fd00::90": "DIRECT",
        "corp-v4.example.net": "DIRECT", "corp-v6.example.net": "DIRECT",
        "abroad.example.net": "Lab", "www.baidu.com": "DIRECT",
        "unlisted-small-site.cn": "DIRECT", "ios.chat.openai.com": "Lab",
        "ws.chatgpt.com": "Lab", "auth.openai.com": "Lab",
        "register.appattest.apple.com": "Lab", "captive.apple.com": "DIRECT",
        "www.msftconnecttest.com": "DIRECT", "gemini.google.com": "Lab",
        "accounts.google.com": "Lab", "router.huggingface.co": "Lab",
        "huggingface.co": "Download", "files.pythonhosted.org": "Download",
    }
    hosts = {
        "corp-v4.example.net": "223.5.5.5", "corp-v6.example.net": "2400:3200::1",
        "abroad.example.net": "1.1.1.1",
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
    providers = {k: dict(type="file", path=v["path"], behavior=v["behavior"], format="mrs")
                 for k, v in cfg["rule-providers"].items()}
    with socket.socket() as port:
        port.bind(("127.0.0.1", 0))
        mixed = port.getsockname()[1]
    app = {
        "mixed-port": mixed, "log-level": "info", "mode": "rule",
        "bind-address": "127.0.0.1", "allow-lan": False, "ipv6": True,
        "tun": {"enable": False}, "dns": {"enable": False}, "geo-auto-update": False,
        "hosts": hosts, "rule-providers": providers, "rules": rules,
        "proxies": [], "proxy-groups": groups,
    }
    return app, cases


def exercise(port, cases, rows):
    if len(cases) > 48:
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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core", type=Path, required=True)
    p.add_argument("--rules", type=Path, required=True)
    args = p.parse_args()
    cfg, cases = fixture()
    with tempfile.TemporaryDirectory(prefix="edge-check-") as directory:
        tmp = Path(directory)
        (tmp / "rules").mkdir()
        for provider in cfg["rule-providers"].values():
            dst = tmp / provider["path"]
            original = args.rules / dst.name
            if (not original.is_file() or original.is_symlink()
                    or not 0 < original.stat().st_size <= 16 * 1024**2):
                raise ValueError("Missing or unsafe rule file " + dst.name)
            shutil.copyfile(original, dst)
        opts = dict(creationflags=sp.CREATE_NO_WINDOW) if os.name == "nt" else {}
        proc = sp.Popen([str(args.core.resolve(strict=True)), "-d", str(tmp), "-f", "-"],
                        stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT, **opts)
        rows = queue.Queue(maxsize=256)

        def collect():
            for row in proc.stdout:
                if b"using Test-" in row and not rows.full():
                    rows.put_nowait(row.decode("utf8", "replace"))

        thread = threading.Thread(target=collect, daemon=True)
        try:
            thread.start()
            with lifetime(proc):
                proc.stdin.write(yaml.safe_dump(cfg, allow_unicode=True).encode())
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
                    raise TimeoutError("Core did not start")
                exercise(cfg["mixed-port"], cases, rows)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)
            thread.join(2)
            proc.stdout.close()
            if not proc.stdin.closed:
                proc.stdin.close()


if __name__ == "__main__":
    main()
