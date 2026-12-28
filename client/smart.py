#!/usr/bin/env python3
"""Opt-in public-site calibration for Mihomo. No TLS interception or system changes."""

import argparse
import concurrent.futures as cf
import contextlib
import copy
import hashlib
import http.client
import json
import os
import queue
import secrets
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

import yaml
from decisions import Cache, approved, measure, network_key

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mihomo_rules import rulesets


def port():
    with socket.socket() as t:
        t.bind(("127.0.0.1", 0))
        return t.getsockname()[1]


def plan(src, urls, listen, interface):
    # Construct a new sandbox. In particular, never inherit a TUN, public
    # listener, provider, upstream proxy script, or a user controller.
    allowed = (
        "dns",
        "rules",
        "proxies",
        "proxy-groups",
        "hosts",
        "ipv6",
        "mode",
        "tcp-concurrent",
        "unified-delay",
        "geodata-mode",
        "geo-auto-update",
        "geo-update-interval",
        "geox-url",
        "find-process-mode",
    )
    cfg = copy.deepcopy({k: src[k] for k in allowed if k in src})
    if "rule-providers" in src:
        # Only use shipped URLs and paths. Never run arbitrary provider
        # definitions, external hooks or headers from the profile.
        trusted = rulesets()
        if src["rule-providers"] != trusted:
            raise ValueError("Unexpected rule providers. Refresh the generated profile.")
        cfg["rule-providers"] = trusted
    if cfg["mode"] != "rule" or any(
        x["type"] not in ("anytls", "hysteria2") or x.get("skip-cert-verify")
        for x in cfg["proxies"]
    ):
        raise ValueError("Only the generated, verified TLS profiles are supported.")
    gw = cfg["proxy-groups"][0]["name"]
    if (
        cfg["proxy-groups"][0]["type"] != "select"
        or "Auto" not in cfg["proxy-groups"][0]["proxies"]
    ):
        raise ValueError("Missing gateway selector")
    if interface:
        cfg["interface-name"] = interface
    direct, via, controller = port(), port(), port()
    if len({listen, direct, via, controller}) < 4:
        raise RuntimeError("Port collision. Retry.")
    cfg["mixed-port"] = listen
    cfg["bind-address"] = "127.0.0.1"
    cfg["allow-lan"] = False
    cfg["external-controller"] = "127.0.0.1:" + str(controller)
    cfg["secret"] = secrets.token_urlsafe(32)
    cfg["log-level"] = "warning"
    cfg["profile"] = {"store-selected": False}
    cfg["dns"].pop("listen", None)
    cfg["listeners"] = [
        dict(name="probe-" + str(p), type="mixed", listen="127.0.0.1", port=p, proxy=route)
        for p, route in [(direct, "DIRECT"), (via, gw)]
    ]
    groups = {}
    for url in urls:
        h, _ = approved(url)
        if h in cfg.get("hosts", {}):
            raise ValueError("The gateway cannot be calibrated")
        tag = "opt-" + hashlib.sha256(h.encode()).hexdigest()[:12]
        if h in groups:
            raise ValueError("Use one public check object per hostname")
        groups[h] = tag
        cfg["proxy-groups"].append({"name": tag, "type": "select", "proxies": [gw, "DIRECT"]})
        cfg["rules"].insert(0, f"DOMAIN,{h},{tag}")
    return cfg, groups, gw, (direct, via, controller)


def select(controller, secret, tag, choice):
    c = http.client.HTTPConnection("127.0.0.1", controller, timeout=2)
    try:
        c.request(
            "PUT",
            "/proxies/" + quote(tag, safe=""),
            body=json.dumps({"name": choice}),
            headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"},
        )
        if c.getresponse().status not in (200, 204):
            raise RuntimeError("Local selector update failed")
    finally:
        c.close()


@contextlib.contextmanager
def engine(program, geo, cfg, failures, groups, cache_dir=None):
    with tempfile.TemporaryDirectory(prefix="edge-") as work:
        sync = []
        if "rule-providers" in cfg:
            if cache_dir is not None:
                base = Path(cache_dir) / "rules"
                base.mkdir(parents=True, exist_ok=True, mode=0o700)
                if base.is_symlink():
                    raise ValueError("Unsafe cache directory")
                for rule in rulesets().values():
                    active = Path(work) / rule["path"]
                    cached = base / active.name
                    active.parent.mkdir(exist_ok=True)
                    if cached.is_file() and not cached.is_symlink() and 0 < cached.stat().st_size <= 16 * 1024**2:
                        shutil.copy2(cached, active)
                    sync.append((active, cached))
        else:
            if not geo:
                raise ValueError("Pass --geo for a legacy profile")
            for filename in ("Country.mmdb", "geosite.dat"):
                shutil.copyfile(Path(geo) / filename, Path(work) / filename)
        opts = dict(creationflags=sp.CREATE_NO_WINDOW) if os.name == "nt" else {}
        proc = sp.Popen(
            [str(Path(program).resolve()), "-d", work, "-f", "-"],
            stdin=sp.PIPE,
            stdout=sp.PIPE,
            stderr=sp.STDOUT,
            **opts,
        )

        def monitor():
            for row in proc.stdout:
                # Never store connection logs. Only observe direct dial errors for opted-in hosts.
                if b"level=warning" in row and (b"error" in row or b"failed" in row):
                    for h in groups:
                        if b"--> " + h.encode() + b":" in row and (
                            b"DIRECT" in row or groups[h].encode() in row
                        ):
                            with contextlib.suppress(queue.Full):
                                failures.put_nowait(h)

        t = threading.Thread(target=monitor, daemon=True)
        t.start()
        try:
            proc.stdin.write(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False).encode())
            proc.stdin.close()
            for _ in range(150):
                if proc.poll() is not None:
                    raise RuntimeError("Mihomo exited. Check profile, GeoSite, MMDB and ports.")
                try:
                    with socket.create_connection(("127.0.0.1", cfg["mixed-port"]), 0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("Startup failed")
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=8)
            t.join(timeout=2)
            for src, target in sync:
                if src.is_symlink() or not src.is_file() or not 0 < src.stat().st_size <= 16 * 1024**2:
                    continue
                with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tf:
                    tmp = Path(tf.name)
                try:
                    shutil.copy2(src, tmp)
                    tmp.replace(target)
                finally:
                    tmp.unlink(missing_ok=True)
            proc.stdout.close()


def supervise(proc, cfg, groups, gw, ports, urls, failures, cache, label, once):
    direct, via, controller = ports
    active = {h: False for h in groups}

    def choose(h, use_direct):
        if active[h] != use_direct:
            select(controller, cfg["secret"], groups[h], "DIRECT" if use_direct else gw)
            active[h] = use_direct

    net = network_key(label)
    todo = {}
    next_check = time.monotonic() + 10
    by_host = {approved(u)[0]: u for u in urls}
    # At no point is a user connection waiting on a probe. Native selectors
    # already route new connections through the gateway at cold start.
    with cf.ThreadPoolExecutor(2) as pool:
        while proc.poll() is None:
            if time.monotonic() >= next_check:
                net2 = network_key(label)
                if net != net2:
                    net = net2
                    for h in groups:
                        choose(h, False)
                next_check = time.monotonic() + 10
            now = int(time.time())
            while not failures.empty():
                h = failures.get()
                if active.get(h):
                    choose(h, False)
                    cache.put(cache.key(net, by_host[h]), False, "failure", now)
                    todo.pop(h, None)
            for h, url in by_host.items():
                k = cache.key(net, url)
                if h in todo:
                    f, old_key = todo[h]
                    if not f.done():
                        if active[h] and not cache.get(k, now):
                            choose(h, False)
                        continue
                    del todo[h]
                    if k != old_key:
                        continue
                    yes, why = f.result()
                    ttl = cache.put(k, yes, why, now)
                    choose(h, yes)
                    print(h, "DIRECT" if yes else gw, why, "ttl", ttl, flush=True)
                    continue
                hit = cache.get(k, now)
                if hit:
                    choose(h, bool(hit[0]))
                    if once:
                        print(h, "DIRECT" if hit[0] else gw, "cached", flush=True)
                    elif hit[0] and hit[1] - now <= 45:
                        # Recheck in the background before a positive decision expires.
                        # Keep a still valid selection until a result or a failure.
                        todo[h] = (pool.submit(measure, url, direct, via), k)
                else:
                    choose(h, False)
                    todo[h] = (pool.submit(measure, url, direct, via), k)
            if once and not todo:
                return
            time.sleep(0.2 if todo else 1)
    raise RuntimeError("Core exited")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core", required=True, type=Path)
    p.add_argument("--profile", required=True, type=Path, help="Locally saved trusted Mihomo YAML")
    p.add_argument(
        "--geo", type=Path, help="GeoSite.dat and Country.mmdb directory for legacy profiles"
    )
    p.add_argument(
        "--site",
        action="append",
        required=True,
        help="Approved HTTPS URL, not an authenticated page",
    )
    p.add_argument("--network", default="auto")
    p.add_argument("--listen", type=int, default=17890)
    p.add_argument("--interface")
    p.add_argument("--cache", type=Path, default=Path.cwd() / ".edge-cache" / "routes.sqlite3")
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    if len(a.site) > 16 or not 1024 <= a.listen <= 65535:
        p.error("Choose 1 to 16 HTTPS sites and an unprivileged port")
    with socket.socket() as test:
        test.bind(("127.0.0.1", a.listen))
    cfg, groups, gw, ports = plan(
        yaml.safe_load(a.profile.read_text(encoding="utf8")), a.site, a.listen, a.interface
    )
    failures = queue.Queue(maxsize=64)
    cache = Cache(a.cache)
    try:
        with engine(a.core, a.geo, cfg, failures, groups, a.cache.parent) as proc:
            print("Local mixed proxy 127.0.0.1", a.listen, "system routes unchanged", flush=True)
            supervise(proc, cfg, groups, gw, ports, a.site, failures, cache, a.network, a.once)
    finally:
        cache.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
