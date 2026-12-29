#!/usr/bin/env python3
"""Opt-in public-site calibration for Mihomo. No TLS interception or system changes."""

import argparse
import concurrent.futures as cf
import contextlib
import copy
import hashlib
import http.client
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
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
from profiles import AUTH_RESOURCES, BULK, INTERACTIVE, make

CHECK_INTERVAL = 10
PROBE_GAP = 5
ACTIVE_WINDOW = 300
REFRESH_AHEAD = 45


def port():
    with socket.socket() as t:
        t.bind(("127.0.0.1", 0))
        return t.getsockname()[1]


def _matches(value, template):
    # YAML booleans, integers and floats must not compare interchangeably.
    if type(value) is not type(template):
        return False
    if isinstance(template, dict):
        return value.keys() == template.keys() and all(
            _matches(value[k], v) for k, v in template.items()
        )
    if isinstance(template, list):
        return len(value) == len(template) and all(
            _matches(v, t) for v, t in zip(value, template)
        )
    return value == template


def _inline_routes(src, gw):
    # Rebuild the entire pool and its consumers. Comparing lanes with a
    # supplied Adaptive node alone would trust hooks copied into both.
    try:
        lanes = src["proxy-providers"]["DLPool"]["payload"]
        if not isinstance(lanes, list) or not 2 <= len(lanes) <= 10:
            raise ValueError
        down = lanes[0].get("down")
        if down is not None and not re.fullmatch(r"(?:[1-9][0-9]{0,2}|1000) Mbps", down):
            raise ValueError
        nodes = {n["type"]: n for n in src["proxies"]}
        hy = nodes["hysteria2"]
        domain = hy["sni"]
        addresses = src["hosts"][domain]
        ip4, ip6 = addresses if isinstance(addresses, list) else (addresses, "")
        ech = hy.get("ech-opts", {}).get("config", "")
        passwords = {kind: node["password"] for kind, node in nodes.items()}
        if not isinstance(ech, str) or not isinstance(ip6, str) or not all(
            isinstance(x, str) and x for x in (domain, ip4, *passwords.values())
        ):
            raise ValueError
        ipaddress.IPv4Address(ip4)
        if isinstance(addresses, list):
            ipaddress.IPv6Address(ip6)
        settings = dict(
            label=gw, domain=domain, ipv4=ip4, ipv6=ip6, _ech_public=ech,
            lanes=len(lanes), lane_mbps=int(down.split()[0]) if down else 0,
        )
        # Provider names only select a local template. Verify the complete
        # provider bodies, including the shared TCP check and both targets.
        legacy_pool = "Standby" not in src["proxy-providers"]
        standby = src["proxy-providers"].get("Standby", {})
        cached = (isinstance(standby, dict) and isinstance(standby.get("health-check"), dict)
                  and standby["health-check"].get("interval") == 12)
        if down and not legacy_pool and not cached:
            flows = src["proxy-providers"]["AutoPool"]["payload"]
            if not isinstance(flows, list) or not 2 <= len(flows) <= len(lanes):
                raise ValueError
            speed = flows[0].get("down")
            if speed is not None:
                if not re.fullmatch(r"(?:[1-9][0-9]{0,2}|1000) Mbps", speed):
                    raise ValueError
                settings.update(pool_lanes=len(flows), pool_mbps=int(speed.split()[0]))
        expected = make(settings, lite=down is None, _legacy=legacy_pool, _v132=cached)
        payload = [node for p in expected["proxy-providers"].values() for node in p["payload"]]
        for node in expected["proxies"] + payload:
            node["password"] = passwords[node["type"]]
        routes = {k: expected[k] for k in ("proxies", "proxy-groups", "proxy-providers")}
        for key in ("proxies", "proxy-providers"):
            if not _matches(src[key], routes[key]):
                raise ValueError
        if _matches(src["proxy-groups"], routes["proxy-groups"]):
            return routes
        if not legacy_pool:
            # Upgrade only a complete 1.4.0 dual-stack template. Compare a
            # separate copy, retaining the current locally generated ranking
            # and leaving the user's source and live controller untouched.
            if ip6 and not cached:
                prior = copy.deepcopy(routes["proxy-groups"])
                rank = next(g for g in prior if g["name"] == "Low latency")
                rank.update(interval=90, timeout=2700, tolerance=15)
                if _matches(src["proxy-groups"], prior):
                    return routes
            raise ValueError

        # Rebuild exact cached templates from trusted defaults. Never accept
        # arbitrary intervals, extra targets or a mixture of release fields.
        shared = copy.deepcopy(routes["proxy-groups"])
        if ip6:
            for group in shared:
                if group["type"] == "fallback":
                    group["proxies"][1] = "AnyTLS · Dual"
            if _matches(src["proxy-groups"], shared):
                return {**routes, "proxy-groups": shared}
        for ranking, download in ((300, 300), (20, 12)):
            legacy = copy.deepcopy(shared)
            for group in legacy:
                if group["name"] == "Auto":
                    group["proxies"].remove("AnyTLS · Dual")
                    group["interval"] = 300
                elif group["name"] == "Low latency":
                    group["interval"] = ranking
                elif group["name"] in ("Adaptive transfer", "Fast transfer"):
                    group["interval"] = download
            if _matches(src["proxy-groups"], legacy):
                return {**routes, "proxy-groups": legacy}
        raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("Unexpected proxy pool. Refresh the generated profile.") from None


def _check_legacy(nodes, groups):
    from graphlib import CycleError, TopologicalSorter

    # Older profiles list the individual lanes. Do not treat a missing
    # provider as permission to load other group sources or dialer hooks.
    node_keys = {
        "name", "type", "server", "port", "sni", "password", "udp", "skip-cert-verify",
        "alpn", "ip-version", "ech-opts", "client-fingerprint", "idle-session-check-interval",
        "idle-session-timeout", "min-idle-session", "handshake-timeout", "down",
    }
    group_keys = {
        "name", "type", "proxies", "strategy", "tolerance", "url", "expected-status",
        "interval", "timeout", "max-failed-times", "lazy",
    }
    for node in nodes:
        if node.keys() - node_keys:
            raise ValueError("Unexpected legacy proxy options")
        if "ech-opts" in node:
            ech = node["ech-opts"]
            if (
                not isinstance(ech, dict)
                or ech.keys() != {"enable", "config"}
                or ech["enable"] is not True
                or not isinstance(ech["config"], str)
                or not ech["config"]
            ):
                raise ValueError("Unexpected legacy ECH options")
    names = set()
    for item in nodes + groups:
        name = item.get("name")
        if (
            not isinstance(name, str) or not name.strip() or name in names
            or name.upper() in ("DIRECT", "REJECT", "PASS", "GLOBAL")
        ):
            raise ValueError("Invalid or duplicate legacy proxy name")
        names.add(name)
    edges, primary, referenced = {}, {}, set()
    for group in groups:
        refs = group.get("proxies")
        if (
            group.keys() - group_keys
            or group.get("type") not in ("select", "fallback", "url-test", "load-balance")
            or not isinstance(refs, list) or not refs
            or any(not isinstance(key, str) or key not in names for key in refs)
            or len(set(refs)) != len(refs)
        ):
            raise ValueError("Unexpected legacy proxy group")
        edges[group["name"]] = refs
        primary[group["name"]] = refs[:1] if group["type"] in ("select", "fallback") else refs
        referenced.update(refs)

    # Both historical layouts have two roots. Check every branch for cycles,
    # including dormant manual choices, before expanding the primary paths.
    gateway = groups[0]["name"]
    if gateway == "Download" or "Download" not in edges or names - referenced != {gateway, "Download"}:
        raise ValueError("Unexpected legacy route roots")
    try:
        order = tuple(TopologicalSorter(edges).static_order())
    except CycleError:
        raise ValueError("Cyclic legacy proxy group") from None
    # v1.1 selected Parallel directly. Later explicit profiles selected an
    # adaptive session. Both shared TCP backups with browsing, never primaries.
    owner = {gateway: gateway, "Download": "Download"}
    for name in reversed(order):
        if name in owner:
            for target in primary.get(name, ()):
                if owner.setdefault(target, owner[name]) != owner[name]:
                    raise ValueError("Overlapping legacy primary routes")


def plan(src, urls, listen, interface):
    # Construct a new sandbox. In particular, never inherit a TUN, public
    # listener, arbitrary provider, upstream proxy script, or a user controller.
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
        if not _matches(src["rule-providers"], trusted):
            raise ValueError("Unexpected rule providers. Refresh the generated profile.")
        cfg["rule-providers"] = trusted
    if (
        cfg.get("mode") != "rule"
        or not isinstance(cfg.get("proxies"), list)
        or not cfg["proxies"]
        or any(
            not isinstance(x, dict)
            or x.get("type") not in ("anytls", "hysteria2")
            or x.get("skip-cert-verify") is not False
            for x in cfg["proxies"]
        )
    ):
        raise ValueError("Only the generated, verified TLS profiles are supported.")
    selectors = cfg.get("proxy-groups")
    if not isinstance(selectors, list) or not selectors or not all(
        isinstance(group, dict) for group in selectors
    ):
        raise ValueError("Missing gateway selector")
    gw = selectors[0].get("name")
    if (
        selectors[0].get("type") != "select"
        or not isinstance(selectors[0].get("proxies"), list)
        or "Auto" not in selectors[0]["proxies"]
        or not isinstance(gw, str)
        or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,26}", gw)
        or gw.upper() in ("DIRECT", "REJECT", "PASS", "GLOBAL")
        or cfg["rules"][-1:] != [f"MATCH,{gw}"]
    ):
        raise ValueError("Missing gateway selector")
    if "proxy-providers" in src:
        cfg.update(_inline_routes(src, gw))
    else:
        _check_legacy(cfg["proxies"], selectors)
    routes = cfg["proxies"] + cfg["proxy-groups"]
    occupied = {route["name"] for route in routes}
    if len(occupied) != len(routes):
        raise ValueError("Duplicate proxy or group name")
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
    # Mixed origins are no longer bulk routes. Do not probe private or
    # signed objects on their parent sites when an old profile is imported.
    protected = set(INTERACTIVE + AUTH_RESOURCES + BULK)
    protected.update(("huggingface.co", "hf.co", "huggingfaceusercontent.com",
                      "github.com", "githubusercontent.com", "storage.googleapis.com",
                      "registry.npmjs.org", "registry-1.docker.io"))
    protected.update(host.lower() for host in cfg.get("hosts", {}))
    for rule in cfg["rules"]:
        kind, target, *_ = rule.split(",")
        if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            protected.add(target.lower())
    for url in urls:
        h, _ = approved(url)
        if any(h == domain or h.endswith("." + domain) for domain in protected):
            raise ValueError("Cannot calibrate a gateway, protected service or explicit route")
        if h in groups:
            raise ValueError("Use one public check object per hostname")
        base = "opt-" + hashlib.sha256(h.encode()).hexdigest()[:12]
        tag, suffix = base, 2
        while tag in occupied:
            tag = f"{base}-{suffix}"
            suffix += 1
        occupied.add(tag)
        groups[h] = tag
        cfg["proxy-groups"].append({"name": tag, "type": "select", "proxies": [gw, "DIRECT"]})
    if not 1 <= len(groups) <= 16:
        raise ValueError("Choose 1 to 16 HTTPS sites")
    # Only substitute a selector at a branch that would already choose the gateway.
    # Preserve all earlier LAN, country, explicit service and download rules.
    rules = []
    for rule in cfg["rules"]:
        if rule in (f"RULE-SET,SitesWorld,{gw}", f"MATCH,{gw}"):
            world = ",(RULE-SET,SitesWorld)" if rule.startswith("RULE-SET,") else ""
            for h, tag in groups.items():
                rules.append(f"AND,((DOMAIN,{h}),(NETWORK,TCP),(DST-PORT,443){world}),{tag}")
        rules.append(rule)
    cfg["rules"] = rules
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


def _observe(stream, groups, failures, activity):
    # Parse and discard each row. Only bounded queues of approved hostnames
    # survive this function. The two probe listeners bypass the opt-* groups.
    targets = [(b"--> " + h.encode() + b":443 ", tag.encode(), h) for h, tag in groups.items()]
    for row in stream:
        if b"[TCP]" not in row or b":443 " not in row:
            continue
        failed = b"level=warning" in row and (b"error" in row or b"failed" in row)
        used = activity is not None and b"level=info" in row and b" using " in row
        if not (failed or used):
            continue
        for destination, tag, h in targets:
            if destination not in row:
                continue
            with contextlib.suppress(queue.Full):
                if failed and (tag in row or b"dial DIRECT " in row):
                    failures.put_nowait(h)
                elif used and b" using " + tag + b"[" in row:
                    activity.put_nowait(h)
            break


@contextlib.contextmanager
def lifetime(proc):
    """On Windows, closing the console must not orphan a core holding credentials."""
    if os.name != "nt":
        yield
        return
    import ctypes as ct
    from ctypes import wintypes as wt

    class Basic(ct.Structure):
        _fields_ = [
            ("per_process_time", ct.c_longlong), ("per_job_time", ct.c_longlong),
            ("flags", wt.DWORD), ("min_memory", ct.c_size_t), ("max_memory", ct.c_size_t),
            ("active", wt.DWORD), ("affinity", ct.c_size_t),
            ("priority", wt.DWORD), ("schedule", wt.DWORD),
        ]

    class Extended(ct.Structure):
        _fields_ = [("limits", Basic), ("io", ct.c_ulonglong * 6), ("memory", ct.c_size_t * 4)]

    dll = ct.WinDLL("kernel32", use_last_error=True)
    new = dll.CreateJobObjectW
    new.argtypes, new.restype = [wt.LPVOID, wt.LPCWSTR], wt.HANDLE
    configure = dll.SetInformationJobObject
    configure.argtypes = [wt.HANDLE, ct.c_int, wt.LPVOID, wt.DWORD]
    assign = dll.AssignProcessToJobObject
    assign.argtypes = [wt.HANDLE, wt.HANDLE]
    close = dll.CloseHandle
    close.argtypes = [wt.HANDLE]
    handle = new(None, None)
    if not handle:
        raise ct.WinError(ct.get_last_error())
    try:
        limits = Extended()
        limits.limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not configure(handle, 9, ct.byref(limits), ct.sizeof(limits)):
            raise ct.WinError(ct.get_last_error())
        if not assign(handle, int(proc._handle)):
            raise ct.WinError(ct.get_last_error())
        yield
    finally:
        close(handle)


@contextlib.contextmanager
def engine(program, geo, cfg, failures, groups, cache_dir=None, activity=None):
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
                    if (
                        cached.is_file()
                        and not cached.is_symlink()
                        and 0 < cached.stat().st_size <= 16 * 1024**2
                    ):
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

        t = threading.Thread(
            target=_observe, args=(proc.stdout, groups, failures, activity), daemon=True
        )
        t.start()
        try:
            with lifetime(proc):
                runtime = {**cfg, "log-level": "info"} if activity is not None else cfg
                proc.stdin.write(yaml.safe_dump(runtime, allow_unicode=True, sort_keys=False).encode())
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
            if not proc.stdin.closed:
                proc.stdin.close()
            proc.wait(timeout=8)
            t.join(timeout=2)
            for src, target in sync:
                if (
                    src.is_symlink()
                    or not src.is_file()
                    or not 0 < src.stat().st_size <= 16 * 1024**2
                ):
                    continue
                with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tf:
                    tmp = Path(tf.name)
                try:
                    shutil.copy2(src, tmp)
                    tmp.replace(target)
                finally:
                    tmp.unlink(missing_ok=True)
            proc.stdout.close()


def _events(events):
    # A busy log stream must never postpone failure processing or cache expiry.
    if events is not None:
        for _ in range(64):
            try:
                yield events.get_nowait()
            except queue.Empty:
                return


class SelectorError(RuntimeError):
    """A controller request failed, possibly after applying the change."""


def _hold_gateway(proc, active, choose, cache, stale):
    """Stop calibration for this run. Keep forwarding even if rollback fails."""
    with contextlib.suppress(OSError):
        print(
            "Calibration stopped. Selectors may remain DIRECT until gateway recovery succeeds.",
            file=sys.stderr, flush=True,
        )
    retry_at, delay = time.monotonic(), 1
    while True:
        if retry_at is not None and time.monotonic() >= retry_at:
            # One unreachable selector must not prevent restoring its peers.
            for h in active:
                with contextlib.suppress(SelectorError):
                    choose(h, False)
            # A transient write lock can outlast the controller outage. Keep
            # retrying the deletion even after every selector is back on the gateway.
            if stale:
                with contextlib.suppress(sqlite3.DatabaseError):
                    cache.invalidate_direct(stale)
                    stale = ()
            if not stale and all(state is False for state in active.values()):
                retry_at = None
                with contextlib.suppress(OSError):
                    print(
                        "Gateway restored. Restart to resume calibration.",
                        file=sys.stderr, flush=True,
                    )
            else:
                retry_at = time.monotonic() + delay
                delay = min(30, delay * 2)
        time.sleep(1)
        if proc.poll() is not None:
            return


def supervise(proc, cfg, groups, gw, ports, urls, failures, cache, label, once, activity=None):
    direct, via, controller = ports
    urls = tuple(urls)
    by_host = {approved(url)[0]: url for url in urls}
    if len(by_host) != len(urls) or by_host.keys() != groups.keys():
        raise ValueError("Expected exactly one check object per selector")
    active = {h: False for h in groups}
    # Never share positive decisions between different gateway endpoints or NICs.
    endpoints = [
        (n.get("type"), n["server"], n["port"], n.get("sni")) for n in cfg.get("proxies", [])
    ]
    scope = json.dumps(
        [label, cfg.get("interface-name"), cfg.get("ipv6"), endpoints, cfg.get("hosts", {})],
        sort_keys=True,
    )

    def choose(h, use_direct):
        if active[h] != use_direct:
            # A lost response doesn't mean the PUT was rejected. Never skip
            # rollback on the strength of the previous acknowledged state.
            active[h] = None
            try:
                select(controller, cfg["secret"], groups[h], "DIRECT" if use_direct else gw)
            except (OSError, http.client.HTTPException, RuntimeError) as exc:
                raise SelectorError("Local selector update failed") from exc
            active[h] = use_direct

    def keys(network):
        if network is None:
            return {}
        return {h: cache.key(network, url) for h, url in by_host.items()}

    net = network_key(scope)
    if net is None:
        print("No usable network identity. Keeping the original rules.", flush=True)
    current = keys(net)
    switching = ()
    recent = {}
    printed = set()
    next_check = time.monotonic() + CHECK_INTERVAL
    next_probe = 0
    pending = None

    def drain_failures(now):
        for h in set(_events(failures)):
            if h not in current:
                continue
            probing = pending is not None and pending[0] == h and not pending[1].is_set()
            if active[h] or probing:
                if probing:
                    pending[1].set()
                choose(h, False)
                cache.put(current[h], False, "failure", now)
                recent.pop(h, None)

    # A single background job owns at most one parallel direct/gateway pair.
    # Never queue additional hosts behind it, even when all 16 entries are cold.
    with cf.ThreadPoolExecutor(1) as pool:
        try:
            while proc.poll() is None:
                ready = pending is not None and pending[2].done()
                if ready or time.monotonic() >= next_check:
                    # Recheck before publishing a result, even inside the 10 s poll interval.
                    new = network_key(scope)
                    next_check = time.monotonic() + CHECK_INTERVAL
                    if net != new:
                        if pending:
                            pending[1].set()
                        # Remember both sides even if the very first rollback
                        # loses its acknowledgement or SQLite is busy.
                        incoming = keys(new)
                        switching = (*current.values(), *incoming.values())
                        for h in groups:
                            choose(h, False)
                        cache.invalidate_direct(switching)
                        net, current, switching = new, incoming, ()
                        recent.clear()
                        printed.clear()
                        list(_events(activity))
                        list(_events(failures))
                now = int(time.time())
                tick = time.monotonic()
                drain_failures(now)
                for h in _events(activity):
                    if h in current:
                        recent[h] = [*recent.get(h, [])[-1:], tick]
                if ready:
                    h, cancel, future = pending
                    if not cancel.is_set():
                        try:
                            yes, why = future.result()
                        except Exception:
                            # A failed probe must not stop the local forwarding process.
                            yes, why = False, "failure"
                        drain_failures(now)
                        if time.monotonic() >= next_check:
                            continue
                        if not cancel.is_set():
                            yes = yes is True and why == "fast"
                            ttl = cache.put(current[h], yes, why, now)
                            choose(h, yes)
                            print(h, "DIRECT" if yes else gw, why, "ttl", ttl, flush=True)
                            printed.add(h)
                    pending = None

                missing = False
                hits = cache.get_many(current.values(), now) if len(current) > 1 else None
                for h, key in current.items():
                    hit = cache.get(key, now) if hits is None else hits.get(key)
                    if hits is not None and hit and hit[0] and not active[h]:
                        # A prior controller update may have stalled since the batch read.
                        hit = cache.get(key, int(time.time()))
                    # A slow batch must yield to the network check, including in --once.
                    if time.monotonic() >= next_check:
                        break
                    # Expiry applies even during a slow recheck. A dial failure can
                    # still veto that job after the selector has already reverted.
                    choose(h, bool(hit and hit[0]))
                    if hit and once and h not in printed:
                        print(h, "DIRECT" if hit[0] else gw, "cached", flush=True)
                        printed.add(h)
                    if hit and (once or not hit[0] or hit[1] - now > REFRESH_AHEAD):
                        continue
                    if activity is not None and not once:
                        seen = recent.get(h, [])
                        if len(seen) < 2 or tick - seen[0] > ACTIVE_WINDOW:
                            continue
                    missing = True
                    if pending is None and next_probe <= time.monotonic() < next_check:
                        cancel = threading.Event()
                        job = pool.submit(measure, by_host[h], direct, via, cancel)
                        pending = (h, cancel, job)
                        next_probe = time.monotonic() + PROBE_GAP
                if time.monotonic() >= next_check:
                    continue
                if once and not pending and not missing:
                    return
                time.sleep(0.2 if pending else 1)
        except (SelectorError, sqlite3.DatabaseError, KeyboardInterrupt) as exc:
            interrupted = isinstance(exc, KeyboardInterrupt)
            # Preserve the warm cache on normal exit. An interrupted network
            # change still needs to revoke both sets of approvals.
            if interrupted and not switching:
                raise
            if pending:
                pending[1].set()
            # A failed rollback or a failed negative write can leave an old
            # DIRECT approval in the database for the next process.
            stale = switching or tuple(current.values())
            if once or interrupted:
                with contextlib.suppress(sqlite3.DatabaseError):
                    cache.invalidate_direct(stale)
                raise
            _hold_gateway(proc, active, choose, cache, stale)
        finally:
            if pending:
                pending[1].set()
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
        help="Public static HTTPS object (up to 8 KiB) on a dedicated host you allow direct",
    )
    p.add_argument("--network", default="auto")
    p.add_argument("--listen", type=int, default=17890)
    p.add_argument("--interface")
    p.add_argument("--cache", type=Path, default=Path.cwd() / ".edge-cache" / "routes.sqlite3")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Check all listed hosts once and exit")
    mode.add_argument(
        "--active-only",
        action="store_true",
        help="Probe only after two matching TCP connections in the last five minutes",
    )
    a = p.parse_args()
    if len(a.site) > 16 or not 1024 <= a.listen <= 65535:
        p.error("Choose 1 to 16 HTTPS sites and an unprivileged port")
    with socket.socket() as test:
        test.bind(("127.0.0.1", a.listen))
    cfg, groups, gw, ports = plan(
        yaml.safe_load(a.profile.read_text(encoding="utf8")), a.site, a.listen, a.interface
    )
    failures = queue.Queue(maxsize=64)
    activity = queue.Queue(maxsize=64) if a.active_only else None
    try:
        cache = Cache(a.cache)
    except (OSError, sqlite3.DatabaseError):
        if a.once:
            raise
        print("Calibration cache unavailable. Keeping the original rules.", file=sys.stderr)
        cache = None
    try:
        cache_dir = a.cache.parent if cache is not None else None
        with engine(a.core, a.geo, cfg, failures, groups, cache_dir, activity) as proc:
            print("Local mixed proxy 127.0.0.1", a.listen, "system routes unchanged", flush=True)
            if cache is None:
                proc.wait()
                raise RuntimeError("Core exited")
            supervise(
                proc, cfg, groups, gw, ports, a.site, failures, cache, a.network, a.once, activity
            )
    finally:
        if cache is not None:
            cache.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
