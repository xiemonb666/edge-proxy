#!/usr/bin/python3 -I
"""Root console. Secrets are only printed by the explicit link command."""

import fcntl
import grp
import os
import json
import secrets
import socket
import re
import subprocess as sp
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import meter
import release
import certificates
import privacy
from base import CONFIG, CREDS, ETC, dump, load, put
from generate import credentials, device_id, rendered, validate

TLS = Path("/etc/edge-proxy-tls")
DEVICES = ETC / "devices.json"
SB = Path("/etc/sing-box/config.json")
HA = Path("/etc/haproxy/haproxy.cfg")
PROXY_UNITS = ("sing-box", "edge-tls", "haproxy")


def cmd(*args):
    r = sp.run(args, text=True, capture_output=True, timeout=60)
    if r.returncode:
        detail = re.sub(r"[\w_-]{36,}", "[redacted]", r.stderr.strip())[:460]
        raise RuntimeError(f"{args[0]} failed ({r.returncode}) {detail}")
    return r.stdout


def check():
    cmd(privacy.BIN, "-check")
    cmd("runuser", "-u", "sing-box", "--", "sing-box", "check", "-c", SB)
    cmd("haproxy", "-c", "-q", "-f", HA)
    for name in ("native.json", "mixed.json"):
        cmd("sing-box", "check", "-c", ETC / name)


def service(op="reload-or-restart"):
    for unit in PROXY_UNITS:
        cmd("systemctl", op, unit)
    time.sleep(1)
    for unit in ("edge-meter", *PROXY_UNITS):
        cmd("systemctl", "is-active", "--quiet", unit)
    certificates.require_live(validate(load(CONFIG)))
    sync_usage()


def sync_usage():
    # Usage headers are refreshed by the meter every few seconds. Brief
    # socket unavailability must not initiate a transport restart.
    for delay in (0, 0.1, 0.2, 0.4, 0.8):
        if delay:
            time.sleep(delay)
        try:
            meter.push(meter.publish(meter.counters(), load(meter.LEDGER)))
            return True
        except OSError:
            continue
    print("Live usage headers pending meter sync", file=sys.stderr)
    return False


def certificate_update(cfg):
    changes = verified_chain(cfg)
    if all(p.is_file() and p.read_bytes() == data for p, data in changes.items()):
        try:
            for unit in PROXY_UNITS:
                cmd("systemctl", "is-active", "--quiet", unit)
            certificates.require_live(cfg)
            print("Certificate already current")
            return
        except RuntimeError:
            pass
    replace(changes)


def verified_chain(cfg):
    chain = Path(cfg["cert_chain"])
    key = Path(cfg["cert_key"])
    cmd("openssl", "verify", "-verify_hostname", cfg["domain"], "-untrusted", chain, chain)
    cmd("openssl", "x509", "-in", chain, "-checkend", "3600", "-noout")
    if cmd("openssl", "x509", "-in", chain, "-pubkey", "-noout") != cmd(
        "openssl", "pkey", "-in", key, "-pubout"
    ):
        raise ValueError("Key does not match certificate")
    cert = chain.read_bytes()
    private = key.read_bytes()
    return {
        TLS / "fullchain.pem": cert,
        TLS / "privkey.pem": private,
        ETC / "tls.pem": cert + b"\n" + private,
    }


def replace(updates, start=True, restart=False):
    gid = grp.getgrnam("sing-box").gr_gid
    before = {p: (p.read_bytes(), p.stat()) if p.exists() else None for p in updates}
    active = False
    try:
        for p, b in updates.items():
            if b is None:
                p.unlink(missing_ok=True)
                continue
            shared = p == SB or p.parent == TLS
            put(p, b, 0o640 if shared else 0o600, gid if shared else None)
        check()
        if start:
            active = True
            service("restart" if restart else "reload-or-restart")
    except BaseException:
        for p, v in before.items():
            if v is None:
                p.unlink(missing_ok=True)
            else:
                put(p, v[0], v[1].st_mode & 0o777, v[1].st_gid)
        if active and all(p.exists() for p in (SB, HA)):
            for unit in PROXY_UNITS:
                sp.run(["systemctl", "restart", unit], check=False)
        raise


def devices():
    return load(DEVICES) if DEVICES.exists() else {}


def require_idle_tcp():
    # "ss" is local to the host. Never print the other end of the connection.
    if cmd("ss", "-Htn", "state", "established", "( sport = :443 or sport = :16080 )").strip():
        raise RuntimeError("Active TCP connections. Retry the profile refresh when idle.")


def require_quiet_link(cfg):
    """Explicit drain mode only. Refuse active transfers and unreliable counters."""
    from telemetry import nic

    previous = nic(cfg["interface"])
    for _ in range(5):
        time.sleep(1)
        sample = nic(cfg["interface"])
        changes = [sample[key] - previous[key] for key in ("rx_bytes", "tx_bytes")]
        if min(changes) < 0 or sum(changes) > 64 * 1024:
            raise RuntimeError("Traffic too high or counters reset. Retry later.")
        previous = sample
    lines = cmd("ss", "-Htn", "state", "established", "( sport = :443 or sport = :16080 )")
    # With an explicit state selector ss usually omits the state column.
    queued = 0
    for line in lines.splitlines():
        pair = line.split()
        if pair and pair[0] == "ESTAB":
            pair = pair[1:]
        if len(pair) < 4 or not all(x.isdecimal() for x in pair[:2]):
            raise RuntimeError("Cannot read TCP queues")
        queued += int(pair[0]) + int(pair[1])
    if queued > 32 * 1024:
        raise RuntimeError("TCP queues are busy. Retry later.")


def web_pid():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        s.connect(meter.SOCK)
        s.sendall(b"show info\n")
        s.shutdown(socket.SHUT_WR)
        response = b"".join(iter(lambda: s.recv(4096), b""))
    m = re.search(rb"^Pid: ([0-9]+)\r?$", response, re.M)
    if not m:
        raise RuntimeError("HAProxy worker not identified")
    return int(m[1])


def wait_web(old_pid):
    for delay in (0, 0.05, 0.1, 0.2, 0.4, 0.8, 1.6):
        if delay:
            time.sleep(delay)
        try:
            if web_pid() != old_pid:
                return
        except (OSError, RuntimeError):
            pass
    raise RuntimeError("HAProxy worker did not change")


def web_boundary(config):
    head, separator, web = config.partition("\nfrontend web\n")
    if not separator or re.search(r"^[^ #\t\r\n]", web, re.M):
        raise RuntimeError("Unexpected web configuration structure")
    listeners = tuple(line.strip() for line in web.splitlines()
                      if line.strip().startswith(("bind ", "mode ")))
    if not listeners:
        raise RuntimeError("No web listener")
    return head, listeners


def refresh_web(cfg, updates, *, drain=False):
    """Reload the web frontend only, leaving credentials, transports and quotas untouched."""
    expected = json.loads(updates.pop(SB))
    actual = load(SB)
    api = actual["experimental"]["clash_api"]
    expected["experimental"]["clash_api"]["secret"] = api["secret"]
    if expected != actual:
        raise RuntimeError("Transport configuration differs. Cannot use a profiles-only refresh")
    if web_boundary(HA.read_text(encoding="utf8")) != web_boundary(updates[HA]):
        raise RuntimeError("Listener or transport change requires a full upgrade")
    updates.pop(ETC / "usage.map")
    for path in (privacy.HOST, privacy.KEY, privacy.DISPATCH, CREDS, DEVICES,
                 TLS / "fullchain.pem", TLS / "privkey.pem", ETC / "tls.pem"):
        value = updates.pop(path)
        if path in (CREDS, DEVICES):
            ok = load(path) == json.loads(value)
        else:
            ok = path.read_bytes() == (value.encode() if isinstance(value, str) else value)
        if not ok:
            raise RuntimeError("Identity or certificate differs. Refresh aborted")
    changed = {}
    old = {}
    for path, value in updates.items():
        if path.is_symlink() or (path != HA and path.parent != ETC):
            raise RuntimeError("Unsafe web configuration path")
        before = path.read_bytes() if path.exists() else None
        data = value.encode() if isinstance(value, str) else value
        if before != data:
            changed[path] = data
            old[path] = before
    if not changed:
        return False

    def write(items):
        for path, data in items.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                put(path, data)

    def reload_web(pid):
        cmd("systemctl", "reload", "haproxy")
        if pid is not None:
            wait_web(pid)
        certificates.require_live(cfg)
        sync_usage()

    def guard():
        if drain:
            require_quiet_link(cfg)
        else:
            require_idle_tcp()

    guard()
    loading = False
    try:
        write(changed)
        check()
        pid = web_pid()
        guard()
        loading = True
        reload_web(pid)
    except BaseException:
        write(old)
        if loading:
            try:
                current_pid = web_pid()
            except (OSError, RuntimeError):
                current_pid = None
            reload_web(current_pid)
        raise
    return True


def clean_devices(updates, previous):
    # Remove only known generated files, including the old v1.1 names.
    for name in previous:
        stem = "device-" + device_id(name)
        for suffix in ("profile.yaml", "lite.yaml", "private.yaml", "private-lite.yaml",
                       "native.json", "mixed.json", "urls.txt"):
            for sep in (".", "-"):
                old = ETC / (stem + sep + suffix)
                if old.exists():
                    updates.setdefault(old, None)


def apply(cfg, new=False, start=True, members=None, hard=False, distribution=None, web_only=False,
          before_write=None, drain=False, persist_pool=False):
    if persist_pool:
        current = load(CONFIG)
        if (not web_only or any(k not in ("pool_lanes", "pool_mbps")
                and cfg.get(k) != current.get(k) for k in cfg.keys() | current.keys())):
            raise ValueError("Only download calibration can be changed")
    if drain and not web_only:
        raise ValueError("Drain is limited to profiles-only refresh")
    if web_only and (new or hard or members is not None or not start or not CREDS.is_file()
                     or not privacy.KEY.is_file()):
        raise ValueError("Profiles-only refresh requires an unchanged installation")
    auth = credentials() if new or not CREDS.exists() else load(CREDS)
    if members is None:
        members = devices()
    if new:
        members = {name: credentials() for name in members}
    if privacy.KEY.exists() and not new:
        key = privacy.KEY.read_bytes()
    else:
        key = privacy.generate_key(cfg["domain"])
    secured = privacy.context(cfg, key)
    assets, front, sb = rendered(secured, auth, members)
    updates = {ETC / file: data for file, data in assets.items()}
    updates[privacy.KEY] = key
    updates[privacy.HOST] = cfg["domain"] + "\n"
    updates[privacy.DISPATCH] = privacy.dispatch(auth, members)
    if distribution is None:
        distribution = load(release.DIST) if release.DIST.is_file() else {}
    if distribution:
        if new:
            distribution = {"key": secrets.token_urlsafe(32)}
        files, delivery, _ = release.share(cfg, distribution["key"])
        anchor = '    http-request return status 404 content-type text/plain string "Not found" unless personal'
        if front.count(anchor) != 1:
            raise RuntimeError("Missing installer route marker")
        front = front.replace(anchor, delivery + "\n" + anchor)
        updates.update({ETC / f: d for f, d in files.items()})
    updates[release.DIST] = dump(distribution) if distribution else None
    for path in ETC.glob("release-*"):
        if path not in updates:
            updates[path] = None
    updates[DEVICES] = dump(members)
    clean_devices(updates, devices())
    updates.update(verified_chain(cfg))
    updates.update({SB: sb, HA: front, CREDS: dump(auth)})
    if web_only:
        if persist_pool:
            updates[CONFIG] = dump(cfg)
        return refresh_web(cfg, updates, drain=drain)
    if before_write is not None:
        for p in updates:
            before_write(p)
    replace(updates, start, new or hard)


def usage():
    state = load(meter.LEDGER)
    data = meter.publish(meter.counters(), state, False)

    def row(label, k):
        u = data[k]
        limit = data["caps"][k]
        print(
            f"{label:<10} {u / 1e9:10.4f} / {limit / 1e9:.0f} GB    left {max(limit - u, 0) / 1e9:.4f} GB    {100 * u / limit:.2f}%"
        )

    print("UTC", data["month"], data["phase"], "1 GB = 1,000,000,000 bytes")
    row("Client", "client")
    print("  Upload %.4f GB    Download %.4f GB" % (data["up"] / 1e9, data["down"] / 1e9))
    row("Interface", "wire")
    if state["phase"] == "trial":
        print("Commissioning. Normal allowance has not started.")
    print(
        "Interface includes the initial host baseline and public traffic. Check provider billing separately."
    )
    if data["client"] >= data["caps"]["client"]:
        print("Client quota exhausted. SSH remains available.")
    if data["wire"] >= data["caps"]["wire"]:
        print("Interface safety stop. Public 443 blocked. SSH remains available.")
    return data


def distribution_action(cfg, args):
    arg = args[0] if args else "verified"
    state = load(release.DIST) if release.DIST.is_file() else {}
    if arg == "disable":
        if state:
            apply(cfg, distribution={}, web_only=True)
        print("安装包分发已关闭。")
        return
    if arg in ("enable", "rotate"):
        if not state or arg == "rotate":
            state = {"key": secrets.token_urlsafe(32)}
            apply(cfg, distribution=state, web_only=True)
        print("安装包分发已启用。运行 sudo proxyctl installer verified 查看校验命令。")
        return
    if arg not in ("url", "verified"):
        raise ValueError("installer [enable|verified|url|rotate|disable]")
    if not state:
        raise RuntimeError("未启用分发。使用 sudo proxyctl installer enable 开启。")
    print(release.command(cfg, state["key"], pinned=arg == "verified"))


def link(cfg, fmt, entry=None):
    if fmt not in ("auto", "clash", "singbox", "mixed", "lite", "private", "private-lite", "uri"):
        raise ValueError("Unknown format")
    print(
        "https://"
        + cfg["domain"]
        + "/"
        + (entry or load(CREDS))["TOKEN"]
        + ("" if fmt == "auto" else "?format=" + fmt)
    )


def device(cfg, args):
    members = devices()
    if args == ["list"]:
        print("Owner +", len(members), "other device(s). Shared quota.")
        for k in sorted(members):
            print(k)
        return
    if len(args) < 2:
        raise ValueError("device list | add NAME | link NAME [FORMAT] | revoke NAME")
    verb, name = args[:2]
    name = device_id(name)
    if verb == "add":
        if name in members:
            raise ValueError("Device already exists")
        members[name] = credentials()
        apply(cfg, members=members)
        print("Added. Read the individual subscription with sudo proxyctl device link " + name)
    elif name not in members:
        raise ValueError("Unknown device")
    elif verb == "link":
        link(cfg, args[2] if len(args) > 2 else "auto", members[name])
    elif verb == "revoke":
        if (
            input("Revoking this device restarts both transports. Type REVOKE to continue: ")
            != "REVOKE"
        ):
            sys.exit("Cancelled")
        del members[name]
        apply(cfg, members=members, hard=True)
        print("Revoked", name)
    else:
        raise ValueError("Unknown device action")


def status(cfg, details):
    for unit in ("edge-meter", *PROXY_UNITS, "vnstat"):
        print(
            f"{unit:13s}",
            sp.run(["systemctl", "is-active", unit], text=True, capture_output=True).stdout.strip(),
        )
    print("TCP:", Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip())
    print(cmd("openssl", "x509", "-enddate", "-noout", "-in", TLS / "fullchain.pem").strip())
    values = usage()
    if details:
        nic = cfg["interface"]
        print(cmd("tc", "-s", "qdisc", "show", "dev", nic).strip())
        print("Cumulative device counters. Compare deltas between runs.")
        for line in cmd("ethtool", "-S", nic).splitlines():
            if "allowance_" in line:
                print(line.strip())
        for f in ("snmp", "snmp6"):
            for line in Path("/proc/net", f).read_text().splitlines():
                if line.startswith("Udp:") or (line.startswith("Udp6") and "Errors" in line):
                    print(line)
        print(
            "Packets:",
            {k: values.get(k, 0) for k in ("refused", "rate_drop", "invalid", "private_block")},
        )
        print(cmd("free", "-h"))
        for k in ("edge-meter", *PROXY_UNITS):
            print(
                k,
                cmd(
                    "systemctl",
                    "show",
                    k,
                    "-p",
                    "MemoryCurrent",
                    "-p",
                    "TasksCurrent",
                    "-p",
                    "NRestarts",
                ).strip(),
            )


def manage_pool(cfg, args):
    """Edit the generated download pool and settings in one web transaction."""
    if not args:
        print(json.dumps({k: cfg.get(k, 0) for k in ("pool_lanes", "pool_mbps")}))
        return
    drain = args[-1] == "--drain"
    if drain:
        args = args[:-1]
    updated = dict(cfg)
    if args == ["auto"]:
        for k in ("pool_lanes", "pool_mbps"):
            updated.pop(k, None)
    elif len(args) == 2 and all(re.fullmatch(r"[1-9][0-9]{0,3}", v) for v in args):
        updated.update(pool_lanes=int(args[0]), pool_mbps=int(args[1]))
    else:
        raise ValueError("pool [auto | LANES MBPS_PER_LANE] [--drain]")
    validate(updated)
    if cfg == updated:
        print("Download pool unchanged")
        return
    apply(updated, web_only=True, drain=drain, persist_pool=True)
    print("Download pool saved. Refresh the existing full subscription on each client.")


def manage_queue(cfg, args):
    import network

    if not args:
        print(json.dumps(network.queue_status(cfg)))
        return
    if len(args) != 1 or not re.fullmatch(r"off|[1-9][0-9]{1,3}", args[0]):
        raise ValueError("queue [off|50..2000]")
    mbps = 0 if args[0] == "off" else int(args[0])
    updated = validate({**cfg, "queue_mbps": mbps})
    require_quiet_link(cfg)
    previous = network.set_rate(cfg, mbps)
    try:
        put(CONFIG, dump(updated))
    except BaseException:
        try:
            network.set_rate(cfg, previous)
        finally:
            if load(CONFIG) != cfg:
                put(CONFIG, dump(cfg))
        raise
    print(json.dumps(network.queue_status(updated)))


def main():
    if os.geteuid():
        sys.exit("Use sudo proxyctl")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o077)
    action = sys.argv[1] if len(sys.argv) > 1 else "panel"
    if action in ("panel", "dashboard", "stats"):
        import dashboard

        dashboard.main(validate(load(CONFIG)), sys.argv[2:], snapshot=action == "stats")
        return
    if action == "tls-check":
        import sitecheck

        if sys.argv[2:] not in ([], ["--json"]):
            raise ValueError("tls-check [--json]")
        if not sitecheck.report(structured=bool(sys.argv[2:])):
            raise SystemExit(1)
        return
    if action == "renew":
        # ACME deploy hooks run proxyctl cert, so never hold the admin lock here.
        certificates.renew(validate(load(CONFIG)))
        return
    if action == "certificate":
        print(json.dumps(certificates.status(validate(load(CONFIG))), ensure_ascii=False, indent=2))
        return
    if action == "perf" and sys.argv[2:]:
        from telemetry import sample_perf

        if len(sys.argv) != 4 or sys.argv[2] != "--sample" or not re.fullmatch(
            r"[0-9]{1,3}", sys.argv[3]
        ):
            raise ValueError("perf --sample SECONDS (5..120)")
        print(json.dumps(sample_perf(load(CONFIG)["interface"], int(sys.argv[3])), indent=2))
        return
    if action == "help":
        print(
            "sudo proxyctl  status | traffic | perf | check | refresh [--drain] | restart | link [auto|clash|lite|private|private-lite|singbox|mixed|uri] | rotate | cert | apply"
        )
        print("sudo proxyctl device  list | add NAME | link NAME [FORMAT] | revoke NAME")
        print("sudo proxyctl  panel | stats [--json] | certificate | renew | tls-check [--json]")
        print("sudo proxyctl  pool [auto | LANES MBPS_PER_LANE] [--drain]")
        print("sudo proxyctl  queue [off|50..2000]   shared egress Mbps")
        print("sudo proxyctl  perf --sample SECONDS   5..120, read-only local counters")
        print("sudo proxyctl  installer [enable|verified|url|rotate|disable]")
        return
    with (ETC / "admin.lock").open("a") as fp:
        fcntl.flock(fp, fcntl.LOCK_EX)
        cfg = validate(load(CONFIG))
        if action == "pool":
            manage_pool(cfg, sys.argv[2:])
        elif action == "queue":
            manage_queue(cfg, sys.argv[2:])
        elif action == "installer":
            distribution_action(cfg, sys.argv[2:])
        elif action == "link":
            link(cfg, sys.argv[2] if len(sys.argv) > 2 else "auto")
        elif action == "device":
            device(cfg, sys.argv[2:])
        elif action == "traffic":
            usage()
        elif action in ("status", "perf"):
            status(cfg, action == "perf")
        elif action == "check":
            check()
            if not Path("/run/edge-tls/in.sock").is_socket():
                raise RuntimeError("TLS listener not available")
            cfg_ech = privacy.context(cfg, privacy.KEY.read_bytes())
            for name in ("profile.yaml", "lite.yaml", "private.yaml", "private-lite.yaml"):
                if cfg_ech["_ech_public"] not in (ETC / name).read_text(encoding="utf-8"):
                    raise RuntimeError("Inconsistent client ECH parameters")
            if privacy.DISPATCH.read_text().splitlines() != privacy.dispatch(load(CREDS), devices()).splitlines():
                raise RuntimeError("Inconsistent AnyTLS identity list")
            # A rolling grant may commit between the two reads. Retry a mismatch once.
            for _ in range(2):
                snap = meter.counters()
                state = load(meter.LEDGER)
                meter.validate_record(state)
                if (
                    state["month"] == meter.month()
                    and state["caps"] == meter.limits(cfg, state["phase"])
                    and not (state.get("pending") or state.get("sealing") or "sealed" in state)
                    and all(
                        state["last"][k] <= snap[k] <= snap["grants"][k] <= state["grants"][k]
                        for k in meter.KEYS
                    )
                ):
                    break
            else:
                raise RuntimeError("Inconsistent active ledger or kernel quotas")
            for name in ("edge-meter", *PROXY_UNITS):
                cmd("systemctl", "is-active", "--quiet", name)
            from telemetry import sessions

            sessions()
            current = certificates.status(cfg, live=False)
            if not current["synchronized"] or current["days"] < 0:
                raise RuntimeError("TLS certificate is stale or expired")
            certificates.require_live(cfg)
            print("Server, client formats, TCP TLS, services and kernel quotas OK")
        elif action == "restart":
            check()
            service("restart")
        elif action == "cert":
            certificate_update(cfg)
        elif action == "refresh":
            if sys.argv[2:] not in ([], ["--drain"]):
                raise ValueError("refresh [--drain]")
            drain = bool(sys.argv[2:])
            if drain:
                print("Low-traffic mode. TCP sessions still open after 10 minutes may reconnect.")
            changed = apply(cfg, web_only=True, drain=drain)
            print("Profiles refreshed" if changed else "Profiles unchanged")
        elif action == "apply":
            apply(cfg)
        elif action == "rotate":
            if (
                input("Revoke ALL links and client passwords? Type ROTATE to continue: ")
                != "ROTATE"
            ):
                sys.exit("Cancelled")
            apply(cfg, True)
            print("Updated. Use sudo proxyctl link to retrieve the new URL.")
        else:
            sys.exit("Unknown command")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(str(exc))
