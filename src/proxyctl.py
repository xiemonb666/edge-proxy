#!/usr/bin/python3 -I
"""Root console. Secrets are only printed by the explicit link command."""

import fcntl
import grp
import os
import json
import secrets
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
    measure = meter.publish(meter.counters(), load(meter.LEDGER))
    meter.push(measure)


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


def apply(cfg, new=False, start=True, members=None, hard=False, distribution=None):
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
    for name in set(devices()) - members.keys():
        for suffix in ("profile.yaml", "lite.yaml", "native.json", "mixed.json", "urls.txt"):
            updates[ETC / ("device-" + device_id(name) + "-" + suffix)] = None
    updates.update(verified_chain(cfg))
    updates.update({SB: sb, HA: front, CREDS: dump(auth)})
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
    arg = args[0] if args else "url"
    state = load(release.DIST) if release.DIST.is_file() else {}
    if arg == "disable":
        if state:
            apply(cfg, distribution={})
        print("安装包分发已关闭。")
        return
    if arg in ("enable", "rotate"):
        if not state or arg == "rotate":
            state = {"key": secrets.token_urlsafe(32)}
            apply(cfg, distribution=state)
        print("安装包分发已启用。运行 sudo proxyctl installer verified 查看校验命令。")
        return
    if arg not in ("url", "verified"):
        raise ValueError("installer [enable|verified|rotate|disable]")
    if not state:
        raise RuntimeError("未启用分发。使用 sudo proxyctl installer enable 开启。")
    print(release.command(cfg, state["key"], pinned=arg == "verified"))


def link(cfg, fmt, entry=None):
    if fmt not in ("auto", "clash", "singbox", "mixed", "lite", "uri"):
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
    if action == "renew":
        # ACME deploy hooks run proxyctl cert, so never hold the admin lock here.
        certificates.renew(validate(load(CONFIG)))
        return
    if action == "certificate":
        print(json.dumps(certificates.status(validate(load(CONFIG))), ensure_ascii=False, indent=2))
        return
    if action == "help":
        print(
            "sudo proxyctl  status | traffic | perf | check | restart | link [auto|clash|lite|singbox|mixed|uri] | rotate | cert | apply"
        )
        print("sudo proxyctl device  list | add NAME | link NAME [FORMAT] | revoke NAME")
        print("sudo proxyctl  panel | stats [--json] | certificate | renew")
        print("sudo proxyctl  installer [enable|verified|rotate|disable]")
        return
    with (ETC / "admin.lock").open("a") as fp:
        fcntl.flock(fp, fcntl.LOCK_EX)
        cfg = validate(load(CONFIG))
        if action == "installer":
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
            for name in ("profile.yaml", "lite.yaml"):
                if cfg_ech["_ech_public"] not in (ETC / name).read_text(encoding="utf-8"):
                    raise RuntimeError("Inconsistent client ECH parameters")
            if privacy.DISPATCH.read_text().splitlines() != privacy.dispatch(load(CREDS), devices()).splitlines():
                raise RuntimeError("Inconsistent AnyTLS identity list")
            snap = meter.counters()
            state = load(meter.LEDGER)
            for k in meter.KEYS:
                if snap["grants"][k] > state["caps"][k]:
                    raise RuntimeError("Quota exceeds cap")
            for name in ("edge-meter", *PROXY_UNITS):
                cmd("systemctl", "is-active", "--quiet", name)
            from telemetry import sessions

            sessions()
            current = certificates.status(cfg)
            if not current["synchronized"] or current["days"] < 0:
                raise RuntimeError("TLS certificate is stale or expired")
            print("Server, client formats, services and kernel quotas OK")
        elif action == "restart":
            check()
            service("restart")
        elif action == "cert":
            replace(verified_chain(cfg))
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
