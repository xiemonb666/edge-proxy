#!/usr/bin/python3 -I
"""Deploy into a dedicated Ubuntu guest. No private data lives in the source tree."""

import argparse
import fcntl
import grp
import ipaddress
import os
import shutil
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import meter
import privacy
from base import CONFIG, CREDS, ETC, SOURCE, STATE, dump, load, put
from firewall import TABLE, valid_device
from generate import validate
from proxyctl import HA, SB, TLS, apply, cmd, service
from release import FILES

DEST = Path("/opt/edge-proxy")
UNITS = Path("/etc/systemd/system")
NET = Path("/etc/sysctl.d/99-zzzz-edge-proxy.conf")
MODULES = Path("/etc/modules-load.d/edge-proxy.conf")
BIN = Path("/usr/local/sbin/proxyctl")
HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/edge-proxy")
OLD = {}


def snapshot(p):
    if p in OLD:
        return
    if p.is_symlink():
        raise ValueError(f"Unexpected symlink {p}")
    OLD[p] = (p.read_bytes(), p.stat()) if p.exists() else None


def write(p, b, mode=0o600):
    snapshot(p)
    p.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    put(p, b, mode)


def restore():
    for p, old in reversed(list(OLD.items())):
        if old is None:
            p.unlink(missing_ok=True)
        else:
            put(p, old[0], old[1].st_mode & 0o777, old[1].st_gid)


def settings(args):
    if CONFIG.exists():
        old = validate(load(CONFIG))
        if args.domain and args.domain != old["domain"]:
            raise ValueError("Installed domain differs from requested domain")
        return old
    if not args.domain:
        raise ValueError("A domain is required for the first installation")
    dev = valid_device(
        args.interface or cmd("ip", "-4", "route", "show", "default").split(" dev ")[1].split()[0]
    )
    ipv4 = args.ipv4 or socket.gethostbyname(args.domain)
    ipv6 = args.ipv6
    if ipv6 is None:
        addrs = [
            x.split()[3].split("/")[0]
            for x in cmd(
                "ip", "-6", "-o", "addr", "show", "dev", dev, "scope", "global"
            ).splitlines()
            if "temporary" not in x
            and "deprecated" not in x
            and ipaddress.ip_address(x.split()[3].split("/")[0]).is_global
        ]
        ipv6 = addrs[0] if addrs else ""
    ssh = set(args.ssh_port or [])
    if shutil.which("sshd"):
        ssh.update(
            int(x.split()[1]) for x in cmd("sshd", "-T").splitlines() if x.startswith("port ")
        )
    for line in cmd("ss", "-H", "-lntp").splitlines():
        if '"sshd"' in line:
            ssh.add(int(line.split()[3].rsplit(":", 1)[1]))
    if "SSH_CONNECTION" in os.environ:
        ssh.add(int(os.environ["SSH_CONNECTION"].split()[-1]))
    cert = Path("/etc/letsencrypt/live") / args.domain
    return validate(
        dict(
            domain=args.domain,
            ipv4=ipv4,
            ipv6=ipv6,
            interface=dev,
            ssh_ports=sorted(ssh or {22}),
            label=args.label,
            lanes=args.lanes,
            lane_mbps=args.lane_mbps,
            client_bytes=args.cap_gb * 10**9,
            wire_bytes=args.wire_gb * 10**9,
            test_bytes=200 * 10**9,
            cert_chain=args.cert_chain or str(cert / "fullchain.pem"),
            cert_key=args.cert_key or str(cert / "privkey.pem"),
        )
    )


def register(cfg):
    for filename in FILES:
        path = SOURCE / filename
        if path.is_symlink() or not path.is_file():
            raise ValueError("Missing or unsafe input file " + filename)
        write(
            DEST / filename,
            path.read_bytes(),
            0o755 if filename.endswith(".sh") else 0o644,
        )
    write(
        BIN, '#!/bin/sh\nexec /usr/bin/python3 -I -B /opt/edge-proxy/src/proxyctl.py "$@"\n', 0o700
    )
    write(CONFIG, dump(cfg))

    def unit(name):
        return (SOURCE / "units" / name).read_text()

    n = max(1, len(os.sched_getaffinity(0)))
    memory = int(Path("/proc/meminfo").read_text().splitlines()[0].split()[1]) // 1024
    gomem = max(96, min(2048, int(memory * 0.28)))
    write(UNITS / "edge-meter.service", unit("edge-meter.service"), 0o644)
    write(UNITS / "edge-tls.service", unit("edge-tls.service"), 0o644)
    write(
        UNITS / "sing-box.service.d/zz-edge-proxy.conf",
        unit("sing-box.conf").replace("@CPUS@", str(n)).replace("@MEM@", str(gomem)),
        0o644,
    )
    write(UNITS / "haproxy.service.d/zz-edge-proxy.conf", unit("haproxy.conf"), 0o644)
    write(MODULES, "tcp_bbr\nsch_fq_codel\nnft_quota\n", 0o644)
    write(
        NET,
        (SOURCE / "assets/network.conf").read_text().replace("@IFACE@", cfg["interface"]),
        0o644,
    )
    if cfg["cert_chain"] == f"/etc/letsencrypt/live/{cfg['domain']}/fullchain.pem":
        write(
            HOOK,
            '#!/bin/sh\nset -eu\n[ "$RENEWED_LINEAGE" = "/etc/letsencrypt/live/'
            + cfg["domain"]
            + '" ] || exit 0\nexec /usr/local/sbin/proxyctl cert\n',
            0o700,
        )


def deploy(args):
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    cfg = settings(args)
    new = not CONFIG.exists()
    if new and (meter.existing() or (STATE / "commissioned").exists()):
        raise RuntimeError("Orphaned installation. Preserve existing counters.")
    if not new and (not CREDS.is_file() or not meter.LEDGER.is_file()):
        raise RuntimeError("Repair existing state before reinstalling")
    if not new and args.trial:
        raise ValueError("Trial is a first-install option only")
    if args.import_credentials and (not new or CREDS.exists()):
        raise ValueError("Cannot overwrite credentials")
    if args.import_credentials and (
        os.stat(args.import_credentials).st_mode & 0o077
        or os.stat(args.import_credentials).st_uid != 0
    ):
        raise ValueError("Import file must be owned by root and mode 0600")
    os.makedirs(ETC, mode=0o700, exist_ok=True)
    os.chmod(ETC, 0o700)
    os.makedirs(TLS, mode=0o750, exist_ok=True)
    os.chown(TLS, 0, grp.getgrnam("sing-box").gr_gid)
    os.chmod(TLS, 0o750)
    for p in (DEST, DEST / "src", DEST / "assets", DEST / "units", DEST / "tlsfront", privacy.BIN.parent):
        if p.is_symlink():
            raise ValueError("Unsafe destination path")
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, 0o755)
    for mod in ["tcp_bbr", "sch_fq_codel", "nft_quota"]:
        cmd("modprobe", mod)
    if "bbr" not in cmd("sysctl", "-n", "net.ipv4.tcp_available_congestion_control").split():
        raise RuntimeError("BBR unavailable")
    for p in (
        [HA, SB, TLS / "fullchain.pem", TLS / "privkey.pem", CREDS, privacy.KEY, privacy.DISPATCH, privacy.HOST]
        + [
            ETC / f
            for f in (
                "index.html",
                "tls.pem",
                "usage.map",
                "native.json",
                "mixed.json",
                "profile.yaml",
                "lite.yaml",
                "urls.txt",
                "devices.json",
            )
        ]
        + list(ETC.glob("device-*"))
        + list(ETC.glob("release-*"))
        + [ETC / "distribution.json"]
    ):
        snapshot(p)
    oldactive = {
        n: sp.run(["systemctl", "is-active", "--quiet", n]).returncode == 0
        for n in ("sing-box", "edge-tls", "haproxy", "edge-meter")
    }
    touched = False
    sysctl_old = {}
    with (ETC / "admin.lock").open("a") as fp:
        fcntl.flock(fp, fcntl.LOCK_EX)
        try:
            register(cfg)
            if not args.front_binary:
                raise ValueError("Run the project installer to build the local TLS service")
            front = Path(args.front_binary)
            if front.is_symlink() or not front.is_file() or front.stat().st_uid != 0 or front.stat().st_mode & 0o022:
                raise ValueError("Use a root-owned TLS executable from the installer")
            write(privacy.BIN, front.read_bytes(), 0o755)
            if args.trial:
                write(ETC / "trial", "test\n")
            if args.import_credentials:
                write(CREDS, dump(load(Path(args.import_credentials))))
            apply(cfg, start=False)
            cmd("systemctl", "daemon-reload")
            for spec in NET.read_text().splitlines():
                if spec and not spec.startswith("#"):
                    k = spec.split("=")[0].strip()
                    sysctl_old[k] = cmd("sysctl", "-n", k).strip()
            cmd("sysctl", "-p", NET)
            touched = True
            cmd("systemctl", "restart", "edge-meter")
            service("restart")
            cmd("systemctl", "enable", "edge-meter", "sing-box", "edge-tls", "haproxy", "vnstat")
            cmd("systemctl", "start", "vnstat")
            time.sleep(0.8)
            for n in ("sing-box", "edge-tls", "haproxy", "edge-meter"):
                cmd("systemctl", "is-active", "--quiet", n)
        except BaseException:
            if touched:
                sp.run(["systemctl", "stop", "edge-meter"], check=False)
                if not oldactive["edge-tls"]:
                    sp.run(["systemctl", "stop", "edge-tls"], check=False)
                    if OLD.get(UNITS / "edge-tls.service") is None:
                        sp.run(["systemctl", "disable", "edge-tls"], check=False)
            restore()
            sp.run(["systemctl", "daemon-reload"], check=False)
            if new and touched and meter.existing():
                meter.nft("delete table inet " + TABLE)
            if new and touched:
                # Never discard live usage on upgrade. A failed first start
                # only created a new, uncommissioned meter.
                meter.LEDGER.unlink(missing_ok=True)
                (STATE / "commissioned").unlink(missing_ok=True)
            for k, v in sysctl_old.items():
                sp.run(["sysctl", "-q", "-w", k + "=" + v], check=False)
            if touched:
                for unit in ("edge-meter", "sing-box", "edge-tls", "haproxy"):
                    sp.run(
                        ["systemctl", "restart" if oldactive[unit] else "stop", unit], check=False
                    )
            raise
    print("Installed", cfg["label"], "using", cfg["interface"], "SSH ports", cfg["ssh_ports"])
    print("Use sudo proxyctl status and sudo proxyctl link")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("domain", nargs="?")
    p.add_argument("--ipv4")
    p.add_argument("--ipv6")
    p.add_argument("--interface")
    p.add_argument("--ssh-port", type=int, action="append")
    p.add_argument("--label", default="Gateway")
    p.add_argument("--lanes", type=int, default=6)
    p.add_argument("--lane-mbps", type=int, default=153)
    p.add_argument("--cap-gb", type=int, default=800)
    p.add_argument("--wire-gb", type=int, default=1800)
    p.add_argument("--cert-chain")
    p.add_argument("--cert-key")
    p.add_argument("--front-binary", help=argparse.SUPPRESS)
    p.add_argument("--import-credentials", help=argparse.SUPPRESS)
    p.add_argument("--trial", action="store_true", help=argparse.SUPPRESS)
    if os.geteuid():
        p.error("root required")
    deploy(p.parse_args())


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        sys.exit(str(e))
