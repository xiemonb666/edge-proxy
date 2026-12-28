"""Certificate status, DNS preflight and due-only renewal through the installed ACME client."""

import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import subprocess as sp
import sys
import time
from pathlib import Path

HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/edge-proxy")


def active(unit):
    return sp.run(["systemctl", "is-active", "--quiet", unit], timeout=4).returncode == 0


def status(cfg):
    domain = cfg["domain"]
    live = Path("/etc/edge-proxy-tls/fullchain.pem")
    raw = sp.check_output(
        ["openssl", "x509", "-enddate", "-issuer", "-noout", "-in", live], text=True, timeout=4
    )
    fields = dict(s.split("=", 1) for s in raw.splitlines() if "=" in s)
    ts = ssl.cert_time_to_seconds(fields["notAfter"])
    result = dict(
        issuer=fields.get("issuer", ""),
        expires=dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        days=int((ts - time.time()) // 86400),
        managed_by="external",
        renewal=False,
        synchronized=Path(cfg["cert_chain"]).read_bytes() == live.read_bytes(),
    )
    if cfg["cert_chain"] == f"/etc/letsencrypt/live/{domain}/fullchain.pem":
        result["managed_by"] = "certbot"
        result["renewal"] = (
            HOOK.is_file()
            and os.access(HOOK, os.X_OK)
            and Path("/etc/letsencrypt/renewal", domain + ".conf").is_file()
            and active("certbot.timer")
        )
    else:
        cli = Path("/root/.acme.sh/acme.sh")
        if cli.is_file() and cfg["cert_chain"].startswith("/root/cert/"):
            result["managed_by"] = "acme.sh"
            r = sp.run(["crontab", "-l"], capture_output=True, text=True, timeout=5)
            jobs = [x for x in r.stdout.splitlines() if not x.strip().startswith("#")]
            result["renewal"] = active("cron") and any(
                "acme.sh" in x and "--cron" in x for x in jobs
            )
    return result


def renew(cfg):
    state = status(cfg)
    if state["managed_by"] == "certbot":
        args = ["certbot", "renew", "--cert-name", cfg["domain"], "--quiet", "--non-interactive"]
    elif state["managed_by"] == "acme.sh":
        args = ["/root/.acme.sh/acme.sh", "--cron", "--home", "/root/.acme.sh"]
    else:
        raise ValueError(
            "External certificates need their original issuer. Use proxyctl cert after renewal."
        )
    if sp.run(args, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=300).returncode:
        raise RuntimeError("ACME renewal check failed. Check port 80, public DNS and ACME logs.")
    current = status(cfg)
    if not current["synchronized"]:
        raise RuntimeError(
            "Certificate changed but deploy hook did not finish. Run sudo proxyctl cert"
        )
    print("到期检查已完成，证书有效至", current["expires"])


def preflight(domain):
    try:
        iplist = {v[4][0] for v in socket.getaddrinfo(domain, 443, 0, socket.SOCK_STREAM)}
    except socket.gaierror:
        sys.exit("无法解析域名。请先设置公网 A 记录，再运行安装命令。")
    ipv4 = {x for x in iplist if ipaddress.ip_address(x).version == 4}
    if not ipv4 or not all(ipaddress.ip_address(x).is_global for x in iplist):
        sys.exit("需要公网 IPv4 的 A 记录，请检查 DNS 是否已生效。")
    if len(ipv4) != 1:
        sys.exit("此单机部署需要单一 A 记录，请将域名直接指向服务器。")
    result = json.loads(sp.check_output(["ip", "-j", "addr", "show"], timeout=6))
    local = {
        ipaddress.ip_address(a["local"])
        for dev in result
        for a in dev.get("addr_info", [])
        if "local" in a
    }
    ip6 = iplist - ipv4
    if any(ipaddress.ip_address(x) not in local for x in ip6):
        sys.exit("AAAA 未指向本机地址。请先检查 IPv6 地址或移除错误的 AAAA。")
    print("DNS 解析结果", ", ".join(sorted(iplist)))
    print("请确认 A 记录直达此主机，云防火墙允许 TCP 80、TCP 443、UDP 443。")
    print("安装程序将使用 HTTP-01 验证域名，证书续期仍需要 TCP 80。")


if __name__ == "__main__":
    preflight(sys.argv[1])
