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
DEPLOYED = Path("/etc/edge-proxy-tls/fullchain.pem")


def active(unit):
    return sp.run(["systemctl", "is-active", "--quiet", unit], timeout=4).returncode == 0


def _leaf(chain):
    # The deployed file also contains intermediates. TLS exposes the leaf as DER.
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    start = chain.index(begin)
    stop = chain.index(end, start) + len(end)
    return ssl.PEM_cert_to_DER_cert(chain[start:stop].decode("ascii"))


def _tcp_tls(domain, expected):
    """Validate the local TCP listener only. No DNS lookup, HTTP request or credentials."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(0.4)
            raw.connect(("127.0.0.1", 443))
            with ctx.wrap_socket(raw, server_hostname=domain) as conn:
                return "match" if conn.getpeercert(binary_form=True) == expected else "mismatch"
    except ssl.SSLCertVerificationError:
        return "invalid"
    except OSError:
        return "unavailable"


def require_live(cfg):
    """Allow a short grace period for asynchronous service reloads."""
    expected = _leaf(DEPLOYED.read_bytes())
    for delay in (0, 0.1, 0.2, 0.4, 0.8, 1.6):
        if delay:
            time.sleep(delay)
        result = _tcp_tls(cfg["domain"], expected)
        if result == "match":
            return
    raise RuntimeError(f"Local TCP TLS check failed ({result})")


def status(cfg, *, live=True):
    domain = cfg["domain"]
    chain = DEPLOYED.read_bytes()
    raw = sp.check_output(
        ["openssl", "x509", "-enddate", "-issuer", "-noout"], input=chain, timeout=4
    ).decode("utf-8", "replace")
    fields = dict(s.split("=", 1) for s in raw.splitlines() if "=" in s)
    ts = ssl.cert_time_to_seconds(fields["notAfter"])
    try:
        synchronized = Path(cfg["cert_chain"]).read_bytes() == chain
    except FileNotFoundError:
        # The deployed chain can remain valid while the issuer replaces or repairs its copy.
        synchronized = False
    result = dict(
        issuer=fields.get("issuer", ""),
        expires=dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        days=int((ts - time.time()) // 86400),
        managed_by="external",
        renewal=False,
        synchronized=synchronized,
        tcp_tls=_tcp_tls(domain, _leaf(chain)) if live else "skipped",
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
    state = status(cfg, live=False)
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
    current = status(cfg, live=False)
    if not current["synchronized"]:
        raise RuntimeError(
            "Certificate source missing or not deployed. Check the source and run sudo proxyctl cert"
        )
    require_live(cfg)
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
