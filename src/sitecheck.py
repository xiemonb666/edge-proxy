"""On-demand TLS diagnostics for public ChatGPT endpoints. No account or HTTP data."""

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import re
import ssl
import time
from pathlib import Path

# Fixed, public destinations only. Never read the app's history or its sessions.
ENDPOINTS = (
    "ios.chat.openai.com", "chatgpt.com", "api.openai.com", "auth.openai.com",
    "ws.chatgpt.com", "cdn.oaistatic.com", "chat.openai.com", "auth0.openai.com",
)


def context():
    try:
        import certifi
    except ImportError:
        ca = None
    else:
        ca = str(Path(certifi.where()).resolve(strict=True))
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    return ctx


def check(host, port, ctx):
    if host not in ENDPOINTS or ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise ValueError("Require a known public service and strict TLS verification")
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("Invalid local proxy port")
    c = http.client.HTTPSConnection(
        "127.0.0.1" if port else host, port or 443, context=ctx, timeout=5
    )
    start = time.monotonic()
    result = {"host": host, "status": "network"}
    try:
        if port:
            c.set_tunnel(host, 443)
        # Only establish a verified TLS session. Never send an application request.
        c.connect()
        leaf = c.sock.getpeercert()
        issuer = dict(kv for rdn in leaf.get("issuer", ()) for kv in rdn)
        label = issuer.get("commonName", issuer.get("organizationName", "unknown"))
        result.update(
            status="valid", tls=c.sock.version(),
            issuer=re.sub(r"[^a-zA-Z0-9 ()+.,_/-]", "?", label)[:60],
            sha256=hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest(),
        )
    except ssl.SSLCertVerificationError as e:
        result.update(status="invalid", verify_code=getattr(e, "verify_code", None))
    except ssl.SSLError:
        result.update(status="handshake")
    except (OSError, http.client.HTTPException):
        pass
    finally:
        c.close()
    result["elapsed_ms"] = int((time.monotonic() - start) * 1000)
    return result


def report(port=None, structured=False):
    ctx = context()
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        rows = list(pool.map(lambda name: check(name, port, ctx), ENDPOINTS))
    which = "local-proxy" if port else "host"
    ok = all(row["status"] == "valid" for row in rows)
    if structured:
        print(json.dumps({"source": which, "ok": ok, "checks": rows}, ensure_ascii=True))
    else:
        print("本机代理路径" if port else "当前主机出口", "· 仅检查 TLS，不发送账号或应用请求")
        for r in rows:
            desc = {
                "valid": "通过", "invalid": "证书不符", "handshake": "握手失败", "network": "连接失败"
            }[r["status"]]
            print(f'{r["host"]:<24} {desc}  {r.get("tls", "")}  {r.get("issuer", "")}  '
                  f'{r.get("sha256", "")[:12]}')
        print("结果只代表此次连接。证书可能轮换，指纹变化需要结合域名、有效期与信任链判断。")
        if not ok:
            print("保留证书校验。若客户端出现警告，先停止登录并核对本机网络和时间。")
    return ok


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--port", type=int, help="HTTP CONNECT port on 127.0.0.1")
    mode.add_argument("--host-network", action="store_true", help="Use this host's normal network")
    p.add_argument("--json", action="store_true")
    args = p.parse_args()
    if args.port is not None and not 1 <= args.port <= 65535:
        p.error("Invalid local proxy port")
    if not report(args.port, args.json):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
