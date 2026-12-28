"""Bounded client-side cache and HTTPS comparator. Never processes user payloads."""

import concurrent.futures as cf
import hashlib
import http.client
import math
import os
import re
import secrets
import socket
import sqlite3
import ssl
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

# A probe is a separate, anonymous HTTPS GET to an approved public object.
# Never accept an address with credentials, query params, or an IP literal.
DENY = (
    "openai.com",
    "chatgpt.com",
    "claude.ai",
    "anthropic.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "oaiusercontent.com",
    "oaistatic.com",
    "microsoftonline.com",
    "live.com",
    "appleid.apple.com",
    "paypal.com",
    "stripe.com",
    "alipay.com",
    "googleusercontent.com",
    "cn",
    "home.arpa",
    "internal",
    "local",
    "lan",
    "localhost",
    "invalid",
    "onion",
)
LIMIT = 8192
TIMEOUT = 4
SENSITIVE = re.compile(
    r"(?:^|[^a-z0-9])(?:login|logout|log[-_]?in|sign[-_]?(?:in|up|out)|accounts?|"
    r"auth\w*|oauth\d*|api\d*|sso|oidc|saml|identity|idp|sessions?|tokens?|keys?|"
    r"secrets?|verify|private|callback|password|admin|dashboard|profile|payments?|"
    r"pay|checkout|billing|orders?|cart|wallet|bank\w*|graphql|subscriptions?)"
    r"(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
STATIC_PATH = re.compile(
    r"/(?:[a-zA-Z0-9_-]{1,32}/){0,4}[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,62}"
    r"\.(?:txt|css|js|gif|ico|png|jpe?g|webp|woff2?)",
    re.IGNORECASE,
)
STATIC_TYPES = frozenset(
    (
        "text/plain",
        "text/css",
        "text/javascript",
        "application/javascript",
        "image/gif",
        "image/x-icon",
        "image/vnd.microsoft.icon",
        "image/png",
        "image/jpeg",
        "image/webp",
        "font/woff",
        "font/woff2",
    )
)


def approved(url):
    # urlsplit silently strips whitespace and empty query/fragment delimiters.
    if not isinstance(url, str) or len(url) > 420 or re.search(r"[^!-~]|[?#]", url):
        raise ValueError("Expected a public HTTPS object without URL parameters")
    u = urlsplit(url)
    h = u.hostname or ""
    if (
        u.scheme != "https"
        or not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", h
        )
        or u.netloc != h
        or u.query
        or u.fragment
        or len(u.path) > 159
        or (u.path not in ("/", "/generate_204") and not STATIC_PATH.fullmatch(u.path))
        or ".." in u.path
        or any(h == d or h.endswith("." + d) for d in DENY)
        or SENSITIVE.search(h + u.path)
    ):
        raise ValueError("Only an approved public HTTPS object on the standard port is supported")
    return h, u.path


def network_key(tag):
    # Never send a packet to identify the network. Hash the OS routing view.
    parts = [tag]
    for family, ip in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((ip, 443))
                parts.append(s.getsockname()[0])
        except OSError:
            pass
    if len(parts) == 1:
        # No usable source address. Never revive a decision keyed by the tag alone.
        return None
    args = (
        [str(Path(os.environ["SystemRoot"]) / "System32" / "route.exe"), "PRINT", "-4"]
        if os.name == "nt"
        else (
            ["route", "-n", "get", "default"]
            if sys.platform == "darwin"
            else ["ip", "-o", "route", "show", "default"]
        )
    )
    try:
        opts = dict(creationflags=subprocess.CREATE_NO_WINDOW) if os.name == "nt" else {}
        out = subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=2, **opts)
        parts.append(hashlib.sha256(out).hexdigest())
    except (OSError, subprocess.SubprocessError):
        pass
    return hashlib.sha256("\0".join(parts).encode()).digest()


class Cache:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=1)
        if os.name != "nt":
            os.chmod(path, 0o600)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS keyinfo(k INTEGER PRIMARY KEY, secret BLOB);
            CREATE TABLE IF NOT EXISTS choices(k BLOB PRIMARY KEY, direct INTEGER, expires INTEGER, errors INTEGER);
        """)
        self.db.execute("INSERT OR IGNORE INTO keyinfo VALUES (1,?)", (secrets.token_bytes(32),))
        self.salt = self.db.execute("SELECT secret FROM keyinfo WHERE k=1").fetchone()[0]
        self.db.execute("DELETE FROM choices WHERE expires < ?", (int(time.time()) - 7 * 86400,))
        self.db.commit()

    def key(self, network, url):
        # Don't reuse approvals from earlier, less restrictive probe policies.
        return hashlib.blake2s(b"v2\0" + network + b"\0" + url.encode(), key=self.salt).digest()

    def invalidate_direct(self, keys):
        with self.db:
            self.db.executemany("DELETE FROM choices WHERE k=? AND direct=1", ((k,) for k in keys))

    def get(self, k, at):
        row = self.db.execute(
            "SELECT direct, expires, errors FROM choices WHERE k=?", (k,)
        ).fetchone()
        if row and row[0] in (0, 1) and isinstance(row[1], int):
            if at < row[1] <= at + (1800 if row[0] else 21600):
                return row
        return None

    def put(self, k, direct, reason, at):
        prior = self.db.execute("SELECT errors FROM choices WHERE k=?", (k,)).fetchone()
        errors = 0 if direct else min((prior or [0])[0] + 1, 5)
        if direct:
            ttl = 1800
        elif reason in ("mismatch", "blocked"):
            ttl = 21600
        elif reason == "slow":
            ttl = 3600
        else:
            ttl = min(6 * 3600, 600 * 2 ** (errors - 1))
        with self.db:
            self.db.execute(
                "REPLACE INTO choices VALUES (?,?,?,?)", (k, int(direct), int(at) + ttl, errors)
            )
        return ttl

    def close(self):
        self.db.close()


def _read_object(r):
    if r.status not in (200, 204) or any(
        r.getheader(name) is not None
        for name in (
            "cf-mitigated",
            "Location",
            "Refresh",
            "Set-Cookie",
            "WWW-Authenticate",
            "Content-Range",
            "Transfer-Encoding",
        )
    ):
        return None, "blocked"
    control = r.getheader("Cache-Control", "").lower()
    vary = r.getheader("Vary", "").strip().lower()
    if (
        any(token in control for token in ("private", "no-store", "no-cache"))
        or re.search(r"\bmax-age\s*=\s*0\b", control)
        or vary not in ("", "accept-encoding")
        or r.getheader("Pragma", "").lower() == "no-cache"
    ):
        return None, "blocked"
    if r.getheader("Content-Encoding", "identity").strip().lower() != "identity":
        return None, "mismatch"
    length = r.getheader("Content-Length")
    if r.status == 204:
        if length not in (None, "0"):
            return None, "mismatch"
        return (204, "", b""), None
    mime = r.getheader("Content-Type", "").partition(";")[0].strip().lower()
    if mime not in STATIC_TYPES:
        return None, "blocked"
    # No unbounded bodies, ambiguous framing, compression or truncated successes.
    if not length or not re.fullmatch(r"[1-9][0-9]{0,3}", length) or int(length) > LIMIT:
        return None, "mismatch"
    body = r.read(int(length))
    if len(body) != int(length):
        return None, "mismatch"
    lower = body.lower()
    if b"<" in lower and re.search(rb"<\s*(?:!doctype|html|head|body|form|script)\b", lower):
        return None, "blocked"
    if any(
        marker in lower
        for marker in (
            b"cf-challenge",
            b"challenge-platform",
            b"captcha",
            b"not available in your",
            b"access denied",
            b"unavailable for legal reasons",
            b"geo-blocked",
            b"geoblocked",
            b"not available in this",
            b"your region",
            b"your country",
            b"forbidden",
            b"please sign in",
            b"please log in",
            b"unauthorized",
            b"not found",
            b"error 403",
            b"too many requests",
            b"service unavailable",
            b"request blocked",
            "所在地区".encode(),
            "所在区域".encode(),
            "禁止访问".encode(),
            "拒绝访问".encode(),
            "请登录".encode(),
            "验证码".encode(),
        )
    ):
        return None, "blocked"
    return (200, mime, hashlib.sha256(body).digest()), None


def _interrupt(sock):
    # A socket's per-read timeout alone cannot stop a trickling body.
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def probe(port, host, path, ctx):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=TIMEOUT, context=ctx)
    c.set_tunnel(host, 443)
    timer = None
    try:
        start = time.monotonic()
        c.connect()
        remaining = TIMEOUT - (time.monotonic() - start)
        if remaining <= 0:
            return None, "failure"
        timer = threading.Timer(remaining, _interrupt, (c.sock,))
        timer.daemon = True
        timer.start()
        c.request(
            "GET",
            path,
            headers={
                "Accept-Encoding": "identity",
                "User-Agent": "EdgeRouteCheck/1",
                "Connection": "close",
            },
        )
        with c.getresponse() as r:
            ms = round((time.monotonic() - start) * 1000)
            obj, reason = _read_object(r)
        if time.monotonic() - start >= TIMEOUT:
            return None, "failure"
        return obj, reason or ms
    except (OSError, ValueError, http.client.HTTPException):
        return None, "failure"
    finally:
        if timer is not None:
            timer.cancel()
        c.close()


def decide(samples):
    if len(samples) != 3:
        return False, "failure"
    for a, b in samples:
        if a[0] is None:
            return False, a[1]
        if b[0] is None:
            return False, b[1]
        if a[0] != b[0] or a[0] != samples[0][0][0]:
            return False, "mismatch"
        if not all(
            isinstance(ms, (int, float)) and math.isfinite(ms) and ms >= 0 for ms in (a[1], b[1])
        ):
            return False, "failure"
    d, p = zip(*[(a[1], b[1]) for a, b in samples])
    good = all(a < b for a, b in zip(d, p)) and statistics.median(p) - statistics.median(d) >= max(
        25, statistics.median(p) * 0.15
    )
    return (True, "fast") if good else (False, "slow")


def measure(url, direct, proxy, cancel=None):
    host, path = approved(url)
    if cancel is not None and cancel.is_set():
        return False, "failure"
    ctx = ssl.create_default_context()
    pairs = []
    with cf.ThreadPoolExecutor(2) as pool:
        for _ in range(3):
            if cancel is not None and cancel.is_set():
                return False, "failure"
            a, b = [pool.submit(probe, port, host, path, ctx) for port in (direct, proxy)]
            pair = (a.result(), b.result())
            if pair[0][0] is None:
                return False, pair[0][1]
            if pair[1][0] is None:
                return False, pair[1][1]
            if pair[0][0] != pair[1][0] or (pairs and pair[0][0] != pairs[0][0][0]):
                return False, "mismatch"
            if pair[0][1] >= pair[1][1]:
                # Three outright wins are required. No further traffic can rescue this sample.
                return False, "slow"
            pairs.append(pair)
    return decide(pairs)
