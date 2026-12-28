"""Bounded client-side cache and HTTPS comparator. Never processes user payloads."""

import concurrent.futures as cf
import hashlib
import http.client
import os
import re
import secrets
import socket
import sqlite3
import ssl
import statistics
import subprocess
import sys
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
    "home.arpa",
    "internal",
    "local",
    "lan",
    "localhost",
    "invalid",
    "onion",
)
LIMIT = 65536


def approved(url):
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
        or not re.fullmatch(r"/[a-zA-Z0-9_./~-]{0,158}", u.path)
        or ".." in u.path
        or any(h == d or h.endswith("." + d) for d in DENY)
        or h.split(".")[0]
        in (
            "login",
            "account",
            "accounts",
            "auth",
            "oauth",
            "api",
            "sso",
            "payment",
            "bank",
            "admin",
        )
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
    args = (
        ["route.exe", "PRINT", "-4"]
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
        return hashlib.blake2s(network + url.encode(), key=self.salt).digest()

    def get(self, k, at):
        row = self.db.execute(
            "SELECT direct, expires, errors FROM choices WHERE k=?", (k,)
        ).fetchone()
        return row if row and row[1] > at else None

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


def probe(port, host, path, ctx):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=4, context=ctx)
    c.set_tunnel(host, 443)
    try:
        start = time.monotonic()
        c.request(
            "GET",
            path,
            headers={
                "Accept-Encoding": "identity",
                "User-Agent": "EdgeRouteCheck/1",
                "Connection": "close",
            },
        )
        r = c.getresponse()
        ms = round((time.monotonic() - start) * 1000)
        if r.status not in (200, 204) or r.getheader("cf-mitigated") or r.getheader("Location"):
            return None, "blocked"
        if r.getheader("Content-Encoding", "identity").lower() != "identity":
            return None, "mismatch"
        if int(r.getheader("Content-Length", "0")) > LIMIT:
            return None, "mismatch"
        b = r.read(LIMIT + 1)
        if len(b) > LIMIT or (r.status == 200 and not b):
            return None, "mismatch"
        if any(
            p in b.lower()
            for p in (
                b"cf-challenge",
                b"challenge-platform",
                b"captcha",
                b"not available in your",
                b"access denied",
                b"unavailable for legal reasons",
                b"geo-blocked",
            )
        ):
            return None, "blocked"
        return (
            r.status,
            r.getheader("Content-Type", "").split(";")[0],
            hashlib.sha256(b).digest(),
        ), ms
    except (OSError, ValueError, http.client.HTTPException):
        return None, "failure"
    finally:
        c.close()


def decide(samples):
    if len(samples) != 3:
        return False, "failure"
    for a, b in samples:
        if a[0] is None:
            return False, a[1]
        if b[0] is None:
            return False, b[1]
        if a[0] != b[0]:
            return False, "mismatch"
    d, p = zip(*[(a[1], b[1]) for a, b in samples])
    good = all(a < b for a, b in zip(d, p)) and statistics.median(p) - statistics.median(d) >= max(
        25, statistics.median(p) * 0.15
    )
    return (True, "fast") if good else (False, "slow")


def measure(url, direct, proxy):
    host, path = approved(url)
    ctx = ssl.create_default_context()
    pairs = []
    with cf.ThreadPoolExecutor(2) as pool:
        for _ in range(3):
            a, b = [pool.submit(probe, port, host, path, ctx) for port in (direct, proxy)]
            pair = (a.result(), b.result())
            if pair[0][0] is None:
                return False, pair[0][1]
            if pair[1][0] is None:
                return False, pair[1][1]
            if pair[0][0] != pair[1][0]:
                return False, "mismatch"
            pairs.append(pair)
    return decide(pairs)
