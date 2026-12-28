#!/usr/bin/env python3
"""On-demand ranged downloader for public, verifiable HTTPS files."""

import argparse
import concurrent.futures as cf
import hashlib
import ipaddress
import json
import math
import os
import re
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

MIB = 1048576


def urlcheck(url):
    u = urlsplit(url)
    host = u.hostname or ""
    if (
        u.scheme != "https"
        or not host
        or u.username
        or u.password
        or u.port not in (443, None)
        or u.fragment
    ):
        raise ValueError("Expected a public HTTPS resource")
    if host in ("localhost", "localhost.") or host.endswith(
        (".local", ".lan", ".internal", ".localhost", ".home.arpa")
    ):
        raise ValueError("Local resource not allowed")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if addr and not addr.is_global:
        raise ValueError("Non-public address")
    return url


def session(proxy):
    u = urlsplit(proxy)
    if (
        u.scheme not in ("http", "socks5h")
        or u.hostname not in ("127.0.0.1", "::1")
        or not u.port
        or u.username
        or u.password
    ):
        raise ValueError("Provide a loopback HTTP or SOCKS5H proxy")
    s = requests.Session()
    s.trust_env = False
    s.proxies = {"https": proxy}
    s.headers.update({"Accept-Encoding": "identity", "User-Agent": "EdgeFetch/1.0"})
    return s


def request(s, method, url, headers=None):
    for _ in range(6):
        s.cookies.clear()
        resp = s.request(
            method,
            urlcheck(url),
            headers=headers,
            timeout=(7, 6),
            allow_redirects=False,
            stream=True,
        )
        if (
            resp.status_code not in (301, 302, 303, 307, 308)
            or method == "HEAD"
            and "X-Linked-Size" in resp.headers
        ):
            return resp
        with resp:
            url = urljoin(url, resp.headers["Location"])
    raise ValueError("Excessive redirects")


def metadata(s, url, expected):
    with request(s, "HEAD", url) as resp:
        if "X-Linked-Size" in resp.headers and resp.is_redirect:
            size = int(resp.headers["X-Linked-Size"])
            candidate = resp.headers.get("X-Linked-ETag", "").strip('"').lower()
            target = urlcheck(urljoin(resp.url, resp.headers["Location"]))
        elif resp.status_code == 200 and "Content-Length" in resp.headers:
            size = int(resp.headers["Content-Length"])
            candidate = ""
            target = resp.url
        else:
            raise ValueError("Expected public HEAD metadata with a length")
    if expected and candidate and re.fullmatch("[a-f0-9]{64}", candidate) and expected != candidate:
        raise ValueError("Expected hash disagrees with the publisher")
    digest = (expected or candidate).lower()
    if not re.fullmatch("[a-f0-9]{64}", digest) or size <= 0:
        raise ValueError("Pass --sha256 with the published file hash")
    return target, size, digest


def digest_file(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for b in iter(lambda: stream.read(2 * MIB), b""):
            h.update(b)
    return h.hexdigest()


def fetch(url, proxy, dest, expected="", jobs=6, part_mib=80, detail=False):
    if not 1 <= jobs <= 12 or not 1 <= part_mib <= 128:
        raise ValueError("Invalid concurrency or part size")
    start = time.monotonic()
    dest = Path(dest)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Destination already exists")
    with session(proxy) as s:
        target, total, digest = metadata(s, url, expected.lower())
    # Avoid a final round where all but one or two lanes sit idle.
    waves = math.ceil(total / (jobs * part_mib * MIB))
    part = max(MIB, math.ceil(total / (jobs * waves)))
    count = math.ceil(total / part)
    if count > 65536:
        raise ValueError("Increase the part size")
    temp = dest.with_name(dest.name + ".edge-part")
    checkpoint = dest.with_name(dest.name + ".edge-progress")
    meta = {"size": total, "hash": digest, "part": part}
    if checkpoint.is_symlink() or temp.is_symlink():
        raise ValueError("Invalid temporary path")
    if checkpoint.exists():
        lines = checkpoint.read_text("ascii").splitlines()
        if json.loads(lines[0]) != meta or temp.stat().st_size != total:
            raise ValueError("Existing partial file has different parameters")
        done = {int(l) for l in lines[1:] if l}
        if not done <= set(range(count)):
            raise ValueError("Invalid checkpoint")
    else:
        with temp.open("xb") as out:
            if os.name != "nt":
                os.fchmod(out.fileno(), 0o600)
            out.truncate(total)
        with checkpoint.open("x", encoding="ascii") as fp:
            fp.write(json.dumps(meta) + "\n")
        done = set()
    # Separate streams provide bounded read-ahead. No changes to live HTTP
    # requests, per-site TLS settings, current system proxy, or the user's VPN.
    stop = threading.Event()
    mutex = threading.Lock()
    stats = {"received": 0, "first": None, "retries": 0}
    timing = []
    todo = iter(i for i in range(count) if i not in done)

    def worker():
        with session(proxy) as s, temp.open("r+b", buffering=0) as f:
            while not stop.is_set():
                with mutex:
                    idx = next(todo, None)
                if idx is None:
                    break
                lo = idx * part
                hi = min(total, lo + part)
                cur = lo
                begun = time.monotonic()
                first = None
                for attempt in range(3):
                    try:
                        if stop.is_set():
                            return
                        h = {"Range": f"bytes={cur}-{hi - 1}"}
                        if attempt:
                            # Rebind through the next download lane. The original token
                            # may have expired, so use the public URL on the last try.
                            s.close()
                            with mutex:
                                stats["retries"] += 1
                        from_byte = cur
                        with request(s, "GET", target if attempt < 2 else url, h) as r:
                            if (
                                r.status_code != 206
                                or r.headers.get("Content-Range") != f"bytes {cur}-{hi - 1}/{total}"
                            ):
                                raise ValueError(
                                    f"Range rejected or wrong response ({r.status_code})"
                                )
                            if r.headers.get("Content-Encoding", "identity") != "identity":
                                raise ValueError("Unexpected content encoding")
                            with mutex:
                                if stats["first"] is None:
                                    stats["first"] = time.monotonic()
                            if first is None:
                                first = time.monotonic()
                            sample = time.monotonic()
                            f.seek(cur)
                            for buf in r.iter_content(128 * 1024):
                                if stop.is_set():
                                    return
                                if cur + len(buf) > hi or f.write(buf) != len(buf):
                                    raise IOError("Invalid write")
                                cur += len(buf)
                                with mutex:
                                    stats["received"] += len(buf)
                                    lagging = len(done) >= max(1, count - 2)
                                # A long, slow tail gets ONE retry for its unreceived
                                # suffix, never a speculative duplicate request.
                                age = time.monotonic() - sample
                                if lagging and attempt == 0 and age >= 2 and hi - cur > 2 * MIB:
                                    rate = (cur - from_byte) / age
                                    if rate < 3 * MIB and (hi - cur) / max(1, rate) > 3:
                                        raise IOError("Slow tail")
                            if cur != hi:
                                raise IOError("Interrupted range")
                        break
                    except (requests.RequestException, OSError, ValueError):
                        if attempt == 2 or cur >= hi:
                            stop.set()
                            raise
                        time.sleep(0.25 * (2**attempt))
                with mutex:
                    timing.append(
                        (
                            idx,
                            round((first or begun) - start, 2),
                            round(time.monotonic() - start, 2),
                            attempt,
                        )
                    )
                    with checkpoint.open("a", encoding="ascii") as q:
                        q.write(str(idx) + "\n")
                    done.add(idx)

    with cf.ThreadPoolExecutor(min(jobs, count)) as pool:
        jobs_list = [pool.submit(worker) for _ in range(min(jobs, count))]
        try:
            for future in cf.as_completed(jobs_list):
                future.result()
        finally:
            stop.set()
    end = time.monotonic()
    if len(done) != count or digest_file(temp) != digest:
        raise ValueError("Hash mismatch. Discard both temporary files before another attempt.")
    # Atomic no-replace finalization on NTFS and Unix file systems.
    if os.name == "nt":
        os.rename(temp, dest)
    else:
        os.link(temp, dest)
        temp.unlink()
    checkpoint.unlink()
    elapsed = end - start
    return dict(
        sha256_ok=True,
        bytes=total,
        received=stats["received"],
        retries=stats["retries"],
        transfer_s=round(elapsed, 3),
        first_s=round((stats["first"] or start) - start, 3),
        Mbps=round(stats["received"] * 8 / 1e6 / elapsed, 2),
        finished_s=round(time.monotonic() - start, 3),
        **({"parts": timing} if detail else {}),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("dest", type=Path)
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--sha256", default="")
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--part-mib", type=int, default=80)
    parser.add_argument("--detail", action="store_true")
    print(json.dumps(fetch(**vars(parser.parse_args()))))


if __name__ == "__main__":
    try:
        main()
    except requests.RequestException as error:
        sys.exit(
            "HTTPS transfer failed ("
            + type(error).__name__
            + "). Partial data preserved if present."
        )
    except (ValueError, OSError) as error:
        sys.exit(str(error))
