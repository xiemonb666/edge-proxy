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
import shutil
import statistics
import stat
import sys
import threading
import time
from contextlib import contextmanager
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


def windows_sparse(stream, enable):
    """Ask NTFS to allocate blocks on demand. Unsupported volumes fall back."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        import ctypes.wintypes as win
        import msvcrt

        operation = ctypes.WinDLL("kernel32", use_last_error=True).DeviceIoControl
        operation.argtypes = [
            win.HANDLE,
            win.DWORD,
            win.LPVOID,
            win.DWORD,
            win.LPVOID,
            win.DWORD,
            ctypes.POINTER(win.DWORD),
            win.LPVOID,
        ]
        operation.restype = win.BOOL
        count = win.DWORD()
        mark = ctypes.c_ubyte(bool(enable))
        handle = msvcrt.get_osfhandle(stream.fileno())
        # FSCTL_SET_SPARSE + a one-byte FILE_SET_SPARSE_BUFFER.
        return bool(
            operation(handle, 0x000900C4, ctypes.byref(mark), 1, None, 0, ctypes.byref(count), None)
        )
    except (ImportError, OSError, AttributeError):
        return False


def prepare_file(stream, total, windows):
    """Create the logical extent once. Never skip zero initialization."""
    if windows and total >= 8 * MIB:
        windows_sparse(stream, True)
        stream.seek(total - 1)
        if stream.write(b"\0") != 1:
            raise OSError("Unable to size partial file")
    else:
        stream.truncate(total)


def sizing(total, jobs=None, part_mib=None):
    large = total >= 1024 * MIB
    jobs = (12 if large else 6) if jobs is None else jobs
    part_mib = (128 if large else 80) if part_mib is None else part_mib
    waves = math.ceil(total / (jobs * part_mib * MIB))
    return jobs, max(MIB, math.ceil(total / (jobs * waves)))


SAVE_INTERVAL = 8 * MIB


class DownloadBusy(OSError):
    """Another downloader holds the checkpoint lock."""


class _RetryRange(OSError):
    """An incomplete or slow HTTP range may be retried from the write cursor."""


class _IncompleteRange(_RetryRange):
    """The remote peer stopped before the promised range ended."""


def _transient(exc):
    errors = requests.exceptions
    return isinstance(
        exc, (_IncompleteRange, errors.Timeout, errors.ConnectionError, errors.ChunkedEncodingError)
    ) and not isinstance(exc, errors.SSLError)


class _TransferStopped(Exception):
    """The originating exception is reported by another worker."""


class TransferWindow:
    """Start at full width. Halve at most once per cohort of congested GETs."""

    def __init__(self, ceiling, transient, clock=time.monotonic):
        if ceiling < 1:
            raise ValueError("Empty window")
        self.ceiling = self.limit = ceiling
        self.stopped = threading.Event()
        self._cv = threading.Condition()
        self._active = self._epoch = self._successes = 0
        self._suspect = self._failed_width = 0
        self._rounds = 1
        self._next_growth = 0
        self._clock = clock
        self._transient = transient

    def cancel(self):
        with self._cv:
            self.stopped.set()
            self._cv.notify_all()

    @contextmanager
    def slot(self):
        with self._cv:
            self._cv.wait_for(lambda: self.stopped.is_set() or self._active < self.limit)
            if self.stopped.is_set():
                raise _TransferStopped
            self._active += 1
            epoch = self._epoch
        ok = congested = False
        try:
            yield
            ok = True
        except Exception as exc:
            congested = self._transient(exc)
            raise
        finally:
            with self._cv:
                self._active -= 1
                if epoch == self._epoch and not self.stopped.is_set():
                    # A single bad connection on an otherwise healthy fast link
                    # does not halve all traffic. Forget it after one clean wave.
                    if congested and self.limit == self.ceiling >= 4 and not self._suspect:
                        self._suspect = self.limit
                    elif congested:
                        self._suspect = 0
                        # Do not probe a repeatedly failing width on every wave.
                        if self.limit == self._failed_width:
                            self._rounds = min(8, self._rounds * 2)
                        else:
                            self._failed_width, self._rounds = self.limit, 1
                        self.limit = max(1, self.limit // 2)
                        self._epoch += 1
                        self._successes = 0
                        self._next_growth = self._clock() + 2
                    elif ok and self._suspect:
                        self._suspect -= 1
                    elif ok and self.limit < self.ceiling:
                        self._successes += 1
                        now = self._clock()
                        rounds = self._rounds if self.limit + 1 == self._failed_width else 1
                        if self._successes >= self.limit * rounds and now >= self._next_growth:
                            self.limit += 1
                            self._successes = 0
                            self._next_growth = now + 2
                self._cv.notify_all()


def slow_tail(rate, reference, remaining):
    # Do not reconnect just because the entire path is slow. Compare only
    # against recently completed, sufficiently large ranges from this file.
    return rate < min(3 * MIB, reference / 4) and remaining / max(1, rate) > 3


def retry_delay(attempt, transient):
    """Zero-based failed attempt. None means to surface this exception."""
    if attempt >= (5 if transient else 2):
        return None
    return 0.25 * (2**attempt)


def safe_partial(path, stream=None):
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or (stream is not None and not os.path.samestat(info, os.fstat(stream.fileno())))
    ):
        raise ValueError("Invalid temporary path")
    return info


def lock_checkpoint(fp):
    # Byte beyond all valid records, so the read-only progress monitor still works.
    # Closing this descriptor (including process exit) releases the OS lock.
    try:
        if os.name == "nt":
            import msvcrt

            fp.seek(2 * MIB)
            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            fp.seek(0)
        else:
            import fcntl

            fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        raise DownloadBusy("Cannot acquire exclusive download lock") from exc


def parse_checkpoint(raw, total, digest):
    """Read legacy completed indices and optional fixed-width prefix slots."""
    if not raw or len(raw) > MIB:
        raise ValueError("Invalid checkpoint size")
    lines = raw.splitlines(keepends=True)
    try:
        meta = json.loads(lines[0].decode("ascii"))
    except RecursionError as exc:
        raise ValueError("Invalid checkpoint") from exc
    part = meta.get("part") if isinstance(meta, dict) else None
    if (
        type(part) is not int
        or not MIB <= part <= 128 * MIB
        or type(meta.get("size")) is not int
        or meta != {"size": total, "hash": digest, "part": part}
    ):
        raise ValueError("Inconsistent checkpoint")
    count = (total + part - 1) // part
    if not 1 <= count <= 65536:
        raise ValueError("Invalid part count")
    prefixes, slots = {}, {}
    pos = len(lines[0])
    for line in lines[1:]:
        row = line.rstrip(b"\r\n")
        if row:
            match = re.fullmatch(rb"([0-9]{1,5})(?::([0-9a-f]{8}))?", row)
            if not match:
                raise ValueError("Invalid checkpoint entry")
            idx = int(match[1])
            if idx >= count or idx in slots:
                raise ValueError("Invalid checkpoint index")
            size = min(part, total - idx * part)
            if match[2]:
                if idx in prefixes:
                    raise ValueError("Conflicting checkpoint entries")
                size_so_far = int(match[2], 16)
                if not 0 < size_so_far <= size:
                    raise ValueError("Invalid range prefix")
                slots[idx] = pos + len(match[1]) + 1
                prefixes[idx] = size_so_far
            else:
                prefixes[idx] = size  # repeated legacy completion lines are harmless
        pos += len(line)
    # Reserve space before requesting any new data, even for bloated legacy files.
    if len(raw) + int(not raw.endswith(b"\n")) + 15 * (count - len(prefixes)) > MIB:
        raise ValueError("Not enough checkpoint space")
    return part, prefixes, slots


def save_prefix(fp, slots, idx, length):
    # One row per range, at most 15 bytes even for index 65535. Subsequent
    # updates overwrite only the eight ASCII digits, never the full checkpoint.
    digits = f"{length:08x}".encode("ascii")
    if idx in slots:
        fp.seek(slots[idx])
        data = digits
    else:
        start = fp.seek(0, os.SEEK_END)
        name = f"{idx}:".encode("ascii")
        data = name + digits + b"\n"
        if start + len(data) > MIB:
            raise ValueError("Checkpoint too large")
    if fp.write(data) != len(data):
        raise OSError("Checkpoint write failed")
    if idx not in slots:
        slots[idx] = start + len(name)


def fetch(url, proxy, dest, expected="", jobs=None, part_mib=None, detail=False):
    if (jobs is not None and not 1 <= jobs <= 12) or (
        part_mib is not None and not 1 <= part_mib <= 128
    ):
        raise ValueError("Invalid concurrency or part size")
    start = time.monotonic()
    dest = Path(dest)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Destination already exists")
    with session(proxy) as s:
        target, total, digest = metadata(s, url, expected.lower())
    # Avoid a final round where all but one or two lanes sit idle.
    # A resumed download keeps the original range layout even if concurrency changes.
    keep_layout = part_mib is None
    jobs, part = sizing(total, jobs, part_mib)
    temp = dest.with_name(dest.name + ".edge-part")
    checkpoint = dest.with_name(dest.name + ".edge-progress")
    if checkpoint.is_symlink() or temp.is_symlink():
        raise ValueError("Invalid temporary path")
    resume = checkpoint.exists()
    if resume:
        safe_partial(checkpoint)
        safe_partial(temp)
    else:
        if temp.exists():
            raise FileExistsError("Partial data without checkpoint")
        if shutil.disk_usage(dest.parent).free < total:
            raise OSError("Not enough free space for the complete file")
        if (total + part - 1) // part > 65536:
            raise ValueError("Increase the part size")
    with checkpoint.open("r+b" if resume else "x+b", buffering=0) as fp:
        lock_checkpoint(fp)
        safe_partial(checkpoint, fp)
        if dest.exists() or dest.is_symlink():
            raise FileExistsError("Destination already exists")
        if resume:
            raw = fp.read(MIB + 1)
            old, prefixes, slots = parse_checkpoint(raw, total, digest)
            if (not keep_layout and old != part) or safe_partial(temp).st_size != total:
                raise ValueError("Existing partial file has different parameters")
            part = old
            if not raw.endswith(b"\n"):
                fp.write(b"\n")
        else:
            with temp.open("xb") as out:
                if os.name != "nt":
                    os.fchmod(out.fileno(), 0o600)
                prepare_file(out, total, os.name == "nt")
            meta = {"size": total, "hash": digest, "part": part}
            header = (json.dumps(meta) + "\n").encode("ascii")
            if fp.write(header) != len(header):
                raise OSError("Checkpoint initialization failed")
            prefixes, slots = {}, {}
        result = _transfer(
            url,
            proxy,
            dest,
            jobs,
            detail,
            start,
            target,
            total,
            digest,
            part,
            temp,
            fp,
            prefixes,
            slots,
        )
    # A Windows progress reader may briefly hold the checkpoint open at publication.
    for attempt in range(4):
        try:
            checkpoint.unlink()
            break
        except PermissionError:
            if attempt == 3 or os.name != "nt":
                raise
            time.sleep(0.05)
    return result


def _transfer(
    url,
    proxy,
    dest,
    jobs,
    detail,
    start,
    target,
    total,
    digest,
    part,
    temp,
    fp,
    prefixes,
    slots,
):
    count = (total + part - 1) // part
    done = {i for i, n in prefixes.items() if n == min(part, total - i * part)}
    # Separate streams provide bounded read-ahead. No changes to live HTTP
    # requests, per-site TLS settings, current system proxy, or the user's VPN.
    window = TransferWindow(jobs, _transient)
    stop = window.stopped
    mutex = threading.Lock()
    stats = {"received": 0, "first": None, "retries": 0}
    timing = []
    reference_rates = []
    deferred = []
    todo = iter(i for i in range(count) if i not in done)

    def worker():
        with session(proxy) as s, temp.open("r+b", buffering=0) as f:
            safe_partial(temp, f)
            while not stop.is_set():
                with mutex:
                    idx = next(todo, None)
                    received_at_start = stats["received"]
                if idx is None:
                    break
                lo = idx * part
                hi = min(total, lo + part)
                cur = lo + prefixes.get(idx, 0)
                saved = initial = cur
                begun = time.monotonic()
                first = None
                try:
                    for attempt in range(6):
                        try:
                            if stop.is_set():
                                return
                            h = {"Range": f"bytes={cur}-{hi - 1}"}
                            if attempt:
                                # Rebind through the next download lane. The original token
                                # may have expired, so use the public URL from the third try.
                                s.close()
                                with mutex:
                                    stats["retries"] += 1
                            from_byte = cur
                            with window.slot(), request(s, "GET", target if attempt < 2 else url, h) as r:
                                if (
                                    r.status_code != 206
                                    or r.headers.get("Content-Range")
                                    != f"bytes {cur}-{hi - 1}/{total}"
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
                                        if cur < hi and cur - saved >= SAVE_INTERVAL:
                                            save_prefix(fp, slots, idx, cur - lo)
                                            saved = cur
                                        stats["received"] += len(buf)
                                        lagging = len(done) >= count - 2 and len(reference_rates) >= 3
                                        expected_rate = statistics.median(reference_rates) if lagging else 0
                                    # A long, slow tail gets ONE retry for its unreceived
                                    # suffix, never a speculative duplicate request.
                                    age = time.monotonic() - sample
                                    if lagging and attempt == 0 and age >= 2 and hi - cur > 2 * MIB:
                                        rate = (cur - from_byte) / age
                                        if slow_tail(rate, expected_rate, hi - cur):
                                            raise _RetryRange("Slow tail")
                                if cur != hi:
                                    raise _IncompleteRange("Interrupted range")
                            break
                        # Local write errors must stop the job, not request the same bytes again.
                        except _TransferStopped:
                            return
                        except (requests.RequestException, _RetryRange, ValueError) as exc:
                            if isinstance(exc, requests.exceptions.SSLError):
                                window.cancel()
                                raise
                            delay = retry_delay(attempt, _transient(exc))
                            if delay is None or cur >= hi:
                                # Retire this worker after persistent transport failure.
                                # Preserve progress on healthy peers, but fail fast on outage.
                                if cur < hi and _transient(exc):
                                    with mutex:
                                        if stats["received"] - received_at_start > cur - initial:
                                            deferred.append(exc)
                                            return
                                window.cancel()
                                raise
                            if stop.wait(delay):
                                return
                finally:
                    if saved < cur < hi:
                        with mutex:
                            save_prefix(fp, slots, idx, cur - lo)
                with mutex:
                    if not attempt and hi - initial >= 4 * MIB:
                        reference_rates.append((hi - initial) / max(0.001, time.monotonic() - sample))
                        del reference_rates[:-9]
                    timing.append(
                        (
                            idx,
                            round((first or begun) - start, 2),
                            round(time.monotonic() - start, 2),
                            attempt,
                        )
                    )
                    save_prefix(fp, slots, idx, hi - lo)
                    done.add(idx)

    with cf.ThreadPoolExecutor(min(jobs, count)) as pool:
        jobs_list = [pool.submit(worker) for _ in range(min(jobs, count))]
        try:
            for future in cf.as_completed(jobs_list):
                future.result()
        finally:
            window.cancel()
    if deferred:
        raise deferred[0]
    end = time.monotonic()
    safe_partial(temp)
    if len(done) != count or digest_file(temp) != digest:
        raise ValueError("Hash mismatch. Discard both temporary files before another attempt.")
    # Atomic no-replace finalization on NTFS and Unix file systems.
    if os.name == "nt":
        if temp.stat().st_file_attributes & stat.FILE_ATTRIBUTE_SPARSE_FILE:
            with temp.open("r+b") as out:
                windows_sparse(out, False)
        os.rename(temp, dest)
    else:
        os.link(temp, dest)
        temp.unlink()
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
    parser.add_argument("--jobs", type=int, help="1-12 concurrent ranges, automatic by size")
    parser.add_argument("--part-mib", type=int, help="1-128 MiB per range, automatic by size")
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
