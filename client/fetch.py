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
from contextlib import contextmanager, nullcontext
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

MIB = 1048576


def urlcheck(url):
    """Validate the requested origin on every redirect, without a local DNS lookup."""
    if not isinstance(url, str) or re.search(r"[\x00-\x20\x7f\\]", url):
        raise ValueError("Expected a public HTTPS resource")
    u = urlsplit(url)
    host = (u.hostname or "").removesuffix(".")
    if (
        u.scheme != "https"
        or not host
        or host.endswith(".")
        or u.username is not None
        or u.password is not None
        or u.port not in (443, None)
        or "%" in u.netloc
        or u.fragment
    ):
        raise ValueError("Expected a public HTTPS resource")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        # Reject local destinations after IDNA normalization. A full-width
        # dot or letter must not turn an unchecked name into a local destination.
        try:
            name = host.encode("idna").decode("ascii").lower().removesuffix(".")
        except UnicodeError as exc:
            raise ValueError("Invalid hostname") from exc
        if (
            "." not in name
            or name.endswith((".local", ".lan", ".internal", ".localhost", ".home.arpa"))
            or name == "home.arpa"
            or len(name) > 253
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                   for part in name.split("."))
            or re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", name.rsplit(".", 1)[-1])
        ):
            raise ValueError("Local or ambiguous hostname not allowed")
    else:
        if not addr.is_global or addr.is_multicast:
            raise ValueError("Non-public address")
    return url


def session(proxy):
    u = urlsplit(proxy)
    if (
        u.scheme not in ("http", "socks5h")
        or u.hostname not in ("127.0.0.1", "::1")
        or not u.port
        or u.username is not None
        or u.password is not None
        or u.query or u.fragment
        or u.path not in ("", "/")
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
            # A HEAD has no body. Complete it so the first same-host GET
            # can reuse the proxy tunnel and verified TLS connection.
            stream=method != "HEAD",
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


def metadata(s, url, expected, *, ask_sha256=None):
    with request(s, "HEAD", url) as resp:
        _check_busy(resp)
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
    published = re.fullmatch("[a-f0-9]{64}", candidate)
    if expected and published and expected != candidate:
        raise ValueError("Expected hash disagrees with the publisher")
    if not expected and not published and size > 0 and ask_sha256 is not None:
        expected = ask_sha256()
    digest = (expected or candidate).lower()
    if not re.fullmatch("[a-f0-9]{64}", digest) or size <= 0:
        raise ValueError("Pass --sha256 with the published file hash")
    return target, size, digest


def digest_file(path):
    h = hashlib.sha256()
    # Re-read the entire on-disk file, reusing one buffer for every block.
    block = memoryview(bytearray(512 * 1024))
    with path.open("rb") as stream:
        while size := stream.readinto(block):
            h.update(block[:size])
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
    if part_mib is None:
        # Use a single balanced wave when the file fits. Range setup can
        # dominate short downloads. Reassign late suffixes only on demand.
        # A persisted layout still takes precedence on resume.
        part_mib = 128 if large else 80
    waves = math.ceil(total / (jobs * part_mib * MIB))
    return jobs, max(MIB, math.ceil(total / (jobs * waves)))


SAVE_INTERVAL = 8 * MIB


class DownloadBusy(OSError):
    """Another downloader holds the checkpoint lock."""


class _RetryRange(OSError):
    """An incomplete or slow HTTP range may be retried from the write cursor."""


class _IncompleteRange(_RetryRange):
    """The remote peer stopped before the promised range ended."""


class _SlowTail(_RetryRange):
    """Close an outlier before handing its unread suffix to idle workers."""


class _ExpiredTarget(_RetryRange):
    """A redirected download needs a new public resolution."""


class _ServerBusy(_RetryRange):
    def __init__(self, status, pause):
        super().__init__(f"Server returned HTTP {status}. Retry later.")
        self.status = status
        self.pause = pause


MAX_PAUSE = 30


def _check_busy(response):
    status = response.status_code
    if status not in (408, 429, 500, 502, 503, 504):
        return
    value = response.headers.get("Retry-After", "").strip()
    pause = 1 if status == 429 else 0
    if value.isascii() and value.isdecimal():
        digits = value.lstrip("0")
        pause = int(digits or "0") if len(digits) <= 2 else MAX_PAUSE + 1
    elif value:
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is not None:
                pause = max(0, date.timestamp() - time.time())
        except (ValueError, OverflowError, OSError, TypeError):
            pass
    raise _ServerBusy(status, pause)


def _transient(exc):
    errors = requests.exceptions
    transient = (
        _IncompleteRange,
        _ServerBusy,
        errors.Timeout,
        errors.ConnectionError,
        errors.ChunkedEncodingError,
    )
    return isinstance(exc, transient) and not isinstance(exc, errors.SSLError)


class _TransferStopped(Exception):
    """The originating exception is reported by another worker."""


def _read_metadata(s, url, expected, stop, ask_sha256=None):
    # Initial lookup and refresh have their own small, bounded retry budget.
    for attempt in range(3):
        try:
            if ask_sha256 is not None:
                return metadata(s, url, expected, ask_sha256=ask_sha256)
            return metadata(s, url, expected)
        except (requests.RequestException, _ServerBusy) as exc:
            pause = exc.pause if isinstance(exc, _ServerBusy) else 0
            if not _transient(exc) or attempt == 2 or pause > MAX_PAUSE:
                raise
            if stop.wait(max(pause, retry_delay(attempt, True))):
                raise _TransferStopped


class _Source:
    """One download's signed location. Only one worker resolves an expired link."""

    def __init__(self, origin, url, expected, ask_sha256=None):
        self.origin = origin
        self.url = url
        self._lock = threading.Lock()
        self._expired = False
        self._target, self.total, self.digest = _read_metadata(
            origin, url, expected, threading.Event(), ask_sha256
        )

    @contextmanager
    def get(self, s, window, via_origin, headers):
        while True:
            with window.slot() as epoch:
                with self._lock:
                    if not window.admitted(epoch):
                        continue
                    if self._expired:
                        try:
                            fresh, total, digest = _read_metadata(
                                s, self.url, self.digest, window.stopped
                            )
                            if (total, digest) != (self.total, self.digest):
                                raise ValueError("File changed during transfer")
                        except Exception:
                            window.cancel()
                            raise
                        # Some intermediaries keep returning the same stale redirect.
                        self._target = self.url if fresh == self._target else fresh
                        self._expired = False
                    target = self.url if via_origin else self._target
                # Concurrent GETs may have reduced the window or set Retry-After
                # during refresh. Release this slot before rejoining the queue.
                if not window.admitted(epoch):
                    continue
                with request(s, "GET", target, headers) as response:
                    _check_busy(response)
                    if target != self.url and response.status_code in (401, 403, 410):
                        with self._lock:
                            if self._target == target:
                                self._expired = True
                        raise _ExpiredTarget("Redirected download refused")
                    yield response
                    return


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
        self._resume_at = 0
        self.max_slot_wait = 0
        self._clock = clock
        self._transient = transient

    def cancel(self):
        with self._cv:
            self.stopped.set()
            self._cv.notify_all()

    def admitted(self, epoch):
        with self._cv:
            if self.stopped.is_set():
                raise _TransferStopped
            return epoch == self._epoch and self._clock() >= self._resume_at

    def healthy(self):
        with self._cv:
            return (
                self.limit == self.ceiling and not self._suspect
                and not self.stopped.is_set() and self._clock() >= self._resume_at
            )

    @contextmanager
    def slot(self):
        with self._cv:
            entered = self._clock()
            while not self.stopped.is_set():
                now = self._clock()
                remaining = self._resume_at - now
                if remaining <= 0 and self._active < self.limit:
                    break
                self._cv.wait(remaining if remaining > 0 else None)
            if self.stopped.is_set():
                raise _TransferStopped
            self.max_slot_wait = max(self.max_slot_wait, now - entered)
            self._active += 1
            epoch = self._epoch
        ok = congested = explicit = False
        pause = 0
        try:
            yield epoch
            ok = True
        except Exception as exc:
            congested = self._transient(exc)
            if isinstance(exc, _ServerBusy):
                pause = exc.pause
                explicit = exc.status == 429 or pause > 0
            raise
        finally:
            with self._cv:
                self._active -= 1
                if pause > MAX_PAUSE:
                    self.stopped.set()
                elif pause:
                    self._resume_at = max(self._resume_at, self._clock() + pause)
                if epoch == self._epoch and not self.stopped.is_set():
                    # A single bad connection on an otherwise healthy fast link
                    # does not halve all traffic. Forget it after one clean wave.
                    if (
                        congested
                        and not explicit
                        and self.limit == self.ceiling >= 4
                        and not self._suspect
                    ):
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
                    elif ok and self._clock() < self._resume_at:
                        pass  # The slot was withdrawn or completed during a shared pause.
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
    wait = remaining / max(1, rate)
    if rate < min(3 * MIB, reference / 4) and wait > 3:
        return True
    # A long straggler can still be several MiB/s. Allow intervention only
    # with a large remainder and a margin for another request. The caller
    # requires spare workers, two slow intervals and a healthy origin.
    return remaining >= 12 * MIB and reference >= 4 * MIB and rate < reference * 0.70 and wait > 4


class _TailSamples:
    """Require two consecutive slow intervals, even after a fast start."""

    def __init__(self, cur, now):
        self.cur, self.when = cur, now
        self.previous = self.latest = None

    def delayed(self, cur, remaining, now, references):
        elapsed = now - self.when
        if elapsed >= 1:
            # The slow lane may already have two full observations by the
            # time the first healthy peers complete. Keep them independently.
            self.previous, self.latest = self.latest, (cur - self.cur) / elapsed
            self.cur, self.when = cur, now
        if self.previous is None or len(references) < 3:
            return False
        rate = max(self.previous, self.latest)
        if 0 < elapsed < 1:
            # A recovery in the current partial interval vetoes a handoff.
            rate = max(rate, (cur - self.cur) / elapsed)
        recent = [speed for end, speed in references if 0 <= now - end <= 30]
        return len(recent) >= 3 and slow_tail(rate, statistics.median(recent), remaining)


class _Part:
    """One checkpoint row, even if the final suffix is handled out of order."""

    def __init__(self, idx, lo, cur, hi):
        self.idx, self.lo, self.saved, self.hi = idx, lo, cur, hi
        self.pending = {}
        self.first = None
        self.retries = 0
        self.shared = False

    def advance(self, fp, slots, start, cur):
        # A later fragment may finish first. Never persist a cursor beyond a
        # hole. A restart can safely fetch any uncommitted suffix again.
        if start > self.saved:
            self.pending[start] = cur
            return
        while cur in self.pending:
            cur = self.pending.pop(cur)
        save_prefix(fp, slots, self.idx, cur - self.lo)
        self.saved = cur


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


def _destination(dest):
    dest = Path(dest)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Destination already exists")
    return dest


@contextmanager
def prepare(url, proxy, *, ask_sha256=None):
    """Preview one public file and bind its verified metadata to a one-shot save."""
    with session(proxy) as s:
        opened = time.monotonic()
        source = _Source(s, url, "", ask_sha256)
        total, digest = source.total, source.digest
        s.cookies.clear()

        def save(dest):
            nonlocal source
            current, source = source, None
            if current is None:
                raise ValueError("Preview already used or closed")
            dest = _destination(dest)
            start = time.monotonic()
            # Do not count the folder picker as transfer time. Recheck older
            # previews against their original size and SHA before writing.
            if start - opened >= 60:
                current = _Source(s, url, digest)
                if (current.total, current.digest) != (total, digest):
                    raise ValueError("File changed during preview")
            return _download(current, proxy, dest, None, None, False, start)

        try:
            yield total, digest, save
        finally:
            source = None
            s.cookies.clear()


def fetch(url, proxy, dest, expected="", jobs=None, part_mib=None, detail=False):
    if (jobs is not None and not 1 <= jobs <= 12) or (
        part_mib is not None and not 1 <= part_mib <= 128
    ):
        raise ValueError("Invalid concurrency or part size")
    start = time.monotonic()
    dest = _destination(dest)
    with session(proxy) as s:
        source = _Source(s, url, expected.lower())
        return _download(source, proxy, dest, jobs, part_mib, detail, start)


def _download(source, proxy, dest, jobs, part_mib, detail, start):
    total, digest = source.total, source.digest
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
            source,
            proxy,
            dest,
            jobs,
            detail,
            start,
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
    source,
    proxy,
    dest,
    jobs,
    detail,
    start,
    part,
    temp,
    fp,
    prefixes,
    slots,
):
    total, digest = source.total, source.digest
    count = (total + part - 1) // part
    done = {i for i, n in prefixes.items() if n == min(part, total - i * part)}
    # Separate streams provide bounded read-ahead. No changes to live HTTP
    # requests, per-site TLS settings, current system proxy, or the user's VPN.
    window = TransferWindow(jobs, _transient)
    stop = window.stopped
    mutex = threading.Condition(threading.Lock())
    stats = {"received": 0, "first": None, "first_chunk": None, "retries": 0}
    timing = []
    reference_rates = []
    deferred = []
    todo = iter(i for i in range(count) if i not in done)
    unclaimed = count - len(done)
    workers = min(jobs, unclaimed)
    active = retired = 0
    fragments = []

    def idle_workers():
        return workers - active - retired - len(fragments)

    def worker(index):
        nonlocal active, retired, unclaimed
        # The HEAD session is handed to exactly one worker, never shared.
        client = nullcontext(source.origin) if index == 0 else session(proxy)
        with client as s, temp.open("r+b", buffering=0) as f:
            safe_partial(temp, f)
            while not stop.is_set():
                with mutex:
                    idx = next(todo, None)
                    if idx is None:
                        # Keep warm sessions available for a bounded tail handoff.
                        while active and not fragments and not stop.is_set():
                            mutex.wait()
                        if not fragments or stop.is_set():
                            return
                        block, cur, hi, first_attempt = fragments.pop()
                    else:
                        unclaimed -= 1
                        first_attempt = 0
                        lo = idx * part
                        hi = min(total, lo + part)
                        cur = lo + prefixes.get(idx, 0)
                        block = _Part(idx, lo, cur, hi)
                    active += 1
                    received_at_start = stats["received"]
                saved = initial = cur
                expired = False
                try:
                    for attempt in range(first_attempt, 6):
                        try:
                            if stop.is_set():
                                return
                            h = {"Range": f"bytes={cur}-{hi - 1}"}
                            if attempt:
                                # A handed-off prefix already uses a different session.
                                if attempt > first_attempt:
                                    s.close()
                                with mutex:
                                    stats["retries"] += 1
                                    block.retries += 1
                            # After two ordinary failures try resolving via GET.
                            # A refreshed HEAD already supplied a new signed link.
                            via_origin = attempt >= 2 and not expired
                            with source.get(s, window, via_origin, h) as r:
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
                                sample = time.monotonic()
                                with mutex:
                                    if stats["first"] is None:
                                        stats["first"] = sample
                                    if block.first is None:
                                        block.first = sample
                                monitor = (
                                    _TailSamples(cur, sample)
                                    if workers > 1 and not attempt and not block.shared else None
                                )
                                f.seek(cur)
                                for buf in r.iter_content(128 * 1024):
                                    if stop.is_set():
                                        return
                                    if not buf:
                                        continue
                                    if detail and stats["first_chunk"] is None:
                                        with mutex:
                                            if stats["first_chunk"] is None:
                                                stats["first_chunk"] = time.monotonic()
                                    if cur + len(buf) > hi or f.write(buf) != len(buf):
                                        raise IOError("Invalid write")
                                    cur += len(buf)
                                    with mutex:
                                        if cur < hi and cur - saved >= SAVE_INTERVAL:
                                            block.advance(fp, slots, initial, cur)
                                            saved = cur
                                        stats["received"] += len(buf)
                                        if (
                                            monitor and hi - cur > 2 * MIB
                                            and monitor.delayed(
                                                cur, hi - cur, time.monotonic(),
                                                reference_rates if len(done) >= count - 2 else (),
                                            )
                                            and not unclaimed
                                            and idle_workers() > 0
                                            and not deferred and window.healthy()
                                        ):
                                            raise _SlowTail("Slow tail")
                                if cur != hi:
                                    raise _IncompleteRange("Interrupted range")
                            break
                        # Local write errors must stop the job, not request the same bytes again.
                        except _TransferStopped:
                            return
                        except (requests.RequestException, _RetryRange, ValueError) as exc:
                            if isinstance(exc, requests.exceptions.SSLError) or stop.is_set():
                                window.cancel()
                                raise
                            if isinstance(exc, _SlowTail):
                                # Only the last two logical parts qualify, once each.
                                # Close the old response before reusing idle peers.
                                with mutex:
                                    block.shared = True
                                    if saved < cur:
                                        block.advance(fp, slots, initial, cur)
                                    saved = cur
                                    remaining = hi - cur
                                    width = min(3, idle_workers(), remaining // (2 * MIB))
                                    if width > 0 and not deferred and window.healthy():
                                        # Charge the leading fragment for the retry, and
                                        # retain normal backoff for all transport errors.
                                        for i in range(width - 1, -1, -1):
                                            boundary = cur + remaining * i // width
                                            fragments.append((block, boundary, hi, int(i == 0)))
                                            hi = boundary
                                        retired += 1
                                        return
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
                            expired = isinstance(exc, _ExpiredTarget)
                            if stop.wait(0 if expired else delay):
                                return
                finally:
                    with mutex:
                        active -= 1
                        mutex.notify_all()
                        if saved < cur < hi:
                            block.advance(fp, slots, initial, cur)
                with mutex:
                    end = time.monotonic()
                    if not attempt and not block.shared and hi - initial >= 4 * MIB:
                        reference_rates.append((end, (hi - initial) / max(0.001, end - sample)))
                        del reference_rates[:-9]
                    block.advance(fp, slots, initial, hi)
                    if block.saved == block.hi:
                        timing.append(
                            (
                                block.idx,
                                round(block.first - start, 2),
                                round(end - start, 2),
                                block.retries,
                            )
                        )
                        done.add(block.idx)

    with cf.ThreadPoolExecutor(min(jobs, count)) as pool:
        jobs_list = [pool.submit(worker, i) for i in range(workers)]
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
        **(
            dict(
                parts=timing,
                first_chunk_s=round((stats["first_chunk"] or start) - start, 3),
                max_slot_wait_s=round(window.max_slot_wait, 3),
            )
            if detail else {}
        ),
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
