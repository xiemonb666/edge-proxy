"""Deterministic range fixtures. No sockets, credentials or external downloads."""

import hashlib
import io
import itertools
import json
import sys
import tempfile
import threading
import unittest
from functools import lru_cache
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import fetch

MIB = fetch.MIB
CHUNK = 128 * 1024
PART = 17 * MIB + 37  # exercise unaligned split boundaries
FAST = 10 * MIB
URL = "https://example.org/data"
PROXY = "http://127.0.0.1:7890"
PATTERN = bytes(range(251)) * (CHUNK // 251 + 2)


def payload(start, size):
    pos = start % 251
    return PATTERN[pos : pos + size]


@lru_cache(maxsize=4)
def digest(total):
    result = hashlib.sha256()
    for pos in range(0, total, CHUNK):
        result.update(payload(pos, min(CHUNK, total - pos)))
    return result.hexdigest()


class Origin:
    """Synchronize the first wave and let the fast peers finish first."""

    def __init__(self, jobs=4, slow=(0,), fault=None):
        self.jobs, self.slow, self.fault = jobs, slow, fault
        self.total = jobs * PART
        self.local = threading.local()
        self.lock = threading.Lock()
        self.wave = threading.Barrier(jobs, timeout=10)
        self.dips = threading.Barrier(len(slow), timeout=10) if fault == "burst" else None
        self.ready = threading.Event()
        self.later_finished = threading.Event()
        self.peers = self.later = self.active = self.peak = 0
        self.cuts = {}
        self.calls = []
        self.initial_sessions = {}
        self.handoff_sessions = set()

    def clock(self):
        # Per-worker elapsed time avoids multiplying simulated time by job count.
        self.local.now = getattr(self.local, "now", 100.0) + 0.0001
        return self.local.now

    def get(self, session, method, url, headers):
        lo, last = map(int, headers["Range"][6:].split("-"))
        hi = last + 1
        idx = lo // PART
        full = hi - lo == PART
        with self.lock:
            if not full and lo < self.cuts.get(idx, self.total):
                raise AssertionError("Suffix started before the original response closed")
            if full:
                self.initial_sessions[idx] = session
            else:
                self.handoff_sessions.add(session)
            record = [lo, hi, lo]
            self.calls.append(record)
            self.active += 1
            self.peak = max(self.peak, self.active)
        if full:
            self.wave.wait()
        leading = not full and lo == self.cuts[idx]
        r = fetch.requests.Response()
        r.status_code = 206
        r.headers["Content-Range"] = f"bytes {lo}-{last}/{self.total}"
        if leading and self.fault == "wrong":
            r.headers["Content-Range"] = f"bytes {lo + 1}-{last}/{self.total}"

        def stream(size):
            if full and idx in self.slow and not self.ready.wait(10):
                raise AssertionError("Healthy ranges did not finish")
            if leading and self.fault == "gap":
                if not self.later_finished.wait(10):
                    raise AssertionError("Missing later fragments")
                raise fetch.requests.exceptions.SSLError("Deliberate failure")
            for pos in range(lo, hi, size):
                data = payload(pos, min(size, hi - pos))
                if full and idx in self.slow:
                    # A fast prefix hides a sudden collapse in a lifetime average.
                    if pos + size - lo >= FAST:
                        if self.dips:
                            self.dips.wait()
                        self.local.now += 1.0
                elif self.fault == "weak" or not full:
                    self.local.now += 0.5  # slow fragments must never split again
                else:
                    self.local.now += len(data) / (16 * MIB)
                record[2] += len(data)
                yield data

        def close():
            with self.lock:
                self.active -= 1
                if full:
                    self.cuts[idx] = record[2]
                elif not leading and record[2] == hi:
                    self.later += 1
                    if self.later == 2:
                        self.later_finished.set()

        r.iter_content, r.close = stream, close
        return r

    def download(self, dest):
        save = fetch.save_prefix
        delay = fetch.retry_delay

        def checkpoint(fp, slots, idx, length):
            save(fp, slots, idx, length)
            if idx not in self.slow and length == PART:
                self.peers += 1
                if self.peers == self.jobs - len(self.slow):
                    self.ready.set()

        with (
            patch.object(fetch.time, "monotonic", self.clock),
            patch.object(fetch, "metadata", return_value=(URL, self.total, digest(self.total))),
            patch.object(fetch, "request", self.get),
            patch.object(fetch, "save_prefix", checkpoint),
            patch.object(fetch, "retry_delay", lambda n, t: 0 if delay(n, t) is not None else None),
        ):
            return fetch.fetch(URL, PROXY, dest, jobs=self.jobs, detail=True)


class TailTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dest = Path(folder.name) / "data"

    def check_coverage(self, origin, result):
        self.assertEqual(origin.active, 0)
        self.assertEqual(origin.peak, origin.jobs)
        self.assertEqual(result["received"], origin.total)
        self.assertEqual(sorted(p[0] for p in result["parts"]), list(range(origin.jobs)))
        self.assertEqual(sum(p[3] for p in result["parts"]), result["retries"])
        cursor = 0
        for lo, hi, end in sorted(origin.calls):
            self.assertEqual(lo, cursor)
            self.assertLessEqual(end, hi)
            cursor = end
        self.assertEqual(cursor, origin.total)
        self.assertEqual(fetch.digest_file(self.dest), digest(origin.total))

    def test_fast_start_then_collapse_splits_only_the_unread_suffix(self):
        origin = Origin()
        result = origin.download(self.dest)
        self.assertEqual(origin.cuts[0], FAST + 2 * CHUNK)
        self.assertEqual(result["retries"], 1)
        self.assertEqual(len(origin.calls), origin.jobs + 3)
        self.assertTrue(all(hi - lo >= 2 * MIB for lo, hi, _ in origin.calls))
        self.assertNotIn(origin.initial_sessions[0], origin.handoff_sessions)
        self.assertTrue(origin.handoff_sessions <= set(origin.initial_sessions.values()))
        self.check_coverage(origin, result)

    def test_fully_healthy_and_uniformly_slow_keep_one_get_per_part(self):
        for fault in (None, "weak"):
            with self.subTest(fault=fault):
                origin = Origin(slow=(), fault=fault)
                result = origin.download(self.dest)
                self.assertEqual(result["retries"], 0)
                self.assertEqual(len(origin.calls), origin.jobs)
                self.check_coverage(origin, result)
                self.dest.unlink()

    def test_multiple_slow_ranges_share_a_file_wide_budget(self):
        origin = Origin(jobs=6, slow=(0, 1))
        result = origin.download(self.dest)
        self.assertEqual(result["retries"], 2)
        self.assertLessEqual(len(origin.calls), origin.jobs + 6)
        self.check_coverage(origin, result)

    def test_three_simultaneous_dips_do_not_trigger_a_retry_burst(self):
        origin = Origin(jobs=6, slow=(0, 1, 2), fault="burst")
        result = origin.download(self.dest)
        self.assertEqual(result["retries"], 0)
        self.assertEqual(len(origin.calls), origin.jobs)
        self.check_coverage(origin, result)

    def test_congested_window_does_not_redistribute(self):
        origin = Origin()
        with patch.object(fetch.TransferWindow, "healthy", return_value=False) as check:
            result = origin.download(self.dest)
        check.assert_called()
        self.assertEqual(result["retries"], 0)
        self.assertEqual(len(origin.calls), origin.jobs)
        self.check_coverage(origin, result)

    def test_suspect_throttled_and_stopped_windows_are_ineligible(self):
        window = fetch.TransferWindow(4, fetch._transient)
        self.assertTrue(window.healthy())
        with self.assertRaises(fetch.requests.Timeout), window.slot():
            raise fetch.requests.Timeout()
        self.assertFalse(window.healthy())
        for _ in range(4):
            with window.slot():
                pass
        self.assertTrue(window.healthy())
        with self.assertRaises(fetch._ServerBusy), window.slot():
            raise fetch._ServerBusy(429, 0)
        self.assertFalse(window.healthy())
        window = fetch.TransferWindow(4, fetch._transient)
        window.cancel()
        self.assertFalse(window.healthy())

    def test_late_fragments_cannot_hide_a_gap_after_failure(self):
        origin = Origin(fault="gap")
        with self.assertRaises(fetch.requests.exceptions.SSLError):
            origin.download(self.dest)
        self.assertFalse(self.dest.exists())
        self.assertTrue(origin.later_finished.is_set())
        raw = self.dest.with_name("data.edge-progress").read_bytes()
        _, prefixes, _ = fetch.parse_checkpoint(raw, origin.total, digest(origin.total))
        self.assertEqual(prefixes, {0: origin.cuts[0], 1: PART, 2: PART, 3: PART})
        origin.fault = None
        origin.calls.clear()
        result = origin.download(self.dest)
        self.assertEqual(origin.calls, [[origin.cuts[0], PART, PART]])
        self.assertEqual(result["received"], PART - origin.cuts[0])
        self.assertEqual(fetch.digest_file(self.dest), digest(origin.total))

    def test_wrong_fragment_range_cannot_publish(self):
        origin = Origin(fault="wrong")
        with self.assertRaisesRegex(ValueError, "wrong response"):
            origin.download(self.dest)
        self.assertFalse(self.dest.exists())
        self.assertLessEqual(len(origin.calls), origin.jobs + 4)

    def test_rate_windows_ignore_short_dips_stale_peers_and_small_samples(self):
        for refs in ([(0, 8 * MIB)] * 2, [(-60, 8 * MIB)] * 3, [(0, CHUNK)] * 3):
            monitor = fetch._TailSamples(0, 0)
            for n in range(1, 4):
                self.assertFalse(monitor.delayed(n * CHUNK, 9 * MIB, n, refs))
        refs = [(0, 8 * MIB)] * 3
        monitor = fetch._TailSamples(0, 0)
        for t, pos in enumerate((CHUNK, 8 * MIB, 8 * MIB + CHUNK), 1):
            self.assertFalse(monitor.delayed(pos, 9 * MIB, t, refs))
        self.assertTrue(monitor.delayed(8 * MIB + 2 * CHUNK, 9 * MIB, 4, refs))

    def test_moderate_lag_requires_a_large_suffix_and_a_gain(self):
        self.assertTrue(fetch.slow_tail(5 * MIB, 8 * MIB, 32 * MIB))
        for rate, reference, rest in [(5, 8, 20), (5, 7, 40), (3, 3, 45), (1, 4, 10)]:
            self.assertFalse(fetch.slow_tail(rate * MIB, reference * MIB, rest * MIB))
        samples = fetch._TailSamples(0, 0)
        peers = [(1, 8 * MIB)] * 4
        self.assertFalse(samples.delayed(5 * MIB, 34 * MIB, 1, peers))
        self.assertTrue(samples.delayed(10 * MIB, 29 * MIB, 2, peers))
        self.assertFalse(samples.delayed(12 * MIB, 27 * MIB, 2.25, peers))

    def test_initial_slow_windows_count_when_references_arrive(self):
        for offset, delayed in ((CHUNK // 4, True), (2 * MIB, False)):
            monitor = fetch._TailSamples(0, 0)
            for n in (1, 2):
                self.assertFalse(monitor.delayed(n * CHUNK, 9 * MIB, n, ()))
            peers = [(2.1, 8 * MIB)] * 3
            self.assertEqual(
                monitor.delayed(2 * CHUNK + offset, 9 * MIB, 2.25, peers), delayed
            )

    def test_partial_fragments_merge_only_when_contiguous(self):
        # Resume seven bytes into the final part. Check all 90 orderings of two
        # progress writes on each of three fragments against actual byte coverage.
        initial, end = MIB + 7, MIB + 61
        meta = dict(size=end, hash=digest(end), part=MIB)
        for order in sorted(set(itertools.permutations((0, 0, 1, 1, 2, 2)))):
            fp = io.BytesIO((json.dumps(meta) + "\n").encode("ascii"))
            row = fetch._Part(1, MIB, initial, end)
            slots = {}
            fetch.save_prefix(fp, slots, 1, initial - MIB)
            written, counts = set(), [0, 0, 0]
            for lane in order:
                start = initial + lane * 18
                counts[lane] += 1
                stop = start + counts[lane] * 9
                written.update(range(start, stop))
                row.advance(fp, slots, start, stop)
                gap = next((i for i in range(initial, end) if i not in written), end)
                _, prefixes, _ = fetch.parse_checkpoint(fp.getvalue(), end, digest(end))
                self.assertEqual(prefixes, {1: gap - MIB}, order)
            self.assertFalse(row.pending)


if __name__ == "__main__":
    unittest.main()
