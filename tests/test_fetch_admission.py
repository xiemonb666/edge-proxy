"""Injected clocks and nested slots simulate a peer response during a refresh."""

import hashlib
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import fetch

ORIGIN = "https://origin.example.org/file"
FRESH = "https://cdn.example.org/file"
PROXY = "http://127.0.0.1:7890"


class AdmissionTests(unittest.TestCase):
    def test_explicit_throttle_is_not_an_isolated_transport_loss(self):
        for status, delay in ((429, 0), (429, 5), (503, 3)):
            with self.subTest(status=status, delay=delay):
                w = fetch.TransferWindow(12, fetch._transient)
                with self.assertRaises(fetch._ServerBusy), w.slot():
                    raise fetch._ServerBusy(status, delay)
                self.assertEqual(w.limit, 6)
        w = fetch.TransferWindow(12, fetch._transient)
        with self.assertRaises(fetch.requests.Timeout), w.slot():
            raise fetch.requests.Timeout()
        self.assertEqual(w.limit, 12)

    def test_cohort_of_throttled_responses_decreases_once(self):
        w = fetch.TransferWindow(12, fetch._transient)
        with self.assertRaises(fetch._ServerBusy), ExitStack() as stack:
            for _ in range(12):
                stack.enter_context(w.slot())
            raise fetch._ServerBusy(429, 5)
        self.assertEqual(w.limit, 6)

    def test_throttle_during_refresh_blocks_next_get(self):
        clock = Mock(return_value=10.0)
        w = fetch.TransferWindow(2, fetch._transient, clock)
        with patch.object(fetch, "_read_metadata", return_value=(ORIGIN, 1, "a" * 64)):
            source = fetch._Source(None, ORIGIN, "")
        source._expired = True

        def refresh(*args):
            with self.assertRaises(fetch._ServerBusy), w.slot():
                raise fetch._ServerBusy(429, 5)
            return FRESH, source.total, source.digest

        def advance(delta):
            self.assertEqual(w._active, 0)
            clock.return_value += delta

        def request(s, method, url, headers):
            self.assertEqual(clock(), 15.0)
            self.assertEqual((method, url), ("GET", FRESH))
            r = fetch.requests.Response()
            r._content, r._content_consumed, r.status_code = b"x", True, 206
            return r

        with (
            patch.object(fetch, "_read_metadata", side_effect=refresh) as head,
            patch.object(w._cv, "wait", side_effect=advance),
            patch.object(fetch, "request", side_effect=request) as get,
            source.get(None, w, False, {"Range": "bytes=0-0"}),
        ):
            self.assertEqual(w.max_slot_wait, 5.0)
            self.assertEqual(w._active, 1)
        self.assertEqual(w._active, 0)
        self.assertEqual((head.call_count, get.call_count), (1, 1))

    def test_headers_and_first_payload_chunk_are_distinct(self):
        clock = Mock(return_value=100.0)
        payload = b"x"
        digest = hashlib.sha256(payload).hexdigest()

        def chunks(_):
            clock.return_value += 2.0
            yield payload

        def get(*args):
            clock.return_value += 0.25
            r = fetch.requests.Response()
            r._content, r._content_consumed, r.status_code = payload, True, 206
            r.headers["Content-Range"] = "bytes 0-0/1"
            r.iter_content = chunks
            return r

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch.time, "monotonic", clock),
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(payload), digest)),
            patch.object(fetch, "request", side_effect=get),
        ):
            detail = fetch.fetch(ORIGIN, PROXY, Path(d) / "detail", detail=True)
            default = fetch.fetch(ORIGIN, PROXY, Path(d) / "default")
        self.assertEqual(detail["first_s"], 0.25)
        self.assertEqual(detail["first_chunk_s"], 2.25)
        self.assertIn("max_slot_wait_s", detail)
        self.assertNotIn("max_slot_wait_s", default)
        self.assertNotIn("first_chunk_s", default)


if __name__ == "__main__":
    unittest.main()
