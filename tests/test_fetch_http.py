"""Local HTTP fixtures only. No sockets, DNS, credentials or downloads."""

import hashlib
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import fetch

ORIGIN = "https://models.example.org/public/model"
STALE = "https://files.example.org/model?old"
FRESH = "https://files.example.org/model?new"
PROXY = "http://127.0.0.1:7890"
DATA = b"".join(bytes([i]) * fetch.MIB for i in range(6))
DIGEST = hashlib.sha256(DATA).hexdigest()


def reply(status, url=ORIGIN, body=b"", **headers):
    r = fetch.requests.Response()
    r.status_code = status
    r.url = url
    r.headers.update(headers)
    r._content, r._content_consumed = body, True
    return r


def linked(target, size=len(DATA), digest=DIGEST):
    return reply(302, Location=target, **{"X-Linked-Size": str(size), "X-Linked-ETag": digest})


def segment(url, header):
    lo, hi = map(int, header[6:].split("-"))
    return reply(206, url, DATA[lo : hi + 1], **{"Content-Range": f"bytes {lo}-{hi}/{len(DATA)}"})


class TestHTTP(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dest = Path(directory.name) / "model"

    def test_simultaneous_expiry_resolves_once(self):
        calls = []
        lock = threading.Lock()
        group = threading.Barrier(3)

        def send(session, method, url, headers, **options):
            self.assertFalse(session.trust_env)
            self.assertTrue(session.verify)
            self.assertFalse(options["allow_redirects"])
            self.assertEqual(options["stream"], method != "HEAD")
            self.assertFalse(session.cookies)
            session.cookies.set("test", "not-forwarded")
            with lock:
                calls.append((method, url))
                first = len(calls) == 1
            if method == "HEAD":
                self.assertEqual(url, ORIGIN)
                return linked(STALE if first else FRESH)
            if url == STALE:
                group.wait(5)
                return reply(403, url)
            self.assertEqual(url, FRESH)
            return segment(url, headers["Range"])

        with patch.object(fetch.requests.Session, "request", send):
            stats = fetch.fetch(ORIGIN, PROXY, self.dest, jobs=3, part_mib=1)
        self.assertEqual(calls.count(("HEAD", ORIGIN)), 2)
        self.assertEqual(calls.count(("GET", STALE)), 3)
        self.assertEqual(calls.count(("GET", FRESH)), 6)
        self.assertEqual(stats["received"], len(DATA))
        self.assertEqual(stats["retries"], 3)
        self.assertEqual(self.dest.read_bytes(), DATA)

    def test_interrupted_prefix_then_expiry_only_requests_suffix(self):
        ranges = []

        def send(session, method, url, headers, **options):
            if method == "HEAD":
                return linked(FRESH if ranges else STALE)
            ranges.append((url, headers["Range"]))
            if len(ranges) == 1:
                r = segment(url, headers["Range"])
                r._content = r._content[:32768]
                return r
            if url == STALE:
                return reply(410, url)
            return segment(url, headers["Range"])

        with (
            patch.object(fetch.requests.Session, "request", send),
            patch.object(fetch, "retry_delay", return_value=0),
        ):
            result = fetch.fetch(ORIGIN, PROXY, self.dest, jobs=1)
        suffix = f"bytes=32768-{len(DATA) - 1}"
        self.assertEqual(ranges[1:], [(STALE, suffix), (FRESH, suffix)])
        self.assertEqual(result["received"], len(DATA))
        self.assertEqual(fetch.digest_file(self.dest), DIGEST)

    def test_failed_refresh_is_terminal(self):
        for fresh, error in [
            (linked(FRESH, size=len(DATA) - 1), ValueError),
            (linked(FRESH, digest="1" * 64), ValueError),
            (linked("http://files.example.org/model"), ValueError),
            (fetch.requests.exceptions.SSLError(), fetch.requests.exceptions.SSLError),
        ]:
            with (
                self.subTest(fresh=fresh),
                patch.object(
                    fetch, "request", side_effect=[linked(STALE), reply(401, STALE), fresh]
                ) as req,
            ):
                with self.assertRaises(error):
                    fetch.fetch(ORIGIN, PROXY, self.dest, jobs=1)
                self.assertEqual(req.call_count, 3)
                self.assertFalse(self.dest.exists())
                cp = self.dest.with_name("model.edge-progress").read_bytes()
                self.assertNotIn(b"https:", cp)
                self.assertNotIn(b"?old", cp)

    def test_metadata_bounded_retry_and_tls_failure(self):
        stop = Mock()
        stop.wait.return_value = False
        timeout = fetch.requests.exceptions.Timeout()
        tls = fetch.requests.exceptions.SSLError()
        with patch.object(
            fetch,
            "request",
            side_effect=[timeout, reply(503, **{"Retry-After": "4"}), linked(FRESH)],
        ):
            self.assertEqual(
                fetch._read_metadata(None, ORIGIN, "", stop), (FRESH, len(DATA), DIGEST)
            )
        self.assertEqual([c.args[0] for c in stop.wait.call_args_list], [0.25, 4])
        for error, attempts in [(tls, 1), (timeout, 3)]:
            with patch.object(fetch, "request", side_effect=error) as req:
                with self.assertRaises(type(error)):
                    fetch._read_metadata(None, ORIGIN, "", stop)
                self.assertEqual(req.call_count, attempts)

    def test_server_pause_shared_across_slots(self):
        clock = Mock(return_value=0)
        w = fetch.TransferWindow(2, fetch._transient, clock)
        with self.assertRaises(fetch._ServerBusy), w.slot():
            fetch._check_busy(reply(429, **{"Retry-After": "5"}))
        self.assertEqual(w.limit, 1)
        clock.return_value = 2

        def advance(seconds):
            clock.return_value += seconds

        with patch.object(w._cv, "wait", side_effect=advance) as wait, w.slot():
            wait.assert_called_once_with(3)

    def test_same_stale_head_falls_back_to_public_get(self):
        seen = []

        def send(session, method, url, headers, **options):
            seen.append((method, url))
            if method == "HEAD":
                return linked(STALE)
            if url == STALE:
                return reply(403, STALE)
            if url == ORIGIN:
                return reply(302, ORIGIN, Location=FRESH)
            return segment(url, headers["Range"])

        with patch.object(fetch.requests.Session, "request", send):
            result = fetch.fetch(ORIGIN, PROXY, self.dest, jobs=1)
        self.assertEqual(result["received"], len(DATA))
        self.assertEqual(
            seen,
            [("HEAD", ORIGIN), ("GET", STALE), ("HEAD", ORIGIN), ("GET", ORIGIN), ("GET", FRESH)],
        )

    def test_retryable_server_error_recovers(self):
        with (
            patch.object(fetch, "retry_delay", return_value=0),
            patch.object(
                fetch,
                "request",
                side_effect=[
                    linked(FRESH),
                    reply(503, FRESH),
                    segment(FRESH, f"bytes=0-{len(DATA) - 1}"),
                ],
            ) as req,
        ):
            result = fetch.fetch(ORIGIN, PROXY, self.dest, jobs=1)
        self.assertEqual(req.call_count, 3)
        self.assertEqual(result["retries"], 1)
        self.assertEqual(result["received"], len(DATA))

    def test_hash_last_short_block(self):
        for data in (b"", b"data", DATA[: fetch.MIB + 19]):
            self.dest.write_bytes(data)
            self.assertEqual(fetch.digest_file(self.dest), hashlib.sha256(data).hexdigest())

    def test_one_shot_preview_uses_one_head_with_manual_hash(self):
        ask = Mock(return_value=DIGEST)

        def get(session, method, url, headers=None):
            if method == "HEAD":
                return linked(FRESH, digest="")
            return segment(url, headers["Range"])

        with patch.object(fetch, "request", side_effect=get) as req:
            with fetch.prepare(ORIGIN, PROXY, ask_sha256=ask) as (size, digest, save):
                self.assertEqual((size, digest), (len(DATA), DIGEST))
                self.assertEqual(save(self.dest)["received"], len(DATA))
                with self.assertRaisesRegex(ValueError, "already used"):
                    save(self.dest.with_name("other"))
            self.assertEqual([c.args[1] for c in req.call_args_list], ["HEAD"] + ["GET"] * 6)
            self.assertEqual(fetch.digest_file(self.dest), DIGEST)
            ask.assert_called_once_with()

    def test_expired_preview_rechecks_before_writing(self):
        for renewed in (linked(FRESH, size=1), linked(FRESH, digest="0" * 64)):
            with (
                patch.object(fetch, "request", side_effect=[linked(STALE), renewed]) as req,
                patch.object(fetch.time, "monotonic", side_effect=[10, 70]),
                fetch.prepare(ORIGIN, PROXY) as (_, _, save),
            ):
                with self.assertRaises(ValueError):
                    save(self.dest)
                self.assertEqual([c.args[1] for c in req.call_args_list], ["HEAD", "HEAD"])
                self.assertFalse(list(self.dest.parent.iterdir()))

    def test_closed_preview_and_existing_destination(self):
        with patch.object(fetch, "request", return_value=linked(FRESH)) as req:
            with fetch.prepare(ORIGIN, PROXY) as (_, _, save):
                pass
            with self.assertRaisesRegex(ValueError, "closed"):
                save(self.dest)
            with fetch.prepare(ORIGIN, PROXY) as (_, _, save):
                self.dest.write_bytes(b"kept")
                with self.assertRaises(FileExistsError):
                    save(self.dest)
                self.assertEqual(self.dest.read_bytes(), b"kept")
            self.assertEqual(req.call_count, 2)

    def test_retry_after_date_and_invalid_values(self):
        for value, expected in [
            ("Thu, 01 Jan 1970 00:00:07 GMT", 5),
            ("invalid", 1),
            ("00004", 4),
            ("9" * 5000, fetch.MAX_PAUSE + 1),
        ]:
            with patch.object(fetch.time, "time", return_value=2):
                with self.assertRaises(fetch._ServerBusy) as caught:
                    fetch._check_busy(reply(429, **{"Retry-After": value}))
            self.assertEqual(caught.exception.pause, expected)

    def test_long_pause_stops_without_early_retry(self):
        with patch.object(
            fetch, "request", side_effect=[linked(FRESH), reply(503, **{"Retry-After": "120"})]
        ) as req:
            with self.assertRaisesRegex(fetch._ServerBusy, "Retry later"):
                fetch.fetch(ORIGIN, PROXY, self.dest, jobs=1)
            self.assertEqual(req.call_count, 2)
            self.assertFalse(self.dest.exists())
            self.assertTrue(self.dest.with_name("model.edge-progress").is_file())

    def test_direct_head_connection_handed_to_one_worker(self):
        sessions = []

        def send(session, method, url, headers, **options):
            sessions.append(session)
            if method == "HEAD":
                return reply(200, **{"Content-Length": str(len(DATA))})
            return segment(url, headers["Range"])

        with patch.object(fetch.requests.Session, "request", send):
            fetch.fetch(ORIGIN, PROXY, self.dest, expected=DIGEST, jobs=1, part_mib=1)
        self.assertEqual(len(sessions), 7)
        self.assertEqual(len(set(sessions)), 1)


if __name__ == "__main__":
    unittest.main()
