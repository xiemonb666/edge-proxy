"""No remote downloads. Fault injection validates resume and hash rejection."""

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import fetch
from requests import ConnectionError

DATA = bytes(range(256)) * (1024 * 13)
HASH = hashlib.sha256(DATA).hexdigest()
ORIGIN = "https://files.example.org/model.bin"
PROXY = "http://127.0.0.1:7890"


class Response:
    def __init__(self, lo, hi, fail=False):
        self.headers = {"Content-Range": f"bytes {lo}-{hi}/{len(DATA)}"}
        self.status_code = 206
        self.lo = lo
        self.hi = hi
        self.fail = fail

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def iter_content(self, *_):
        yield DATA[self.lo : self.lo + 32768]
        if self.fail:
            raise ConnectionError("deliberate interruption")
        yield DATA[self.lo + 32768 : self.hi + 1]


class TestSegments(unittest.TestCase):
    def test_size_policy(self):
        jobs, length = fetch.sizing(1421488104)
        self.assertEqual(jobs, 12)
        self.assertEqual(length, 118457342)
        self.assertEqual(fetch.sizing(1421488104, 12, 128), (12, 118457342))
        self.assertEqual(fetch.sizing(438000000), (6, 73000000))
        self.assertEqual(fetch.sizing(1421488104, 6, 80), (6, 78971562))

    def test_rebalance_large_ranges_and_bound_request_growth(self):
        mib = fetch.MIB
        size = 1519984962
        jobs, part = fetch.sizing(size)
        self.assertEqual((jobs, part), (12, 126665414))
        self.assertEqual((size + part - 1) // part, 12)
        for n, cap in ((1023, 80), (1024, 128), (32768, 128), (65536, 128), (131072, 128), (524288, 128)):
            jobs, part = fetch.sizing(n * mib)
            count = (n * mib + part - 1) // part
            self.assertLessEqual(part, cap * mib)
            self.assertEqual(count % jobs, 0)
            self.assertLessEqual(count, max(1024, n // 128) + jobs)
        prior = 29614336
        header = json.dumps(dict(size=1421488104, hash=HASH, part=prior)).encode() + b"\n"
        self.assertEqual(fetch.parse_checkpoint(header, 1421488104, HASH)[0], prior)

    def test_logical_extent_and_non_sparse_fallback(self):
        n = 9 * fetch.MIB + 71
        for windows in (False, True):
            with (
                tempfile.TemporaryFile() as fp,
                patch.object(fetch, "windows_sparse", return_value=False),
            ):
                fetch.prepare_file(fp, n, windows)
                self.assertEqual(fp.seek(0, 2), n)
                for offset in [0, n // 2, n - 32]:
                    fp.seek(offset)
                    self.assertEqual(fp.read(32), bytes(32))

    def test_low_space_fails_before_transfer(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch.shutil, "disk_usage") as usage,
            patch.object(fetch, "request") as req,
        ):
            usage.return_value.free = 0
            with self.assertRaisesRegex(OSError, "free space"):
                fetch.fetch(ORIGIN, PROXY, Path(d) / "model", HASH)
            req.assert_not_called()
            self.assertFalse(list(Path(d).iterdir()))

    def test_suffix_only(self):
        req = []
        lock = threading.Lock()

        def get(s, m, url, h):
            lo, hi = map(int, h["Range"][6:].split("-"))
            with lock:
                req.append((lo, hi))
            return Response(lo, hi, lo == 0)

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch, "request", get),
        ):
            dest = Path(d) / "model"
            r = fetch.fetch(ORIGIN, PROXY, dest, HASH, jobs=3)
            self.assertEqual(r["retries"], 1)
            self.assertEqual(r["received"], len(DATA))
            self.assertEqual(dest.read_bytes(), DATA)
            self.assertEqual([p[0] for p in req].count(0), 1)
            self.assertIn(32768, [p[0] for p in req])
            with self.assertRaises(FileExistsError):
                fetch.fetch(ORIGIN, PROXY, dest, HASH)

    def test_corrupt_rejected(self):
        def get(s, m, url, h):
            lo, hi = map(int, h["Range"][6:].split("-"))
            return Response(lo, hi)

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), "0" * 64)),
            patch.object(fetch, "request", get),
        ):
            dest = Path(d) / "file"
            with self.assertRaisesRegex(ValueError, "Hash mismatch"):
                fetch.fetch(ORIGIN, PROXY, dest, "0" * 64, jobs=1)
            self.assertFalse(dest.exists())

    def test_saved_parts_skip(self):
        req = []

        def get(s, m, url, h):
            lo, hi = map(int, h["Range"][6:].split("-"))
            req.append(lo)
            return Response(lo, hi)

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch, "request", get),
        ):
            dest = Path(d) / "model"
            part = len(DATA) // 2
            (Path(d) / "model.edge-part").write_bytes(DATA[:part] + b"\x00" * part)
            (Path(d) / "model.edge-progress").write_text(
                json.dumps(dict(size=len(DATA), hash=HASH, part=part)) + "\n0\n", encoding="ascii"
            )
            r = fetch.fetch(ORIGIN, PROXY, dest, HASH, jobs=2)
            self.assertEqual(r["received"], part)
            self.assertEqual(req, [part])
            self.assertEqual(dest.read_bytes(), DATA)

    def test_checkpoint_write_error_does_not_reissue_get(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch, "request", return_value=Response(0, len(DATA) - 1)) as get,
            patch.object(fetch, "SAVE_INTERVAL", 32768),
            patch.object(fetch, "save_prefix", side_effect=OSError("disk full")),
        ):
            dest = Path(d) / "model"
            with self.assertRaisesRegex(OSError, "disk full"):
                fetch.fetch(ORIGIN, PROXY, dest, HASH, jobs=1)
            self.assertEqual(get.call_count, 1)
            self.assertFalse(dest.exists())

    def test_peer_relative_tail(self):
        self.assertFalse(fetch.slow_tail(440000, 490000, 9 * fetch.MIB))
        self.assertFalse(fetch.slow_tail(300000, 0, 80 * fetch.MIB))
        self.assertTrue(fetch.slow_tail(500000, 9 * fetch.MIB, 4 * fetch.MIB))

    def test_certificate_failure_not_retried(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch, "request", side_effect=fetch.requests.exceptions.SSLError()) as req,
        ):
            dest = Path(d) / "model"
            with self.assertRaises(fetch.requests.exceptions.SSLError):
                fetch.fetch(ORIGIN, PROXY, dest, HASH, jobs=1)
            self.assertEqual(req.call_count, 1)
            self.assertFalse(dest.exists())

    def test_restart_after_all_retries(self):
        calls = []

        def get(s, method, url, h):
            lo, hi = map(int, h["Range"][6:].split("-"))
            calls.append(lo)
            return Response(lo, hi, len(calls) <= 6)

        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch, "request", side_effect=get),
            patch.object(fetch, "retry_delay", side_effect=lambda n, _: 0 if n < 5 else None),
        ):
            dest = Path(d) / "model"
            with self.assertRaises(ConnectionError):
                fetch.fetch(ORIGIN, PROXY, dest, HASH, jobs=1)
            raw = (Path(d) / "model.edge-progress").read_bytes()
            self.assertEqual(fetch.parse_checkpoint(raw, len(DATA), HASH)[1], {0: 6 * 32768})
            result = fetch.fetch(ORIGIN, PROXY, dest, HASH, jobs=3)
            self.assertEqual(calls, [i * 32768 for i in range(7)])
            self.assertEqual(result["received"], len(DATA) - 6 * 32768)
            self.assertEqual(dest.read_bytes(), DATA)

    def test_os_lock_and_forced_exit(self):
        # The child uses synthetic chunks and exits without running finally.
        # Its first 8 MiB should survive and its lock should be released by the OS.
        child = """
import hashlib, os, sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import fetch
total = 9 * fetch.MIB
digest = hashlib.sha256(b'x' * total).hexdigest()
class Response:
    status_code = 206
    headers = {'Content-Range': f'bytes 0-{total-1}/{total}'}
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def iter_content(self, size):
        for _ in range(65):
            yield b'x' * size
        print('locked', flush=True)
        input()
        os._exit(23)
with patch.object(fetch, 'metadata', return_value=('fake', total, digest)), patch.object(fetch, 'request', return_value=Response()):
    fetch.fetch('fake', 'http://127.0.0.1:7890', sys.argv[2], jobs=1)
"""
        total = 9 * fetch.MIB
        digest = hashlib.sha256(b"x" * total).hexdigest()
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, total, digest)),
            patch.object(fetch, "request") as get,
        ):
            dest = Path(d) / "model"
            with subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    child,
                    str(Path(fetch.__file__).parent),
                    str(dest),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    self.assertEqual(proc.stdout.readline().strip(), "locked")
                    with self.assertRaises(fetch.DownloadBusy):
                        fetch.fetch(ORIGIN, PROXY, dest, digest)
                    get.assert_not_called()
                finally:
                    proc.communicate("\n", timeout=10)
            self.assertEqual(proc.returncode, 23)
            saved = 8 * fetch.MIB
            response = get.return_value.__enter__.return_value
            response.status_code = 206
            response.headers = {"Content-Range": f"bytes {saved}-{total - 1}/{total}"}
            response.iter_content.return_value = [b"x" * fetch.MIB]
            result = fetch.fetch(ORIGIN, PROXY, dest, digest)
            self.assertEqual(get.call_count, 1)
            self.assertEqual(get.call_args.args[-1], {"Range": f"bytes={saved}-{total - 1}"})
            self.assertEqual(result["received"], fetch.MIB)
            self.assertEqual(fetch.digest_file(dest), digest)
            self.assertEqual(list(Path(d).iterdir()), [dest])

    def test_bounded_slots_and_legacy_crlf(self):
        n = 65536
        total = 128 * fetch.MIB * n
        header = json.dumps(dict(size=total, hash=HASH, part=128 * fetch.MIB)).encode() + b"\r\n"
        fp = io.BytesIO(header + b"0\r\n0\r\n")
        slots = {}
        for idx in range(1, n):
            fetch.save_prefix(fp, slots, idx, 123)
        before = len(fp.getvalue())
        for step in range(1, 17):
            fetch.save_prefix(fp, slots, 1, step * fetch.SAVE_INTERVAL)
        self.assertEqual(len(fp.getvalue()), before)
        self.assertLess(before, fetch.MIB)
        _, sizes, parsed_slots = fetch.parse_checkpoint(fp.getvalue(), total, HASH)
        self.assertEqual(parsed_slots, slots)
        self.assertEqual(sizes[0], 128 * fetch.MIB)
        self.assertEqual(sizes[1], 128 * fetch.MIB)
        self.assertEqual(sizes[n - 1], 123)

    def test_invalid_prefix_and_hardlinks_no_transfer(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(fetch, "metadata", return_value=(ORIGIN, len(DATA), HASH)),
            patch.object(fetch, "request") as get,
        ):
            dest = Path(d) / "model"
            part = Path(d) / "model.edge-part"
            part.write_bytes(DATA)
            cp = Path(d) / "model.edge-progress"
            header = json.dumps(dict(size=len(DATA), hash=HASH, part=fetch.MIB)) + "\n"
            for row in (
                "3:00040001",
                "1:00",
                "0:00000000",
                "0:00000001\n0",
                "0\n0:00000001",
                "4:00000001",
            ):
                cp.write_text(header + row, encoding="ascii")
                with self.subTest(row=row), self.assertRaises(ValueError):
                    fetch.fetch(ORIGIN, PROXY, dest, HASH)
            cp.write_text(header, encoding="ascii")
            link = Path(d) / "other"
            for path in (part, cp):
                link.hardlink_to(path)
                with self.assertRaises(ValueError):
                    fetch.fetch(ORIGIN, PROXY, dest, HASH)
                link.unlink()
            get.assert_not_called()
            self.assertFalse(dest.exists())
            self.assertEqual(part.read_bytes(), DATA)


if __name__ == "__main__":
    unittest.main()
