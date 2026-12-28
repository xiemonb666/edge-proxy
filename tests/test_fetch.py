"""No remote downloads. Fault injection validates resume and hash rejection."""

import hashlib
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
        self.assertEqual(fetch.sizing(438000000), (6, 73000000))
        self.assertEqual(fetch.sizing(1421488104, 6, 80), (6, 78971562))

    def test_logical_extent_and_non_sparse_fallback(self):
        n = 9 * fetch.MIB + 71
        for windows in (False, True):
            with tempfile.TemporaryFile() as fp, patch.object(fetch, "windows_sparse", return_value=False):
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
            import json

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


if __name__ == "__main__":
    unittest.main()
