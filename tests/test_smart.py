"""Verify that cache refresh and dial failures only update future route choices."""

import queue
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import smart


class BackgroundTest(unittest.TestCase):
    def test_hot_cache_no_probe(self):
        source = "https://static.example.org/check.txt"
        host = "static.example.org"
        net = b"test"
        with tempfile.TemporaryDirectory() as d, closing(smart.Cache(Path(d) / "cache")) as c:
            c.put(c.key(net, source), True, "fast", int(time.time()))
            proc = Mock()
            proc.poll.return_value = None
            with (
                patch.object(smart, "network_key", return_value=net),
                patch.object(smart, "measure") as probe,
                patch.object(smart, "select") as choose,
            ):
                smart.supervise(
                    proc,
                    {"secret": "test"},
                    {host: "opt"},
                    "Proxy",
                    (1, 2, 3),
                    [source],
                    queue.Queue(),
                    c,
                    "auto",
                    True,
                )
                probe.assert_not_called()
                choose.assert_called_once_with(3, "test", "opt", "DIRECT")

    def test_prefetch_and_actual_failure(self):
        source = "https://static.example.org/check.txt"
        host = "static.example.org"
        net = b"test"
        with tempfile.TemporaryDirectory() as d:
            c = smart.Cache(Path(d) / "cache")
            try:
                cache_key = c.key(net, source)
                c.put(cache_key, True, "fast", int(time.time()) - 1770)
                failures = queue.Queue()
                proc = Mock()
                proc.poll.side_effect = [None, None, None, None, 0]
                calls = []

                class Future:
                    def done(self):
                        return True

                    def result(self):
                        return True, "fast"

                class Pool:
                    def __init__(self, *args):
                        pass

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        pass

                    def submit(self, fn, *args):
                        calls.append("scheduled")
                        return Future()

                def tick(delay):
                    if calls == ["DIRECT", "scheduled"]:
                        calls.append("tick")
                    elif calls[-1] == "tick":
                        calls.append("fail")
                        failures.put(host)

                with (
                    patch.object(smart, "network_key", return_value=net),
                    patch.object(smart.cf, "ThreadPoolExecutor", Pool),
                    patch.object(smart.time, "sleep", side_effect=tick),
                    patch.object(smart, "select", side_effect=lambda *args: calls.append(args[-1])),
                    self.assertRaisesRegex(RuntimeError, "Core exited"),
                ):
                    smart.supervise(
                        proc,
                        {"secret": "test"},
                        {host: "opt"},
                        "Proxy",
                        (1, 2, 3),
                        [source],
                        failures,
                        c,
                        "auto",
                        False,
                    )
                self.assertEqual(calls, ["DIRECT", "scheduled", "tick", "fail", "Proxy"])
                self.assertFalse(c.get(cache_key, int(time.time()))[0])
            finally:
                c.close()


if __name__ == "__main__":
    unittest.main()
