"""Unit tests and deterministic synthetic attempts. No sessions or external I/O."""

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
from fetch import TransferWindow, _TransferStopped, retry_delay


class WindowTests(unittest.TestCase):
    def create(self, jobs):
        self.t = 0.0
        self.window = TransferWindow(jobs, lambda e: isinstance(e, TimeoutError), lambda: self.t)
        return self.window

    def fail_wave(self, count):
        # Propagate a simultaneous failure to all GETs in the same cohort.
        with self.assertRaises(TimeoutError), ExitStack() as stack:
            for _ in range(count):
                stack.enter_context(self.window.slot())
            raise TimeoutError

    def succeed(self, count=1):
        for _ in range(count):
            with self.window.slot():
                pass

    def test_first_wave_full_width_and_fast_link_stays_full(self):
        for jobs in (1, 6, 12):
            w = self.create(jobs)
            for _ in range(10):
                with ExitStack() as stack:
                    for _ in range(jobs):
                        stack.enter_context(w.slot())
                    self.assertEqual(w._active, jobs)
                self.assertEqual(w.limit, jobs)

    def test_burst_decreases_once_then_floor_one(self):
        w = self.create(12)
        for expected in (6, 3, 1, 1):
            self.fail_wave(w.limit)
            self.assertEqual((w.limit, w._active), (expected, 0))

    def test_stale_success_cannot_restore(self):
        w = self.create(6)
        with ExitStack() as stack:
            for _ in range(4):
                stack.enter_context(w.slot())
            self.fail_wave(2)
            self.t += 5
        self.assertEqual(w.limit, 3)
        self.succeed(2)
        self.assertEqual(w.limit, 3)
        self.succeed()
        self.assertEqual(w.limit, 4)

    def test_isolated_loss_expires_after_clean_wave(self):
        w = self.create(12)
        for _ in range(3):
            self.fail_wave(1)
            self.assertEqual(w.limit, 12)
            self.succeed(12)

    def test_recurrent_congestion_defers_growth_at_bad_width(self):
        w = self.create(6)
        self.fail_wave(6)
        self.t += 2
        self.succeed(3)
        for rounds in (1, 2, 4, 8, 8):
            self.assertEqual(w.limit, 4)
            self.fail_wave(4)
            self.t += 2
            self.succeed(2)
            self.t += 2
            self.succeed(rounds*3 - 1)
            self.assertEqual(w.limit, 3)
            self.succeed()

    def test_hysteresis_and_recovery(self):
        w = self.create(6)
        self.fail_wave(6)
        self.t = 1.99
        self.succeed(30)
        self.assertEqual(w.limit, 3)
        for expected in (4, 5, 6, 6):
            self.t += 2
            self.succeed(20)
            self.assertEqual(w.limit, expected)

    def test_validation_disk_and_slow_tail_are_neutral(self):
        w = self.create(6)
        for error in (ValueError(), OSError(), Exception("tail")):
            with self.assertRaises(type(error)), w.slot():
                raise error
            self.assertEqual((w.limit, w._active), (6, 0))

    def test_waiter_woken_by_cancel_or_release(self):
        for cancel in (True, False):
            w = self.create(2)
            self.fail_wave(2)
            blocked = threading.Event()
            wait = w._cv.wait

            def signal_wait(*args, **kwargs):
                blocked.set()
                return wait(*args, **kwargs)

            w._cv.wait = signal_wait
            with ThreadPoolExecutor(1) as pool:
                with w.slot():
                    other = pool.submit(self.succeed)
                    self.assertTrue(blocked.wait(3))
                    self.assertFalse(other.done())
                    if cancel:
                        w.cancel()
                        with self.assertRaises(_TransferStopped):
                            other.result(3)
                if not cancel:
                    other.result(3)
            self.assertEqual(w._active, 0)

    def test_retry_budget(self):
        self.assertEqual([retry_delay(i, True) for i in range(6)], [.25, .5, 1, 2, 4, None])
        self.assertEqual([retry_delay(i, False) for i in range(3)], [.25, .5, None])


if __name__ == "__main__":
    unittest.main()
