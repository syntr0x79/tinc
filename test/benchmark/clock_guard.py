#!/usr/bin/env python3
"""Pure clock-guard fixtures: no privileges, network, or real affinity changes."""

import importlib.util
import itertools
from pathlib import Path
import threading
import unittest
from unittest.mock import Mock, patch

path = Path(__file__).resolve().parents[1] / "network" / "clock_guard.py"
spec = importlib.util.spec_from_file_location("benchmark_clock_guard", path)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

MONO = 100_000_000_000
EPOCH = 1_700_000_000_000_000_000


def sample(raw, ppm=0, step=0, before=0, width=100, tail=100):
    mono = MONO + (raw + before) * (1_000_000 + ppm) // 1_000_000
    return {"raw_before_ns": raw, "monotonic_before_ns": mono,
            "realtime_ns": EPOCH + mono + step + width // 2,
            "monotonic_after_ns": mono + width,
            "raw_after_ns": raw + before + width + tail}


def burst(start, ppm=0, before=0):
    return [sample(start + i * 20_000_000, ppm, before=before) for i in range(3)]


class ClockGuardTests(unittest.TestCase):
    def test_read_order_brackets_both_relationships(self):
        with patch.object(guard.time, "clock_gettime_ns", side_effect=[1, 2, 3, 4, 5]) as read:
            result = guard.sample_clocks()
        self.assertEqual([c.args[0] for c in read.call_args_list], [
            guard.time.CLOCK_MONOTONIC_RAW, guard.time.CLOCK_MONOTONIC,
            guard.time.CLOCK_REALTIME, guard.time.CLOCK_MONOTONIC,
            guard.time.CLOCK_MONOTONIC_RAW])
        self.assertEqual(list(result.values()), [1, 2, 3, 4, 5])

    def test_normal_rates_and_constant_offsets(self):
        for ppm in (0, 500, -500):
            with self.subTest(ppm=ppm):
                a, b = sample(0, ppm), sample(2_000_000_000, ppm)
                result = guard.assess_rate(a, b)
                self.assertEqual(result["status"], "pass")
                self.assertLessEqual(result["ppm_interval"][0], ppm)
                self.assertGreaterEqual(result["ppm_interval"][1], ppm)
                for point in (a, b):
                    point["monotonic_before_ns"] += 500_000_000_000
                    point["monotonic_after_ns"] += 500_000_000_000
                    point["realtime_ns"] += 900_000_000_000
                self.assertEqual(guard.assess_rate(a, b), result)
                self.assertEqual(guard.assess_epoch_step(a, b)["status"], "pass")

    def test_large_positive_and_negative_slew(self):
        for ppm in (39186, -40000):
            with self.subTest(ppm=ppm):
                result = guard.assess_rate(sample(0, ppm), sample(1_000_000_000, ppm))
                self.assertEqual((result["status"], result["reason"]), ("fail", "large_slew"))

    def test_rate_exact_threshold_transitions(self):
        for ppm, expected in ((1000, "pass"), (-1000, "pass"), (1001, "fail"), (-1001, "fail")):
            with self.subTest(ppm=ppm):
                a, b = sample(0, ppm, width=0, tail=0), sample(1_000_000_000, ppm, width=0, tail=0)
                self.assertEqual(guard.assess_rate(a, b, resolution_ns=0)["status"], expected)
        # Quantization covering the boundary cannot certify either side.
        self.assertEqual(guard.assess_rate(sample(0, 1000), sample(1_000_000_000, 1000))["status"], "inconclusive")

    def test_preemption_before_or_after_mono_is_not_a_false_slew(self):
        for kwargs in ({"before": 10_000_000}, {"tail": 10_000_000}):
            with self.subTest(kwargs=kwargs):
                a, b = sample(0, **kwargs), sample(1_000_000_000)
                self.assertEqual(guard.assess_rate(a, b)["status"], "inconclusive")

    def test_real_steps_fail_even_with_normal_rate(self):
        for step in (-850_000_000, 850_000_000):
            with self.subTest(step=step):
                a, b = sample(0), sample(1_000_000_000, step=step)
                self.assertEqual(guard.assess_rate(a, b)["status"], "pass")
                self.assertEqual(guard.assess_epoch_step(a, b)["reason"], "epoch_step")
                self.assertEqual(guard.assess_epoch_step(a, b)["status"], "fail")

    def test_epoch_exact_threshold_transitions(self):
        for step, expected in ((2_000_000, "pass"), (-2_000_000, "pass"),
                               (2_000_001, "fail"), (-2_000_001, "fail")):
            with self.subTest(step=step):
                result = guard.assess_epoch_step(sample(0, width=0, tail=0),
                                                sample(1_000_000_000, step=step, width=0, tail=0),
                                                resolution_ns=0)
                self.assertEqual(result["status"], expected)

    def test_pause_around_real_read_is_uncertain_not_a_step(self):
        a, b = sample(0, width=10_000_000), sample(1_000_000_000)
        result = guard.assess_epoch_step(a, b)
        self.assertEqual(result["status"], "inconclusive")
        self.assertLess(result["step_interval_ns"][0], 0)
        self.assertGreater(result["step_interval_ns"][1], 0)

    def test_nonmonotone_and_nonfinite_samples_are_not_certified(self):
        a, b = sample(0), sample(1_000_000_000)
        for key, value in (("raw_after_ns", -1), ("monotonic_after_ns", MONO - 1),
                           ("realtime_ns", float("nan")), ("raw_before_ns", True)):
            with self.subTest(key=key):
                bad = {**a, key: value}
                self.assertEqual(guard.assess_rate(bad, b)["status"], "inconclusive")
                self.assertEqual(guard.assess_epoch_step(bad, b)["status"], "inconclusive")
        self.assertEqual(guard.assess_rate(b, a)["status"], "inconclusive")
        self.assertEqual(guard.assess_monitor([a, b, a])["status"], "inconclusive")

    def test_calibration_is_passive_and_stops_on_clear_result(self):
        for ppm, expected in ((0, "pass"), (39186, "fail")):
            with self.subTest(ppm=ppm):
                readings = iter(burst(0, ppm) + burst(1_000_000_000, ppm))
                wait = Mock()
                result = guard.calibrate(sampler=lambda: next(readings), sleeper=wait, resolution_ns=1)
                self.assertEqual(result["status"], expected)
                self.assertEqual(len(result["attempts"]), 1)
                self.assertEqual(len(result["attempts"][0]["raw_samples"]), 6)
                wait.assert_called_once_with(1.0)

    def test_uncertain_calibration_retries_without_selecting_by_rate(self):
        values = (burst(0, before=10_000_000) + burst(1_000_000_000, before=10_000_000)
                  + burst(2_000_000_000) + burst(3_000_000_000))
        readings, wait = iter(values), Mock()
        result = guard.calibrate(sampler=lambda: next(readings), sleeper=wait, resolution_ns=1)
        self.assertEqual(result["status"], "pass")
        self.assertEqual([a["status"] for a in result["attempts"]], ["inconclusive", "pass"])
        self.assertEqual(wait.call_count, 2)
        self.assertEqual(result["requested_wait_seconds"], 2)

    def test_uncertain_calibration_has_a_three_attempt_bound(self):
        values = []
        for n in range(3):
            values += burst(n * 2_000_000_000, before=10_000_000)
            values += burst((n * 2 + 1) * 1_000_000_000, before=10_000_000)
        readings, wait = iter(values), Mock()
        result = guard.calibrate(sampler=lambda: next(readings), sleeper=wait, resolution_ns=1)
        self.assertEqual(result["status"], "inconclusive")
        self.assertFalse(result["allowed"])
        self.assertEqual(wait.call_count, 3)

    def test_read_error_and_unavailable_raw_are_retained(self):
        with patch.object(guard.time, "clock_gettime_ns", side_effect=OSError("clock read failed")):
            wait = Mock()
            result = guard.calibrate(attempts=1, sleeper=wait, resolution_ns=1)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("OSError", result["attempts"][0]["errors"][0])
        wait.assert_not_called()
        self.assertEqual(result["requested_wait_seconds"], 0)
        with patch.object(guard.time, "CLOCK_MONOTONIC_RAW", None):
            result = guard.calibrate(attempts=1, resolution_ns=1)
        self.assertIn("unavailable", result["attempts"][0]["errors"][0])

    def test_monitor_detects_cancelled_steps_that_endpoints_miss(self):
        values = [sample(i * 20_000_000, step=850_000_000 if 20 <= i < 40 else 0)
                  for i in range(101)]
        self.assertEqual(guard.assess_epoch_step(values[0], values[-1])["status"], "pass")
        result = guard.assess_monitor(values)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(len(result["raw_samples"]), 101)
        self.assertEqual(sum(c["reason"] == "epoch_step" for c in result["checks"]), 2)

    def test_monitor_rate_blocks_detect_slew_hidden_by_whole_average(self):
        values = []
        for i in range(151):
            raw = i * 20_000_000
            point = sample(raw)
            shift = raw // 25 if raw <= 1_500_000_000 else (3_000_000_000 - raw) // 25
            for key in ("monotonic_before_ns", "monotonic_after_ns", "realtime_ns"):
                point[key] += shift
            values.append(point)
        self.assertEqual(guard.assess_rate(values[0], values[-1])["status"], "pass")
        result = guard.assess_monitor(values)
        self.assertEqual(result["status"], "fail")
        self.assertTrue(any(c["reason"] == "large_slew" for c in result["checks"]))

    def test_monitor_uncertainty_and_errors_preserve_all_samples(self):
        values = [sample(i * 20_000_000) for i in range(101)]
        values[10] = sample(200_000_000, width=10_000_000)
        result = guard.assess_monitor(values)
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["raw_samples"], values)
        healthy = [sample(0), sample(2_000_000_000)]
        self.assertEqual(guard.assess_monitor(healthy, errors=["sample overflow"])["status"], "inconclusive")
        self.assertEqual(guard.assess_monitor([sample(0), sample(20_000_000)])["status"], "inconclusive")

    def test_observer_affinity_is_thread_local_and_restored(self):
        values, changes = itertools.count(), []
        main_thread = threading.get_ident()
        def pin(pid, mask):
            changes.append((threading.get_ident(), pid, set(mask)))
        with patch.object(guard.os, "sched_getaffinity", side_effect=[{0, 1}, {0}, {0, 1}], create=True), \
             patch.object(guard.os, "sched_setaffinity", side_effect=pin, create=True):
            observer = guard.ClockMonitor(control_cpu=0, resolution_ns=1,
                                          sampler=lambda: sample(next(values) * 2_000_000_000)).start()
            result = observer.finish()
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["observer_affinity_restored"])
        self.assertEqual(result["observed_thread_affinity"], [0])
        self.assertEqual([change[2] for change in changes], [{0}, {0, 1}])
        self.assertTrue(all(tid != main_thread and pid == 0 for tid, pid, _ in changes))

    def test_observer_read_failure_restores_affinity_and_keeps_prefix(self):
        reader = Mock(side_effect=[sample(0), OSError("second read failed")])
        with patch.object(guard.os, "sched_getaffinity", side_effect=[{0, 1}, {0}, {0, 1}], create=True), \
             patch.object(guard.os, "sched_setaffinity", create=True) as pin:
            observer = guard.ClockMonitor(control_cpu=0, resolution_ns=1, sampler=reader).start()
            result = observer.finish()
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(len(result["raw_samples"]), 1)
        self.assertTrue(result["observer_affinity_restored"])
        self.assertIn("OSError", result["errors"][0])
        self.assertEqual(pin.call_args_list[-1].args, (0, {0, 1}))

    def test_unavailable_control_cpu_does_not_mutate_affinity(self):
        with patch.object(guard.os, "sched_getaffinity", return_value={1}, create=True), \
             patch.object(guard.os, "sched_setaffinity", create=True) as pin:
            result = guard.ClockMonitor(control_cpu=0, resolution_ns=1).start().finish()
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("outside", result["errors"][0])
        pin.assert_not_called()

    def test_short_tail_is_not_diluted_by_the_whole_window(self):
        values = []
        for i in range(76):
            raw = i * 20_000_000
            shift = max(0, raw - 1_300_000_000) * 4000 // 1_000_000
            point = sample(raw)
            for key in ("monotonic_before_ns", "monotonic_after_ns", "realtime_ns"):
                point[key] += shift
            values.append(point)
        self.assertEqual(guard.assess_rate(values[0], values[-1])["status"], "pass")
        result = guard.assess_monitor(values)
        self.assertEqual(result["status"], "fail")
        self.assertTrue(any(c["kind"] == "tail_rate" and c["status"] == "fail"
                            for c in result["checks"]))

    def test_unexpected_worker_exception_cannot_certify_a_healthy_prefix(self):
        values = iter([sample(0), sample(2_000_000_000)])
        observer = guard.ClockMonitor(sampler=lambda: next(values), resolution_ns=1).start()
        observer._thread.join(timeout=0.2)
        result = observer.finish()
        self.assertEqual(len(result["raw_samples"]), 2)
        self.assertEqual(result["status"], "inconclusive")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("StopIteration" in error for error in result["errors"]))

    def test_invalid_configuration_is_explicit(self):
        for kwargs in ({"attempts": 4}, {"wait_seconds": 0}, {"wait_seconds": 2}):
            with self.assertRaises(ValueError):
                guard.calibrate(**kwargs)
        for resolution in (-1, float("nan")):
            with self.assertRaises(ValueError):
                guard.assess_rate(sample(0), sample(1_000_000_000), resolution_ns=resolution)
        with self.assertRaises(ValueError):
            guard.ClockMonitor(control_cpu=-1)


if __name__ == "__main__":
    unittest.main()
