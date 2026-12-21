#!/usr/bin/env python3
"""Read-only benchmark clock checks; no clock setting or network operations.

PASS certifies only the sampled MONOTONIC/RAW rate and REALTIME/MONOTONIC
relationship. RAW is not an external time reference and a monitor cannot see
steps that cancel completely between samples. Keep the samples on failures.
"""

import math
import os
import threading
import time

RATE_LIMIT_PPM = 1000
STEP_LIMIT_NS = 2_000_000
NANOSECONDS = 1_000_000_000


def sample_clocks():
    """Bracket MONOTONIC with RAW and REALTIME with MONOTONIC, using integers."""
    raw = getattr(time, "CLOCK_MONOTONIC_RAW", None)
    if raw is None:
        raise RuntimeError("CLOCK_MONOTONIC_RAW is unavailable")
    return {
        "raw_before_ns": time.clock_gettime_ns(raw),
        "monotonic_before_ns": time.clock_gettime_ns(time.CLOCK_MONOTONIC),
        "realtime_ns": time.clock_gettime_ns(time.CLOCK_REALTIME),
        "monotonic_after_ns": time.clock_gettime_ns(time.CLOCK_MONOTONIC),
        "raw_after_ns": time.clock_gettime_ns(raw),
    }


def clock_resolution_ns():
    """Use a conservative common quantization allowance, read once per check."""
    raw = getattr(time, "CLOCK_MONOTONIC_RAW", None)
    if raw is None:
        raise RuntimeError("CLOCK_MONOTONIC_RAW is unavailable")
    clocks = (raw, time.CLOCK_MONOTONIC, time.CLOCK_REALTIME)
    return max(1, *(math.ceil(time.clock_getres(clock) * NANOSECONDS) for clock in clocks))


def _valid(sample):
    keys = ("raw_before_ns", "monotonic_before_ns", "realtime_ns",
            "monotonic_after_ns", "raw_after_ns")
    return (all(type(sample.get(key)) is int for key in keys)
            and sample["raw_before_ns"] <= sample["raw_after_ns"]
            and sample["monotonic_before_ns"] <= sample["monotonic_after_ns"])


def assess_rate(first, last, limit_ppm=RATE_LIMIT_PPM, resolution_ns=1):
    """Bound the average MONOTONIC/RAW rate; preemption widens the interval."""
    if (type(limit_ppm) is not int or not 0 <= limit_ppm < 1_000_000
            or type(resolution_ns) is not int or resolution_ns < 0):
        raise ValueError("invalid rate threshold or resolution")
    if not _valid(first) or not _valid(last):
        return {"status": "inconclusive", "reason": "invalid_sample"}
    delta_m = last["monotonic_before_ns"] - first["monotonic_before_ns"]
    delta_r_min = last["raw_before_ns"] - first["raw_after_ns"] - 2 * resolution_ns
    delta_r_max = last["raw_after_ns"] - first["raw_before_ns"] + 2 * resolution_ns
    delta_m_min, delta_m_max = delta_m - 2 * resolution_ns, delta_m + 2 * resolution_ns
    result = {"limit_ppm": limit_ppm, "monotonic_delta_ns": delta_m,
              "raw_delta_interval_ns": [delta_r_min, delta_r_max]}
    if delta_r_min <= 0 or delta_m_min <= 0:
        return {**result, "status": "inconclusive", "reason": "nonpositive_baseline"}
    result["ppm_interval"] = [(delta_m_min / delta_r_max - 1) * 1_000_000,
                              (delta_m_max / delta_r_min - 1) * 1_000_000]
    # Integer comparisons keep the exact threshold independent of float rounding.
    if (delta_m_min * 1_000_000 > delta_r_max * (1_000_000 + limit_ppm)
            or delta_m_max * 1_000_000 < delta_r_min * (1_000_000 - limit_ppm)):
        return {**result, "status": "fail", "reason": "large_slew"}
    if (delta_m_min * 1_000_000 >= delta_r_max * (1_000_000 - limit_ppm)
            and delta_m_max * 1_000_000 <= delta_r_min * (1_000_000 + limit_ppm)):
        return {**result, "status": "pass", "reason": "within_limit"}
    return {**result, "status": "inconclusive", "reason": "wide_uncertainty"}


def assess_epoch_step(first, last, limit_ns=STEP_LIMIT_NS, resolution_ns=1):
    """Bound the change of REALTIME minus MONOTONIC between two samples."""
    if (type(limit_ns) is not int or limit_ns < 0
            or type(resolution_ns) is not int or resolution_ns < 0):
        raise ValueError("invalid step threshold or resolution")
    if not _valid(first) or not _valid(last):
        return {"status": "inconclusive", "reason": "invalid_sample"}
    if last["monotonic_before_ns"] <= first["monotonic_after_ns"]:
        return {"status": "inconclusive", "reason": "overlapping_samples"}
    offsets = [(s["realtime_ns"] - s["monotonic_after_ns"] - 2 * resolution_ns,
                s["realtime_ns"] - s["monotonic_before_ns"] + 2 * resolution_ns)
               for s in (first, last)]
    lower, upper = offsets[1][0] - offsets[0][1], offsets[1][1] - offsets[0][0]
    result = {"limit_ns": limit_ns, "offset_intervals_ns": offsets,
              "step_interval_ns": [lower, upper]}
    if lower > limit_ns or upper < -limit_ns:
        return {**result, "status": "fail", "reason": "epoch_step"}
    if lower >= -limit_ns and upper <= limit_ns:
        return {**result, "status": "pass", "reason": "within_limit"}
    return {**result, "status": "inconclusive", "reason": "wide_uncertainty"}


def _summary(checks, samples, errors=()):
    status = ("fail" if any(c["status"] == "fail" for c in checks) else
              "inconclusive" if errors or not checks or any(
                  c["status"] != "pass" for c in checks) else "pass")
    return {"status": status, "allowed": status == "pass", "checks": checks,
            "raw_samples": samples, "errors": list(errors),
            "scope": "sampled clock agreement; not external accuracy or proof of uninterrupted vCPU execution"}


def calibrate(attempts=3, wait_seconds=1.0, sampler=None, sleeper=None,
              resolution_ns=None, rate_limit_ppm=RATE_LIMIT_PPM,
              step_limit_ns=STEP_LIMIT_NS):
    """One-second passive checks; retry uncertainty only, at most three times.

    Bounds are on requested waits/attempts. Host descheduling can extend wall
    duration. Each attempt retains every bracket; no clock state is changed.
    """
    if not 1 <= attempts <= 3 or not 0 < wait_seconds <= 1:
        raise ValueError("calibration permits one to three waits of at most one second")
    sampler, sleeper = sampler or sample_clocks, sleeper or time.sleep
    results, waits = [], 0
    for _ in range(attempts):
        samples = []
        try:
            resolution = clock_resolution_ns() if resolution_ns is None else resolution_ns
            # Choose only by bracket width, never by the inferred frequency.
            start = [sampler() for _ in range(3)]
            samples.extend(start)
            first = min(start, key=lambda s: s["raw_after_ns"] - s["raw_before_ns"])
            waits += 1
            sleeper(wait_seconds)
            end = [sampler() for _ in range(3)]
            samples.extend(end)
            if (any(not _valid(s) for s in samples) or any(
                    b["raw_before_ns"] < a["raw_after_ns"]
                    or b["monotonic_before_ns"] < a["monotonic_after_ns"]
                    for a, b in zip(samples, samples[1:]))):
                raise ValueError("nonmonotone calibration samples")
            last = min(end, key=lambda s: s["raw_after_ns"] - s["raw_before_ns"])
            checks = [assess_rate(first, last, rate_limit_ppm, resolution),
                      assess_epoch_step(first, last, step_limit_ns, resolution)]
            result = _summary(checks, samples)
            result["selected_indices"] = [start.index(first), len(start) + end.index(last)]
            result["resolution_ns"] = resolution
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            result = _summary([], samples, [f"{type(error).__name__}: {error}"])
        results.append(result)
        if result["status"] != "inconclusive":
            break
    final = results[-1]
    return {"status": final["status"], "allowed": final["allowed"],
            "attempts": results, "requested_wait_seconds": wait_seconds * waits}


def assess_monitor(samples, errors=(), resolution_ns=1,
                   rate_limit_ppm=RATE_LIMIT_PPM, step_limit_ns=STEP_LIMIT_NS,
                   rate_window_ns=NANOSECONDS):
    """Check adjacent epoch offsets and approximately one-second rate blocks."""
    if rate_window_ns <= 0:
        raise ValueError("rate window must be positive")
    checks = []
    issues = list(errors)
    if len(samples) < 2 or any(not _valid(s) for s in samples):
        return _summary([], samples, [*issues, "missing or invalid monitor samples"])
    if any(b["raw_before_ns"] < a["raw_after_ns"]
           or b["monotonic_before_ns"] < a["monotonic_after_ns"]
           for a, b in zip(samples, samples[1:])):
        return _summary([], samples, [*issues, "nonmonotone monitor samples"])
    for index in range(1, len(samples)):
        check = assess_epoch_step(samples[index - 1], samples[index], step_limit_ns, resolution_ns)
        checks.append({**check, "kind": "epoch", "sample_indices": [index - 1, index]})
    anchor = 0
    rate_checks = 0
    for index in range(1, len(samples)):
        if samples[index]["raw_before_ns"] - samples[anchor]["raw_after_ns"] < rate_window_ns:
            continue
        check = assess_rate(samples[anchor], samples[index], rate_limit_ppm, resolution_ns)
        checks.append({**check, "kind": "rate", "sample_indices": [anchor, index]})
        anchor = index
        rate_checks += 1
    if not rate_checks:
        issues.append("monitor window too short for a rate check")
    elif anchor != len(samples) - 1:
        # The remaining short tail needs its own bounded comparison: a whole
        # command average could dilute a newly changed clock frequency.
        check = assess_rate(samples[anchor], samples[-1], rate_limit_ppm, resolution_ns)
        checks.append({**check, "kind": "tail_rate", "sample_indices": [anchor, len(samples) - 1]})
        check = assess_rate(samples[0], samples[-1], rate_limit_ppm, resolution_ns)
        checks.append({**check, "kind": "whole_window_rate", "sample_indices": [0, len(samples) - 1]})
    return _summary(checks, samples, issues)


class ClockMonitor:
    """A 50 Hz observer; optional affinity affects only its own Linux thread."""

    def __init__(self, control_cpu=None, sampler=None, resolution_ns=None, max_samples=20000):
        if control_cpu is not None and (type(control_cpu) is not int or control_cpu < 0):
            raise ValueError("invalid control CPU")
        if max_samples < 2:
            raise ValueError("monitor needs room for at least two samples")
        self.control_cpu = control_cpu
        self.sampler = sampler or sample_clocks
        self.resolution_ns = resolution_ns
        self.max_samples = max_samples
        self.samples, self.errors = [], []
        self.affinity = None
        self.affinity_restored = None
        self._stop, self._ready = threading.Event(), threading.Event()
        self._thread = None

    def _append(self):
        if len(self.samples) >= self.max_samples:
            raise RuntimeError("clock monitor sample limit reached")
        self.samples.append(self.sampler())

    def _run(self):
        original_affinity, pin_attempted = None, False
        try:
            if self.control_cpu is not None:
                if not hasattr(os, "sched_setaffinity") or not hasattr(os, "sched_getaffinity"):
                    raise RuntimeError("thread affinity is unavailable")
                original_affinity = set(os.sched_getaffinity(0))
                if self.control_cpu not in original_affinity:
                    raise RuntimeError("control CPU is outside the inherited affinity mask")
                pin_attempted = True
                os.sched_setaffinity(0, {self.control_cpu})
                self.affinity = sorted(os.sched_getaffinity(0))
                if self.affinity != [self.control_cpu]:
                    raise RuntimeError("control CPU affinity was not applied")
            if self.resolution_ns is None:
                self.resolution_ns = clock_resolution_ns()
            self._append()
            self._ready.set()
            while not self._stop.wait(1 / 50):
                self._append()
            self._append()
        except BaseException as error:
            # A failed observer must never certify its apparently healthy prefix.
            self.errors.append(f"{type(error).__name__}: {error}")
        finally:
            if pin_attempted:
                try:
                    os.sched_setaffinity(0, original_affinity)
                    self.affinity_restored = set(os.sched_getaffinity(0)) == original_affinity
                    if not self.affinity_restored:
                        self.errors.append("observer thread affinity was not restored")
                except BaseException as error:
                    self.affinity_restored = False
                    self.errors.append(f"affinity restoration failed: {error}")
            self._ready.set()

    def start(self):
        if self._thread is not None:
            raise RuntimeError("clock monitor already started")
        self._thread = threading.Thread(target=self._run, name="benchmark-clock", daemon=True)
        self._thread.start()
        if not self._ready.wait(1):
            self.errors.append("clock monitor startup timed out")
            self._stop.set()
        return self

    def finish(self):
        if self._thread is None:
            raise RuntimeError("clock monitor was not started")
        self._stop.set()
        self._thread.join(timeout=1)
        errors = list(self.errors)
        if self._thread.is_alive():
            errors.append("clock monitor did not stop within one second")
        result = assess_monitor(list(self.samples), errors, self.resolution_ns or 1)
        result.update({"requested_hz": 50, "requested_control_cpu": self.control_cpu,
                       "observed_thread_affinity": self.affinity,
                       "observer_affinity_restored": self.affinity_restored,
                       "resolution_ns": self.resolution_ns})
        return result
