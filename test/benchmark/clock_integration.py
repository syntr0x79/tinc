#!/usr/bin/env python3
"""Clock integration checks without namespaces, workload, or real clock reads."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

network = Path(__file__).resolve().parents[1] / "network"
sys.path.insert(0, str(network))
import tun_benchmark as tun
import gateway_benchmark as gateway


def report(status="pass"):
    return {"status": status, "allowed": status == "pass",
            "raw_samples": [{"raw_before_ns": 123, "monotonic_before_ns": 456,
                             "realtime_ns": 789, "monotonic_after_ns": 457,
                             "raw_after_ns": 125}], "errors": []}


def options():
    return SimpleNamespace(latency_ping=False, ping_cpu=None, cpu_affinity=None,
                           tinc="/unused/tinc", tincd="/unused/tincd", peer_tincd=None,
                           gateway_tincd=None, udp=True, bandwidth="1G",
                           allow_affected_iperf=False, pacing_timer_us=None)


class ClockIntegrationTests(unittest.TestCase):
    def run_to_namespace_boundary(self, module, preflight):
        environment = {"tools": {"iperf3": "iperf 3.18"}}
        contexts = [patch.object(module.sys, "platform", "linux"),
                    patch.object(module.os, "geteuid", return_value=0, create=True),
                    patch.object(module.shutil, "which", return_value="/unused/tool"),
                    patch.object(module.Path, "exists", return_value=True),
                    patch.object(module, "measurement_environment", return_value=environment),
                    patch.object(tun.clock_guard, "calibrate", return_value=preflight),
                    patch.object(module.uuid, "uuid4", side_effect=RuntimeError("namespace boundary")),
                    patch.object(module, "command")]
        with ExitStack() as stack:
            mocks = [stack.enter_context(c) for c in contexts]
            stderr = io.StringIO()
            with redirect_stderr(stderr), self.assertRaises(RuntimeError) as raised:
                module.run(options())
        mocks[-1].assert_not_called()
        mocks[-3].assert_called_once_with()
        return environment, stderr.getvalue(), str(raised.exception), mocks[-2]

    def test_bad_and_uncertain_preflight_fail_before_namespace_creation(self):
        for module in (tun, gateway):
            for status in ("fail", "inconclusive"):
                with self.subTest(module=module.__name__, status=status):
                    invalid = report(status)
                    environment, stderr, message, namespace = self.run_to_namespace_boundary(module, invalid)
                    self.assertIn("clock preflight", message)
                    namespace.assert_not_called()
                    self.assertEqual(environment["clock_preflight"], invalid)
                    self.assertEqual(json.loads(stderr)["clock_validation"]["preflight"], invalid)

    def test_healthy_preflight_is_retained_before_namespace_boundary(self):
        for module in (tun, gateway):
            with self.subTest(module=module.__name__):
                healthy = report()
                environment, stderr, message, namespace = self.run_to_namespace_boundary(module, healthy)
                self.assertEqual(message, "namespace boundary")
                self.assertEqual(environment["clock_preflight"], healthy)
                self.assertEqual(stderr, "")
                namespace.assert_called_once_with()

    def test_control_cpu_prefers_ping_then_unused_worker_cpu(self):
        args = options()
        args.cpu_affinity = [2, 3, 4, 5]
        with patch.object(tun.os, "sched_getaffinity", return_value=set(range(6)), create=True):
            self.assertEqual(tun.clock_control_cpu(args), 0)
            args.ping_cpu = 1
            self.assertEqual(tun.clock_control_cpu(args), 1)
        args.ping_cpu = None
        with patch.object(tun.os, "sched_getaffinity", return_value={2, 3, 4, 5}, create=True):
            self.assertIsNone(tun.clock_control_cpu(args))
        args.cpu_affinity = None
        self.assertIsNone(tun.clock_control_cpu(args))

    def client(self, observation, error=None, observer=None):
        process = Mock(pid=42, returncode=0)
        process.communicate.side_effect = error
        if error is None:
            process.communicate.return_value = ('{"raw":"iperf"}', "client stderr")
        observer = observer or Mock(errors=[], samples=report()["raw_samples"])
        observer.finish.return_value = report()
        children, stderr = [], io.StringIO()
        with patch.object(tun.subprocess, "Popen", return_value=process) as spawn, \
             patch.object(tun, "process_scheduler", return_value={"affinity_cpus": [4]}), \
             patch.object(tun, "stop_process") as stop, \
             patch.object(tun.clock_guard, "ClockMonitor", return_value=observer) as factory, \
             redirect_stderr(stderr):
            if error is None:
                value = tun.measured_client(["unused"], 10, children, 4, clock_observation=observation)
            else:
                with self.assertRaises(type(error)):
                    tun.measured_client(["unused"], 10, children, 4, clock_observation=observation)
                value = None
        return value, children, stderr.getvalue(), spawn, stop, factory, observer

    def test_none_observation_preserves_existing_client_contract(self):
        value, children, stderr, _, stop, factory, _ = self.client(None)
        self.assertEqual(len(value), 3)
        self.assertEqual(value[0].stdout, '{"raw":"iperf"}')
        self.assertEqual(len(children), 1)
        self.assertEqual(stderr, "")
        factory.assert_not_called()
        stop.assert_not_called()

    def test_success_retains_full_observer_result_and_timeout_capacity(self):
        observation = {"preflight": report(), "control_cpu": 0}
        value, _, stderr, _, stop, factory, observer = self.client(observation)
        self.assertEqual(value[0].returncode, 0)
        factory.assert_called_once_with(control_cpu=0, max_samples=1100)
        observer.start.assert_called_once_with()
        observer.finish.assert_called_once_with()
        self.assertEqual(observation["monitor"], report())
        self.assertEqual(stderr, "")
        stop.assert_not_called()

    def test_client_cancellation_stops_child_and_logs_complete_clocks_once(self):
        observation = {"preflight": report(), "control_cpu": 0}
        _, _, stderr, _, stop, _, observer = self.client(observation, SystemExit(143))
        stop.assert_called_once()
        observer.finish.assert_called_once_with()
        decoded = json.loads(stderr)
        self.assertEqual(decoded["clock_validation"]["command"]["raw_samples"], report()["raw_samples"])
        repeat = io.StringIO()
        with redirect_stderr(repeat):
            tun.log_clock_failure(observation)
        self.assertEqual(repeat.getvalue(), "")

    def test_startup_observer_error_prevents_client_spawn(self):
        observer = Mock(errors=["observer startup failed"], samples=[])
        observer.finish.return_value = report("inconclusive")
        observation, stderr = {"control_cpu": 0}, io.StringIO()
        with patch.object(tun.clock_guard, "ClockMonitor", return_value=observer), \
             patch.object(tun.subprocess, "Popen") as spawn, redirect_stderr(stderr):
            with self.assertRaisesRegex(RuntimeError, "observer failed"):
                tun.measured_client(["unused"], 10, [], 4, clock_observation=observation)
        spawn.assert_not_called()
        observer.finish.assert_called_once_with()
        self.assertFalse(json.loads(stderr.getvalue())["clock_validation"]["command"]["allowed"])

    def test_observer_finish_exception_preserves_raw_prefix(self):
        observer = Mock(errors=[], samples=report()["raw_samples"])
        observer.finish.side_effect = RuntimeError("finish failed")
        observation = {"control_cpu": 0}
        value, _, _, _, _, _, _ = self.client(observation, observer=observer)
        self.assertEqual(value[0].returncode, 0)
        self.assertFalse(observation["monitor"]["allowed"])
        self.assertEqual(observation["monitor"]["raw_samples"], observer.samples)
        self.assertIn("finish failed", observation["monitor"]["errors"][0])

    def test_spawn_error_still_finishes_and_preserves_clock_observation(self):
        observer = Mock(errors=[], samples=report()["raw_samples"])
        observer.finish.return_value = report()
        observation, stderr = {"control_cpu": 0}, io.StringIO()
        with patch.object(tun.clock_guard, "ClockMonitor", return_value=observer), \
             patch.object(tun.subprocess, "Popen", side_effect=OSError("spawn failed")), \
             patch.object(tun, "stop_process") as stop, redirect_stderr(stderr):
            with self.assertRaisesRegex(OSError, "spawn failed"):
                tun.measured_client(["unused"], 10, [], 4, clock_observation=observation)
        observer.finish.assert_called_once_with()
        stop.assert_not_called()
        self.assertEqual(json.loads(stderr.getvalue())["clock_validation"]["command"], report())

    def test_cancellation_during_finish_is_not_swallowed(self):
        observer = Mock(errors=[], samples=report()["raw_samples"])
        observer.finish.side_effect = SystemExit(143)
        process = Mock(returncode=0)
        process.communicate.return_value = ("completed output", "")
        observation, stderr = {"control_cpu": 0}, io.StringIO()
        with patch.object(tun.clock_guard, "ClockMonitor", return_value=observer), \
             patch.object(tun.subprocess, "Popen", return_value=process), \
             patch.object(tun, "process_scheduler", return_value={}), redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                tun.measured_client(["unused"], 10, [], None, clock_observation=observation)
        self.assertEqual(raised.exception.code, 143)
        self.assertEqual(observation["monitor"]["raw_samples"], observer.samples)
        self.assertIn("SystemExit", json.loads(stderr.getvalue())["clock_validation"]["command"]["errors"][0])

    def test_bad_post_monitor_emits_full_result_before_nonzero_failure(self):
        observation = {"preflight": report(), "monitor": report("fail")}
        result = {"iperf": {"intervals": [{"raw_packet_counts": [1, 2, 3]}]}, "environment": {"untouched": 42}}
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            with self.assertRaisesRegex(RuntimeError, "full result emitted"):
                tun.publish_clocked_result(result, observation)
        preserved = json.loads(stdout.getvalue())
        self.assertEqual(preserved["iperf"], result["iperf"])
        self.assertEqual(preserved["environment"], {"untouched": 42})
        self.assertEqual(preserved["clock_validation"]["command"], observation["monitor"])
        self.assertIs(gateway.publish_clocked_result, tun.publish_clocked_result)


if __name__ == "__main__":
    unittest.main()
