#!/usr/bin/env python3
"""Check benchmark guards and socket attribution without a network workload."""

import importlib.util
import sys
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "network" / "tun_benchmark.py"
sys.path.insert(0, str(source.parent))
spec = importlib.util.spec_from_file_location("tun_benchmark", source)
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


class EnvironmentTests(unittest.TestCase):
    def test_affected_boundaries_and_workloads(self):
        cases = (
            ("iperf 3.12 (cJSON 1.7.15)", True, "1G", True),
            ("iperf 3.16 (cJSON 1.7.15)", True, "0", False),
            ("iperf 3.16-1build2", True, "1G", False),
            ("iperf 3.17.1 (cJSON 1.7.15)", True, "1G", False),
            ("iperf 3.17.1", False, "3G", False),
            ("iperf 3.16", False, "0", True),
            ("iperf 3.17.1", False, "0M", True),
            ("iperf 3.17.1", False, "0.0", True),
            ("iperf 3.18 (cJSON 1.7.15)", True, "1G", True),
            ("iperf 3.18", False, "3G", True),
        )
        for text, udp, rate, allowed in cases:
            with self.subTest(version=text, udp=udp, rate=rate):
                result = benchmark.assess_iperf_version(text, udp, rate)
                self.assertEqual(result["allowed"], allowed)
                self.assertFalse(result["override_requested"])
                self.assertFalse(result["override_used"])

    def test_explicit_override_remains_visible(self):
        result = benchmark.assess_iperf_version("iperf 3.17.1", True, "0", True)
        self.assertTrue(result["allowed"])
        self.assertTrue(result["upstream_cpu_issues_affected_version"])
        self.assertTrue(result["override_requested"])
        self.assertTrue(result["override_used"])
        self.assertEqual(result["parsed_version"], [3, 17, 1])
        result = benchmark.assess_iperf_version("iperf 3.18", True, "1G", True)
        self.assertTrue(result["override_requested"])
        self.assertFalse(result["override_used"])

    def test_unrecognized_version_is_not_certified(self):
        result = benchmark.assess_iperf_version("local instrument", True, "1G")
        self.assertIsNone(result["parsed_version"])
        self.assertIsNone(result["upstream_cpu_issues_affected_version"])

    def test_guards_fail_before_namespace_commands(self):
        args = SimpleNamespace(
            latency_ping=False,
            ping_cpu=None,
            cpu_affinity=None,
            tinc="/unused/tinc",
            tincd="/unused/tincd",
            peer_tincd=None,
            udp=True,
            bandwidth="1G",
            allow_affected_iperf=False,
            pacing_timer_us=None,
        )
        cases = (
            ("iperf 3.16", True, "1G", None, "--allow-affected-iperf", False),
            ("iperf 3.18", True, "1G", 100, "no --pacing-timer", True),
            ("iperf 3.18", True, "1G", None, "namespace setup sentinel", False),
            ("iperf 3.16", False, "0", None, "namespace setup sentinel", False),
        )
        for version, udp, bandwidth, pacing, message, checked_help in cases:
            with self.subTest(version=version, udp=udp, pacing=pacing):
                args.udp, args.bandwidth, args.pacing_timer_us = udp, bandwidth, pacing
                with ExitStack() as stack:
                    for context in (
                        patch.object(benchmark.sys, "platform", "linux"),
                        patch.object(benchmark.clock_guard, "calibrate", return_value={"status": "pass", "allowed": True}),
                        patch.object(
                            benchmark.os, "geteuid", return_value=0, create=True
                        ),
                        patch.object(
                            benchmark.shutil, "which", return_value="/unused/tool"
                        ),
                        patch.object(benchmark.Path, "exists", return_value=True),
                        patch.object(
                            benchmark,
                            "measurement_environment",
                            return_value={"tools": {"iperf3": version}},
                        ),
                        patch.object(
                            benchmark.uuid,
                            "uuid4",
                            side_effect=RuntimeError("namespace setup sentinel"),
                        ),
                    ):
                        stack.enter_context(context)
                    command = stack.enter_context(
                        patch.object(
                            benchmark,
                            "command",
                            return_value=SimpleNamespace(stdout="usage", stderr=""),
                        )
                    )
                    with self.assertRaisesRegex(RuntimeError, message):
                        benchmark.run(args)
                    if checked_help:
                        command.assert_called_once_with(
                            "iperf3", "--help", check=False, timeout=5
                        )
                    else:
                        command.assert_not_called()

    def test_socket_drops_require_inode_ownership(self):
        header = "sl local_address rem_address st tx_queue:rx_queue tr tm retr uid timeout inode ref ptr drops\n"
        row = "1: 0200FD0A:3B61 0100FD0A:ABCD 01 00000000:00001000 00:00000000 00000000 0 0 1234 2 0000000000000000 987\n"
        owner = {"role": "iperf_server", "pid": 42, "fd": 5}
        records = benchmark.parse_proc_udp(header + row, "ipv4", {1234: [owner]})
        self.assertEqual(records[0]["attribution"], "application")
        self.assertEqual(records[0]["drops"], 987)
        self.assertEqual(records[0]["rx_queue_bytes"], 4096)
        unowned = benchmark.parse_proc_udp(header + row, "ipv4", {})
        self.assertEqual(unowned[0]["attribution"], "unattributed")
        self.assertEqual(benchmark.parse_proc_udp(header + "bad row", "ipv4", {}), [])


if __name__ == "__main__":
    unittest.main()
