#!/usr/bin/env python3
"""Check the NAT regression's timing analysis without network operations."""

import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

network = Path(__file__).resolve().parents[1] / "network"
sys.path.insert(0, str(network))
spec = importlib.util.spec_from_file_location("nat_keepalive", network / "nat_keepalive.py")
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def events(times):
    return [{"event": "outbound_udp", "monotonic_seconds": stamp} for stamp in times]


class KeepaliveEnvironmentTests(unittest.TestCase):
    def test_six_second_service_preserves_eight_second_mapping(self):
        result = benchmark.mapping_windows(events([99.9, 105.9, 111.9, 117.9]), 100, 119)
        self.assertEqual(result["expired_windows_monotonic_seconds"], [])
        self.assertEqual(result["outbound_packets_during_idle"], 3)
        self.assertAlmostEqual(result["maximum_outbound_gap_seconds"], 6)

    def test_ten_second_service_exposes_expired_windows_and_stale_tail(self):
        result = benchmark.mapping_windows(events([100, 110]), 100, 119)
        self.assertEqual(result["expired_windows_monotonic_seconds"], [[108, 110], [118, 119]])
        self.assertEqual(result["last_outbound_age_seconds"], 9)
        self.assertEqual(result["maximum_outbound_gap_seconds"], 10)

    def test_no_idle_service_expires_even_without_an_inbound_packet(self):
        result = benchmark.mapping_windows(events([100]), 100, 119)
        self.assertEqual(result["expired_windows_monotonic_seconds"], [[108, 119]])
        self.assertEqual(result["outbound_packets_during_idle"], 0)

    def test_capture_needs_an_actual_outbound_anchor_and_ignores_future_packets(self):
        with self.assertRaisesRegex(RuntimeError, "warmup"):
            benchmark.mapping_windows(events([106]), 100, 119)
        result = benchmark.mapping_windows(events([100, 106, 125]), 100, 119)
        self.assertEqual(result["expired_windows_monotonic_seconds"], [[114, 119]])
        self.assertEqual(result["last_outbound_age_seconds"], 13)

    def test_counter_parser_requires_real_accept_and_drop_rules(self):
        raw = "[12:600] -A TINCNAT -m recent --rcheck --seconds 8 --name TINCNAT --rdest -j ACCEPT\n[3:180] -A TINCNAT -j DROP\n"
        with patch.object(benchmark, "ns_command", return_value=SimpleNamespace(stdout=raw)):
            result = benchmark.firewall_counters("unused")
        self.assertEqual(result["accept_packets"], 12)
        self.assertEqual(result["drop_packets"], 3)
        with patch.object(benchmark, "ns_command", return_value=SimpleNamespace(stdout="")):
            with self.assertRaisesRegex(RuntimeError, "NAT-model counter"):
                benchmark.firewall_counters("unused")

    def test_negative_ten_is_explicit_and_default_uses_the_actual_binary_default(self):
        base = ["--tinc", "/unused/tinc", "--tincd", "/unused/tincd"]
        args = benchmark.parse_args(base)
        self.assertFalse(args.negative_ten)
        self.assertFalse(args.expect_expiry)
        self.assertTrue(benchmark.parse_args(base + ["--negative-ten"]).negative_ten)
        self.assertTrue(benchmark.parse_args(base + ["--expect-expiry"]).expect_expiry)

    def test_host_guard_precedes_any_network_operation(self):
        args = benchmark.parse_args(["--tinc", "/unused/tinc", "--tincd", "/unused/tincd"])
        with patch.object(benchmark.sys, "platform", "darwin"), patch.object(benchmark, "command") as command:
            with self.assertRaisesRegex(RuntimeError, "isolated Linux"):
                benchmark.run(args)
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
