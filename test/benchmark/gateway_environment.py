#!/usr/bin/env python3
"""Check gateway path proof and cancellation without a network workload."""

import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

network = Path(__file__).resolve().parents[1] / "network"
sys.path.insert(0, str(network))
spec = importlib.util.spec_from_file_location("gateway_benchmark", network / "gateway_benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def options(ipv6=False, external_mtu=1500, verify_path=False):
    return SimpleNamespace(ipv6=ipv6, mtu=1400, external_mtu=external_mtu, verify_path=verify_path)


def response(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


class GatewayPathTests(unittest.TestCase):
    def test_mixed_load_requires_paced_udp_and_unlimited_tcp(self):
        base = ["--tinc", "/unused/tinc", "--tincd", "/unused/tincd"]
        self.assertIsNone(benchmark.parse_args(base).background_udp_bandwidth)
        for ipv6 in ([], ["--ipv6"]):
            args = benchmark.parse_args(base + ipv6 + ["--background-udp-bandwidth", "100M"])
            self.assertEqual(args.background_udp_bandwidth, "100M")
            self.assertFalse(args.udp)
        invalid = (
            ["--udp"], ["--bandwidth", "1G"], ["--mtu", "1200"],
            ["--external-mtu", "1200"],
        )
        for flags in invalid:
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    benchmark.parse_args(base + ["--background-udp-bandwidth", "100M"] + flags)
        for rate in ("0", "0M", "-1M", "inf", "nan", "100M/10", "junk"):
            with self.subTest(rate=rate), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    benchmark.parse_args(base + ["--background-udp-bandwidth=" + rate])

    def test_auxiliary_commands_are_opposite_direction_and_tracked_before_readiness(self):
        for reverse, interrupted in ((False, False), (True, False), (False, True)):
            server, client = Mock(), Mock()
            processes, logs = [], []
            def ready(namespace, udp, children):
                self.assertEqual(namespace, "lab-external")
                self.assertTrue(all(child in processes for child in children))
                if udp and interrupted:
                    raise SystemExit(128 + signal.SIGTERM)
                return {"ready": True}
            with self.subTest(reverse=reverse, interrupted=interrupted), tempfile.TemporaryDirectory() as temporary:
                args = SimpleNamespace(ipv6=True, reverse=reverse, seconds=8, background_udp_bandwidth="100M")
                try:
                    with patch.object(benchmark.subprocess, "Popen", side_effect=[server, client]) as spawn, patch.object(
                        benchmark, "wait_background_socket", side_effect=ready
                    ), patch.object(benchmark, "process_scheduler", return_value={}):
                        if interrupted:
                            with self.assertRaises(SystemExit):
                                benchmark.start_background_udp(
                                    args, ["lab-client", "lab-gateway", "lab-external"], "fd42:18::2",
                                    None, Path(temporary), processes, logs)
                        else:
                            benchmark.start_background_udp(
                                args, ["lab-client", "lab-gateway", "lab-external"], "fd42:18::2",
                                None, Path(temporary), processes, logs)
                        server_args, client_args = [item.args[0] for item in spawn.call_args_list]
                        self.assertEqual(server_args[:5], ["ip", "netns", "exec", "lab-external", "iperf3"])
                        self.assertEqual(client_args[:5], ["ip", "netns", "exec", "lab-client", "iperf3"])
                        self.assertEqual(server_args[server_args.index("-p") + 1], "15202")
                        self.assertEqual(client_args[client_args.index("-p") + 1], "15202")
                        self.assertEqual("-R" in client_args, not reverse)
                        self.assertEqual(client_args[client_args.index("-t") + 1], "13")
                        self.assertEqual(processes, [server, client])
                finally:
                    for log in logs:
                        log.close()

    def test_auxiliary_result_checks_nat_and_retains_receiver_intervals(self):
        for main_reverse in (False, True):
            output = {
                "end": {"sum_received": {"bytes": 1200}},
                "intervals": [{"receiver": "client"}],
                "server_output_json": {
                    "start": {"connected": [{"remote_host": "198.18.0.1"}]},
                    "intervals": [{"receiver": "external"}],
                },
            }
            with self.subTest(main_reverse=main_reverse), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "out").write_text(json.dumps(output))
                (root / "err").write_text("")
                process = Mock(returncode=0)
                background = {
                    "process": process, "active_after_main": True,
                    "command_start": {"monotonic_seconds": 100, "epoch_seconds": 1000},
                    "stdout_path": root / "out", "stderr_path": root / "err",
                    "command": ["unused"], "server_command": ["unused"],
                    "socket_ready": {}, "scheduler_at_start": {},
                }
                args = SimpleNamespace(reverse=main_reverse, seconds=8, background_udp_bandwidth="100M")
                with patch.object(benchmark.time, "monotonic", return_value=112):
                    result = benchmark.finish_background_udp(background, args, "198.18.0.1", {}, {})
                process.wait.assert_called_once_with(timeout=16)
                self.assertEqual(result["direction"], "forward" if main_reverse else "reverse")
                self.assertEqual(result["receiver_intervals"], [{"receiver": "external" if main_reverse else "client"}])
                self.assertEqual(result["iperf"], output)
                with self.assertRaisesRegex(RuntimeError, "routing/NAT"):
                    benchmark.finish_background_udp(background, args, "10.253.0.1", {}, {})
                background["active_after_main"] = False
                with self.assertRaisesRegex(RuntimeError, "ended before"):
                    benchmark.finish_background_udp(background, args, "198.18.0.1", {}, {})

    def test_default_and_split_daemon_paths_before_namespace_setup(self):
        for gateway in (None, "/unused/gateway-tincd"):
            args = SimpleNamespace(
                cpu_affinity=None, ping_cpu=None, tinc="/unused/tinc",
                tincd="/unused/client-tincd", gateway_tincd=gateway,
                udp=False, bandwidth="0",
            )
            with self.subTest(gateway=gateway), patch.object(
                sys.modules["tun_benchmark"].clock_guard, "calibrate", return_value={"status": "pass", "allowed": True}
            ), patch.object(
                benchmark.sys, "platform", "linux"
            ), patch.object(
                benchmark.os, "geteuid", return_value=0, create=True
            ), patch.object(
                benchmark.shutil, "which", return_value="/unused/tool"
            ), patch.object(
                benchmark.Path, "exists", return_value=True
            ), patch.object(
                benchmark, "measurement_environment",
                return_value={"tools": {"iperf3": "iperf 3.18"}},
            ) as environment, patch.object(
                benchmark.uuid, "uuid4", side_effect=RuntimeError("namespace-sentinel")
            ), patch.object(benchmark, "command") as command:
                with self.assertRaisesRegex(RuntimeError, "namespace-sentinel"):
                    benchmark.run(args)
                environment.assert_called_once_with(
                    "/unused/tinc", "/unused/client-tincd", gateway or "/unused/client-tincd"
                )
                command.assert_not_called()

    def test_gateway_pmtu_feedback_requires_sent_and_received_icmp(self):
        for ipv6 in (False, True):
            incoming = "Icmp6InPktTooBigs" if ipv6 else "IcmpInDestUnreachs"
            outgoing = "Icmp6OutPktTooBigs" if ipv6 else "IcmpOutDestUnreachs"
            text = "Packet too big: mtu=1280" if ipv6 else "Frag needed and DF set (mtu = 1280)"
            with self.subTest(ipv6=ipv6), patch.object(
                benchmark, "ns_command", side_effect=[response(), response(), response(1, text)]
            ) as command, patch.object(
                benchmark, "icmp_statistics",
                side_effect=[{incoming: 10}, {outgoing: 20}, {incoming: 11}, {outgoing: 21}],
            ):
                probes, proof, isolation = benchmark.verify_path(
                    options(ipv6, 1280), ["client", "gateway", "external"], "unused", Mock()
                )
                self.assertEqual(len(probes), 3)
                self.assertEqual(proof["icmp_delta"], [{incoming: 1}, {outgoing: 1}])
                self.assertIsNone(isolation)
                self.assertIn("probe", command.call_args.args)
                self.assertEqual(probes[1]["payload_bytes"], 1280 - (48 if ipv6 else 28))

    def test_local_error_wrong_mtu_or_missing_icmp_does_not_prove_pmtu(self):
        cases = (
            ("local error: message too long, mtu=1280", 1, 1),
            ("Frag needed and DF set (mtu = 1300)", 1, 1),
            ("Frag needed and DF set (mtu = 1280)", 0, 1),
            ("Frag needed and DF set (mtu = 1280)", 1, 0),
        )
        for text, received, sent in cases:
            with self.subTest(text=text, received=received, sent=sent), patch.object(
                benchmark, "ns_command", side_effect=[response(), response(), response(1, text)]
            ), patch.object(
                benchmark, "icmp_statistics", side_effect=[
                    {"IcmpInDestUnreachs": 10}, {"IcmpOutDestUnreachs": 20},
                    {"IcmpInDestUnreachs": 10 + received}, {"IcmpOutDestUnreachs": 20 + sent},
                ],
            ):
                with self.assertRaisesRegex(RuntimeError, "PMTU feedback not proven"):
                    benchmark.verify_path(options(external_mtu=1280), ["c", "g", "e"], "unused", Mock())

    def test_isolation_requires_failure_then_recovery(self):
        for paused, recovered in ((1, 0), (0, 0), (1, 1)):
            gateway = Mock()
            with self.subTest(paused=paused, recovered=recovered), patch.object(
                benchmark, "ns_command", side_effect=[response(), response(), response(paused), response(recovered)]
            ):
                if paused and not recovered:
                    _, _, proof = benchmark.verify_path(options(verify_path=True), ["c", "g", "e"], "unused", gateway)
                    self.assertEqual(proof["paused_probe"]["returncode"], 1)
                else:
                    with self.assertRaisesRegex(RuntimeError, "path isolation failed"):
                        benchmark.verify_path(options(verify_path=True), ["c", "g", "e"], "unused", gateway)
                self.assertEqual(gateway.send_signal.call_args_list, [call(signal.SIGSTOP), call(signal.SIGCONT)])

    def test_isolation_resumes_gateway_when_probe_raises(self):
        gateway = Mock()
        with patch.object(benchmark, "ns_command", side_effect=[response(), response(), RuntimeError("probe failed")]):
            with self.assertRaisesRegex(RuntimeError, "probe failed"):
                benchmark.verify_path(options(verify_path=True), ["c", "g", "e"], "unused", gateway)
        self.assertEqual(gateway.send_signal.call_args_list, [call(signal.SIGSTOP), call(signal.SIGCONT)])

    @unittest.skipUnless(os.name == "posix", "requires POSIX signal delivery")
    def test_sigterm_unwinds_paused_gateway_and_outer_cleanup(self):
        # Exercise main's real handler in a child; every namespace/ping operation
        # is replaced, so this needs neither root nor a Linux network device.
        script = r'''
import os, signal, sys
from pathlib import Path
from types import SimpleNamespace
import gateway_benchmark as benchmark
marker = Path(sys.argv[1])
def record(value):
    with marker.open("a") as stream:
        stream.write(value + "\n")
class Gateway:
    def send_signal(self, value):
        record("stop" if value == signal.SIGSTOP else "continue")
count = 0
def fake_ping(*args, **kwargs):
    global count
    count += 1
    if count == 3:
        os.kill(os.getpid(), signal.SIGTERM)
        raise AssertionError("SIGTERM handler did not exit")
    return SimpleNamespace(returncode=0, stdout="", stderr="")
benchmark.ns_command = fake_ping
args = SimpleNamespace(ipv6=False, mtu=1400, external_mtu=1500, verify_path=True)
benchmark.parse_args = lambda: args
def fake_run(args):
    try:
        benchmark.verify_path(args, ["c", "g", "e"], "unused", Gateway())
    finally:
        record("cleanup")
benchmark.run = fake_run
benchmark.main()
'''
        with tempfile.TemporaryDirectory(prefix="tinc-gateway-signal-") as temporary:
            marker = Path(temporary) / "events"
            child = subprocess.run(
                [sys.executable, "-c", script, str(marker)],
                env={**os.environ, "PYTHONPATH": str(network)},
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(child.returncode, 128 + signal.SIGTERM, child.stderr)
            self.assertEqual(marker.read_text().splitlines(), ["stop", "continue", "cleanup"])


if __name__ == "__main__":
    unittest.main()
