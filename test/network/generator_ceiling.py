#!/usr/bin/env python3
"""Measure the current packet helper directly through a Unix datagram pair.

There is no tinc daemon, relay process, TUN, or network namespace in this test.
Use the same compiled packet_bench helper as in the VPN packet-FD comparison.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import socket
import subprocess
import tempfile
import time


def sha256(filename):
    """Identify the exact helper executable used in this measurement."""
    digest = hashlib.sha256()
    with Path(filename).open("rb") as binary:
        for block in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(args):
    """Let one helper drive and receive both ends of the direct socket pair."""
    helper = str(Path(args.helper).resolve())
    metadata = {
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "logical_cpus": os.cpu_count(),
        "affinity_cpus": sorted(os.sched_getaffinity(0))
        if hasattr(os, "sched_getaffinity")
        else None,
        "helper_sha256": sha256(helper),
    }
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with sender, receiver, tempfile.TemporaryDirectory(
        prefix="packet-ceiling-"
    ) as temporary:
        template = Path(temporary) / "packet.bin"
        # packet_bench treats the first 28 bytes as an IPv4/UDP header, then
        # verifies this marker/body and writes a unique trailing sequence ID.
        template.write_bytes(
            bytes(28) + os.urandom(16) + b"x" * (args.packet_bytes - 44)
        )
        measured_command = [
            helper,
            str(sender.fileno()),
            str(receiver.fileno()),
            str(template),
            str(args.seconds),
            str(args.rate_mbps),
        ]
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        started = time.monotonic()
        completed = subprocess.run(
            measured_command,
            pass_fds=(sender.fileno(), receiver.fileno()),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=args.seconds + 15,
        )
        wall = time.monotonic() - started
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        result = json.loads(completed.stdout)
        cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
        result.update(
            {
                "benchmark": "direct-unix-datagram-generator-ceiling",
                "environment": metadata,
                "generator_cpu_seconds": round(cpu, 6),
                "generator_wall_seconds": round(wall, 6),
                "generator_cpu_cores": round(cpu / wall, 6),
                "send_buffer_bytes": sender.getsockopt(
                    socket.SOL_SOCKET, socket.SO_SNDBUF
                ),
                "receive_buffer_bytes": receiver.getsockopt(
                    socket.SOL_SOCKET, socket.SO_RCVBUF
                ),
                "offered_mbps": args.rate_mbps,
            }
        )
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", required=True)
    parser.add_argument("--seconds", type=float, default=5)
    parser.add_argument("--packet-bytes", type=int, default=1400)
    parser.add_argument(
        "--rate-mbps",
        type=float,
        default=0,
        help="0 saturates the helper; a finite rate permits a small functional check",
    )
    options = parser.parse_args()
    if not math.isfinite(options.seconds) or options.seconds <= 0:
        parser.error("--seconds must be finite and positive")
    if not math.isfinite(options.rate_mbps) or options.rate_mbps < 0:
        parser.error("--rate-mbps must be finite and nonnegative")
    if not 52 <= options.packet_bytes < 9000:
        parser.error("--packet-bytes must be 52..8999")
    run(options)
