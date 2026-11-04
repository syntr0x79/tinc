#!/usr/bin/env python3
"""Check packet benchmark counters with small, deterministic Unix datagrams."""
import argparse
import json
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time


def check_invalid_numbers(helper, packet_path):
    """Reject non-finite values and invalid descriptor strings before use."""
    for seconds, rate in (
        ("nan", "0"),
        ("inf", "0"),
        ("-inf", "0"),
        ("0.1", "nan"),
        ("0.1", "inf"),
        ("0.1", "-inf"),
        ("0", "0"),
        ("-1", "0"),
        ("0.1", "-1"),
        ("1x", "0"),
        ("0.1", "1x"),
    ):
        result = subprocess.run(
            [helper, "0", "1", str(packet_path), seconds, rate],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2,
            check=False,
        )
        assert result.returncode == 1, (seconds, rate, result)
    for descriptor in ("-1", "not-a-descriptor", "2147483648", "1x"):
        result = subprocess.run(
            [helper, descriptor, "1", str(packet_path), "0.1", "0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2,
            check=False,
        )
        assert result.returncode == 1, (descriptor, result)


def check_reorder_duplicate_stale_drain(helper, packet_path):
    """Delay a tiny transfer until drain, then reorder and duplicate it."""
    source, relay_input = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    relay_output, destination = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    process = None
    try:
        # This is intentionally unrelated to the per-run marker in packet_path.
        relay_output.send(b"short stale traffic")
        stale = bytearray(packet_path.read_bytes())
        stale[28:44] = b"warmup-other-run!"
        relay_output.send(stale)
        process = subprocess.Popen(
            [
                helper,
                str(source.fileno()),
                str(destination.fileno()),
                str(packet_path),
                "0.04",
                "1",
            ],
            pass_fds=(source.fileno(), destination.fileno()),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        queued = []
        first_deadline = time.monotonic() + 1
        while not queued and time.monotonic() < first_deadline:
            if select.select([relay_input], [], [], 0.005)[0]:
                queued.append(relay_input.recv(9000))
        # Count from the first packet, rather than process creation: slow exec
        # under emulation must not accidentally consume the active interval.
        release_at = time.monotonic() + 0.12
        while time.monotonic() < release_at:
            if select.select([relay_input], [], [], 0.005)[0]:
                queued.append(relay_input.recv(9000))
        assert queued, "the helper sent no packets"
        for packet in reversed(queued):
            relay_output.send(packet)
            relay_output.send(packet)
        stdout, stderr = process.communicate(timeout=2)
        assert process.returncode == 0, (stdout, stderr)
        result = json.loads(stdout)
        assert result["sent"] == result["received"] == len(queued), result
        assert result["duplicates"] == len(queued), result
        assert result["foreign_packets"] == 2, result
        assert result["received_during_active"] == 0, result
        assert result["received_during_drain"] == len(queued), result
        assert result["delivered_mbps"] == 0, result
        assert result["loss_percent"] == 0, result
        assert result["drain_seconds"] > 0.04, result
        assert result["elapsed_seconds"] >= result["active_seconds"], result
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        for endpoint in (source, relay_input, relay_output, destination):
            endpoint.close()


def main():
    """Run the counter fixture against the requested compiled helper."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", required=True)
    args = parser.parse_args()
    helper = str(Path(args.helper).resolve())
    with tempfile.TemporaryDirectory(prefix="packet-bench-check-") as temporary:
        packet_path = Path(temporary) / "packet.bin"
        packet_path.write_bytes(
            bytes(28) + b"counter-test-run".ljust(16, b"!") + b"x" * 1356
        )
        check_invalid_numbers(helper, packet_path)
        check_reorder_duplicate_stale_drain(helper, packet_path)
    print(
        "PASS: finite validation, stale packets, sequence uniqueness, reordering and drain accounting"
    )


if __name__ == "__main__":
    main()
