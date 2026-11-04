#!/usr/bin/env python3
"""Check MSS parsing through two real daemons, using rootless packet FDs.

A static tinc PMTU and disabled discovery make the expected MSS independent of
the kernel's loopback MTU. The FD substitutes for TUN only; peer authentication,
encrypted transport and the ordinary routing path remain active.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import tempfile
import time

from fork_network import packet


PMTU = 1414  # tinc accounts for its synthetic 14-byte Ethernet header.
ADDRESSES = {
    4: ("10.252.0.1", "10.252.0.2"),
    6: ("fd42:252::1", "fd42:252::2"),
}


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def tcp_packet(family, direction, sequence, options, payload):
    """Create a complete SYN with valid IP/TCP lengths and checksums."""
    assert len(options) % 4 == 0
    source = ipaddress.ip_address(ADDRESSES[family][direction]).packed
    destination = ipaddress.ip_address(ADDRESSES[family][1 - direction]).packed
    tcp = struct.pack(
        "!HHIIBBHHH", 12345, 443, sequence, 0,
        (5 + len(options) // 4) << 4, 2, 65535, 0, 0,
    ) + options + payload
    if family == 4:
        pseudo = source + destination + struct.pack("!BBH", 0, 6, len(tcp))
        header = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), sequence & 0xFFFF,
            0x4000, 64, 6, 0, source, destination,
        )
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    else:
        pseudo = source + destination + struct.pack("!I3xB", len(tcp), 6)
        header = struct.pack("!IHBB16s16s", 6 << 28, len(tcp), 6, 64, source, destination)
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    return header + tcp


def check_packet_checksums(frame):
    family = frame[0] >> 4
    if family == 4:
        assert len(frame) == struct.unpack_from("!H", frame, 2)[0]
        assert checksum(frame[:20]) == 0, "invalid IPv4 header checksum"
        tcp = frame[20:]
        pseudo = frame[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
    else:
        assert family == 6
        assert len(frame) == 40 + struct.unpack_from("!H", frame, 4)[0]
        tcp = frame[40:]
        pseudo = frame[8:40] + struct.pack("!I3xB", len(tcp), 6)
    assert checksum(pseudo + tcp) == 0, "invalid TCP checksum"


def command(*arguments):
    return subprocess.run(
        arguments, check=True, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=10,
    ).stdout


def drain(sock):
    while select.select([sock], [], [], 0)[0]:
        sock.recv(65535)


def transfer(source, destination, frame, processes, timeout=3):
    """Retry only delivery, selecting the packet by its unique TCP sequence."""
    family = frame[0] >> 4
    offset = 20 if family == 4 else 40
    sequence = frame[offset + 4:offset + 8]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(process.poll() is not None for process in processes):
            raise AssertionError("daemon exited while routing TCP")
        if select.select([], [source], [], 0.02)[1]:
            source.send(frame)
        if select.select([destination], [], [], 0.02)[0]:
            received = destination.recv(65535)
            if (
                len(received) >= offset + 20
                and received[0] >> 4 == family
                and received[offset + 4:offset + 8] == sequence
            ):
                return received
    raise AssertionError("TCP packet did not traverse the real VPN")


def cases():
    """Options, MSS byte offset, and whether a well-formed MSS is present."""
    mss = b"\x02\x04" + struct.pack("!H", 1460)
    return [
        ("mss_first", mss, 2),
        ("after_nops", b"\x01\x01\x01\x01" + mss, 6),
        ("after_sack_permitted", b"\x04\x02\x01\x01" + mss, 6),
        ("after_timestamp", b"\x08\x0a" + b"\x11" * 8 + b"\x01\x01" + mss, 14),
        ("after_unknown_length4", b"\xfe\x04\xaa\xbb" + mss, 6),
        ("after_unknown_length3", b"\xfd\x03\xaa\x01" + mss, 6),
        ("already_small", b"\x02\x04\x04\x00", None),
        # This MSS has no value inside the TCP option area. The old parser
        # checks the first option's length (4), then changes payload bytes.
        ("malformed_late_length2", b"\xfe\x04\xaa\xbb\x01\x01\x02\x02", None),
        ("malformed_late_overrun", b"\xfe\x04\xaa\xbb\x02\xff\x01\x01", None),
        ("malformed_first_length2", b"\x02\x02\x00\x00", None),
        ("end_before_mss", b"\x00\x01\x01\x01" + mss, None),
    ]


def run(tinc, tincd):
    names = ("mss_a", "mss_b")
    processes, sockets, logs = [], [], []
    failures, results = [], []
    with tempfile.TemporaryDirectory(prefix="tinc-mss-", dir="/tmp") as work:
        directories = [Path(work) / name for name in names]
        try:
            ports, hosts = [], []
            for index, directory in enumerate(directories):
                directory.mkdir(mode=0o700)
                command(tinc, "-b", "-c", str(directory), "init", names[index])
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    ports.append(probe.getsockname()[1])
                host = directory / "hosts" / names[index]
                host.write_text(host.read_text() + (
                    f"\nSubnet = {ADDRESSES[4][index]}/32\n"
                    f"Subnet = {ADDRESSES[6][index]}/128\n"
                    f"Address = 127.0.0.1\nPort = {ports[index]}\n"
                ))
                hosts.append(host.read_text())
                parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                parent.setblocking(False)
                sockets.extend((parent, child))
                config = (
                    f"Name = {names[index]}\nMode = router\nDeviceType = fd\n"
                    f"Device = {child.fileno()}\nPort = {ports[index]}\n"
                    "AddressFamily = ipv4\nAutoConnect = no\nLocalDiscovery = no\n"
                    "Broadcast = no\nStrictSubnets = yes\nSandbox = off\nCompression = 0\n"
                    f"PMTU = {PMTU}\nPMTUDiscovery = no\nClampMSS = yes\nTCPOnly = yes\n"
                )
                if index == 0:
                    config += f"ConnectTo = {names[1]}\n"
                (directory / "tinc.conf").write_text(config)
                (directory / "tinc-up").unlink(missing_ok=True)
            for index, directory in enumerate(directories):
                (directory / "hosts" / names[1 - index]).write_text(hosts[1 - index])
            for index in (1, 0):
                directory = directories[index]
                log = (directory / "daemon.log").open("w")
                logs.append(log)
                process = subprocess.Popen(
                    [tincd, "-c", str(directory), "-D", "-d3",
                     "--pidfile=" + str(directory / "pid")],
                    pass_fds=(sockets[2 * index + 1].fileno(),), stdout=log, stderr=log,
                )
                processes.append(process)
                deadline = time.monotonic() + 5
                while "Ready" not in (directory / "daemon.log").read_text():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError("daemon did not become ready")
                    time.sleep(0.005)
            # Reuse the existing rootless fixture's packet helper to warm keys
            # and wait for the ordinary, authenticated end-to-end route.
            warm = packet(*ADDRESSES[4], b"mss-fixture-warm")
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if select.select([], [sockets[0]], [], 0.02)[1]:
                    sockets[0].send(warm)
                if select.select([sockets[2]], [], [], 0.02)[0]:
                    if sockets[2].recv(65535).endswith(b"mss-fixture-warm"):
                        break
                if any(process.poll() is not None for process in processes):
                    raise AssertionError("daemon exited before fixture readiness")
            else:
                raise AssertionError("real-daemon route did not become ready")
            states = [
                command(tinc, "-c", str(directory), "dump", "nodes")
                for directory in directories
            ]
            for index, state in enumerate(states):
                assert re.search(
                    r"^" + names[1 - index] + r" .*pmtu " + str(PMTU) + r" ", state, re.M
                ), "static peer PMTU was not applied: " + state
            for sock in sockets[::2]:
                drain(sock)
            sequence = 100
            for family in (4, 6):
                expected_mss = PMTU - 14 - (20 if family == 4 else 40) - 20
                for direction in (0, 1):
                    for name, options, mss_offset in cases():
                        sequence += 1
                        payload = b"\xff\xffMSS-SENTINEL-" + struct.pack("!I", sequence)
                        frame = tcp_packet(family, direction, sequence, options, payload)
                        check_packet_checksums(frame)
                        expected_options = options
                        if mss_offset is not None:
                            expected_options = (
                                options[:mss_offset] + struct.pack("!H", expected_mss)
                                + options[mss_offset + 2:]
                            )
                        expected = tcp_packet(
                            family, direction, sequence, expected_options, payload
                        )
                        received = transfer(
                            sockets[2 * direction], sockets[2 * (1 - direction)],
                            frame, processes,
                        )
                        label = f"ipv{family}/{'forward' if direction == 0 else 'reverse'}/{name}"
                        error = None
                        try:
                            check_packet_checksums(received)
                            assert received == expected, (
                                "TCP options/payload differ: "
                                f"expected={expected.hex()} received={received.hex()}"
                            )
                        except AssertionError as exception:
                            error = str(exception)
                            failures.append(label + ": " + error)
                        results.append({"case": label, "passed": error is None, "error": error})
            print(json.dumps({
                "fixture": "real-daemon-rootless-fd-static-pmtu", "pmtu": PMTU,
                "expected_mss_ipv4": PMTU - 54, "expected_mss_ipv6": PMTU - 74,
                "transport": "tcp-sptps", "cases": results,
            }, sort_keys=True), flush=True)
            assert not failures, "MSS regression failures:\n" + "\n".join(failures)
            print(f"PASS: {len(results)} MSS/checksum/payload routing checks", flush=True)
        except BaseException:
            for directory in directories:
                log = directory / "daemon.log"
                if log.exists():
                    print(f"--- {directory.name} ---\n{log.read_text()[-6000:]}", flush=True)
            raise
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            for sock in sockets:
                sock.close()
            for log in logs:
                log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    arguments = parser.parse_args()
    run(arguments.tinc, arguments.tincd)
