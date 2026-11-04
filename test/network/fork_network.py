#!/usr/bin/env python3
"""Rootless real-daemon tests; packet FDs replace TUN, not the VPN transport."""
import argparse
import ipaddress
import json
import math
import os
import re
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time


def packet(source, destination, payload):
    src = ipaddress.ip_address(source).packed
    dst = ipaddress.ip_address(destination).packed
    udp = struct.pack("!HHHH", 12345, 12345, 8 + len(payload), 0) + payload
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, src, dst
    )
    total = sum(struct.unpack("!10H", header))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return header[:10] + struct.pack("!H", total ^ 65535) + header[12:] + udp


def run(
    tinc,
    tincd,
    mode,
    idle_setup=False,
    benchmark=None,
    seconds=10,
    rate=0,
    packet_length=1400,
):
    processes, sockets, logs = [], [], []
    with tempfile.TemporaryDirectory(prefix="tinc-net-", dir="/tmp") as tmp:
        root = Path(tmp)
        names = ["a", "b"] if mode == "udp" else ["a", "relay", "b"]
        ports, directories, peers = {}, {}, {}
        try:
            for index, name in enumerate(names):
                directory = root / name
                directory.mkdir(mode=0o700)
                directories[name] = directory
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    ports[name] = probe.getsockname()[1]
                subprocess.run(
                    [tinc, "-b", "-c", str(directory), "init", name],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=15,
                )
                host = directory / "hosts" / name
                host.write_text(
                    host.read_text()
                    + f"\nSubnet = 10.250.0.{index+1}/32\nAddress = 127.0.0.1\nPort = {ports[name]}\n"
                )
                peers[name] = host.read_text()
            for index, name in enumerate(names):
                directory = directories[name]
                for peer, contents in peers.items():
                    if peer != name:
                        (directory / "hosts" / peer).write_text(contents)
                parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                sockets.extend([parent, child])
                conf = (
                    f"Name = {name}\nMode = router\nDeviceType = fd\nDevice = {child.fileno()}\n"
                    f"Port = {ports[name]}\nAddressFamily = ipv4\nAutoConnect = no\n"
                    "LocalDiscovery = no\nBroadcast = no\nStrictSubnets = yes\nSandbox = off\n"
                )
                if mode == "tcp-relay":
                    conf += "TCPOnly = yes\n"
                if index + 1 < len(names):
                    conf += f"ConnectTo = {names[index+1]}\n"
                (directory / "tinc.conf").write_text(conf)
                (directory / "tinc-up").unlink(missing_ok=True)
            started = time.monotonic()
            for index in reversed(range(len(names))):
                name = names[index]
                directory = directories[name]
                log = (directory / "daemon.log").open("w")
                logs.append(log)
                processes.append(
                    subprocess.Popen(
                        [
                            tincd,
                            "-c",
                            str(directory),
                            "-D",
                            "-d5",
                            "--pidfile=" + str(directory / "pid"),
                        ],
                        pass_fds=(sockets[index * 2 + 1].fileno(),),
                        stdout=log,
                        stderr=log,
                    )
                )
                # Start each listener before its configured caller. Otherwise
                # process scheduling can turn a cold-start measurement into a
                # five-second failed-connect retry measurement.
                ready_deadline = time.monotonic() + 5
                while "Ready" not in (directory / "daemon.log").read_text():
                    if processes[-1].poll() is not None:
                        raise RuntimeError("daemon exited during startup")
                    if time.monotonic() >= ready_deadline:
                        raise RuntimeError("daemon did not become ready")
                    time.sleep(0.005)
            source, destination = sockets[0], sockets[-2]
            source.setblocking(False)
            destination.setblocking(False)
            ip_a, ip_b = "10.250.0.1", f"10.250.0.{len(names)}"
            # In UDP mode, setup must progress without application traffic.
            if mode == "udp" and idle_setup:
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    if all(
                        "SPTPS key exchange with"
                        in (directories[n] / "daemon.log").read_text()
                        for n in names
                    ):
                        break
                    if any(p.poll() is not None for p in processes):
                        raise RuntimeError("daemon exited")
                    time.sleep(0.02)
                else:
                    raise RuntimeError("idle peers did not proactively exchange keys")
                print(f"idle key exchange: {(time.monotonic()-started)*1000:.1f} ms")
            payload = b"tinc-fork-regression-" + mode.encode()
            forward = packet(ip_a, ip_b, payload)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                source.send(forward)
                if select.select([destination], [], [], 0.02)[0]:
                    received = destination.recv(65535)
                    if received.endswith(payload):
                        break
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("daemon exited")
            else:
                raise RuntimeError("no end-to-end packet delivery")
            print(f"{mode} first packet: {(time.monotonic()-started)*1000:.1f} ms")
            destination.send(packet(ip_b, ip_a, b"return-packet"))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if select.select([source], [], [], 0.1)[0] and source.recv(
                    65535
                ).endswith(b"return-packet"):
                    break
            else:
                raise RuntimeError("no reverse packet delivery")
            if mode == "udp":
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    source.send(forward)
                    text = "\n".join(
                        (directories[n] / "daemon.log").read_text() for n in names
                    )
                    if "UDP probe reply" in text:
                        break
                    time.sleep(0.02)
                else:
                    raise RuntimeError("no UDP probe reply")
            print(f"{mode}: bidirectional packet delivery PASS")
            if benchmark:
                if mode != "udp":
                    raise ValueError("throughput benchmark requires --mode udp")
                # A private per-run marker prevents delayed warm-up packets from
                # being counted as benchmark traffic. The helper adds sequence IDs.
                payload_length = packet_length - 28
                bulk = packet(ip_a, ip_b, os.urandom(16) + b"x" * (payload_length - 16))
                warm_packet = packet(
                    ip_a, ip_b, b"tinc-warmup-only!".ljust(payload_length, b"w")
                )
                # Warm up data keys and path MTU equally for both versions.
                until = time.monotonic() + 3
                while time.monotonic() < until:
                    source.send(warm_packet)
                    for sock in (source, destination):
                        while select.select([sock], [], [], 0)[0]:
                            sock.recv(65535)
                    time.sleep(0.005)
                nodes = subprocess.check_output(
                    [tinc, "-c", str(directories["a"]), "dump", "nodes"],
                    text=True,
                    timeout=10,
                )
                match = re.search(
                    r"^b .*status ([0-9a-f]+).*pmtu \d+ \(min (\d+)", nodes, re.M
                )
                if (
                    not match
                    or not (int(match[1], 16) & 128)
                    or int(match[2]) < len(bulk) + 14
                ):
                    raise RuntimeError(
                        "benchmark requires confirmed UDP and sufficient path MTU: "
                        + nodes
                    )
                for name in names:
                    subprocess.run(
                        [tinc, "-c", str(directories[name]), "debug", "0"],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        timeout=10,
                    )
                time.sleep(0.05)
                for sock in (source, destination):
                    while select.select([sock], [], [], 0)[0]:
                        sock.recv(65535)
                data = root / "packet.bin"
                data.write_bytes(bulk)

                def cpu_seconds():
                    total = 0
                    for proc in processes:
                        fields = (
                            Path(f"/proc/{proc.pid}/stat")
                            .read_text()
                            .rsplit(")", 1)[1]
                            .split()
                        )
                        total += int(fields[11]) + int(fields[12])
                    return total / os.sysconf("SC_CLK_TCK")

                cpu_before = cpu_seconds()
                measurement_started = time.monotonic()
                result = json.loads(
                    subprocess.check_output(
                        [
                            benchmark,
                            str(source.fileno()),
                            str(destination.fileno()),
                            str(data),
                            str(seconds),
                            str(rate),
                        ],
                        pass_fds=(source.fileno(), destination.fileno()),
                        text=True,
                        timeout=seconds + 15,
                    )
                )
                measurement_wall = time.monotonic() - measurement_started
                result["tincd_cpu_seconds"] = round(cpu_seconds() - cpu_before, 3)
                result["tincd_cpu_wall_seconds"] = round(measurement_wall, 6)
                result["tincd_cpu_cores"] = round(
                    result["tincd_cpu_seconds"] / measurement_wall, 3
                )
                result["mode"] = mode
                # Outside the timed interval. Counters include warm-up/probes.
                result["udp_stats_cumulative_including_warmup"] = []
                for name in names:
                    subprocess.run(
                        [tinc, "-c", str(directories[name]), "debug", "2"],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        timeout=10,
                    )
                    snapshots = re.findall(
                        r"SPTPS UDP cumulative \(including probes\): (.*)",
                        (directories[name] / "daemon.log").read_text(),
                    )
                    if snapshots:
                        result["udp_stats_cumulative_including_warmup"].append(
                            {
                                key: int(value)
                                for key, value in re.findall(
                                    r"([a-z_]+)=(\d+)", snapshots[-1]
                                )
                            }
                        )
                print(json.dumps(result, sort_keys=True))
        except Exception:
            for name in names:
                path = directories.get(name, root) / "daemon.log"
                if path.exists():
                    print(f"--- {name} ---\n{path.read_text()[-10000:]}")
            raise
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            for sock in sockets:
                sock.close()
            for log in logs:
                log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    parser.add_argument("--mode", choices=["udp", "tcp-relay"], required=True)
    parser.add_argument(
        "--idle-setup",
        action="store_true",
        help="require key exchange before sending application traffic",
    )
    parser.add_argument(
        "--benchmark",
        help="path to compiled test/network/packet_bench.c helper (Linux only)",
    )
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument(
        "--packet-length",
        type=int,
        default=1400,
        help="total IPv4 packet length for packet-FD measurements, 64..1400",
    )
    parser.add_argument(
        "--rate-mbps", type=float, default=0, help="offered packet rate, 0 = saturation"
    )
    args = parser.parse_args()
    if (
        not math.isfinite(args.seconds)
        or not math.isfinite(args.rate_mbps)
        or args.seconds <= 0
        or args.rate_mbps < 0
        or not 64 <= args.packet_length <= 1400
    ):
        parser.error(
            "--seconds must be finite and positive; --rate-mbps finite and nonnegative; "
            "--packet-length must be 64..1400"
        )
    run(
        args.tinc,
        args.tincd,
        args.mode,
        args.idle_setup,
        args.benchmark,
        args.seconds,
        args.rate_mbps,
        args.packet_length,
    )
