#!/usr/bin/env python3
"""Recover a real authenticated UDP sequence gap without replacing its keys.

This rootless regression uses real tinc TCP/UDP transport with packet FDs.
SIGSTOP and a small receive buffer deliberately discard a contiguous UDP tail;
neither the ciphertext nor the SPTPS state is modified by the test.
"""
import argparse
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import tempfile
import time

from fork_network import packet


def command(*arguments):
    """Bound daemon initialization and control requests."""
    return subprocess.run(
        arguments,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
    ).stdout


def node_state(tinc, directory, peer):
    """Read the real daemon's authenticated path state and traffic counts."""
    text = command(tinc, "-c", str(directory), "dump", "nodes")
    match = re.search(
        r"^" + re.escape(peer) + r" .*status ([0-9a-f]+).*pmtu \d+ "
        r"\(min (\d+) max \d+\) rx (\d+) \d+ tx (\d+) \d+",
        text,
        re.M,
    )
    if not match:
        raise AssertionError("could not inspect peer: " + text)
    return {
        "udp_confirmed": bool(int(match[1], 16) & 128),
        "minmtu": int(match[2]),
        "rx": int(match[3]),
        "tx": int(match[4]),
    }


def drain(sock):
    """Consume packet-FD output without waiting for new traffic."""
    packets = []
    while select.select([sock], [], [], 0)[0]:
        packets.append(sock.recv(65535))
    return packets


def send_packet(sock, frame, deadline):
    """Wait only for bounded packet-FD backpressure."""
    while time.monotonic() < deadline:
        try:
            sock.send(frame)
            return
        except BlockingIOError:
            select.select(
                [], [sock], [], min(0.02, max(0, deadline - time.monotonic()))
            )
    raise AssertionError("packet FD remained blocked")


def stop_daemon(process):
    """A stopped child must be resumed before graceful cleanup."""
    if process.poll() is not None:
        return
    process.send_signal(signal.SIGCONT)
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def run(tinc, tincd, burst):
    """Force buffer overflow, prove a large gap, then require local recovery."""
    names = ("gap_a", "gap_b")
    addresses = ("10.251.0.1", "10.251.0.2")
    processes, sockets, logs = [], [], []
    with tempfile.TemporaryDirectory(prefix="tinc-udp-gap-", dir="/tmp") as work:
        root = Path(work)
        directories = [root / name for name in names]
        ports, hosts = [], []
        try:
            for index, directory in enumerate(directories):
                directory.mkdir(mode=0o700)
                command(tinc, "-b", "-c", str(directory), "init", names[index])
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    ports.append(probe.getsockname()[1])
                host = directory / "hosts" / names[index]
                host.write_text(
                    host.read_text()
                    + (
                        f"\nSubnet = {addresses[index]}/32\nAddress = 127.0.0.1\n"
                        f"Port = {ports[index]}\n"
                    )
                )
                hosts.append(host.read_text())
                parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                parent.setblocking(False)
                sockets.extend((parent, child))
                config = (
                    f"Name = {names[index]}\nMode = router\nDeviceType = fd\n"
                    f"Device = {child.fileno()}\nPort = {ports[index]}\n"
                    "AddressFamily = ipv4\nAutoConnect = no\nLocalDiscovery = no\n"
                    "Broadcast = no\nStrictSubnets = yes\nSandbox = off\nCompression = 0\n"
                    "UDPRcvBuf = 8192\nReplayWindow = 16\nKeyExpire = 3600\n"
                )
                if index == 0:
                    config += f"ConnectTo = {names[1]}\n"
                (directory / "tinc.conf").write_text(config)
                (directory / "tinc-up").unlink(missing_ok=True)
            for index, directory in enumerate(directories):
                (directory / "hosts" / names[1 - index]).write_text(hosts[1 - index])
            by_index = {}
            for index in (1, 0):
                directory = directories[index]
                log = (directory / "daemon.log").open("w")
                logs.append(log)
                process = subprocess.Popen(
                    [
                        tincd,
                        "-c",
                        str(directory),
                        "-D",
                        "-d3",
                        "--pidfile=" + str(directory / "pid"),
                    ],
                    pass_fds=(sockets[2 * index + 1].fileno(),),
                    stdout=log,
                    stderr=log,
                )
                processes.append(process)
                by_index[index] = process
                deadline = time.monotonic() + 5
                while "Ready" not in (directory / "daemon.log").read_text():
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise AssertionError("daemon did not become ready")
                    time.sleep(0.005)
            source, destination = sockets[0], sockets[2]
            warm = packet(addresses[0], addresses[1], b"warm".ljust(1372, b"w"))
            reverse = packet(addresses[1], addresses[0], b"return".ljust(1372, b"b"))
            # Initial authenticated UDP/PMTU discovery can require a retry,
            # especially in instrumented runs. Bound readiness separately from
            # the later recovery assertion; every path condition remains required.
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                send_packet(source, warm, deadline)
                send_packet(destination, reverse, deadline)
                time.sleep(0.01)
                drain(source)
                received = drain(destination)
                states = [
                    node_state(tinc, directories[i], names[1 - i]) for i in range(2)
                ]
                if received and all(
                    s["udp_confirmed"] and s["minmtu"] >= 1414 for s in states
                ):
                    break
            else:
                raise AssertionError(
                    "full-size authenticated UDP path did not warm up: " + repr(states)
                )

            # Both initiator and responder set last_req_key during setup. Wait
            # beyond the old ten-second restart guard so the regression is real.
            deadline = time.monotonic() + 11.2
            while time.monotonic() < deadline:
                if any(process.poll() is not None for process in processes):
                    raise AssertionError("daemon exited before gap injection")
                drain(source)
                drain(destination)
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
            before_restart = sum(
                (directory / "daemon.log").read_text().count("restarting SPTPS")
                for directory in directories
            )
            before_tx = node_state(tinc, directories[0], names[1])["tx"]
            before_rx = node_state(tinc, directories[1], names[0])["rx"]
            receiver = by_index[1]
            receiver.send_signal(signal.SIGSTOP)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                waited, status = os.waitpid(receiver.pid, os.WNOHANG | os.WUNTRACED)
                if waited and os.WIFSTOPPED(status):
                    break
                if waited:
                    raise AssertionError("receiver exited instead of stopping")
                time.sleep(0.001)
            else:
                raise AssertionError("receiver did not stop")
            flood = packet(addresses[0], addresses[1], b"flood".ljust(1372, b"f"))
            deadline = time.monotonic() + 3
            for _ in range(burst):
                send_packet(source, flood, deadline)
            # Count actual daemon routing, not merely successful writes to the
            # packet FD. Its callback flushes UDP before servicing control I/O.
            while node_state(tinc, directories[0], names[1])["tx"] < before_tx + burst:
                if time.monotonic() >= deadline:
                    raise AssertionError("sender did not consume the entire burst")
                time.sleep(0.005)
            receiver.send_signal(signal.SIGCONT)
            deadline = time.monotonic() + 0.3
            while time.monotonic() < deadline:
                drain(destination)
                time.sleep(0.005)
            received_prefix = (
                node_state(tinc, directories[1], names[0])["rx"] - before_rx
            )
            assert burst - received_prefix >= 128, (
                "receive overflow did not create a gap beyond the replay window",
                received_prefix,
            )
            marker = os.urandom(16)
            fresh = packet(
                addresses[0], addresses[1], b"fresh".ljust(1356, b"r") + marker
            )
            began = time.monotonic()
            deadline = began + 4
            while time.monotonic() < deadline:
                send_packet(source, fresh, deadline)
                if select.select([destination], [], [], 0.02)[0]:
                    if any(frame.endswith(marker) for frame in drain(destination)):
                        break
                if any(process.poll() is not None for process in processes):
                    raise AssertionError("daemon exited during gap recovery")
            else:
                raise AssertionError("fresh authenticated traffic did not recover")
            after_restart = sum(
                (directory / "daemon.log").read_text().count("restarting SPTPS")
                for directory in directories
            )
            result = {
                "burst_records": burst,
                "received_prefix": received_prefix,
                "minimum_gap": burst - received_prefix,
                "recovery_seconds": round(time.monotonic() - began, 4),
                "key_restart_delta": after_restart - before_restart,
            }
            print(json.dumps(result, sort_keys=True), flush=True)
            assert (
                after_restart == before_restart
            ), "UDP loss unnecessarily restarted SPTPS"
            print("PASS: authenticated UDP gap recovers without replacing keys")
        except BaseException:
            for directory in directories:
                log = directory / "daemon.log"
                if log.exists():
                    text = log.read_text()
                    print(
                        f"--- {directory.name} ---\n{text[:2000]}\n...\n{text[-6000:]}",
                        flush=True,
                    )
            raise
        finally:
            for process in reversed(processes):
                stop_daemon(process)
            for sock in sockets:
                sock.close()
            for log in logs:
                log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    parser.add_argument("--burst", type=int, default=1024)
    options = parser.parse_args()
    if not 512 <= options.burst <= 2048:
        parser.error("--burst must be 512..2048")
    run(
        str(Path(options.tinc).resolve()),
        str(Path(options.tincd).resolve()),
        options.burst,
    )
