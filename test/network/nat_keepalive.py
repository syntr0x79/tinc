#!/usr/bin/env python3
"""Check idle authenticated direct UDP through an outbound-refreshed NAT model.

Three real tinc daemons use packet FDs in isolated Linux namespaces. An
xt_recent filter models an eight-second, peer-specific inbound UDP mapping
whose lifetime is refreshed only by the leaf's outbound packets. This is a
deterministic short-timeout firewall/NAT simulator, not a public NAT router.
No VPN record contents are inspected or modified.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid

from fork_network import packet
from tun_benchmark import cleanup_command, command, measurement_environment
from udp_gap import drain, node_state, send_packet, stop_daemon


PORT = 16550
EXPIRY_SECONDS = 8
IDLE_SECONDS = 19
CADENCE_LIMIT_SECONDS = 7.5
NAMES = ("nat_seed", "nat_a", "nat_b")
OVERLAY = ("10.79.0.1", "10.79.0.2", "10.79.0.3")

CAPTURE_CODE = r'''
import json, signal, socket, struct, sys, time
interface, source, destination, port = sys.argv[1:]
source, destination, port = socket.inet_aton(source), socket.inet_aton(destination), int(port)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
sock.bind((interface, 0))
print(json.dumps({"event": "ready", "monotonic_seconds": time.monotonic()}), flush=True)
while True:
    data, address = sock.recvfrom(65535)
    if address[2] != socket.PACKET_OUTGOING or len(data) < 42 or data[12:14] != b"\x08\x00":
        continue
    ip = data[14:]
    header = (ip[0] & 15) * 4
    if ip[0] >> 4 != 4 or header < 20 or ip[9] != 17 or ip[12:16] != source or ip[16:20] != destination:
        continue
    if len(ip) < header + 8:
        continue
    sport, dport, length = struct.unpack("!HHH", ip[header:header + 6])
    if sport != port or dport != port:
        continue
    print(json.dumps({"event": "outbound_udp", "monotonic_seconds": time.monotonic(),
                      "source_port": sport, "destination_port": dport, "udp_bytes": length}), flush=True)
'''


def ns_command(namespace, *arguments, **kwargs):
    return command("ip", "netns", "exec", namespace, *arguments, **kwargs)


def read_capture(path):
    """Read complete JSON lines while the small header-only capture is live."""
    text = path.read_text()
    lines = text.splitlines()
    if text and not text.endswith("\n"):
        lines.pop()
    return [json.loads(line) for line in lines if line]


def mapping_windows(events, begin, end, expiry=EXPIRY_SECONDS):
    """Compute outbound gaps and expired intervals from monotonic captures."""
    times = sorted(event["monotonic_seconds"] for event in events
                   if event.get("event") == "outbound_udp" and event["monotonic_seconds"] <= end)
    earlier = [stamp for stamp in times if stamp <= begin]
    if not earlier:
        raise RuntimeError("no outbound warmup packet captured before the idle window")
    points = [earlier[-1], *(stamp for stamp in times if stamp > begin), end]
    expired = [[max(begin, left + expiry), right] for left, right in zip(points, points[1:])
               if right > max(begin, left + expiry)]
    return {"outbound_packets_during_idle": sum(begin < stamp <= end for stamp in times),
            "outbound_times_monotonic_seconds": points[:-1],
            "maximum_outbound_gap_seconds": max(right - left for left, right in zip(points, points[1:])),
            "last_outbound_age_seconds": end - times[-1],
            "expired_windows_monotonic_seconds": expired}


def firewall_counters(namespace):
    raw = ns_command(namespace, "iptables-save", "-c").stdout
    result = {"raw": raw}
    for target in ("ACCEPT", "DROP"):
        match = re.search(r"^\[(\d+):(\d+)\] -A TINCNAT .*?-j " + target + r"$", raw, re.M)
        if not match:
            raise RuntimeError("could not find NAT-model counter: " + raw)
        result[target.lower() + "_packets"] = int(match[1])
    return result


def wait_live(processes):
    if any(process.poll() is not None for process in processes):
        raise RuntimeError("a daemon or packet capture exited during the NAT test")


def run(args):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("requires root in an isolated Linux test VM")
    for tool in ("ip", "iptables", "iptables-save", "sysctl", "python3"):
        if not shutil.which(tool):
            raise RuntimeError("required tool unavailable: " + tool)
    tinc, tincd = str(Path(args.tinc).resolve()), str(Path(args.tincd).resolve())
    token = uuid.uuid4().hex[:8]
    namespaces = ["tn" + token + str(index) for index in range(3)]
    bridge_namespace = "tnu" + token
    underlay = ["192.0.2." + str(index + 1) for index in range(3)]
    interfaces = [("nn" + token + str(index), "nu" + token + str(index)) for index in range(3)]
    expect_expiry = args.expect_expiry or args.negative_ten
    processes, daemons, descriptors, logs, created_namespaces, created_links = [], [], [], [], [], []
    result = {"test": "authenticated-idle-direct-udp-nat-model", "status": "incomplete",
              "scope": "three isolated Linux tinc processes with real authenticated UDP; packet FDs replace application interfaces; peer-specific xt_recent inbound filter, not an actual public NAT router",
              "mapping_expiry_seconds": EXPIRY_SECONDS, "minimum_idle_seconds": IDLE_SECONDS,
              "application_packets_injected_during_idle": 0,
              "keepalive_interval_override_seconds": 10 if args.negative_ten else None,
              "expected_mapping_expiry": expect_expiry,
              "environment": measurement_environment(tinc, tincd, tincd),
              "topology": {"nodes": dict(zip(NAMES, namespaces)), "underlay_bridge_namespace": bridge_namespace,
                           "underlay": underlay, "overlay": OVERLAY, "port": PORT}}
    with tempfile.TemporaryDirectory(prefix="tinc-nat-keepalive-", dir="/tmp") as temporary:
        root = Path(temporary)
        directories = [root / name for name in NAMES]
        capture_paths, capture_error_paths = [], []
        try:
            for namespace in (*namespaces, bridge_namespace):
                command("ip", "netns", "add", namespace)
                created_namespaces.append(namespace)
                command("ip", "-n", namespace, "link", "set", "lo", "up")
            command("ip", "-n", bridge_namespace, "link", "add", "brunderlay", "type", "bridge")
            command("ip", "-n", bridge_namespace, "link", "set", "brunderlay", "up")
            for index, (node_interface, bridge_interface) in enumerate(interfaces):
                command("ip", "link", "add", node_interface, "type", "veth", "peer", "name", bridge_interface)
                created_links.extend((node_interface, bridge_interface))
                command("ip", "link", "set", node_interface, "netns", namespaces[index])
                command("ip", "link", "set", bridge_interface, "netns", bridge_namespace)
                command("ip", "-n", bridge_namespace, "link", "set", bridge_interface, "master", "brunderlay", "up")
                command("ip", "-n", namespaces[index], "address", "add", underlay[index] + "/24", "dev", node_interface)
                ns_command(namespaces[index], "sysctl", "-q", "-w", "net.ipv4.ip_forward=0",
                           f"net.ipv6.conf.{node_interface}.disable_ipv6=1")
                command("ip", "-n", namespaces[index], "link", "set", node_interface, "up")
            # Leaves have only seed TCP control connections, never a direct edge.
            for index, peer in ((1, 2), (2, 1)):
                ns_command(namespaces[index], "iptables", "-A", "OUTPUT", "-p", "tcp", "-d", underlay[peer], "-j", "DROP")
            a = namespaces[1]
            ns_command(a, "iptables", "-N", "TINCNAT")
            ns_command(a, "iptables", "-A", "OUTPUT", "-p", "udp", "-s", underlay[1], "-d", underlay[2],
                       "--sport", str(PORT), "--dport", str(PORT), "-m", "recent", "--name", "TINCNAT", "--set", "--rdest")
            ns_command(a, "iptables", "-A", "INPUT", "-p", "udp", "-s", underlay[2], "-d", underlay[1],
                       "--sport", str(PORT), "--dport", str(PORT), "-j", "TINCNAT")
            ns_command(a, "iptables", "-A", "TINCNAT", "-m", "recent", "--name", "TINCNAT", "--rcheck",
                       "--rsource", "--seconds", str(EXPIRY_SECONDS), "-j", "ACCEPT")
            ns_command(a, "iptables", "-A", "TINCNAT", "-j", "DROP")

            hosts, parents = [], []
            for index, directory in enumerate(directories):
                directory.mkdir(mode=0o700)
                command(tinc, "-b", "-c", str(directory), "init", NAMES[index])
                parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                parent.setblocking(False)
                parents.append(parent)
                descriptors.extend((parent, child))
                config = (
                    f"Name = {NAMES[index]}\nMode = router\nDeviceType = fd\nDevice = {child.fileno()}\n"
                    f"Port = {PORT}\nAddressFamily = ipv4\nBindToAddress = {underlay[index]}\n"
                    "AutoConnect = no\nLocalDiscovery = no\nBroadcast = no\nStrictSubnets = yes\n"
                    "Sandbox = off\nCompression = 0\nKeyExpire = 3600\nUDPDiscovery = yes\n"
                )
                if index:
                    config += "ConnectTo = nat_seed\n"
                if args.negative_ten:
                    config += "UDPDiscoveryKeepaliveInterval = 10\n"
                (directory / "tinc.conf").write_text(config)
                (directory / "tinc-up").unlink(missing_ok=True)
                command(tinc, "-c", str(directory), "set", "Port", str(PORT))
                command(tinc, "-c", str(directory), "set", "Address", underlay[index])
                command(tinc, "-c", str(directory), "set", "Subnet", OVERLAY[index] + "/32")
                hosts.append((directory / "hosts" / NAMES[index]).read_bytes())
            for directory in directories:
                for name, host in zip(NAMES, hosts):
                    (directory / "hosts" / name).write_bytes(host)
            for index, directory in enumerate(directories):
                log = (directory / "daemon.log").open("w")
                logs.append(log)
                daemon = subprocess.Popen([
                    "ip", "netns", "exec", namespaces[index], tincd, "-c", str(directory),
                    "-D", "-d3", "--pidfile=" + str(directory / "pid"),
                ], pass_fds=(descriptors[2 * index + 1].fileno(),), stdout=log, stderr=log)
                processes.append(daemon)
                daemons.append(daemon)
                deadline = time.monotonic() + 10
                while "Ready" not in (directory / "daemon.log").read_text():
                    wait_live(daemons)
                    if time.monotonic() >= deadline:
                        raise RuntimeError("tinc did not become ready")
                    time.sleep(0.01)
            for index, peer in ((1, 2), (2, 1)):
                path = root / (NAMES[index] + "-outbound.jsonl")
                error_path = root / (NAMES[index] + "-capture.stderr")
                log = path.open("w")
                error_log = error_path.open("w")
                logs.extend((log, error_log))
                capture = subprocess.Popen([
                    "ip", "netns", "exec", namespaces[index], "python3", "-u", "-c", CAPTURE_CODE,
                    interfaces[index][0], underlay[index], underlay[peer], str(PORT),
                ], stdout=log, stderr=error_log)
                processes.append(capture)
                capture_paths.append(path)
                capture_error_paths.append(error_path)
                deadline = time.monotonic() + 3
                while not any(event.get("event") == "ready" for event in read_capture(path)):
                    wait_live(processes)
                    if time.monotonic() >= deadline:
                        raise RuntimeError("UDP header capture did not become ready")
                    time.sleep(0.01)

            deadline, states = time.monotonic() + 25, []
            warm_markers = (b"warm-a" + os.urandom(8), b"warm-b" + os.urandom(8))
            while time.monotonic() < deadline:
                wait_live(processes)
                for index, peer, marker in ((1, 2, warm_markers[0]), (2, 1, warm_markers[1])):
                    send_packet(parents[index], packet(OVERLAY[index], OVERLAY[peer], marker.ljust(1372, b"w")), deadline)
                time.sleep(0.02)
                received = [drain(sock) for sock in parents]
                states = [node_state(tinc, directories[index], NAMES[peer]) for index, peer in ((1, 2), (2, 1))]
                if all(state["udp_confirmed"] and state["minmtu"] >= 1414 for state in states) and all(received[index] for index in (1, 2)):
                    break
            else:
                raise RuntimeError("authenticated full-size direct UDP did not warm up: " + repr(states))
            # Allow only already injected warmup frames to drain before the
            # idle window. Packet FDs generate no ARP, ICMP or other app traffic.
            settle = time.monotonic() + 0.3
            while time.monotonic() < settle:
                for sock in parents:
                    drain(sock)
                time.sleep(0.01)
            before = [node_state(tinc, directories[index], NAMES[peer]) for index, peer in ((1, 2), (2, 1))]
            connections = [command(tinc, "-c", str(directory), "dump", "connections").stdout for directory in directories]
            if any(re.search(r"^" + NAMES[peer] + r" ", connections[index], re.M) for index, peer in ((1, 2), (2, 1))):
                raise RuntimeError("unexpected direct TCP edge between leaves")
            result["connections_before_idle"] = dict(zip(NAMES, connections))
            result["peer_state_before_idle"] = before
            idle_start = time.monotonic()
            while True:
                wait_live(processes)
                if any(drain(sock) for sock in parents):
                    raise RuntimeError("unexpected application frame during idle")
                idle_end = time.monotonic()
                captures = [read_capture(path) for path in capture_paths]
                windows = [mapping_windows(events, idle_start, idle_end) for events in captures]
                if idle_end - idle_start >= IDLE_SECONDS:
                    if not expect_expiry or windows[0]["last_outbound_age_seconds"] > EXPIRY_SECONDS + 0.35:
                        break
                    if idle_end - idle_start > IDLE_SECONDS + 11:
                        raise RuntimeError("negative control did not produce a stale outbound mapping")
                time.sleep(0.02)
            result["idle_window"] = {"start_monotonic_seconds": idle_start, "end_monotonic_seconds": idle_end,
                                     "seconds": idle_end - idle_start,
                                     "scope": "no packet-FD injections or received application frames during this window; captures contain headers and monotonic receipt timestamps only"}
            result["outbound_idle_measurements"] = dict(zip(NAMES[1:], windows))
            after = [node_state(tinc, directories[index], NAMES[peer]) for index, peer in ((1, 2), (2, 1))]
            result["peer_state_after_idle"] = after
            if any(not state["udp_confirmed"] for state in after):
                raise RuntimeError("direct UDP state degraded during the idle window")
            if any(before[index][key] != after[index][key] for index in range(2) for key in ("rx", "tx")):
                raise RuntimeError("application packet counters changed during idle")
            if expect_expiry:
                if not windows[0]["expired_windows_monotonic_seconds"]:
                    raise RuntimeError("negative control did not expire the simulated mapping")
            elif any(window["maximum_outbound_gap_seconds"] > CADENCE_LIMIT_SECONDS
                     or window["expired_windows_monotonic_seconds"] for window in windows):
                raise RuntimeError("idle service cadence did not preserve the eight-second mapping")

            firewall_before = firewall_counters(a)
            marker = os.urandom(16)
            frame = packet(OVERLAY[2], OVERLAY[1], b"inbound-only-after-idle:" + marker)
            # Pausing the only metadata relay makes TCP or relayed data unable
            # to hide a failed direct UDP delivery. Only B injects this marker.
            try:
                daemons[0].send_signal(signal.SIGSTOP)
                began = time.monotonic()
                send_packet(parents[2], frame, began + 1)
                deadline = began + (0.35 if expect_expiry else 2)
                delivered = False
                while time.monotonic() < deadline:
                    if any(received.endswith(marker) for received in drain(parents[1])):
                        delivered = True
                        break
                    time.sleep(0.005)
                firewall_after = firewall_counters(a)
            finally:
                daemons[0].send_signal(signal.SIGCONT)
            dropped = firewall_after["drop_packets"] - firewall_before["drop_packets"]
            accepted = firewall_after["accept_packets"] - firewall_before["accept_packets"]
            result["inbound_marker_proof"] = {"sender": NAMES[2], "receiver": NAMES[1],
                                               "seed_paused_during_probe": True, "delivered": delivered,
                                               "elapsed_seconds": time.monotonic() - began,
                                               "drop_packet_delta": dropped, "accept_packet_delta": accepted,
                                               "firewall_before": firewall_before, "firewall_after": firewall_after}
            if expect_expiry:
                if delivered or dropped < 1:
                    raise RuntimeError("negative control failed to drop the inbound marker while mapping expired")
            elif not delivered or accepted < 1 or dropped:
                raise RuntimeError("authenticated inbound UDP did not survive the idle NAT window")
            result["status"] = "passed"
        except BaseException as error:
            result["status"], result["error"] = "failed", str(error)
            raise
        finally:
            for process in reversed(processes):
                stop_daemon(process)
            for descriptor in descriptors:
                descriptor.close()
            for log in logs:
                log.close()
            captures = {}
            for path in capture_paths:
                try:
                    captures[path.name] = read_capture(path)
                except (OSError, ValueError) as error:
                    captures[path.name] = {"read_error": str(error)}
            result["captures"] = captures
            result["capture_stderr"] = {path.name: path.read_text() for path in capture_error_paths if path.exists()}
            result["daemon_logs"] = {name: (directory / "daemon.log").read_text()
                                     for name, directory in zip(NAMES, directories) if (directory / "daemon.log").exists()}
            for namespace in reversed(created_namespaces):
                cleanup_command("ip", "netns", "del", namespace)
            for interface in created_links:
                cleanup_command("ip", "link", "del", interface)
            remaining = command("ip", "netns", "list", check=False).stdout
            leaked = [namespace for namespace in created_namespaces if namespace in remaining.split()]
            result["cleanup"] = {"remaining_created_namespaces": leaked}
            if leaked:
                result["status"], result["error"] = "failed", "test namespace cleanup incomplete"
            print(json.dumps(result, sort_keys=True))
            if leaked:
                raise RuntimeError("test namespace cleanup incomplete")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    parser.add_argument("--expect-expiry", action="store_true", help="old-binary negative control: require a stale mapping and blocked inbound marker")
    parser.add_argument("--negative-ten", action="store_true", help="set UDPDiscoveryKeepaliveInterval=10 on all nodes and require mapping expiry")
    return parser.parse_args(argv)


def handle_termination(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_termination)
    run(parse_args())
