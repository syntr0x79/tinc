#!/usr/bin/env python3
"""Verify the shipped Linux TAP/switch profiles in an isolated flat network.

Requires Linux root, iproute2, iptables, ping and a real TAP device. Three tinc
nodes, an underlay bridge and a bridge-attached endpoint live only in disposable
network namespaces. This is a correctness test, not a throughput benchmark.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from tun_benchmark import cleanup_command, command, measurement_environment, node_state, stop_process


INTERFACE = "tincmesh0"
NAMES = ("mesh1", "mesh2", "mesh3")
IPV4 = ("10.78.0.1", "10.78.0.2", "10.78.0.3")
IPV6 = ("fd77:78::1", "fd77:78::2", "fd77:78::3")
MACS = ("02:77:78:00:00:01", "02:77:78:00:00:02", "02:77:78:00:00:03")

RECEIVE_MARKER = r'''
import json, socket, struct, sys, time
interface, marker = sys.argv[1], bytes.fromhex(sys.argv[2])
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88b5))
sock.bind((interface, 0))
sock.setsockopt(263, 1, struct.pack("IHH8s", socket.if_nametoindex(interface), 1, 0, b""))
print(json.dumps({"ready": True}), flush=True)
deadline, packets = time.monotonic() + 2, []
while time.monotonic() < deadline:
    sock.settimeout(max(0.001, deadline - time.monotonic()))
    try:
        data, address = sock.recvfrom(2048)
    except socket.timeout:
        break
    if address[2] != socket.PACKET_OUTGOING and data[14:] == marker:
        packets.append({"destination_mac": data[:6].hex(":"), "source_mac": data[6:12].hex(":"), "bytes": len(data)})
        deadline = min(deadline, time.monotonic() + 0.15)
print(json.dumps({"packets": packets}), flush=True)
'''

SEND_MARKER = r'''
import socket, sys
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
sock.bind((sys.argv[1], 0))
packet = bytes.fromhex(sys.argv[2])
assert sock.send(packet) == len(packet)
'''


def ns_command(namespace, *arguments, **kwargs):
    return command("ip", "netns", "exec", namespace, *arguments, **kwargs)


def marker_exchange(source, receivers, destination, processes, expected=True):
    """Send a non-IP Ethernet frame and bound every receiver and readiness wait."""
    marker = ("tinc-flat-mesh:" + uuid.uuid4().hex).encode()
    frame = bytes.fromhex(destination.replace(":", "") + source[2].replace(":", "") + "88b5") + marker
    children = []
    for namespace, interface in receivers:
        process = subprocess.Popen([
            "ip", "netns", "exec", namespace, "python3", "-u", "-c", RECEIVE_MARKER,
            interface, marker.hex(),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(process)
        children.append((namespace, interface, process))
        if not select.select([process.stdout], [], [], 3)[0] or process.stdout.readline().strip() != '{"ready": true}':
            raise RuntimeError("Ethernet marker receiver did not become ready")
    ns_command(source[0], "python3", "-c", SEND_MARKER, source[1], frame.hex(), timeout=3)
    results = []
    for namespace, interface, process in children:
        stdout, stderr = process.communicate(timeout=4)
        if process.returncode:
            raise RuntimeError("Ethernet marker receiver failed: " + stdout + stderr)
        result = {"namespace": namespace, "interface": interface, **json.loads(stdout)}
        results.append(result)
    proof = {"source_namespace": source[0], "source_interface": source[1],
             "destination_mac": destination, "ethertype": "0x88b5", "payload_hex": marker.hex(),
             "expected_received": expected, "receivers": results}
    if any(len(result["packets"]) != (1 if expected else 0) for result in results):
        raise RuntimeError("Ethernet delivery/duplication check failed: " + json.dumps(proof))
    return proof


def ping_probe(namespace, address, payload=32, should_work=True):
    ipv6 = ":" in address
    response = ns_command(namespace, "env", "LC_ALL=C", "ping", *(["-6"] if ipv6 else []),
                          "-n", "-c", "1", "-W", "2", "-w", "3", "-M", "do",
                          "-s", str(payload), address, check=False, timeout=5)
    proof = {"namespace": namespace, "address": address, "payload_bytes": payload,
             "expected_success": should_work, "returncode": response.returncode,
             "stdout": response.stdout, "stderr": response.stderr}
    if bool(response.returncode == 0) != should_work:
        raise RuntimeError("flat-network ping check failed: " + json.dumps(proof))
    return proof


def wait_peer(tinc, directory, peer, processes, udp=True):
    """Require live daemons and a usable UDP path for the requested direct peer."""
    deadline, history = time.monotonic() + 30, []
    while True:
        if any(process.poll() is not None for process in processes):
            raise RuntimeError("tinc daemon exited while establishing mesh")
        try:
            state = node_state(tinc, directory, peer, timeout=3)
        except (RuntimeError, subprocess.SubprocessError) as error:
            history.append({"error": str(error)})
            if time.monotonic() >= deadline:
                raise RuntimeError("mesh peer did not become ready: " + json.dumps(history[-4:])) from error
            time.sleep(0.1)
            continue
        history.append(state)
        if state["reachable"] and (not udp or (state["udp_confirmed"] and state["minmtu"] >= 1414)):
            return state
        if time.monotonic() >= deadline:
            raise RuntimeError("mesh peer did not become ready: " + json.dumps(history[-4:]))
        time.sleep(0.1)


def profile_snapshot(profiles):
    files = [*(profiles / name / "tinc.conf" for name in NAMES), profiles / "tinc-up", profiles / "tinc-down"]
    return {str(path.relative_to(profiles)): {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                             "contents": path.read_text()} for path in files}


def run(args):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("requires root in an isolated Linux test VM")
    for tool in ("ip", "iptables", "iptables-save", "sysctl", "ping", "python3"):
        if not shutil.which(tool):
            raise RuntimeError("required tool unavailable: " + tool)
    if not Path("/dev/net/tun").exists():
        raise RuntimeError("/dev/net/tun is required")
    tinc, tincd = str(Path(args.tinc).resolve()), str(Path(args.tincd).resolve())
    profiles = Path(args.profiles).resolve()
    snapshots = profile_snapshot(profiles)
    token = uuid.uuid4().hex[:8]
    nodes = ["tm" + token + str(index) for index in range(1, 4)]
    underlay_namespace, endpoint_namespace = "tmu" + token, "tme" + token
    namespaces = [*nodes, underlay_namespace, endpoint_namespace]
    underlay = [f"192.0.2.{index}" for index in range(1, 4)]
    interfaces = [("mn" + token + str(index), "mu" + token + str(index)) for index in range(3)]
    endpoint_interfaces = ("me" + token, "mv" + token)
    processes, daemons, logs, created_namespaces, created_links = [], [], [], [], []
    result = {"test": "linux-flat-ethernet-mesh", "status": "incomplete",
              "scope": "three isolated TAP/switch tinc nodes; lab-only underlay bridge and bridge-attached endpoint; no physical WAN or throughput claim",
              "profiles": snapshots,
              "environment": measurement_environment(tinc, tincd, tincd),
              "topology": {"nodes": dict(zip(NAMES, nodes)), "underlay_namespace": underlay_namespace,
                           "endpoint_namespace": endpoint_namespace, "underlay_addresses": underlay,
                           "ipv4": IPV4, "ipv6": IPV6, "macs": MACS},
              "checks": {}}
    with tempfile.TemporaryDirectory(prefix="tinc-flat-mesh-", dir="/tmp") as temporary:
        root = Path(temporary)
        directories = [root / name for name in NAMES]
        try:
            for namespace in namespaces:
                command("ip", "netns", "add", namespace)
                created_namespaces.append(namespace)
                command("ip", "-n", namespace, "link", "set", "lo", "up")
            for namespace in nodes:
                ns_command(namespace, "sysctl", "-q", "-w", "net.ipv4.ip_forward=0",
                           "net.ipv6.conf.all.forwarding=0")
            result["topology"]["namespace_inodes"] = {
                ns: os.stat("/var/run/netns/" + ns).st_ino for ns in namespaces}
            command("ip", "-n", underlay_namespace, "link", "add", "brunderlay", "type", "bridge")
            command("ip", "-n", underlay_namespace, "link", "set", "brunderlay", "up")
            for index, (node_interface, bridge_interface) in enumerate(interfaces):
                command("ip", "link", "add", node_interface, "type", "veth", "peer", "name", bridge_interface)
                created_links.extend((node_interface, bridge_interface))
                command("ip", "link", "set", node_interface, "netns", nodes[index])
                command("ip", "link", "set", bridge_interface, "netns", underlay_namespace)
                command("ip", "-n", underlay_namespace, "link", "set", bridge_interface, "master", "brunderlay", "up")
                command("ip", "-n", nodes[index], "addr", "add", underlay[index] + "/24", "dev", node_interface)
                ns_command(nodes[index], "sysctl", "-q", "-w", f"net.ipv6.conf.{node_interface}.disable_ipv6=1")
                command("ip", "-n", nodes[index], "link", "set", node_interface, "up")
                # Only tinc's encrypted transport is accepted from the underlay.
                ns_command(nodes[index], "iptables", "-A", "INPUT", "-i", node_interface,
                           "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
                for protocol in ("tcp", "udp"):
                    ns_command(nodes[index], "iptables", "-A", "INPUT", "-i", node_interface,
                               "-p", protocol, "--dport", "655", "-j", "ACCEPT")
                ns_command(nodes[index], "iptables", "-A", "INPUT", "-i", node_interface, "-j", "DROP")
                ns_command(nodes[index], "iptables", "-A", "FORWARD", "-i", node_interface, "-j", "DROP")
                ns_command(nodes[index], "iptables", "-A", "FORWARD", "-o", node_interface, "-j", "DROP")

            # Block leaf-to-leaf UDP before startup, so a stale confirmed direct
            # path cannot mask whether relay operation actually works.
            for index, peer in ((1, 2), (2, 1)):
                ns_command(nodes[index], "iptables", "-A", "OUTPUT", "-p", "udp", "-d", underlay[peer], "-j", "DROP")
            hosts = []
            for index, directory in enumerate(directories):
                directory.mkdir(mode=0o700)
                command(tinc, "-b", "-c", str(directory), "init", NAMES[index])
                # Exercise the actual shipped profile and hooks. Only bind and
                # sandbox settings belong to this disposable test topology.
                (directory / "tinc.conf").write_bytes((profiles / NAMES[index] / "tinc.conf").read_bytes())
                with (directory / "tinc.conf").open("a") as config:
                    config.write(f"\nAddressFamily = ipv4\nBindToAddress = {underlay[index]}\nSandbox = off\n")
                command(tinc, "-c", str(directory), "set", "Port", "655")
                command(tinc, "-c", str(directory), "set", "Address", underlay[index])
                hosts.append((directory / "hosts" / NAMES[index]).read_bytes())
                for hook in ("tinc-up", "tinc-down"):
                    target = directory / hook
                    target.write_bytes((profiles / hook).read_bytes())
                    target.chmod(0o700)
            for directory in directories:
                for name, host in zip(NAMES, hosts):
                    (directory / "hosts" / name).write_bytes(host)
            for index, directory in enumerate(directories):
                log = (directory / "daemon.log").open("w")
                logs.append(log)
                process = subprocess.Popen([
                    "ip", "netns", "exec", nodes[index], tincd, "-c", str(directory),
                    "-D", "-d2", "--pidfile=" + str(directory / "pid"),
                ], stdout=log, stderr=log)
                processes.append(process)
                daemons.append(process)
                deadline = time.monotonic() + 10
                while "Ready" not in (directory / "daemon.log").read_text():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("mesh daemon did not become ready: " + NAMES[index])
                    time.sleep(0.02)

            result["checks"]["seed_udp_peers"] = [
                {"source": NAMES[index], "peer": NAMES[peer],
                 **wait_peer(tinc, directories[index], NAMES[peer], daemons)}
                for index, peer in ((0, 1), (0, 2), (1, 0), (2, 0))]
            # IPv6 DAD completes independently of tinc's daemon-ready message.
            deadline = time.monotonic() + 5
            while any("tentative" in command("ip", "-n", ns, "-6", "address", "show", "dev", INTERFACE).stdout for ns in nodes):
                if time.monotonic() >= deadline:
                    raise RuntimeError("mesh IPv6 address did not finish DAD")
                time.sleep(0.05)
            result["checks"]["pairwise_ipv4_ipv6"] = [
                ping_probe(nodes[source], addresses[destination])
                for addresses in (IPV4, IPV6) for source in range(3) for destination in range(3) if source != destination]
            result["checks"]["underlay_plaintext_blocked"] = [
                ping_probe(nodes[index], underlay[0], should_work=False) for index in (1, 2)]
            neighbors = []
            for index, namespace in enumerate(nodes):
                tables = {family: json.loads(ns_command(namespace, "ip", "-j", *flags, "neigh", "show", "dev", INTERFACE).stdout)
                          for family, flags in (("ipv4", []), ("ipv6", ["-6"]))}
                for family, addresses in (("ipv4", IPV4), ("ipv6", IPV6)):
                    for peer in range(3):
                        if peer != index and not any(row.get("dst") == addresses[peer] and row.get("lladdr") == MACS[peer]
                                                     for row in tables[family]):
                            raise RuntimeError("ARP/NDP did not learn the peer MAC: " + json.dumps(tables))
                neighbors.append({"node": NAMES[index], **tables})
            result["checks"]["neighbor_discovery"] = neighbors
            learned = [command(tinc, "-c", str(directory), "dump", "subnets").stdout for directory in directories]
            for dump in learned:
                if any(f"{mac} owner {name}" not in dump for mac, name in zip(MACS, NAMES)):
                    raise RuntimeError("dynamic MAC learning not visible: " + dump)
            result["checks"]["learned_mac_tables"] = dict(zip(NAMES, learned))
            result["checks"]["broadcast"] = marker_exchange(
                (nodes[1], INTERFACE, MACS[1]), [(nodes[0], INTERFACE), (nodes[2], INTERFACE)],
                "ff:ff:ff:ff:ff:ff", processes)
            result["checks"]["multicast"] = marker_exchange(
                (nodes[1], INTERFACE, MACS[1]), [(nodes[0], INTERFACE), (nodes[2], INTERFACE)],
                "33:33:00:00:00:01", processes)

            # Suspend TCP transport briefly as well: successful leaf unicast
            # can then only travel as UDP via mesh1, never TCP fallback/direct.
            guarded = []
            try:
                for namespace in nodes:
                    ns_command(namespace, "iptables", "-I", "OUTPUT", "1", "-p", "tcp", "-j", "DROP")
                    guarded.append(namespace)
                proof = marker_exchange((nodes[1], INTERFACE, MACS[1]), [(nodes[2], INTERFACE)], MACS[2], processes)
                proof["scope"] = "leaf-to-leaf UDP blocked since startup and all three TCP transports blocked during this non-IP unicast; successful delivery requires UDP relay through mesh1"
                result["checks"]["forced_udp_relay"] = proof
            finally:
                for namespace in guarded:
                    ns_command(namespace, "iptables", "-D", "OUTPUT", "-p", "tcp", "-j", "DROP")
            try:
                daemons[0].send_signal(signal.SIGSTOP)
                negative = marker_exchange((nodes[1], INTERFACE, MACS[1]), [(nodes[2], INTERFACE)], MACS[2], processes, expected=False)
            finally:
                daemons[0].send_signal(signal.SIGCONT)
            result["checks"]["relay_pause_isolation"] = {"paused": negative, "recovered": marker_exchange(
                (nodes[1], INTERFACE, MACS[1]), [(nodes[2], INTERFACE)], MACS[2], processes)}
            result["checks"]["relay_firewall_counters"] = [ns_command(ns, "iptables-save", "-c").stdout for ns in nodes]
            for index, peer in ((1, 2), (2, 1)):
                ns_command(nodes[index], "iptables", "-D", "OUTPUT", "-p", "udp", "-d", underlay[peer], "-j", "DROP")
            result["checks"]["direct_leaf_udp_after_unblocking"] = [
                wait_peer(tinc, directories[index], NAMES[peer], daemons) for index, peer in ((1, 2), (2, 1))]

            # Attach an ordinary Ethernet endpoint to mesh3 without IP routing.
            command("ip", "-n", nodes[2], "link", "add", "brmesh0", "type", "bridge")
            command("ip", "-n", nodes[2], "link", "set", "brmesh0", "address", MACS[2], "mtu", "1400", "up")
            for address, bits in ((IPV4[2], 24), (IPV6[2], 64)):
                command("ip", "-n", nodes[2], "address", "del", f"{address}/{bits}", "dev", INTERFACE)
            command("ip", "-n", nodes[2], "link", "set", INTERFACE, "master", "brmesh0")
            for address, bits in ((IPV4[2], 24), (IPV6[2], 64)):
                command("ip", "-n", nodes[2], "address", "add", f"{address}/{bits}", "dev", "brmesh0", *(["nodad"] if ":" in address else []))
            command("ip", "link", "add", endpoint_interfaces[0], "type", "veth", "peer", "name", endpoint_interfaces[1])
            created_links.extend(endpoint_interfaces)
            for interface, namespace in zip(endpoint_interfaces, (nodes[2], endpoint_namespace)):
                command("ip", "link", "set", interface, "netns", namespace)
                command("ip", "-n", namespace, "link", "set", interface, "mtu", "1400", "up")
            command("ip", "-n", nodes[2], "link", "set", endpoint_interfaces[0], "master", "brmesh0")
            endpoint_mac = "02:77:78:00:00:33"
            command("ip", "-n", endpoint_namespace, "link", "set", endpoint_interfaces[1], "address", endpoint_mac)
            for address, bits in (("10.78.0.33", 24), ("fd77:78::33", 64)):
                command("ip", "-n", endpoint_namespace, "address", "add", f"{address}/{bits}", "dev", endpoint_interfaces[1], *(["nodad"] if ":" in address else []))
            result["checks"]["bridge_endpoint_ipv4_ipv6"] = [
                *(ping_probe(endpoint_namespace, address) for address in (*IPV4, *IPV6)),
                *(ping_probe(ns, address) for ns in nodes[:2] for address in ("10.78.0.33", "fd77:78::33"))]
            result["checks"]["bridge_endpoint_non_ip_unicast"] = marker_exchange(
                (nodes[1], INTERFACE, MACS[1]), [(endpoint_namespace, endpoint_interfaces[1])], endpoint_mac, processes)
            result["checks"]["mtu_1400"] = [
                ping_probe(nodes[1], address, payload=1400 - overhead)
                for address, overhead in ((IPV4[2], 28), (IPV6[2], 48), ("10.78.0.33", 28), ("fd77:78::33", 48))]
            result["checks"]["oversized_1450_rejected"] = [
                ping_probe(nodes[1], address, payload=1450 - overhead, should_work=False)
                for address, overhead in ((IPV4[2], 28), (IPV6[2], 48))]
            result["state"] = {
                name: {kind: command(tinc, "-c", str(directory), "dump", kind).stdout
                       for kind in ("nodes", "edges", "subnets", "connections")}
                for name, directory in zip(NAMES, directories)}
            result["namespace_routes"] = {ns: {family: command("ip", "-n", ns, *flags, "-j", "route", "show", "table", "all").stdout
                                               for family, flags in (("ipv4", []), ("ipv6", ["-6"]))} for ns in namespaces}
            result["ip_forwarding"] = {
                name: ns_command(namespace, "sysctl", "-n", "net.ipv4.ip_forward",
                                 "net.ipv6.conf.all.forwarding").stdout.split()
                for name, namespace in zip(NAMES, nodes)
            }
            if any(values != ["0", "0"] for values in result["ip_forwarding"].values()):
                raise RuntimeError("flat mesh unexpectedly enabled IP forwarding")
            result["status"] = "passed"
        except BaseException as error:
            result["status"], result["error"] = "failed", str(error)
            raise
        finally:
            for process in reversed(processes):
                stop_process(process)
            for log in logs:
                log.close()
            result["daemon_logs"] = {name: (directory / "daemon.log").read_text()
                                     for name, directory in zip(NAMES, directories) if (directory / "daemon.log").exists()}
            for namespace in reversed(created_namespaces):
                cleanup_command("ip", "netns", "del", namespace)
            for interface in created_links:
                cleanup_command("ip", "link", "del", interface)
            remaining = command("ip", "netns", "list", check=False).stdout
            result["cleanup"] = {"remaining_created_namespaces": [ns for ns in created_namespaces if ns in remaining.split()]}
            if result["cleanup"]["remaining_created_namespaces"]:
                result["status"], result["error"] = "failed", "test namespace cleanup incomplete"
            print(json.dumps(result, sort_keys=True))
            if result["cleanup"]["remaining_created_namespaces"]:
                raise RuntimeError("test namespace cleanup incomplete")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    parser.add_argument("--profiles", default=str(Path(__file__).resolve().parents[2] / "examples" / "linux" / "mesh"))
    return parser.parse_args(argv)


def handle_termination(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    signal.signal(signal.SIGTERM, handle_termination)
    run(parse_args())


if __name__ == "__main__":
    main()
