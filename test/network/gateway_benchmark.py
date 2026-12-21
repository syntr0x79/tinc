#!/usr/bin/env python3
"""Measure a routed client -> tinc gateway -> isolated external network.

Linux root/CAP_NET_ADMIN, iproute2, iptables, iperf3 >=3.18 and a real TUN
are required. All routes, forwarding and NAT exist only in disposable network
namespaces. The external endpoint is a lab namespace, never the host Internet.
"""

import argparse
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from tun_benchmark import (
    assess_iperf_version,
    cleanup_command,
    clock_control_cpu,
    clock_preflight,
    log_clock_failure,
    publish_clocked_result,
    command,
    counter_delta,
    cpu_command,
    cpu_seconds,
    iperf_sender_rtt,
    kernel_network_delta,
    kernel_network_statistics,
    latency_ping_finish,
    latency_ping_start,
    measured_client,
    measurement_environment,
    node_state,
    process_scheduler,
    ready_states,
    stop_process,
    tun_write_errors,
    udp_statistics,
    warm_vpn,
)


def ns_command(namespace, *args, **kwargs):
    return command("ip", "netns", "exec", namespace, *args, **kwargs)


def namespace_inode(namespace):
    """Identify the live namespace for kernel drop-trace attribution."""
    try:
        return os.stat("/var/run/netns/" + namespace).st_ino
    except OSError as error:
        raise RuntimeError(f"could not identify network namespace {namespace}: {error}") from error


def routing_statistics(namespace):
    """Retain actual route, forwarding and firewall state with raw counters."""
    queries = {
        "ipv4_routes": ["ip", "-j", "route", "show", "table", "all"],
        "ipv6_routes": ["ip", "-j", "-6", "route", "show", "table", "all"],
        "addresses": ["ip", "-j", "address", "show"],
        "forwarding": ["sysctl", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
        "iptables_counters": ["iptables-save", "-c"],
    }
    result = {"namespace": namespace}
    for key, arguments in queries.items():
        response = ns_command(namespace, *arguments, check=False, timeout=5)
        if response.returncode:
            result[key + "_error"] = response.stderr
        else:
            result[key] = (
                json.loads(response.stdout)
                if key.endswith("routes") or key == "addresses"
                else response.stdout
            )
    return result


def network_statistics(namespace, has_tun=True):
    """Add IPv6 forwarding/socket counters to the common IPv4/link snapshot."""
    result = kernel_network_statistics(namespace)
    if not has_tun:
        result.pop("tun_profile_error", None)
    response = ns_command(namespace, "cat", "/proc/net/snmp6", check=False, timeout=5)
    if response.returncode:
        result["snmp6_error"] = response.stderr
    else:
        result["snmp6"] = {
            name: int(value)
            for line in response.stdout.splitlines()
            for name, value in [line.split()]
        }
    return result


def network_delta(before, after):
    result = kernel_network_delta(before, after)
    if "snmp6" in before and "snmp6" in after:
        result["snmp6"] = counter_delta(before["snmp6"], after["snmp6"])
    return result


def icmp_statistics(namespace):
    result = {}
    lines = ns_command(namespace, "cat", "/proc/net/snmp").stdout.splitlines()
    for header, values in zip(lines[::2], lines[1::2]):
        fields, counters = header.split(), values.split()
        if fields and fields[0] == "Icmp:":
            result.update(("Icmp" + key, int(value)) for key, value in zip(fields[1:], counters[1:]))
    lines = ns_command(namespace, "cat", "/proc/net/snmp6").stdout.splitlines()
    result.update((key, int(value)) for line in lines for key, value in [line.split()] if key.startswith("Icmp6"))
    return result


def verify_path(args, namespaces, external, gateway):
    """Check forwarding, ICMP PMTU feedback and optional daemon isolation."""
    family = ["-6"] if args.ipv6 else []
    header = 48 if args.ipv6 else 28
    probes = []
    def ping(payload, mode="do", count=2, wait=2):
        response = ns_command(namespaces[0], "env", "LC_ALL=C", "ping", *family,
                              "-n", "-c", str(count), "-W", str(wait), "-w", "5",
                              "-M", mode, "-s", str(payload), external, check=False, timeout=7)
        result = {"payload_bytes": payload, "pmtu_mode": mode,
                  "returncode": response.returncode, "stdout": response.stdout, "stderr": response.stderr}
        probes.append(result)
        return result
    for payload in (32, min(args.mtu, args.external_mtu) - header):
        if ping(payload)["returncode"]:
            raise RuntimeError("forwarded path/MTU probe failed: " + json.dumps(probes))
    pmtu = None
    if args.external_mtu < args.mtu:
        before = [icmp_statistics(ns) for ns in namespaces[:2]]
        oversized = ping(args.mtu - header, "probe", count=1)
        after = [icmp_statistics(ns) for ns in namespaces[:2]]
        deltas = [counter_delta(b, a) for b, a in zip(before, after)]
        text = oversized["stdout"] + oversized["stderr"]
        kind = "Packet too big" if args.ipv6 else "Frag needed"
        incoming = "Icmp6InPktTooBigs" if args.ipv6 else "IcmpInDestUnreachs"
        outgoing = "Icmp6OutPktTooBigs" if args.ipv6 else "IcmpOutDestUnreachs"
        pmtu = {"probe": oversized, "icmp_before": before, "icmp_after": after,
                "icmp_delta": deltas, "expected_mtu": args.external_mtu,
                "scope": "-M probe bypasses cached PMTU; gateway must send ICMP and client must receive it"}
        if (not oversized["returncode"] or kind.lower() not in text.lower()
                or not re.search(r"\bmtu\s*[=:]?\s*" + str(args.external_mtu) + r"\b", text, re.I)
                or deltas[0].get(incoming, 0) < 1 or deltas[1].get(outgoing, 0) < 1):
            raise RuntimeError("gateway PMTU feedback not proven: " + json.dumps(pmtu))
    isolation = None
    if args.verify_path:
        try:
            gateway.send_signal(signal.SIGSTOP)
            negative = ping(32, count=1, wait=1)
        finally:
            # Resume even on timeout/interrupt so ordinary cleanup can reap it.
            gateway.send_signal(signal.SIGCONT)
        positive = ping(32)
        isolation = {"method": "SIGSTOP gateway tincd only, then SIGCONT",
                     "paused_probe": negative, "recovery_probe": positive}
        if not negative["returncode"] or positive["returncode"]:
            raise RuntimeError("VPN daemon path isolation failed: " + json.dumps(isolation))
    return probes, pmtu, isolation


def transport_counts(names, deltas):
    result = []
    for index in range(2):
        sent = deltas[index].get("sent")
        receiver = deltas[1 - index]
        aggregate, plain = receiver.get("gro_packets"), receiver.get("gro_plain_packets")
        received = (
            aggregate + plain
            if aggregate is not None and plain is not None
            and receiver.get("gro_recv_calls", 0) > 0
            else None
        )
        result.append({
            "sender": names[index], "receiver": names[1 - index],
            "sent_logical_records": sent, "received_logical_records": received,
            "difference": sent - received if sent is not None and received is not None else None,
        })
    return result


def positive_bitrate(value):
    """Keep auxiliary load finite and paced, without iperf's burst syntax."""
    match = re.fullmatch(r"(\d+(?:\.\d*)?|\.\d+)([KMG]?)", value, re.I)
    if not match or not math.isfinite(float(match[1])) or float(match[1]) <= 0:
        raise argparse.ArgumentTypeError("a finite positive bitrate such as 100M is required")
    return value


def iperf_peer_proof(iperf, expected_peer):
    peers = [entry.get("remote_host") for entry in
             iperf.get("server_output_json", {}).get("start", {}).get("connected", [])]
    if not peers or any(ipaddress.ip_address(peer) != ipaddress.ip_address(expected_peer) for peer in peers):
        raise RuntimeError(f"external peer address does not prove expected routing/NAT: {peers!r}, expected {expected_peer}")
    return {"expected": expected_peer, "observed": peers}


def wait_background_socket(namespace, udp, children):
    """Bound readiness checks to the auxiliary iperf port in its lab namespace."""
    arguments = ["ss", "-H", "-n", "-u" if udp else "-t",
                 "-a" if udp else "-l", "sport = :15202"]
    deadline = time.monotonic() + 5
    while True:
        if any(child.poll() is not None for child in children):
            raise RuntimeError("auxiliary iperf process exited before socket readiness")
        response = ns_command(namespace, *arguments, check=False, timeout=1)
        if response.returncode == 0 and response.stdout.strip():
            return {"namespace": namespace, "arguments": arguments,
                    "stdout": response.stdout, "epoch_seconds": time.time(),
                    "monotonic_seconds": time.monotonic(),
                    "scope": "socket readiness, not a timestamp of the first data packet"}
        if time.monotonic() >= deadline:
            raise RuntimeError("auxiliary iperf socket did not become ready")
        time.sleep(0.02)


def start_background_udp(args, namespaces, external, affinity, root, processes, logs):
    """Start an opposite-direction UDP load before the measured TCP command."""
    family = ["-6"] if args.ipv6 else []
    server_command = cpu_command([
        "ip", "netns", "exec", namespaces[2], "iperf3", "-s", "--json",
        *family, "-B", external, "-p", "15202",
    ], affinity[3] if affinity else None)
    server_log = (root / "iperf-background-server.log").open("w")
    logs.append(server_log)
    server = subprocess.Popen(server_command, stdout=server_log, stderr=server_log)
    processes.append(server)
    wait_background_socket(namespaces[2], False, [server])
    arguments = cpu_command([
        "ip", "netns", "exec", namespaces[0], "iperf3", "-c", external,
        *family, "-p", "15202", "--json", "--get-server-output",
        "-u", "-b", args.background_udp_bandwidth, "-l", "1200", "-P", "1",
        "-O", "0", "-t", str(args.seconds + 5),
        *([] if args.reverse else ["-R"]),
    ], affinity[2] if affinity else None)
    stdout_path, stderr_path = root / "iperf-background.json", root / "iperf-background.stderr"
    stdout, stderr = stdout_path.open("w"), stderr_path.open("w")
    logs.extend((stdout, stderr))
    started = {"epoch_seconds": time.time(), "monotonic_seconds": time.monotonic()}
    process = subprocess.Popen(arguments, stdout=stdout, stderr=stderr)
    processes.append(process)
    ready = wait_background_socket(namespaces[2], True, [server, process])
    return {"process": process, "server": server, "command": arguments,
            "server_command": server_command, "command_start": started,
            "socket_ready": ready, "stdout_path": stdout_path, "stderr_path": stderr_path,
            "scheduler_at_start": process_scheduler(process)}


def finish_background_udp(background, args, expected_peer, main_start, main_finished):
    """Retain the complete auxiliary result and its deliberately wider window."""
    process = background["process"]
    # A naturally completed TCP command must still have concurrent UDP load.
    # The caller captures this before waiting for ping or collecting counters.
    if not background["active_after_main"]:
        raise RuntimeError("auxiliary UDP ended before the main TCP command completed")
    elapsed = time.monotonic() - background["command_start"]["monotonic_seconds"]
    process.wait(timeout=max(0.001, args.seconds + 20 - elapsed))
    finished = {"epoch_seconds": time.time(), "monotonic_seconds": time.monotonic()}
    stdout, stderr = background["stdout_path"].read_text(), background["stderr_path"].read_text()
    try:
        iperf = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("invalid auxiliary iperf output: " + stdout + stderr) from error
    if process.returncode or "error" in iperf or iperf.get("end", {}).get("sum_received", {}).get("bytes", 0) <= 0:
        raise RuntimeError("auxiliary iperf failed/no received data: " + stdout + stderr)
    proof = iperf_peer_proof(iperf, expected_peer)
    receiver = iperf["server_output_json"] if args.reverse else iperf
    return {
        "transport": "udp", "direction": "forward" if args.reverse else "reverse",
        "application_bandwidth_requested": args.background_udp_bandwidth,
        "streams": 1, "udp_payload_bytes": 1200, "requested_duration_seconds": args.seconds + 5,
        "command": background["command"], "server_command": background["server_command"],
        "command_start": background["command_start"], "command_finish_observed": finished,
        "socket_ready": background["socket_ready"], "active_after_main_command": True,
        "main_command_start": main_start, "main_command_finish_observed": main_finished,
        "scheduler_at_start": background["scheduler_at_start"], "external_peer_proof": proof,
        "iperf": iperf, "receiver_intervals": receiver.get("intervals", []),
        "scope": "auxiliary whole-test UDP loss includes load before/after main TCP; retain receiver intervals for analysis, not exactly aligned loss during TCP",
        "cpu_affinity_scope": "auxiliary client/server share the main iperf client/server CPUs when affinity is requested; added application CPU contention is part of both variants",
        "clock_scope": "command spawn/readiness/wait-observation clocks; iperf interval boundaries are relative to its internal test start, not exact spawn-clock boundaries",
    }


def run(args):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("requires root in an isolated Linux test VM")
    for tool in ("ip", "tc", "ss", "sysctl", "iptables", "iptables-save", "iperf3", "ping"):
        if not shutil.which(tool):
            raise RuntimeError(f"required tool is unavailable: {tool}")
    affinity = args.cpu_affinity
    if affinity or args.ping_cpu is not None:
        if not shutil.which("taskset"):
            raise RuntimeError("CPU affinity requires taskset")
    if not Path("/dev/net/tun").exists():
        raise RuntimeError("/dev/net/tun is required")
    tinc, tincd = str(Path(args.tinc).resolve()), str(Path(args.tincd).resolve())
    gateway_tincd = str(Path(args.gateway_tincd).resolve()) if args.gateway_tincd else tincd
    daemon_executables = {"client": tincd, "gateway": gateway_tincd}
    environment = measurement_environment(tinc, tincd, gateway_tincd)
    guard = assess_iperf_version(environment["tools"].get("iperf3", ""), args.udp, args.bandwidth)
    environment["iperf3_version_guard"] = guard
    if not guard["parsed_version"] or tuple(guard["parsed_version"]) < (3, 18, 0):
        raise RuntimeError("gateway comparisons require a known iperf3 >=3.18 selected through PATH")

    preflight = clock_preflight(environment)
    clock_observation = {"preflight": preflight, "control_cpu": clock_control_cpu(args)}
    token = uuid.uuid4().hex[:8]
    namespaces = [f"tgw-{token}-{role}" for role in ("c", "g", "e")]
    names = ["gateway_client", "vpn_gateway"]
    # Both veth pairs stay off the host network and have no default route.
    underlay_if = [f"gc{token}", f"gg{token}"]
    external_if = [f"ge{token}", f"eg{token}"]
    underlay = ["192.0.2.1", "192.0.2.2"]
    overlay = ["fd42:253::1", "fd42:253::fe"] if args.ipv6 else ["10.253.0.1", "10.253.0.254"]
    external = ["fd42:18::1", "fd42:18::2"] if args.ipv6 else ["198.18.0.1", "198.18.0.2"]
    overlay_cidr = "fd42:253::/64" if args.ipv6 else "10.253.0.0/24"
    external_cidr = "fd42:18::/64" if args.ipv6 else "198.18.0.0/24"
    prefix = 64 if args.ipv6 else 24
    host_prefix = 128 if args.ipv6 else 32
    family = ["-6"] if args.ipv6 else []
    processes, daemons, log_handles, created_namespaces, created_links = [], [], [], [], []
    daemon_roles = {}

    with tempfile.TemporaryDirectory(prefix="tinc-gateway-bench-", dir="/tmp") as temporary:
        root = Path(temporary)
        directories = [root / name for name in names]
        try:
            for ns in namespaces:
                command("ip", "netns", "add", ns)
                created_namespaces.append(ns)
                command("ip", "-n", ns, "link", "set", "lo", "up")
            namespace_inodes = {
                role: namespace_inode(ns)
                for role, ns in zip(("client", "gateway", "external"), namespaces)
            }
            for interfaces, endpoints, addresses, bits in (
                (underlay_if, namespaces[:2], underlay, 30),
                (external_if, namespaces[1:], external, prefix),
            ):
                command("ip", "link", "add", interfaces[0], "type", "veth", "peer", "name", interfaces[1])
                created_links.extend(interfaces)
                for interface, ns, address in zip(interfaces, endpoints, addresses):
                    command("ip", "link", "set", interface, "netns", ns)
                    command("ip", "-n", ns, "addr", "add", f"{address}/{bits}", "dev", interface,
                            *(["nodad"] if ":" in address else []))
                    link_mtu = args.external_mtu if interfaces == external_if else 1500
                    command("ip", "-n", ns, "link", "set", interface, "mtu", str(link_mtu), "up")

            # The underlay can carry only tinc's encrypted UDP/TCP transport.
            # In particular the gateway cannot forward plaintext through it.
            for ns, interface in zip(namespaces[:2], underlay_if):
                ns_command(ns, "iptables", "-A", "INPUT", "-i", interface,
                           "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
                for protocol in ("tcp", "udp"):
                    ns_command(ns, "iptables", "-A", "INPUT", "-i", interface,
                               "-p", protocol, "--dport", "16550", "-j", "ACCEPT")
                ns_command(ns, "iptables", "-A", "INPUT", "-i", interface, "-j", "DROP")
                ns_command(ns, "iptables", "-A", "FORWARD", "-i", interface, "-j", "DROP")
                ns_command(ns, "iptables", "-A", "FORWARD", "-o", interface, "-j", "DROP")

            hosts = []
            for index, directory in enumerate(directories):
                directory.mkdir(mode=0o700)
                command(tinc, "-b", "-c", str(directory), "init", names[index])
                host = directory / "hosts" / names[index]
                subnets = f"Subnet = {overlay[index]}/{host_prefix}\n"
                if index == 1:
                    subnets += f"Subnet = {external_cidr}\n"
                host.write_text(host.read_text() + f"\n{subnets}Address = {underlay[index]}\nPort = 16550\n")
                hosts.append(host.read_text())
                config = (
                    f"Name = {names[index]}\nInterface = tincbench0\nDeviceType = tun\n"
                    f"Device = /dev/net/tun\nMode = router\nAddressFamily = ipv4\nPort = 16550\n"
                    f"BindToAddress = {underlay[index]}\nAutoConnect = no\nLocalDiscovery = no\n"
                    "Broadcast = no\nStrictSubnets = yes\nCompression = 0\nSandbox = off\n"
                )
                if index == 0:
                    config += f"ConnectTo = {names[1]}\n"
                if args.tun_napi:
                    config += "IffNapi = yes\n"
                (directory / "tinc.conf").write_text(config)
                (directory / "tinc-up").unlink(missing_ok=True)
            for index, directory in enumerate(directories):
                (directory / "hosts" / names[1 - index]).write_text(hosts[1 - index])
            for index in (1, 0):
                role = "gateway" if index else "client"
                log = (directories[index] / "daemon.log").open("w")
                log_handles.append(log)
                daemon = subprocess.Popen(cpu_command([
                    "ip", "netns", "exec", namespaces[index], daemon_executables[role],
                    "-c", str(directories[index]), "-D", "-d0",
                    "--pidfile=" + str(directories[index] / "pid"),
                ], affinity[index] if affinity else None), stdout=log, stderr=log)
                processes.append(daemon)
                daemons.append(daemon)
                daemon_roles[role] = daemon
                deadline = time.monotonic() + 10
                while "Ready" not in (directories[index] / "daemon.log").read_text():
                    if daemon.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("daemon did not become ready")
                    time.sleep(0.01)
                command("ip", "-n", namespaces[index], "addr", "add", f"{overlay[index]}/{prefix}",
                        "dev", "tincbench0", *(["nodad"] if args.ipv6 else []))
                command("ip", "-n", namespaces[index], "link", "set", "tincbench0", "mtu", str(args.mtu), "up")

            command("ip", "-n", namespaces[0], *family, "route", "add", external_cidr,
                    "via", overlay[1], "dev", "tincbench0")
            ns_command(namespaces[1], "sysctl", "-q", "-w",
                       "net.ipv6.conf.all.forwarding=1" if args.ipv6 else "net.ipv4.ip_forward=1")
            if args.ipv6:
                command("ip", "-n", namespaces[2], "-6", "route", "add", overlay_cidr,
                        "via", external[0], "dev", external_if[1])
            else:
                ns_command(namespaces[1], "iptables", "-t", "nat", "-A", "POSTROUTING",
                           "-s", overlay_cidr, "-d", external_cidr, "-o", external_if[0],
                           "-j", "SNAT", "--to-source", external[0])
                for interface in ("tincbench0", external_if[0]):
                    ns_command(namespaces[1], "iptables", "-A", "FORWARD", "-i", interface, "-j", "ACCEPT")
            return_route = command("ip", "-n", namespaces[2], *family, "route", "get", overlay[0], check=False)
            if bool(return_route.returncode == 0) != args.ipv6:
                raise RuntimeError("external overlay return route violates requested NAT/routing topology")

            server_log = (root / "iperf-server.log").open("w")
            log_handles.append(server_log)
            server = subprocess.Popen(cpu_command([
                "ip", "netns", "exec", namespaces[2], "iperf3", "-s", "--json",
                *family, "-B", external[1], "-p", "15201",
            ], affinity[3] if affinity else None), stdout=server_log, stderr=server_log)
            processes.append(server)
            client = cpu_command([
                "ip", "netns", "exec", namespaces[0], "iperf3", "-c", external[1],
                *family, "-p", "15201", "--json",
            ], affinity[2] if affinity else None)
            states = warm_vpn(client, tinc, directories, names, args, server)
            path_probes, pmtu_proof, isolation_proof = verify_path(
                args, namespaces, external[1], daemon_roles["gateway"])
            flags = ["-t", str(args.seconds), "-O", "1", "-P", str(args.streams), "--get-server-output"]
            if args.reverse:
                flags += ["-R"]
            payload = args.packet_length or min(1200, args.mtu - (48 if args.ipv6 else 28))
            if args.udp:
                flags += ["-u", "-b", args.bandwidth, "-l", str(payload)]
            elif args.bandwidth != "0":
                flags += ["-b", args.bandwidth]
            if args.socket_buffer is not None:
                flags += ["-w", args.socket_buffer]

            udp_before = [udp_statistics(tinc, directory) for directory in directories]
            for directory in directories:
                command(tinc, "-c", str(directory), "debug", "0")
            kernel_before = [network_statistics(ns, index < 2) for index, ns in enumerate(namespaces)]
            if args.tun_napi and not all(
                stats.get("tun_profile", {}).get("flags", 0) & 0x10
                and stats.get("tun_profile", {}).get("gro_flush_timeout_ns") == 20000
                for stats in kernel_before[:2]
            ):
                raise RuntimeError("requested TUN NAPI/20us profile unavailable: " + json.dumps(kernel_before[:2]))
            routing_before = [routing_statistics(ns) for ns in namespaces]
            errors_before = [tun_write_errors(directory) for directory in directories]
            scheduler_before = {role: process_scheduler(process) for role, process in daemon_roles.items()}
            scheduler_before["iperf_server"] = process_scheduler(server)
            background = None
            if args.background_udp_bandwidth is not None:
                background = start_background_udp(
                    args, namespaces, external[1], affinity, root, processes, log_handles)
                scheduler_before["background_iperf_server"] = process_scheduler(background["server"])
            probe = latency_ping_start(namespaces[0], external[1], args, root, processes, log_handles)
            before, started = cpu_seconds(daemons), time.monotonic()
            measured, client_scheduler, command_start = measured_client(
                client + flags, args.seconds + 30, processes, affinity[2] if affinity else None,
                clock_observation=clock_observation)
            wall, cpu = time.monotonic() - started, cpu_seconds(daemons) - before
            command_finished = {"epoch_seconds": time.time(), "monotonic_seconds": time.monotonic()}
            if background is not None:
                background["active_after_main"] = background["process"].poll() is None
            scheduler_after = {role: process_scheduler(process) for role, process in daemon_roles.items()}
            scheduler_after["iperf_server"] = process_scheduler(server)
            if background is not None:
                scheduler_after["background_iperf_server"] = process_scheduler(background["server"])
            latency = latency_ping_finish(probe, command_start, args.seconds)
            kernel_after = [network_statistics(ns, index < 2) for index, ns in enumerate(namespaces)]
            routing_after = [routing_statistics(ns) for ns in namespaces]
            errors_after = [tun_write_errors(directory) for directory in directories]
            try:
                iperf = json.loads(measured.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError("invalid iperf output: " + measured.stdout + measured.stderr) from error
            if measured.returncode or "error" in iperf or iperf.get("end", {}).get("sum_received", {}).get("bytes", 0) <= 0:
                raise RuntimeError("iperf failed/no received data: " + measured.stdout + measured.stderr)
            expected_peer = overlay[0] if args.ipv6 else external[0]
            peer_proof = iperf_peer_proof(iperf, expected_peer)
            udp_after = [udp_statistics(tinc, directory) for directory in directories]
            deltas = [counter_delta(before, after) for before, after in zip(udp_before, udp_after)]
            states_after = [node_state(tinc, directories[i], names[1 - i]) for i in range(2)]
            if not ready_states(states_after, args):
                raise RuntimeError("VPN transport degraded during measurement: " + json.dumps(states_after))
            background_result = finish_background_udp(
                background, args, expected_peer, command_start, command_finished
            ) if background is not None else None
            result = {
                "benchmark": "kernel-tun-routed-gateway-iperf3",
                "scope": "three isolated Linux namespaces on one native host; laboratory external endpoint, no physical WAN",
                "ip_version": 6 if args.ipv6 else 4,
                "nat": "none" if args.ipv6 else "IPv4 SNAT in gateway namespace",
                "topology": {"namespaces": dict(zip(("client", "gateway", "external"), namespaces)),
                             "namespace_inodes": namespace_inodes,
                             "underlay": underlay, "overlay": overlay, "external": external,
                             "external_cidr": external_cidr, "overlay_cidr": overlay_cidr},
                "external_peer_proof": {**peer_proof,
                                        "external_route_to_overlay_returncode": return_route.returncode,
                                        "external_route_to_overlay_stdout": return_route.stdout,
                                        "external_route_to_overlay_stderr": return_route.stderr},
                "path_probes": path_probes, "pmtu_feedback_proof": pmtu_proof,
                "path_isolation_requested": args.verify_path, "path_isolation_proof": isolation_proof,
                "direction": "reverse" if args.reverse else "forward",
                "transport": "udp" if args.udp else "tcp", "vpn_transport": "udp",
                "mtu": args.mtu, "external_mtu": args.external_mtu,
                "tun_napi_requested": args.tun_napi, "streams": args.streams,
                "application_bandwidth_requested": args.bandwidth,
                "application_bandwidth_scope": "iperf target per stream; 0 means unlimited",
                "application_socket_buffer_requested": args.socket_buffer,
                "background_udp": background_result,
                "udp_payload_bytes": payload if args.udp else None,
                "latency_ping": latency, "iperf_sender_rtt": iperf_sender_rtt(iperf, args.reverse),
                "peer_state": states, "peer_state_after": states_after,
                "udp_stats_before": udp_before, "udp_stats": udp_after, "udp_stats_delta": deltas,
                "udp_transport_record_counts": transport_counts(names, deltas),
                "udp_transport_record_counts_scope": "logical records including probes; receive count before authentication; sequential snapshots differ in time, not a wire/application loss percentage",
                "kernel_network_stats_before": kernel_before, "kernel_network_stats": kernel_after,
                "kernel_network_stats_delta": [network_delta(b, a) for b, a in zip(kernel_before, kernel_after)],
                "routing_before": routing_before, "routing_after": routing_after,
                "firewall_counter_scope": "iptables-save counters; NAT rules count first packet of a tracked flow, not its entire byte volume",
                "counter_delta_window": (
                    "full main client command, omitted first second, auxiliary UDP startup and a post-main tail through ping/counter collection; auxiliary whole-test loss has a wider window; sequential snapshots outside daemon CPU interval"
                    if background is not None else
                    "full client command including omitted first second and ping drain; sequential snapshots outside daemon CPU interval"
                ),
                "tun_write_errors_before": errors_before, "tun_write_errors_after": errors_after,
                "tun_write_errors_delta": [a - b for b, a in zip(errors_before, errors_after)],
                "wall_seconds": round(wall, 4), "tincd_cpu_seconds": round(cpu, 4),
                "tincd_cpu_cores": round(cpu / wall, 4),
                "cpu_measurement_window": {"basis": "entire client command including startup/omit/teardown", "seconds": wall, "iperf_omit_seconds": 1, "aligned_with_reported_throughput": False},
                "cpu_affinity_requested": dict(zip(("client", "gateway", "iperf_client", "iperf_server"), affinity)) if affinity else None,
                "process_scheduler_before": scheduler_before, "process_scheduler_after": scheduler_after,
                "iperf_client_scheduler_at_start": client_scheduler,
                "process_scheduler_delta": {role: {key: value for key, value in counter_delta(scheduler_before[role], after).items() if key not in ("pid", "last_cpu")} for role, after in scheduler_after.items()},
                "environment": environment, "measurement_command": client + flags, "iperf": iperf,
                "daemon_executables": daemon_executables,
                "measurement_window": {
                    "command_start_epoch_seconds": command_start["epoch_seconds"],
                    "command_start_monotonic_seconds": command_start["monotonic_seconds"],
                    "iperf_omit_seconds": 1,
                    "requested_duration_seconds": args.seconds,
                    "approximate_start_epoch_seconds": command_start["epoch_seconds"] + 1,
                    "approximate_end_epoch_seconds": command_start["epoch_seconds"] + 1 + args.seconds,
                    "approximate_start_monotonic_seconds": command_start["monotonic_seconds"] + 1,
                    "approximate_end_monotonic_seconds": command_start["monotonic_seconds"] + 1 + args.seconds,
                    "scope": "command spawn clock plus omit/requested duration; approximates the measured phase, not iperf's actual internal interval boundaries",
                },
            }
            publish_clocked_result(result, clock_observation)
        except BaseException:
            log_clock_failure(clock_observation)
            for path in [*(directory / "daemon.log" for directory in directories), root / "iperf-server.log",
                         root / "iperf-background-server.log", root / "iperf-background.json", root / "iperf-background.stderr"]:
                if path.exists():
                    print(f"{path.name}:\n{path.read_text()[-10000:]}", file=sys.stderr)
            raise
        finally:
            for process in reversed(processes):
                stop_process(process)
            for log in log_handles:
                log.close()
            for ns in reversed(created_namespaces):
                cleanup_command("ip", "netns", "del", ns)
            # Covers a failure between veth creation and moving both endpoints.
            for interface in created_links:
                cleanup_command("ip", "link", "del", interface)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    parser.add_argument("--gateway-tincd", help="optional gateway daemon executable; defaults to --tincd")
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--mtu", type=int, default=1400)
    parser.add_argument("--external-mtu", type=int, default=1500,
                        help="gateway/external veth MTU; lower than TUN triggers a proven ICMP PMTU test")
    parser.add_argument("--verify-path", action="store_true",
                        help="pause only gateway tincd and prove external ping fails, then recovers")
    parser.add_argument("--ipv6", action="store_true")
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--udp", action="store_true")
    parser.add_argument("--bandwidth", default="0", help="iperf target per stream, 0=unlimited")
    parser.add_argument("--background-udp-bandwidth", type=positive_bitrate,
                        help="optional one-stream opposite-direction UDP load (e.g.100M), only with unlimited TCP main")
    parser.add_argument("--packet-length", type=int)
    parser.add_argument("--streams", type=int, default=1)
    parser.add_argument("--socket-buffer")
    parser.add_argument("--tun-napi", action="store_true", help="explicitly request IffNapi and verify actual 20us kernel profile")
    parser.add_argument("--latency-ping", action="store_true")
    parser.add_argument("--ping-cpu", type=int)
    parser.add_argument("--cpu-affinity", nargs=4, type=int, metavar=("CLIENT_TINC", "GATEWAY_TINC", "IPERF_CLIENT", "IPERF_SERVER"))
    args = parser.parse_args(argv)
    if args.seconds < 1 or not (1280 if args.ipv6 else 576) <= args.mtu <= 1400:
        parser.error("positive --seconds and MTU 576..1400 (IPv6:1280..1400) required")
    if not (1280 if args.ipv6 else 576) <= args.external_mtu <= 65535:
        parser.error("--external-mtu must be 576..65535 (IPv6:1280..65535)")
    if not 1 <= args.streams <= 128:
        parser.error("--streams must be 1..128")
    if args.packet_length is not None and (not args.udp or not 1 <= args.packet_length <= args.mtu - (48 if args.ipv6 else 28)):
        parser.error("--packet-length requires --udp and must fit the configured MTU")
    if args.background_udp_bandwidth is not None:
        if args.udp or args.bandwidth != "0":
            parser.error("--background-udp-bandwidth requires unlimited TCP main (--bandwidth 0, no --udp)")
        if 1200 > min(args.mtu, args.external_mtu) - (48 if args.ipv6 else 28):
            parser.error("--background-udp-bandwidth requires both MTUs to fit a 1200-byte UDP payload")
    available = os.sched_getaffinity(0) if hasattr(os, "sched_getaffinity") else set()
    if args.cpu_affinity and (len(set(args.cpu_affinity)) != 4 or not set(args.cpu_affinity) <= available):
        parser.error("--cpu-affinity requires four distinct available Linux CPUs")
    if args.ping_cpu is not None and (not args.latency_ping or args.ping_cpu not in available or args.ping_cpu in (args.cpu_affinity or [])):
        parser.error("--ping-cpu requires latency ping and an available CPU separate from all four workers")
    # The shared readiness helper expects this argument.
    args.vpn_tcp_only = False
    return args


def handle_termination(signum, _frame):
    """Unwind through namespace cleanup, including a paused gateway's finally."""
    raise SystemExit(128 + signum)


def main():
    signal.signal(signal.SIGTERM, handle_termination)
    run(parse_args())


if __name__ == "__main__":
    main()
