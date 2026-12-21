#!/usr/bin/env python3
"""Measure application traffic through two tinc daemons and real Linux TUNs.

Requires root/CAP_NET_ADMIN, network namespaces, iproute2, and iperf3. Underlay
and VPN addresses exist only inside temporary namespaces; cleanup removes them.
"""

import argparse
import hashlib
import json
import math
import os
import platform
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import clock_guard


def command(*args, check=True, timeout=10):
    """Run a command, retaining errors for a useful failure report."""
    return subprocess.run(
        args,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=timeout,
    )


def binary_sha256(filename):
    """Identify the exact tested executable without reading it all at once."""
    digest = hashlib.sha256()
    with Path(filename).open("rb") as binary:
        for block in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def assess_iperf_version(version_text, udp, bandwidth, allow_affected=False):
    """Identify specific upstream CPU issues, allowing auditable diagnostics."""
    match = re.search(r"\biperf(?:3)?\s+(\d+)\.(\d+)(?:\.(\d+))?", version_text)
    version = tuple(int(part or 0) for part in match.groups()) if match else None
    # Accept equivalent unlimited spellings (0, 0M, 0.0) without turning this
    # check into a second parser for all of iperf's bitrate/burst syntax.
    number = re.match(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)", bandwidth)
    limited = float(number[0]) != 0 if number else True
    affected = version[:2] in ((3, 16), (3, 17)) if version else None
    sensitive = udp or limited
    risk = bool(affected and sensitive)
    return {
        "parsed_version": list(version) if version else None,
        "upstream_cpu_issues_affected_version": affected,
        "sensitive_workload": sensitive,
        "workload": "udp" if udp else "paced_tcp" if limited else "unpaced_tcp",
        "override_requested": allow_affected,
        "override_used": risk and allow_affected,
        "allowed": not risk or allow_affected,
        "fixed_upstream_release": "3.18",
        "scope": "specific upstream UDP receiver and rate-limited sender CPU issues; vendor backports may differ; unrecognized versions are not certified",
        "sources": [
            "https://github.com/esnet/iperf/pull/1708",
            "https://github.com/esnet/iperf/issues/1741",
        ],
    }


def measurement_environment(tinc, tincd, peer_tincd):
    """Record host tools and VM resources; these do not identify build flags."""
    tools = {}
    iperf_executable = shutil.which("iperf3")
    for name, arguments in (
        ("iperf3", ["iperf3", "--version"]),
        ("iproute2", ["ip", "-Version"]),
        ("host_cc", ["cc", "--version"]),
        ("meson", ["meson", "--version"]),
        ("ninja", ["ninja", "--version"]),
        ("tinc", [tinc, "--version"]),
    ):
        if not shutil.which(arguments[0]):
            continue
        try:
            result = command(*arguments, check=False, timeout=5)
            tools[name] = (result.stdout + result.stderr).strip()
        except (OSError, subprocess.SubprocessError) as error:
            tools[name] = str(error)
    resources = {"logical_cpus": os.cpu_count()}
    if hasattr(os, "sched_getaffinity"):
        resources["affinity_cpus"] = sorted(os.sched_getaffinity(0))
    for name, filename in (
        ("cgroup_cpu_max", "/sys/fs/cgroup/cpu.max"),
        ("cgroup_effective_cpuset", "/sys/fs/cgroup/cpuset.cpus.effective"),
    ):
        try:
            resources[name] = Path(filename).read_text().strip()
        except OSError:
            pass
    try:
        cpu_fields = {}
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if ":" in line:
                key, value = (field.strip() for field in line.split(":", 1))
                if key in (
                    "model name",
                    "Hardware",
                    "CPU implementer",
                    "CPU architecture",
                    "CPU part",
                ):
                    cpu_fields.setdefault(key, value)
        resources["cpu_identity"] = cpu_fields
    except OSError:
        pass
    return {
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "tools": tools,
        "iperf3_executable": {
            "path": str(Path(iperf_executable).resolve()) if iperf_executable else None,
            "sha256": binary_sha256(iperf_executable) if iperf_executable else None,
            "version": tools.get("iperf3"),
            "scope": "PATH-resolved launch file; use an installed ELF executable rather than a libtool wrapper for a binary fingerprint",
        },
        "resources": resources,
        "binaries_sha256": {
            "tinc": binary_sha256(tinc),
            "tincd": binary_sha256(tincd),
            "peer_tincd": binary_sha256(peer_tincd),
        },
        "build_flags": "not inferred from executables; preserve the build configuration separately",
    }


def cleanup_command(*args):
    """Bound each cleanup operation and continue after an individual failure."""
    try:
        command(*args, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError) as error:
        print(f"cleanup failed for {args!r}: {error}", file=sys.stderr)


def stop_process(process):
    """Try graceful shutdown, then bounded forced termination."""
    if process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=3)
    except OSError as error:
        print(f"could not terminate process {process.pid}: {error}", file=sys.stderr)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired) as error:
            print(f"could not reap process {process.pid}: {error}", file=sys.stderr)


def cpu_seconds(processes):
    """Return CPU seconds used by the daemon processes, excluding iperf."""
    ticks = 0
    for process in processes:
        fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
        ticks += int(fields[11]) + int(fields[12])
    return ticks / os.sysconf("SC_CLK_TCK")


def cpu_command(arguments, cpu):
    """Apply a child CPU mask without changing the harness's own affinity."""
    return ["taskset", "-c", str(cpu), *arguments] if cpu is not None else arguments


def process_scheduler(process):
    """Read actual placement and scheduler counters without running a helper."""
    result = {"pid": process.pid}
    try:
        result["affinity_cpus"] = sorted(os.sched_getaffinity(process.pid))
        fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
        result["last_cpu"] = int(fields[36])
        for line in Path(f"/proc/{process.pid}/status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
                result[key] = int(value.strip())
        values = Path(f"/proc/{process.pid}/schedstat").read_text().split()
        for key, value in zip(("runtime_ns", "runqueue_wait_ns", "timeslices"), values):
            result[key] = int(value)
        for line in Path(f"/proc/{process.pid}/sched").read_text().splitlines():
            key, _, value = line.partition(":")
            if key.strip() == "se.nr_migrations":
                result["migrations"] = int(value.strip())
    except (OSError, ValueError, IndexError) as error:
        result["read_error"] = str(error)
    return result


def parse_proc_udp(text, family, owners):
    """Keep socket-local queue/drop counters and attribute only known inodes."""
    sockets = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            local_address, local_port = fields[1].rsplit(":", 1)
            remote_address, remote_port = fields[2].rsplit(":", 1)
            transmit, receive = fields[4].split(":", 1)
            inode = int(fields[9])
            socket_owners = owners.get(inode, [])
            local_port, remote_port = int(local_port, 16), int(remote_port, 16)
            role = "unattributed"
            if any(owner["role"].startswith("iperf_") for owner in socket_owners) and (
                local_port == 15201 or remote_port == 15201
            ):
                role = "application"
            elif (
                any(owner["role"].startswith("daemon_") for owner in socket_owners)
                and local_port == 16550
            ):
                role = "vpn"
            sockets.append(
                {
                    "family": family,
                    "local_address_hex": local_address,
                    "local_port": local_port,
                    "remote_address_hex": remote_address,
                    "remote_port": remote_port,
                    "inode": inode,
                    "owners": socket_owners,
                    "attribution": role,
                    "tx_queue_bytes": int(transmit, 16),
                    "rx_queue_bytes": int(receive, 16),
                    "drops": int(fields[-1]) if len(fields) >= 13 else None,
                    "raw": line,
                }
            )
        except (ValueError, IndexError):
            # Preserve the raw table even if a kernel changes its row format.
            continue
    return sockets


def sample_udp_sockets(namespace, namespace_pid, roles, started):
    """One bounded live snapshot; completed tests no longer expose app sockets."""
    sample = {
        "namespace": namespace,
        "namespace_pid": namespace_pid,
        "pids": roles,
        "epoch_seconds": time.time(),
        "elapsed_from_client_start_seconds": time.monotonic() - started,
        "proc_tables": {},
        "sockets": [],
        "errors": [],
    }
    owners = {}
    for role, pid in roles.items():
        try:
            descriptors = list(Path(f"/proc/{pid}/fd").iterdir())
        except OSError as error:
            sample["errors"].append(f"{role} descriptors: {error}")
            continue
        for descriptor in descriptors:
            try:
                match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(descriptor))
                if match:
                    owners.setdefault(int(match[1]), []).append(
                        {"role": role, "pid": pid, "fd": int(descriptor.name)}
                    )
            except (OSError, ValueError):
                continue
    for name, family in (("udp", "ipv4"), ("udp6", "ipv6")):
        try:
            raw = Path(f"/proc/{namespace_pid}/net/{name}").read_text()
            sample["proc_tables"][name] = raw
            sample["sockets"].extend(parse_proc_udp(raw, family, owners))
        except OSError as error:
            sample["errors"].append(f"{name}: {error}")
    arguments = [
        "ip",
        "netns",
        "exec",
        namespace,
        "ss",
        "-u",
        "-a",
        "-n",
        "-m",
        "-p",
        "-e",
    ]
    sample["ss_command"] = arguments
    try:
        response = command(*arguments, check=False, timeout=2)
        sample["ss_stdout"] = response.stdout
        sample["ss_stderr"] = response.stderr
        sample["ss_returncode"] = response.returncode
    except (OSError, subprocess.SubprocessError) as error:
        sample["errors"].append(f"ss: {error}")
    return sample


def clock_preflight(environment):
    """Reject uncertain or changed clocks before creating any namespace."""
    result = clock_guard.calibrate()
    environment["clock_preflight"] = result
    if not result.get("allowed"):
        print(json.dumps({"clock_validation": {"preflight": result}}, sort_keys=True),
              file=sys.stderr, flush=True)
        raise RuntimeError("clock preflight failed or was inconclusive; no network workload started")
    return result


def clock_control_cpu(args):
    """Prefer the ping CPU, otherwise avoid explicitly pinned worker CPUs."""
    if getattr(args, "ping_cpu", None) is not None:
        return args.ping_cpu
    affinity = getattr(args, "cpu_affinity", None)
    if affinity and hasattr(os, "sched_getaffinity"):
        free = os.sched_getaffinity(0) - set(affinity)
        if free:
            return min(free)
    return None


def log_clock_failure(observation):
    if not observation.get("_stderr_logged"):
        print(json.dumps({"clock_validation": {
            "preflight": observation.get("preflight"), "command": observation.get("monitor")}},
            sort_keys=True), file=sys.stderr, flush=True)
        observation["_stderr_logged"] = True


def publish_clocked_result(result, observation):
    """Preserve full diagnostic JSON before rejecting an invalid trial."""
    result["clock_validation"] = {
        "preflight": observation.get("preflight"),
        "command": observation.get("monitor"),
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    if not (observation.get("monitor") or {}).get("allowed"):
        raise RuntimeError("command clock validation failed or was inconclusive; full result emitted for diagnostics")


def measured_client(arguments, timeout, processes, cpu, udp_observation=None, clock_observation=None):
    """Retain client placement and optionally observe clocks during its command."""
    process = observer = None
    try:
        if clock_observation is not None:
            observer = clock_guard.ClockMonitor(
                control_cpu=clock_observation.get("control_cpu"),
                max_samples=math.ceil(timeout * 100) + 100,
            )
            observer.start()
            if observer.errors:
                raise RuntimeError("clock observer failed before client startup")
        command_start = {
            "epoch_seconds": time.time(),
            "monotonic_seconds": time.monotonic(),
        }
        process = subprocess.Popen(
            arguments, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        processes.append(process)
        deadline = time.monotonic() + 0.5
        state = process_scheduler(process)
        # taskset execs in-place. Wait for its requested mask before recording
        # placement, rather than accidentally observing the inherited mask.
        while cpu is not None and state.get("affinity_cpus") != [cpu]:
            if process.poll() is not None or time.monotonic() >= deadline:
                break
            time.sleep(0.001)
            state = process_scheduler(process)
        if udp_observation is None:
            stdout, stderr = process.communicate(timeout=timeout)
        else:
            # communicate() can be resumed after TimeoutExpired. Sampling here
            # needs no background thread, and every diagnostic child is bounded.
            deadline = time.monotonic() + timeout
            udp_observation["client_pid"] = process.pid
            try:
                stdout, stderr = process.communicate(timeout=min(2, timeout))
                udp_observation["note"] = "client finished before the live sample"
            except subprocess.TimeoutExpired:
                roles = {
                    **udp_observation["roles"],
                    "iperf_client": process.pid,
                }
                for namespace, namespace_pid in udp_observation["namespace_processes"]:
                    udp_observation["samples"].append(
                        sample_udp_sockets(
                            namespace,
                            namespace_pid or process.pid,
                            roles,
                            command_start["monotonic_seconds"],
                        )
                    )
                stdout, stderr = process.communicate(
                    timeout=max(0.001, deadline - time.monotonic())
                )
        return (
            subprocess.CompletedProcess(arguments, process.returncode, stdout, stderr),
            state,
            command_start,
        )
    except BaseException:
        if process is not None:
            stop_process(process)
        raise
    finally:
        failed = sys.exc_info()[0] is not None
        if observer is not None:
            try:
                clock_observation["monitor"] = observer.finish()
            except BaseException as error:
                clock_observation["monitor"] = {
                    "status": "inconclusive", "allowed": False,
                    "raw_samples": list(observer.samples),
                    "errors": [f"observer finish: {type(error).__name__}: {error}"],
                }
                if not isinstance(error, Exception):
                    log_clock_failure(clock_observation)
                    raise
        if failed and clock_observation is not None:
            log_clock_failure(clock_observation)


def latency_ping_start(namespace, address, args, root, processes, log_handles):
    """Start a bounded low-rate probe; a file avoids pipe backpressure."""
    if not args.latency_ping:
        return None
    path = root / "latency-ping.log"
    log = path.open("w")
    log_handles.append(log)
    arguments = cpu_command(
        [
            "ip",
            "netns",
            "exec",
            namespace,
            "ping",
            "-n",
            "-D",
            "-i",
            "0.02",
            "-c",
            str(math.ceil((args.seconds + 1.1) / 0.02)),
            "-W",
            "1",
            "-w",
            str(args.seconds + 4),
            address,
        ],
        args.ping_cpu,
    )
    process = subprocess.Popen(
        arguments, stdout=log, stderr=log, env={**os.environ, "LC_ALL": "C"}
    )
    processes.append(process)
    state = process_scheduler(process)
    deadline = time.monotonic() + 0.5
    while args.ping_cpu is not None and state.get("affinity_cpus") != [args.ping_cpu]:
        if process.poll() is not None or time.monotonic() >= deadline:
            break
        time.sleep(0.001)
        state = process_scheduler(process)
    return {
        "process": process,
        "path": path,
        "command": arguments,
        "scheduler": state,
        "cpu_requested": args.ping_cpu,
        "log": log,
    }


def latency_ping_finish(probe, command_start, seconds):
    """Filter RTT by receive timestamp; retain full-probe loss and raw output."""
    if probe is None:
        return None
    process = probe["process"]
    interrupted = False
    if process.poll() is None:
        try:
            # A finite probe stops sending and drains its final outstanding
            # reply. Immediate SIGINT can otherwise count an in-flight echo
            # as a loss. The ping deadline also bounds this quiet tail.
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            interrupted = True
            try:
                process.send_signal(signal.SIGINT)
                process.wait(timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                stop_process(process)
    probe["log"].flush()
    raw = probe["path"].read_text()
    begin = command_start["epoch_seconds"] + 1
    end = begin + seconds
    samples = []
    for line in raw.splitlines():
        match = re.search(r"^\[([0-9.]+)\].*\btime([=<])([0-9.]+)\s+ms", line)
        if match and begin <= float(match[1]) <= end:
            samples.append(float(match[3]))
    ordered = sorted(samples)

    def percentile(fraction):
        if not ordered:
            return None
        position = (len(ordered) - 1) * fraction
        lower = math.floor(position)
        upper = math.ceil(position)
        return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)

    loss = re.search(
        r"(\d+) packets transmitted, (\d+) received,.*?([0-9.]+)% packet loss", raw
    )
    return {
        "command": probe["command"],
        "returncode": process.returncode,
        "interrupted_before_normal_completion": interrupted,
        "scheduler_at_start": probe["scheduler"],
        "cpu_requested": probe["cpu_requested"],
        "interval_ms": 20,
        "rtt_unit": "ms",
        "samples": len(samples),
        "rtt_samples_ms": samples,
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "p99_ms": percentile(0.99),
        "max_ms": max(samples) if samples else None,
        "rtt_scope": "receive timestamps from client command start +1s through +1s+requested duration; excludes omitted first second",
        "window_epoch_seconds": [begin, end],
        "loss_scope": "entire finite ping command including iperf omitted first second and post-command reply drain; interrupted probes may count in-flight echoes as lost",
        "transmitted": int(loss[1]) if loss else None,
        "received": int(loss[2]) if loss else None,
        "loss_percent": float(loss[3]) if loss else None,
        "raw_output": raw,
    }


def iperf_sender_rtt(iperf, reverse):
    """Return available sender TCP RTTs, including server JSON for reverse."""
    source = iperf.get("server_output_json", {}) if reverse else iperf
    streams = source.get("end", {}).get("streams", [])
    return {
        "source": "server_output_json" if reverse else "client_json",
        "mean_rtt_us_per_stream": [
            stream["sender"]["mean_rtt"]
            for stream in streams
            if "mean_rtt" in stream.get("sender", {})
        ],
        "scope": "iperf sender TCP smoothed RTT; missing values are unavailable, not zero",
    }


def node_state(tinc, directory, peer, timeout=10):
    """Inspect reachability, UDP confirmation and discovered MTU."""
    nodes = command(tinc, "-c", str(directory), "dump", "nodes", timeout=timeout).stdout
    match = re.search(
        r"^" + re.escape(peer) + r" .*status ([0-9a-f]+).*pmtu (\d+) \(min (\d+)",
        nodes,
        re.M,
    )
    if not match:
        raise RuntimeError("could not inspect peer state: " + nodes)
    return {
        "reachable": bool(int(match[1], 16) & 16),
        "udp_confirmed": bool(int(match[1], 16) & 128),
        "pmtu": int(match[2]),
        "minmtu": int(match[3]),
    }


def ready_states(states, args):
    """TCP-only tests require reachability rather than nonexistent UDP probes."""
    return all(
        state["reachable"]
        and (
            args.vpn_tcp_only
            or (state["udp_confirmed"] and state["minmtu"] >= args.mtu + 14)
        )
        for state in states
    )


def udp_statistics(tinc, directory):
    """Request cumulative queue counters after the measured CPU interval."""
    command(tinc, "-c", str(directory), "debug", "2")
    matches = re.findall(
        r"SPTPS UDP cumulative \(including probes\): ([^\n]*)",
        (directory / "daemon.log").read_text(),
    )
    if not matches:
        return {"available": False}
    counters = dict(
        (key, int(value)) for key, value in re.findall(r"(\w+)=(\d+)", matches[-1])
    )
    return {"available": True, **counters}


def warm_vpn(client, tinc, directories, names, args, server):
    """Require a successful application transfer and the requested transport."""
    deadline = time.monotonic() + 45
    history = []
    for attempt in range(12):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        diagnostic = {"attempt": attempt + 1}
        transfer_ready = False
        try:
            warm = command(*client, "-t", "2", check=False, timeout=min(20, remaining))
            diagnostic.update(
                returncode=warm.returncode,
                stdout=warm.stdout[-5000:],
                stderr=warm.stderr[-2000:],
            )
            try:
                output = json.loads(warm.stdout)
                transfer_ready = (
                    warm.returncode == 0
                    and isinstance(output, dict)
                    and "error" not in output
                    and output.get("end", {}).get("sum_received", {}).get("bytes", 0)
                    > 0
                )
            except (json.JSONDecodeError, AttributeError, TypeError):
                diagnostic["output_error"] = "invalid or incomplete iperf JSON"
        except subprocess.TimeoutExpired as error:
            diagnostic["error"] = str(error)
            for field in ("stdout", "stderr"):
                output = getattr(error, field) or ""
                if isinstance(output, bytes):
                    output = output.decode(errors="replace")
                diagnostic[field] = output[-5000:]
        try:
            states = []
            for index in range(2):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired("warm-up state inspection", 45)
                states.append(
                    node_state(
                        tinc,
                        directories[index],
                        names[1 - index],
                        timeout=min(10, remaining),
                    )
                )
            diagnostic["peer_state"] = states
            if transfer_ready and ready_states(states, args):
                return states
        except (OSError, subprocess.SubprocessError, RuntimeError) as error:
            diagnostic["state_error"] = str(error)
        history.append(diagnostic)
        if server.poll() is not None:
            raise RuntimeError(
                "iperf server exited during warm-up: " + json.dumps(history[-3:])
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(1, remaining))
    raise RuntimeError("VPN warm-up failed; last attempts: " + json.dumps(history[-3:]))


def kernel_network_statistics(namespace):
    """Collect cumulative namespace counters after the measured interval."""
    result = {"namespace": namespace}
    queries = (
        (
            "tun_profile",
            (
                "ip",
                "netns",
                "exec",
                namespace,
                "python3",
                "-c",
                "import json,socket; from pathlib import Path; "
                "p=Path('/sys/class/net/tincbench0'); "
                "assert int((p/'ifindex').read_text())==socket.if_nametoindex('tincbench0'); "
                "print(json.dumps({'flags':int((p/'tun_flags').read_text(),0),"
                "'gro_flush_timeout_ns':int((p/'gro_flush_timeout').read_text())}))",
            ),
        ),
        (
            "udp_sockets",
            ("ip", "netns", "exec", namespace, "ss", "-u", "-a", "-n", "-m"),
        ),
        ("snmp", ("ip", "netns", "exec", namespace, "cat", "/proc/net/snmp")),
        ("links", ("ip", "-n", namespace, "-j", "-s", "link", "show")),
        (
            "qdiscs",
            ("ip", "netns", "exec", namespace, "tc", "-j", "-s", "qdisc", "show"),
        ),
    )
    for name, arguments in queries:
        try:
            response = command(*arguments, check=False, timeout=5)
            if response.returncode:
                result[name + "_error"] = response.stderr[-2000:]
                continue
            if name == "snmp":
                lines = response.stdout.splitlines()
                for header, values in zip(lines[::2], lines[1::2]):
                    fields, counters = header.split(), values.split()
                    if fields and fields[0] == "Udp:" and counters[0] == "Udp:":
                        result["udp"] = dict(zip(fields[1:], map(int, counters[1:])))
            elif name == "udp_sockets":
                result[name] = response.stdout
                result["udp_receive_buffers"] = [
                    int(size) for size in re.findall(r"\brb(\d+)", response.stdout)
                ]
            else:
                result[name] = json.loads(response.stdout)
        except (OSError, subprocess.SubprocessError, ValueError, IndexError) as error:
            result[name + "_error"] = str(error)
    return result


def counter_delta(before, after):
    """Subtract stable numeric counters, leaving unavailable fields out."""
    return {
        key: value - before[key]
        for key, value in after.items()
        if type(value) is int and type(before.get(key)) is int
    }


def kernel_network_delta(before, after):
    """Compare counters belonging to the same isolated namespace/devices."""
    result = {"namespace": after["namespace"]}
    if "udp" in before and "udp" in after:
        result["udp"] = counter_delta(before["udp"], after["udp"])
    links_before = {link["ifindex"]: link for link in before.get("links", [])}
    result["links"] = []
    for link in after.get("links", []):
        previous = links_before.get(link["ifindex"])
        if previous is None:
            continue
        delta = {"ifname": link["ifname"], "ifindex": link["ifindex"]}
        current_stats = link.get("stats64", link.get("stats", {}))
        previous_stats = previous.get("stats64", previous.get("stats", {}))
        for direction in ("rx", "tx"):
            delta[direction] = counter_delta(
                previous_stats.get(direction, {}), current_stats.get(direction, {})
            )
        result["links"].append(delta)

    def qdisc_key(qdisc):
        return tuple(
            qdisc.get(key) for key in ("dev", "kind", "handle", "parent", "root")
        )

    qdiscs_before = {qdisc_key(qdisc): qdisc for qdisc in before.get("qdiscs", [])}
    result["qdiscs"] = []
    for qdisc in after.get("qdiscs", []):
        previous = qdiscs_before.get(qdisc_key(qdisc))
        if previous is not None:
            result["qdiscs"].append(
                {
                    "dev": qdisc.get("dev"),
                    "kind": qdisc.get("kind"),
                    **counter_delta(previous, qdisc),
                }
            )
    return result


def tun_write_errors(directory):
    """Native TUN writes log every failure even at debug level zero."""
    return (directory / "daemon.log").read_text().count("Can't write to")


def run(args):
    """Create an isolated underlay, warm up the VPN, and measure iperf traffic."""
    if sys.platform != "linux":
        raise RuntimeError("this benchmark requires Linux network namespaces")
    if os.geteuid() != 0:
        raise RuntimeError("run as root in an isolated test environment")
    for tool in ("ip", "iperf3"):
        if not shutil.which(tool):
            raise RuntimeError(f"required tool is unavailable: {tool}")
    if args.latency_ping and not shutil.which("ping"):
        raise RuntimeError("--latency-ping requires ping")
    if args.ping_cpu is not None and not shutil.which("taskset"):
        raise RuntimeError("--ping-cpu requires taskset")
    affinity = getattr(args, "cpu_affinity", None)
    if affinity:
        if len(set(affinity)) != 4 or not set(affinity) <= os.sched_getaffinity(0):
            raise RuntimeError("--cpu-affinity requires four distinct available CPUs")
        if not shutil.which("taskset"):
            raise RuntimeError("--cpu-affinity requires taskset")
    if not Path("/dev/net/tun").exists():
        raise RuntimeError("/dev/net/tun is required")
    tinc, tincd = str(Path(args.tinc).resolve()), str(Path(args.tincd).resolve())
    peer_tincd = str(Path(args.peer_tincd).resolve()) if args.peer_tincd else tincd
    environment = measurement_environment(tinc, tincd, peer_tincd)
    version_guard = assess_iperf_version(
        environment["tools"].get("iperf3", ""),
        args.udp,
        args.bandwidth,
        args.allow_affected_iperf,
    )
    environment["iperf3_version_guard"] = version_guard
    if not version_guard["allowed"]:
        raise RuntimeError(
            "iperf3 3.16/3.17.x can distort UDP and paced TCP results through "
            "upstream CPU issues fixed in 3.18. Use iperf3 >=3.18, or pass "
            "--allow-affected-iperf only for diagnostics or a verified vendor "
            "backport. The override and version risk will be recorded."
        )
    if args.pacing_timer_us is not None:
        help_result = command("iperf3", "--help", check=False, timeout=5)
        if "--pacing-timer" not in help_result.stdout + help_result.stderr:
            raise RuntimeError(
                "--pacing-timer-us was requested, but this iperf3 CLI has no "
                "--pacing-timer option. Omit this control or select a version "
                "that supports it."
            )
    preflight = clock_preflight(environment)
    clock_observation = {"preflight": preflight, "control_cpu": clock_control_cpu(args)}
    token = uuid.uuid4().hex[:8]
    namespaces = [f"tinc-{token}-a", f"tinc-{token}-b"]
    interfaces = [f"ta{token}", f"tb{token}"]
    names = ["bench_a", "bench_b"]
    underlay = ["192.0.2.1", "192.0.2.2"]
    overlay = ["10.253.0.1", "10.253.0.2"]
    processes, daemons, log_handles, created_namespaces = [], [], [], []
    daemon_roles = {}
    link_created = False
    with tempfile.TemporaryDirectory(prefix="tinc-tun-bench-", dir="/tmp") as temporary:
        root = Path(temporary)
        directories = [root / name for name in names]
        try:
            for ns in namespaces:
                command("ip", "netns", "add", ns)
                created_namespaces.append(ns)
            command(
                "ip",
                "link",
                "add",
                interfaces[0],
                "type",
                "veth",
                "peer",
                "name",
                interfaces[1],
            )
            link_created = True
            for index, ns in enumerate(namespaces):
                command("ip", "link", "set", interfaces[index], "netns", ns)
                command("ip", "-n", ns, "link", "set", "lo", "up")
                command(
                    "ip",
                    "-n",
                    ns,
                    "addr",
                    "add",
                    underlay[index] + "/30",
                    "dev",
                    interfaces[index],
                )
                command(
                    "ip",
                    "-n",
                    ns,
                    "link",
                    "set",
                    interfaces[index],
                    "mtu",
                    "1500",
                    "up",
                )
                if args.netem_delay_ms or args.netem_loss_percent:
                    command(
                        "ip",
                        "netns",
                        "exec",
                        ns,
                        "tc",
                        "qdisc",
                        "add",
                        "dev",
                        interfaces[index],
                        "root",
                        "netem",
                        "limit",
                        "10000",
                        "delay",
                        f"{args.netem_delay_ms:g}ms",
                        "loss",
                        f"{args.netem_loss_percent:g}%",
                    )
            hosts = []
            for index, directory in enumerate(directories):
                directory.mkdir(mode=0o700)
                command(tinc, "-b", "-c", str(directory), "init", names[index])
                host = directory / "hosts" / names[index]
                host.write_text(
                    host.read_text()
                    + f"\nSubnet = {overlay[index]}/32\nAddress = {underlay[index]}\nPort = 16550\n"
                )
                hosts.append(host.read_text())
                config = (
                    f"Name = {names[index]}\nInterface = tincbench0\nDeviceType = tun\n"
                    f"Device = /dev/net/tun\nMode = router\nAddressFamily = ipv4\nPort = 16550\n"
                    f"BindToAddress = {underlay[index]}\nAutoConnect = no\nLocalDiscovery = no\n"
                    "Broadcast = no\nStrictSubnets = yes\nCompression = 0\nSandbox = off\n"
                )
                if index == 0:
                    config += f"ConnectTo = {names[1]}\n"
                if args.vpn_tcp_only:
                    config += "TCPOnly = yes\n"
                if args.tun_napi:
                    config += "IffNapi = yes\n"
                (directory / "tinc.conf").write_text(config)
                (directory / "tinc-up").unlink(missing_ok=True)
            for index, directory in enumerate(directories):
                (directory / "hosts" / names[1 - index]).write_text(hosts[1 - index])
            for index in (1, 0):
                log = (directories[index] / "daemon.log").open("w")
                log_handles.append(log)
                daemon = subprocess.Popen(
                    cpu_command(
                        [
                            "ip",
                            "netns",
                            "exec",
                            namespaces[index],
                            peer_tincd if index == 1 else tincd,
                            "-c",
                            str(directories[index]),
                            "-D",
                            "-d0",
                            "--pidfile=" + str(directories[index] / "pid"),
                        ],
                        affinity[index] if affinity else None,
                    ),
                    stdout=log,
                    stderr=log,
                )
                processes.append(daemon)
                daemons.append(daemon)
                daemon_roles["daemon_" + ("a" if index == 0 else "b")] = daemon
                deadline = time.monotonic() + 10
                while "Ready" not in (directories[index] / "daemon.log").read_text():
                    if daemon.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("daemon did not become ready")
                    time.sleep(0.01)
                command(
                    "ip",
                    "-n",
                    namespaces[index],
                    "addr",
                    "add",
                    overlay[index] + "/24",
                    "dev",
                    "tincbench0",
                )
                command(
                    "ip",
                    "-n",
                    namespaces[index],
                    "link",
                    "set",
                    "tincbench0",
                    "mtu",
                    str(args.mtu),
                    "up",
                )
                if args.tun_queue_length is not None:
                    command(
                        "ip",
                        "-n",
                        namespaces[index],
                        "link",
                        "set",
                        "tincbench0",
                        "txqueuelen",
                        str(args.tun_queue_length),
                    )
                if args.tun_qdisc != "existing":
                    command(
                        "ip",
                        "netns",
                        "exec",
                        namespaces[index],
                        "tc",
                        "qdisc",
                        "replace",
                        "dev",
                        "tincbench0",
                        "root",
                        args.tun_qdisc,
                    )
            server_log = (root / "iperf-server.log").open("w")
            log_handles.append(server_log)
            server = subprocess.Popen(
                cpu_command(
                    [
                        "ip",
                        "netns",
                        "exec",
                        namespaces[1],
                        "iperf3",
                        "-s",
                        "--json",
                        "-B",
                        overlay[1],
                        "-p",
                        "15201",
                    ],
                    affinity[3] if affinity else None,
                ),
                stdout=server_log,
                stderr=server_log,
            )
            processes.append(server)
            client = cpu_command(
                [
                    "ip",
                    "netns",
                    "exec",
                    namespaces[0],
                    "iperf3",
                    "-c",
                    overlay[1],
                    "-p",
                    "15201",
                    "--json",
                ],
                affinity[2] if affinity else None,
            )
            # A short application TCP transfer warms keys and PMTU equally for
            # both builds; readiness checks enforce the requested VPN transport.
            states = warm_vpn(client, tinc, directories, names, args, server)
            flags = [
                "-t",
                str(args.seconds),
                "-O",
                "1",
                "-P",
                str(args.streams),
                "--get-server-output",
            ]
            if args.reverse:
                flags += ["-R"]
            if args.udp:
                flags += [
                    "-u",
                    "-b",
                    args.bandwidth,
                    "-l",
                    str(args.packet_length or min(1200, args.mtu - 28)),
                ]
            elif args.bandwidth != "0":
                flags += ["-b", args.bandwidth]
            if args.socket_buffer is not None:
                flags += ["-w", args.socket_buffer]
            if args.pacing_timer_us is not None:
                flags += ["--pacing-timer", str(args.pacing_timer_us)]
            udp_before = [udp_statistics(tinc, directory) for directory in directories]
            for directory in directories:
                command(tinc, "-c", str(directory), "debug", "0")
            kernel_before = [kernel_network_statistics(ns) for ns in namespaces]
            if args.tun_napi and not all(
                stats.get("tun_profile", {}).get("flags", 0) & 0x10
                and stats.get("tun_profile", {}).get("gro_flush_timeout_ns") == 20000
                for stats in kernel_before
            ):
                raise RuntimeError(
                    "requested TUN NAPI/20us profile is unavailable: "
                    + json.dumps(kernel_before)
                )
            tun_errors_before = [
                tun_write_errors(directory) for directory in directories
            ]
            scheduler_before = {
                role: process_scheduler(process)
                for role, process in daemon_roles.items()
            }
            scheduler_before["iperf_server"] = process_scheduler(server)
            latency_probe = latency_ping_start(
                namespaces[0], overlay[1], args, root, processes, log_handles
            )
            before = cpu_seconds(daemons)
            start = time.monotonic()
            udp_observation = (
                {
                    "roles": {
                        **{role: process.pid for role, process in daemon_roles.items()},
                        "iperf_server": server.pid,
                    },
                    "namespace_processes": [
                        (namespaces[0], None),
                        (namespaces[1], server.pid),
                    ],
                    "samples": [],
                    "scope": "one live snapshot per namespace near client start +2s; diagnostic commands execute during the measured interval",
                }
                if args.sample_udp_sockets
                else None
            )
            measured, client_scheduler, command_start = measured_client(
                client + flags,
                args.seconds + 30,
                processes,
                affinity[2] if affinity else None,
                udp_observation,
                clock_observation=clock_observation,
            )
            wall = time.monotonic() - start
            cpu = cpu_seconds(daemons) - before
            scheduler_after = {
                role: process_scheduler(process)
                for role, process in daemon_roles.items()
            }
            scheduler_after["iperf_server"] = process_scheduler(server)
            latency_result = latency_ping_finish(
                latency_probe, command_start, args.seconds
            )
            # Collect kernel counters before debug/control requests. The snapshots
            # bracket the full client command, including its omitted warm-up.
            kernel_stats = [kernel_network_statistics(ns) for ns in namespaces]
            tun_errors_after = [
                tun_write_errors(directory) for directory in directories
            ]
            try:
                iperf = json.loads(measured.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError(
                    "invalid iperf output: " + measured.stdout + measured.stderr
                ) from error
            if measured.returncode or "error" in iperf:
                raise RuntimeError(
                    "iperf measurement failed: " + measured.stdout + measured.stderr
                )
            received = iperf.get("end", {}).get("sum_received", {})
            if received.get("bytes", 0) <= 0:
                raise RuntimeError("iperf reported no received application data")
            udp_stats = [udp_statistics(tinc, directory) for directory in directories]
            states_after = [
                node_state(tinc, directories[i], names[1 - i]) for i in range(2)
            ]
            if not ready_states(states_after, args):
                raise RuntimeError(
                    "VPN transport degraded during measurement: "
                    + json.dumps(states_after)
                )
            udp_deltas = [
                counter_delta(before_stats, after_stats)
                for before_stats, after_stats in zip(udp_before, udp_stats)
            ]
            transport_counts = []
            for index in range(2):
                sent = udp_deltas[index].get("sent")
                aggregate = udp_deltas[1 - index].get("gro_packets")
                plain = udp_deltas[1 - index].get("gro_plain_packets")
                received = (
                    aggregate + plain
                    if aggregate is not None
                    and plain is not None
                    and udp_deltas[1 - index].get("gro_recv_calls", 0) > 0
                    else None
                )
                transport_counts.append(
                    {
                        "sender": names[index],
                        "receiver": names[1 - index],
                        "sent_logical_records": sent,
                        "received_logical_records": received,
                        "difference": (
                            sent - received
                            if sent is not None and received is not None
                            else None
                        ),
                    }
                )
            result = {
                "benchmark": "kernel-tun-iperf3",
                "direction": "reverse" if args.reverse else "forward",
                "transport": "udp" if args.udp else "tcp",
                "mtu": args.mtu,
                "tun_napi_requested": args.tun_napi,
                "tun_queue_length_requested": args.tun_queue_length,
                "tun_qdisc_requested": args.tun_qdisc,
                "application_bandwidth_requested": args.bandwidth,
                "application_bandwidth_scope": "iperf target per stream; 0 means unlimited",
                "application_socket_buffer_requested": args.socket_buffer,
                "iperf_pacing_timer_us_requested": args.pacing_timer_us,
                "udp_socket_observation": udp_observation,
                "latency_ping": latency_result,
                "iperf_sender_rtt": iperf_sender_rtt(iperf, args.reverse),
                "vpn_transport": "tcp" if args.vpn_tcp_only else "udp",
                "streams": args.streams,
                "udp_payload_bytes": (
                    (args.packet_length or min(1200, args.mtu - 28))
                    if args.udp
                    else None
                ),
                "netem_per_direction": {
                    "delay_ms": args.netem_delay_ms,
                    "loss_percent": args.netem_loss_percent,
                    "queue_limit_packets": 10000,
                },
                "peer_state": states,
                "peer_state_after": states_after,
                "udp_stats": udp_stats,
                "udp_stats_scope": "cumulative since daemon start, including warm-up and probes",
                "udp_stats_before": udp_before,
                "udp_stats_delta": udp_deltas,
                "udp_transport_record_counts": transport_counts,
                "udp_transport_record_counts_scope": "logical UDP records including probes; receive count unavailable unless the GRO-safe reader was observed; receive counters precede authentication/application delivery; sequential snapshots differ slightly in time; not a wire/application loss percentage",
                "kernel_network_stats": kernel_stats,
                "kernel_network_stats_scope": "cumulative since namespace creation, including warm-up, probes and application traffic",
                "kernel_network_stats_before": kernel_before,
                "kernel_network_stats_delta": [
                    kernel_network_delta(before_stats, after_stats)
                    for before_stats, after_stats in zip(kernel_before, kernel_stats)
                ],
                "counter_delta_window": "snapshots bracket the full client command including omit and the finite ping reply drain when enabled; counters are sampled sequentially outside the CPU interval",
                "tun_write_errors_before": tun_errors_before,
                "tun_write_errors_after": tun_errors_after,
                "tun_write_errors_delta": [
                    after_errors - before_errors
                    for before_errors, after_errors in zip(
                        tun_errors_before, tun_errors_after
                    )
                ],
                "wall_seconds": round(wall, 4),
                "tincd_cpu_seconds": round(cpu, 4),
                "tincd_cpu_cores": round(cpu / wall, 4),
                "cpu_measurement_window": {
                    "basis": "entire client command wall time, including iperf omitted warm-up and command startup/teardown",
                    "seconds": round(wall, 4),
                    "iperf_omit_seconds": 1,
                    "aligned_with_reported_throughput": False,
                },
                "environment": environment,
                "measurement_command": client + flags,
                "cpu_affinity_requested": (
                    dict(
                        zip(
                            ("daemon_a", "daemon_b", "iperf_client", "iperf_server"),
                            affinity,
                        )
                    )
                    if affinity
                    else None
                ),
                "process_scheduler_before": scheduler_before,
                "process_scheduler_after": scheduler_after,
                "iperf_client_scheduler_at_start": client_scheduler,
                "process_scheduler_delta": {
                    role: {
                        key: value
                        for key, value in counter_delta(
                            scheduler_before[role], after
                        ).items()
                        if key not in ("pid", "last_cpu")
                    }
                    for role, after in scheduler_after.items()
                },
                "scheduler_counter_window": "snapshots bracket the full client command including omit; runtime/wait are ns, context switches/migrations are counts",
                "iperf": iperf,
            }
            publish_clocked_result(result, clock_observation)
        except BaseException:
            log_clock_failure(clock_observation)
            for directory in directories:
                log = directory / "daemon.log"
                if log.exists():
                    print(
                        f"--- {directory.name} ---\n{log.read_text()[-10000:]}",
                        file=sys.stderr,
                    )
            server_log_path = root / "iperf-server.log"
            if server_log_path.exists():
                print(server_log_path.read_text()[-5000:], file=sys.stderr)
            raise
        finally:
            for process in reversed(processes):
                stop_process(process)
            for handle in log_handles:
                handle.close()
            for ns in reversed(created_namespaces):
                cleanup_command("ip", "netns", "del", ns)
            if link_created:
                cleanup_command("ip", "link", "del", interfaces[0])
                cleanup_command("ip", "link", "del", interfaces[1])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tinc", required=True)
    parser.add_argument("--tincd", required=True)
    parser.add_argument(
        "--peer-tincd", help="optional second daemon binary for interoperability tests"
    )
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--mtu", type=int, default=1400)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument(
        "--tun-napi",
        action="store_true",
        help="request the daemon's IffNapi Linux TUN profile",
    )
    parser.add_argument(
        "--tun-qdisc",
        choices=("existing", "fq", "fq_codel"),
        default="existing",
        help="screening override for both TUN qdiscs before warm-up; default keeps daemon/kernel setup",
    )
    parser.add_argument(
        "--tun-queue-length",
        type=int,
        help="screening override for both TUN transmit queue lengths before warm-up",
    )
    parser.add_argument(
        "--latency-ping",
        action="store_true",
        help="concurrent 20ms ICMP probe through the VPN; retain raw output and RTT percentiles",
    )
    parser.add_argument(
        "--ping-cpu", type=int, help="optional separate CPU for --latency-ping"
    )
    parser.add_argument(
        "--cpu-affinity",
        nargs=4,
        type=int,
        metavar=("DAEMON_A", "DAEMON_B", "CLIENT", "SERVER"),
        help="pin daemons and iperf processes to four distinct available Linux CPUs",
    )
    parser.add_argument(
        "--vpn-tcp-only",
        action="store_true",
        help="force tinc transport onto TCP instead of UDP",
    )
    parser.add_argument(
        "--streams",
        type=int,
        default=1,
        help="number of parallel iperf application streams",
    )
    parser.add_argument(
        "--packet-length",
        type=int,
        help="application UDP payload bytes (maximum MTU minus 28)",
    )
    parser.add_argument(
        "--netem-delay-ms",
        type=float,
        default=0,
        help="underlay delay on each direction, inside namespaces",
    )
    parser.add_argument(
        "--netem-loss-percent",
        type=float,
        default=0,
        help="underlay loss on each direction, inside namespaces",
    )
    parser.add_argument(
        "--udp", action="store_true", help="send application UDP rather than TCP"
    )
    parser.add_argument(
        "--bandwidth",
        default="0",
        help="iperf TCP/UDP target rate per stream, 0 = unlimited",
    )
    parser.add_argument(
        "--socket-buffer",
        help="optional iperf -w socket buffer request, e.g. 200K; actual sizes are in iperf JSON",
    )
    parser.add_argument(
        "--pacing-timer-us",
        type=int,
        help="optional iperf internal pacing interval in microseconds",
    )
    parser.add_argument(
        "--sample-udp-sockets",
        action="store_true",
        help="diagnostic live app/VPN socket queues and drops near client start +2s; adds sampling overhead",
    )
    parser.add_argument(
        "--allow-affected-iperf",
        action="store_true",
        help="explicit diagnostic/vendor-backport override for iperf3 3.16/3.17.x UDP or paced TCP; risk is recorded",
    )
    options = parser.parse_args()
    if options.cpu_affinity is not None and (
        len(set(options.cpu_affinity)) != 4
        or not hasattr(os, "sched_getaffinity")
        or not set(options.cpu_affinity) <= os.sched_getaffinity(0)
    ):
        parser.error("--cpu-affinity requires four distinct available Linux CPUs")
    if (
        options.tun_queue_length is not None
        and not 1 <= options.tun_queue_length <= 1048576
    ):
        parser.error("--tun-queue-length must be 1..1048576")
    if options.ping_cpu is not None and (
        not options.latency_ping
        or not hasattr(os, "sched_getaffinity")
        or options.ping_cpu not in os.sched_getaffinity(0)
        or options.ping_cpu in (options.cpu_affinity or [])
    ):
        parser.error(
            "--ping-cpu requires --latency-ping and an available CPU separate from --cpu-affinity"
        )
    if options.seconds < 1 or not 576 <= options.mtu <= 1400:
        parser.error("--seconds must be positive; --mtu must be 576..1400")
    if options.pacing_timer_us is not None and options.pacing_timer_us < 1:
        parser.error("--pacing-timer-us must be positive")
    if not 1 <= options.streams <= 128:
        parser.error("--streams must be 1..128")
    if options.packet_length is not None and (
        not options.udp or not 1 <= options.packet_length <= options.mtu - 28
    ):
        parser.error("--packet-length requires --udp and must be 1..MTU-28")
    if not math.isfinite(options.netem_delay_ms) or options.netem_delay_ms < 0:
        parser.error("--netem-delay-ms must be finite and nonnegative")
    if (
        not math.isfinite(options.netem_loss_percent)
        or not 0 <= options.netem_loss_percent <= 100
    ):
        parser.error("--netem-loss-percent must be finite and 0..100")
    run(options)
