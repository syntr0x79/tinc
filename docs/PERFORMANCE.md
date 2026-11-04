# VPN performance — 2026-11-04

For the Linux offload/NAPI throughput comparison, see
[TUN_PERFORMANCE.md](TUN_PERFORMANCE.md). The subsequent latency and
retransmission comparison is in [TUN_LATENCY.md](TUN_LATENCY.md).

This records the previous optimization round. Follow-up correctness fixes,
controlled UDP/TCP comparisons and reproducible source variants are recorded in
[REVIEW_FIXES.md](REVIEW_FIXES.md).

This comparison starts from the already optimized fork from the previous iteration,
not from upstream. Both builds use GCC 12.2 `-O3`, SPTPS-only and no compression.
No release binaries are included.

## Bottlenecks and changes

Sampling with `perf record -e cpu-clock -F199 --call-graph dwarf` in the packet-FD
scenario attributed 35.8% of sender CPU / 40.1% of receiver CPU to ChaCha20 and
19.2% / 18.5% to Poly1305. The sender also returned to epoll/time bookkeeping
after every device packet. Disassembly showed a 1 KiB buffer zeroed on every
logger call even when the message was suppressed.

* Drain up to 32 available packets per device readiness event. Only backends
  with a nonblocking drain operation participate; other backends retain single
  reads. Empty reads are normal. Real errors and watcher invalidation still stop
  a burst, and errors survive logging. Shared FD flags are not changed.
* Use Poly1305 44/44/42-bit limbs with 128-bit intermediate arithmetic on supported
  64-bit compilers; keep the original 32-bit implementation as fallback/reference.
* Use NEON lane permutations and shift-inserts for ChaCha rotations on little-endian
  AArch64. Other CPUs use the existing generic vector/scalar paths.
* Skip log-buffer work when logging is disabled; no change to enabled log output.

That optimization round preserved the protocol, rounds, counters, key handling,
tag size and replay protection. The subsequent review adds per-key record limits
and wrap-safe replay tracking. Separate tests compare selected crypto against the
original routines.

## Real TUN and application TCP

Two temporary Linux network namespaces are connected by a veth underlay. Each
runs its own tincd and real kernel TUN. `iperf3` sends application TCP through the
VPN, whose encrypted transport is UDP. TUN MTU is 1400; underlay MTU is 1500.
Data keys/PMTU are warmed equally before each run; UDP and adequate PMTU are
checked. Each measurement has 5 recorded seconds after a 1-second omit period.

Order alternates across three runs per direction. No profiling or compilation
runs concurrently with these measurements. CPU is the sum of both daemon
processes over measured wall time, including iperf’s omit period.

| Direction | Before, median Gbit/s | After, median Gbit/s | Change | Before CPU cores | After CPU cores |
|---|---:|---:|---:|---:|---:|
| forward | 1.300 | 2.476 | +90.5% | 1.144 | 1.833 |
| reverse | 1.267 | 2.549 | +101.1% | 1.135 | 1.877 |

The faster version uses more total CPU because it processes more data. CPU and
throughput cover different intervals, so these values do not establish a precise
CPU-per-Gbit improvement. TCP retransmissions
remain present; the raw results include them. The forward median is 164 before
and 310 after, reverse 186 before and 181 after. This is not a claim of zero loss.

## Matching the older packet-FD scenario

The load generator was hardened with sequence IDs, unique delivery counts,
per-run markers, separate active/drain accounting and finite input validation.
The same updated generator is used on both builds. The earlier 16.9 Gbit/s
generator-ceiling observation predates its counter hardening and is withdrawn;
the follow-up comparison remeasures the current helper directly.

| Scenario | Before median Gbit/s | After median Gbit/s | Change |
|---|---:|---:|---:|
| 1400-byte packet-FD, saturating UDP | 2.648 | 3.334 | +25.9% |

This daemon-path test and the real-TUN application-TCP test measure different
workloads; their absolute rates must not be compared against each other.

## Reproduce

Install Linux development dependencies as in [LINUX.md](LINUX.md), plus `iperf3`
and `iproute2`. Run the TUN test as root in an isolated test environment with
network namespace and TUN support:

```sh
python3 test/network/tun_benchmark.py --tinc "$PWD/build/src/tinc" \
  --tincd "$PWD/build/src/tincd" --seconds 5
python3 test/network/tun_benchmark.py --tinc "$PWD/build/src/tinc" \
  --tincd "$PWD/build/src/tincd" --seconds 5 --reverse
```

`--udp --bandwidth 1G` measures paced application UDP. `--peer-tincd PATH` allows
mixed-build interoperability checks. Namespace setup and cleanup are automatic;
addresses and routes are confined to the temporary namespaces.

For portable crypto comparisons, build with `-Dpoly1305_64=false` and/or
`-Dchacha_simd=false`. The CI matrix tests both paths.

[Machine-readable measurements](benchmarks/2026-11-04-vpn-performance.json) include
every matched run, CPU and retransmission counters, and binary SHA-256 hashes.
These are VM-local measurements. WAN RTT/loss, hardware, system TUN configuration
and uplink capacity can change the result; they are not a promised Internet speed.


## Validation

* Linux aarch64 full suite: 48 successes, 2 intentional failures, 4 capability
  skips, no unexpected failures (54 registered tests).
* Linux x86_64 under emulation: 20 successes and 2 intentional failures, no
  unexpected failures. This is correctness validation, not native x86 speed data.
* AddressSanitizer + UndefinedBehaviorSanitizer: all 6 crypto/network/benchmark
  counter tests passed with optimized crypto and with both scalar fallbacks.
* Application-managed client: all 4 registered tests passed and both binaries
  compiled with socket guard on and hooks disabled.
* Real-TUN mixed old/new daemon TCP transfer passed, including UDP/PMTU checks
  after transfer, confirming compatibility on the tested path.
* A separate application-UDP run offered 1 Gbit/s and delivered 995.5 Mbit/s with
  0.466% packet loss. UDP/PMTU remained confirmed after the run. This is a paced
  functional/load check, not evidence of zero loss or a WAN speed guarantee.

The benchmark counter fixture injects stale packets, duplicates and reordered
packets held until drain; it checks unique counts, zero active-period throughput
for drain-only delivery, and rejection of invalid numeric input. Crypto tests
cover known vectors, differential tags/ciphertext, alignment, counter carry,
clamped key bits, replay rejection and invalid tags without plaintext release.
