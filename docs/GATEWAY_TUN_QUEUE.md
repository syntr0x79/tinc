# ARM64 gateway TUN queue investigation — 2026-11-04

The production device-read budget remains **32 packets**. Larger drain budgets
reduced some retransmission counts, but did not meet the combined requirement
of preserving throughput, latency and UDP loss. The experimental C changes were
reverted; all 228 production files are byte-identical to the before snapshot.
The accepted changes improve the benchmark and its regression coverage.

## Confirmed drop location

A separate kernel trace identifies all 593 gateway TUN TX drops in one reverse
TCP diagnostic as `FULL_RING` in `tun_net_xmit`. The pinned kernel's tracepoint
format maps this reason to 64. Reason 2 is `SKB_CONSUMED`, not packet loss, and
is excluded from the focused trace.

A second diagnostic captures 275 full-ring events with forwarding stacks and
100 ms bins. Of these, 104 occur in the omitted/startup phase and 171 fall inside
the approximate measured window. The issue is not confined to startup. The
clock bounds are command-spawn plus omit/duration, rather than iperf's exact
internal boundaries. Most events run in the `tincd` execution context; that
does not identify the original application sender. Traced runs are excluded
from all performance tables below.

The [Linux TUN transmit path](https://github.com/torvalds/linux/blob/v6.8/drivers/net/tun.c#L1011-L1091)
drops a packet when its reader ring is full; it does not stop its TX queue until
the reader catches up. The separate FQ limit cannot backpressure this ring.
For forwarded packets without a local socket or transmit timestamp,
[FQ](https://github.com/torvalds/linux/blob/v6.8/net/sched/sch_fq.c#L674-L717)
also lacks the TCP socket's pacing rate. Zero FQ drops therefore did not imply
zero TUN drops.

## Tested prototypes, not retained

The initial screen compared fixed read budgets 32, 64 and 128: 24 six-second
trials. A subsequent prototype extended callbacks to 128 with a monotonic-clock
check after each group of 32. A 500 us budget stopped extension on slow turns;
initial clock failure kept 32, while later failures stopped after the current
group. It passed 14 deterministic
correctness tests, but exploratory UDP results raised concerns.

The next prototype extended only eligible IPv4/IPv6 TCP, leaving UDP, VLAN,
fragments, unsupported headers and mixed traffic at the original budget. Timing
started only for the first eligible TCP packet; UDP-only callbacks made no clock
queries. Twenty-four deterministic tests covered protocol eligibility, mixed
traffic, time boundaries, clock failures, watcher invalidation and read errors.
The prototype passed 70 release targets plus two expected failures, and 37
ASan/UBSan unit/crypto/fork targets plus two expected failures. Leak detection
was disabled. Correctness tests did not establish a performance improvement.

The first 52-trial series repeated the same variant order for each workload;
a later TCP-only series was interrupted after 15 completed trials when that
ordering error was found. Both are exploratory and excluded from the balanced
comparison. Their complete successful results and exact prototype source
patches are preserved rather than discarded.

## Balanced comparison

Here **after means the rejected TCP-only prototype**, not the current repository
implementation. Four matched pairs per workload balance order: baseline first
in repetitions 1/3, prototype first in 2/4. Both the planned order and actual
nonoverlapping execution manifest are checked. Eight workloads give 64 trials;
one extra reverse IPv6 UDP pair extends that case to five repetitions, for
66 trials total. Every measured interval is eight seconds, after omitting one.
Brackets show minimum and maximum; values outside brackets are medians.

TCP balanced main matrix: four trials per variant; medians [min–max].

| Path | Gbit/s before | Gbit/s after | RTT ms before→after | ICMP p95 ms before→after | Retransmits before→after | Gateway TUN TX drops before→after |
|---|---:|---:|---:|---:|---:|---:|
| IPv4 forward | 3.450 [3.438–3.476] | 3.442 [3.429–3.474] | 2.123→1.169 | 4.110→2.745 | 16→0 | 0→0 |
| IPv4 reverse | 3.494 [3.428–3.535] | 3.536 [3.504–3.554] | 2.995→2.934 | 3.531→3.510 | 314.5→360 | 893→608 |
| IPv6 forward | 3.434 [3.428–3.498] | 3.432 [3.407–3.442] | 2.475→2.192 | 4.110→4.109 | 20→19 | 0→0 |
| IPv6 reverse | 3.454 [3.419–3.476] | 3.427 [3.387–3.453] | 2.847→2.991 | 3.524→3.570 | 349.5→78.5 | 404.5→581 |

UDP balanced main matrix: four trials per variant, 1 Gbit/s target; no ICMP latency probe.

| Path | Gbit/s before | Gbit/s after | Loss % before | Loss % after | Gateway TUN TX drops before→after |
|---|---:|---:|---:|---:|---:|
| IPv4 forward | 0.9987 [0.9980–0.9999] | 0.9997 [0.9960–1.0000] | 0.12756 [0.00504–0.19980] | 0.02640 [0.00000–0.38568] | 0→0 |
| IPv4 reverse | 0.9999 [0.9986–1.0000] | 0.9991 [0.9987–1.0000] | 0.00888 [0.00000–0.13919] | 0.08544 [0.00000–0.13007] | 0→247.5 |
| IPv6 forward | 0.9999 [0.9996–1.0000] | 0.9999 [0.9997–1.0000] | 0.00666 [0.00000–0.03840] | 0.00186 [0.00000–0.01404] | 0→0 |
| IPv6 reverse | 0.9998 [0.9933–1.0000] | 0.9990 [0.9979–0.9997] | 0.02256 [0.00000–0.67327] | 0.10266 [0.03144–0.21167] | 132.5→933 |

UDP IPv6 reverse tail control: all five matched repeats, separate from the four-repeat main statistics.

| Variant | n | Gbit/s | Loss % | Gateway TUN TX drops | Client UDP6 receive-buffer errors |
|---|---:|---:|---:|---:|---:|
| before | 5 | 0.9999 [0.9933–1.0000] | 0.01236 [0.00000–0.67327] | 0 [0–2104] | 304 [0–3541] |
| after | 5 | 0.9991 [0.9979–0.9999] | 0.09432 [0.01356–0.21167] | 893 [0–1002] | 302 [32–762] |
## Why it was rejected

Reverse IPv4 TCP median retransmissions increased from 314.5 to 360; three of
four matched pairs were worse. Reverse IPv6 improved from 349.5 to 78.5, but its
gateway TUN TX-drop median increased from 404.5 to 581. These are differently
timed counters and cannot be equated with each other.

Reverse UDP loss medians increased for both families. The five-repeat IPv6
worst case improved (0.67327% to 0.21167%), while its median worsened
(0.01236% to 0.09432%). Reporting only the best or worst result would hide that
tradeoff. Saturated TCP throughput stayed around 3.4–3.5 Gbit/s, with no uniform
latency or loss improvement.

An additional 20-run asymmetric control kept the old client and changed only
the gateway. It used two balanced six-second pairs per workload, so its results
are exploratory rather than part of the main table. Reverse TCP medians improved,
but reverse UDP loss still increased:

| Asymmetric UDP path | Baseline loss % | Gateway-only prototype loss % |
|---|---:|---:|
| IPv4 reverse | 0.00784 | 0.11624 |
| IPv6 reverse | 0.01856 | 0.05688 |

There is no reliable gateway role in the daemon: both roles use the same router
mode. Port, connection direction and advertised subnets cannot safely select
an asymmetric policy automatically. No new production tuning knob was added.
The original 32-packet implementation and its five read-budget tests were
restored and rechecked.

## Method and limits

All cases use one native Apple VZ ARM64 Ubuntu 24.04 VM on the local Apple
M3 Pro: Linux 6.8.0-147-generic, GCC 13.3, six guest CPUs and 2 GiB RAM.
Both binaries are release `-O3`, nolegacy, UDP batch 32 and GSO/GRO enabled.
The same installed iperf3 3.18 serves both application processes. Builds,
correctness suites, tracing and profiling stop during measurement.

Three namespaces contain client, VPN gateway and external application endpoint.
IPv4 uses SNAT without an external overlay return route; IPv6 uses explicit
routing without NAT. Accepted source addresses prove the selected topology.
Both TUNs have verified MTU 1400, NAPI/GRO 20 us, FQ `flow_limit=6`/scheduler `limit=8`
and ring 500. Underlay/external MTU is 1500; default application buffers remain
unchanged. Daemons use guest CPUs 2/3, application client/server 4/5 and TCP's
50 Hz ping 0. Guest affinity does not fix physical CPU placement or clock speed.

TCP uses one saturated stream. UDP offers 1 Gbit/s with 1,200-byte payloads and has
no latency probe. Throughput, retransmission and UDP-loss statistics use iperf's
measured interval. ICMP percentiles are per-trial values summarized across
trials, not pooled; probe loss covers the complete finite ping. CPU and kernel
counter windows include startup/omitted time and sequential snapshots. Do not
add distinct kernel counters or equate them with measured application losses.

This is a one-client, one-kernel laboratory result, without a physical WAN.
It establishes neither multi-client fairness nor native x86_64 performance.
Larger bursts alone are not an accepted fix. A future prototype must change the
service/burst mechanism and prove both queue and loss behavior, rather than
merely increase queue depth. No unmeasured alternative is presented as a speedup.

## Accepted tooling and reproducibility

The benchmark now records namespace inodes for kernel-trace correlation and
approximate epoch/monotonic measurement windows. Optional `--gateway-tincd`
selects a separate gateway executable; the default remains `--tincd`. Resolved
role-specific paths and hashes are retained. A new regression checks default
and split metadata wiring before namespace creation. All six pure benchmark
tests passed on native Linux; restored baseline read-budget tests passed 5/5.

[Metadata, summaries, source hashes and logs](benchmarks/2026-11-04-gateway-tun-queue.json)
link to the losslessly compressed
[complete trial objects](benchmarks/2026-11-04-gateway-tun-queue-trials.json.gz).
The archive retains 66 balanced trials, 52 earlier unbalanced trials, 15 completed
interrupted-series trials, 24 fixed-budget screens, 20 asymmetric controls and
three traced diagnostics. Only the 66 balanced trials enter the main tables.
Original raw hashes can be reconstructed as documented in the metadata.

The [accepted source delta](benchmarks/2026-11-04-gateway-tun-queue-source.patch)
changes only the benchmark and its pure regression test. The rejected C/unit
prototypes are embedded separately in the metadata. Six ordered source patches
from upstream `211e3dfaef32d8736962e25f0b096dad951b7104` pass application checks;
reconstruction matches all 228 production files and relevant build/test files
(238 compared). No executable or VM image is added to the repository.
All test namespaces were removed; the task VM was stopped and deleted after
collecting the results.
