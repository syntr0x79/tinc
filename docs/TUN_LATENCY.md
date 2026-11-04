# TCP-over-TUN latency and retransmissions — 2026-11-04

Measurement follow-up: [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md) identifies iperf
3.16 CPU/accounting problems and repeats UDP and TCP with corrected iperf 3.18.
This report's UDP and paced-TCP runs used the affected tool; their raw results
remain historical observations. Consult the follow-up before attributing those
application-level losses or pacing results to the VPN.

Thirty matched before/after measurements are complete. This round starts with the accelerated UDP
GSO/GRO + TUN NAPI source from [TUN_PERFORMANCE.md](TUN_PERFORMANCE.md). It
measures application TCP through real Linux TUN interfaces, including delay
under load and retransmissions, while retaining bulk throughput.

## Change and cause

The earlier accelerated profile could lose packets in TUN's internal reader
ring even when the daemon's UDP queue and the separate qdisc reported no drops.
Simply shrinking that ring increased retransmissions. A larger read burst with
a moderately smaller ring also failed the combined objective in a longer
comparison; that candidate was reverted.

The selected implementation puts Linux `fq` pacing before the TUN reader ring
and limits its per-flow queue to six entries, with scheduler `limit=8`. It gives eligible local TCP
sockets a paced, bounded queue before the driver can silently discard a burst.
There is no configured bandwidth ceiling. One qdisc entry may contain a GSO
packet with multiple future wire segments: six entries does **not** mean six
MTU-sized packets.

The scheduler limit also constrains backlog from simultaneous flows; the
per-flow bound alone regressed four-flow retransmissions in a rejected series.
Kernel versions can account for scheduler limits by priority band and maintain
a separate internal queue. These parameters are not a universal eight-packet
or fixed-byte cap, and do not reserve slots for particular applications.

UDP transmit batches remain 32, TUN reads remain bounded at 32 per callback,
the TUN transmit-ring length remains 500, and NAPI's GRO flush remains 20,000 ns.
SPTPS records, authentication, replay checks and peer wire compatibility are
unchanged. The kernel queueing behavior is described in the upstream
[TUN driver](https://github.com/torvalds/linux/blob/v6.8/drivers/net/tun.c) and
[fq scheduler](https://github.com/torvalds/linux/blob/v6.8/net/sched/sch_fq.c).

## Safe selection and fallback

`IffNapi = yes` now also attempts the bounded fq profile. It applies only after
exclusive creation and verification of a fresh, explicitly named native TUN.
It uses the verified interface index and a private native netlink socket;
there is no runtime dependency on the `tc` executable.

The request uses an explicit handle and `CREATE | EXCL` without `REPLACE`.
Existing explicit qdiscs are preserved, including one using the same handle.
Actual kernel tests cover both same-handle and different-handle custom qdiscs.
The reply reader validates kernel origin, sequence, message bounds and the ACK,
with a deadline and bounded retries. Failure, including missing fq support,
permission denial or an existing qdisc, leaves the working NAPI configuration
in place. Existing/persistent TUN interfaces retain their original attach path.

No host-wide TCP settings, CPU affinity, RPS configuration or network limits
are changed by the implementation. The Linux client/server templates already
request `IffNapi = yes`.

## Measurement environment

The original Docker LinuxKit kernel lacked `fq` and `fq_codel`. Tests of queue
length/read-burst changes on that kernel were retained as rejected experiments.
The final pacing comparison therefore uses a separate temporary **native ARM64
Ubuntu 24.04 VM through Apple Virtualization**, on the same local Apple M3 Pro.
It uses hardware virtualization, without x86 or ARM CPU emulation. Both before
and after are rebuilt and measured in this same VM. Its absolute rates must
not be compared numerically with the previous LinuxKit VM's results.

The final VM has six guest CPUs, 2 GiB RAM, Linux 6.8.0-147-generic, GCC 13.3,
Meson 1.3.2 and iperf3 3.16. Both variants use release `-O3`, the same SPTPS-only
build options, UDP GSO/GRO and MTU 1400 over an MTU-1500 veth underlay. Before
is the **after source from the previous TUN report** with its default kernel
qdisc; after uses the production netlink setup. There are no benchmark queue,
qdisc or RPS overrides in the final runs. Actual features and qdisc options are
recorded, rather than inferred from requested settings.

The series alternates before/after order and interleaves directions. Each case
has three eight-second trials, a separate two-second warm-up and one omitted
second in the measured iperf command. Cases are saturated forward/reverse TCP,
forward/reverse TCP with the same 3 Gbit/s target, and four forward TCP streams.
Builds, tests and profiling are stopped before measurement.

Guest CPUs: daemon A 2, daemon B 3, iperf client 4, iperf server 5, latency probe
0. Actual process masks are retained. Guest pinning does not control physical
host-CPU placement or eliminate other host workloads.

The probe sends ICMP through the VPN every 20 ms. RTT samples are filtered by
receive timestamp to the measurement window, excluding the omitted second.
Report medians of per-trial p50/p95/p99; these are not pooled percentiles.
Reverse TCP sender RTT comes from iperf's server JSON. Missing RTT is unavailable,
not zero. Probe loss covers the entire finite probe command, including its
short final reply drain; an interrupted probe is explicitly flagged.

## Final results

Medians of three eight-second trials. Every cell is **before → after**.
The before source already includes the previous throughput optimizations.

| Workload | Received Gbit/s | Sender TCP RTT ms | Probe p95 ms | TCP retransmissions |
|---|---:|---:|---:|---:|
| Saturated forward | 3.523 → 3.516 | 2.907 → 1.983 | 4.190 → 3.680 | 320 → 34 |
| Saturated reverse | 3.537 → 3.542 | 2.840 → 2.233 | 3.550 → 3.411 | 645 → 48 |
| Four forward TCP streams | 3.427 → 3.483 | 3.398 → 2.969 | 4.400 → 4.290 | 1677 → 522 |
| 3 Gbit/s target, forward | 2.998 → 3.000 | 1.022 → 0.574 | 2.260 → 0.869 | 33 → 0 |
| 3 Gbit/s target, reverse | 3.000 → 3.002 | 0.810 → 0.577 | 1.290 → 0.786 | 10 → 0 |

Saturated forward goodput changed by -0.2%, reverse by +0.2%, and four-stream
forward by +1.6%. The existing throughput gain is retained in this comparison.
TCP RTT decreased by 31.8%, 21.4% and 12.6% respectively; retransmission medians
fell by 89.4%, 92.6% and 68.9%. Normalized retransmissions per delivered GiB fell
from 97.71 to 10.43, 195.26 to 14.55, and 525.09 to 159.22.

At the same 3 Gbit/s target, probe p95 decreased by 61.5% forward and 39.1%
reverse. All six after trials at this target reported zero TCP retransmissions;
this is an observation, not a guarantee of zero loss. Iperf's target is not a
strict shaper: startup/omit catch-up and scheduling can change actual rates,
which are retained in the raw intervals and reported in the table.

Saturated forward goodput ranges were 3.515–3.543 before and 3.500–3.523 after;
reverse ranges were 3.480–3.547 and 3.529–3.549. The saturated RTT/probe results
are not a perfectly matched delivered-rate latency experiment; the separate
3 Gbit/s target comparison controls offered load more closely. No statistical
significance or universal bandwidth guarantee is inferred from three trials.

Not every latency statistic improved: at the 3 Gbit/s reverse target, the
median per-trial ICMP p50 rose from 0.427 to 0.473 ms, while its p95 and TCP RTT
fell. Under four-stream saturation, ICMP p95 improved only 2.5%. Its median
per-trial p99 improved 5.9%, while the largest per-trial p99 fell from 10.84 to
4.74 ms; this is not a guarantee of a bound on individual packet delays.

| Workload | TUN TX drops | Qdisc drops | UDP receive errors |
|---|---:|---:|---:|
| Saturated forward | 272 → 34 | 0 → 46 | 6 → 3 |
| Saturated reverse | 866 → 0 | 0 → 44 | 5 → 1 |
| Four forward TCP streams | 1304 → 0 | 0 → 257 | 50 → 34 |
| 3 Gbit/s target, forward | 67 → 0 | 0 → 197 | 0 → 0 |
| 3 Gbit/s target, reverse | 255 → 0 | 0 → 181 | 0 → 0 |

These counters include omit and probe drain and have different packet units;
they are not a combined wire-loss count. Early local qdisc drops remain, and
some saturated runs still show TUN/UDP drops. The daemon's own queue-drop
medians were zero. Under four-stream load, median probe loss fell from 0.438%
to 0.219%; sparse traffic is not promised a reserved queue slot.

[Raw repetitions, metadata and hashes](benchmarks/2026-11-04-tun-latency.json)
include all 30 trials, ranges, RTT samples, loss, queue statistics and scheduler
snapshots. They also retain summaries of the rejected queue/read-burst and
per-flow-only candidates; those are not the final production result.

Two additional three-second application-UDP checks targeted 1 Gbit/s. Received
rates were only 370.0 and 377.0 Mbit/s, with reported loss 62.93% and 62.33%.
They do not establish a UDP performance improvement. Both showed substantial
namespace UDP receive-buffer errors. Encrypted sender/receiver logical-record
counts matched (406,678 before; 416,589 after), and TUN write errors were zero;
this points to application-side receive overflow rather than encrypted-wire
loss as the dominant limit. These are single checks with default application
buffers, not a general UDP delivery guarantee. Full results are retained.

## Counter and scope limits

Qdisc drops, internal TUN drops, UDP receive errors and daemon queue drops are
different counters. Early local qdisc congestion feedback is not a wire-packet
loss percentage. Zero TCP retransmissions do not establish zero qdisc drops.
Qdisc and kernel UDP counts can represent GSO/GRO aggregates. Retransmissions
are also normalized per delivered GiB, so a lower delivered rate cannot by
itself establish an improvement.

Kernel counters bracket the complete client command, including omit and the
finite probe drain, and are sampled sequentially outside the CPU interval.
Daemon CPU includes command startup/teardown and omit; it excludes application
and kernel-worker CPU. It is not a precisely aligned whole-host CPU/Gbit metric.

Fq socket pacing benefits eligible locally originated TCP. Forwarded traffic
without a local pacing socket is not guaranteed the same improvement. These
results do not establish Internet/WAN latency or native x86_64 performance.
A kernel without fq support retains the previous NAPI behavior.

## Validation and reproduction

The final Linux release suite passed 66 tests with two expected failures and
no unexpected failures or skips. The serial AddressSanitizer/UndefinedBehavior-
Sanitizer unit/crypto/fork suite passed 33 tests with two expected failures;
`ASAN_OPTIONS=detect_leaks=0` was used. Unit tests cover request attributes,
errors, interrupted/nonblocking calls, deadlines, malformed ACKs, origin and
sequence validation, descriptor cleanup and nonfatal NAPI fallback.

Actual native-kernel tests configured fq on a new down interface and verified
`flow_limit=6` and `limit=8`. Custom fq_codel qdiscs with the same and a different
explicit handle were preserved after `EEXIST`; the temporary namespace was
removed. Every production performance run verified actual NAPI flags, 20 us
GRO, qdisc parameters and queue length. All TUN write-error deltas were zero.

An existing UDP-gap fixture hit its old eight-second readiness deadline in
both a parallel and a serial ASan run. Only that bound was extended to twenty
seconds; authenticated UDP confirmation, full-size MTU, actual large sequence
gap, recovery and no-key-restart assertions remain. Two focused ASan runs, a
release run and the complete final serial suite passed. The exact cause of
individual earlier readiness timeouts was not isolated; no sanitizer defect
was reported. CI's TUN smoke now exercises the latency probe, but GitHub Actions
has not been run from this local checkout.

Reconstruct before from upstream `211e3dfaef32d8736962e25f0b096dad951b7104`
plus [the review snapshot](benchmarks/2026-11-04-review-final-source.patch) and
[the throughput delta](benchmarks/2026-11-04-tun-source.patch). Apply
[this incremental source delta](benchmarks/2026-11-04-tun-latency-source.patch)
for after. Reconstruction passed `git apply --check`; exact source hashes,
Meson options and executable hashes are in the raw data. Patches preserve
vendored-file line endings; `git apply --whitespace=nowarn` avoids those warnings.
No prebuilt release or VM image is added to the repository.

Run as root in an isolated Linux environment with TUN support, `iproute2`,
`iperf3` and `ping`, using the recorded source/build settings:

```sh
python3 test/network/tun_benchmark.py \
  --tinc "$PWD/build/src/tinc" --tincd "$PWD/build/src/tincd" \
  --seconds 8 --tun-napi --cpu-affinity 2 3 4 5 \
  --latency-ping --ping-cpu 0
```

Add `--reverse`, `--bandwidth 3G` or `--streams 4` for the corresponding cases.
Do not pass screening qdisc/queue overrides for the production comparison.
