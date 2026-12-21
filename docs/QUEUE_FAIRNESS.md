# ARM64 UDP receive fairness investigation

All three experimental queue changes were rejected and reverted. Production retains
the original 32-packet device budget and existing GRO reader. This investigation
does not establish another VPN throughput improvement. The separate
[flat Ethernet profiles](LINUX_MESH.md) use the existing switch/TAP mode.

## Observed receive asymmetry

A separate diagnostic build counted actual packet callbacks per GRO receive
invocation. A first aggregate is handled alone, but a first ordinary datagram
allows eight follow-up messages, each potentially aggregated. In one reverse
TCP diagnostic the client handled up to **257 records in one invocation**;
197 invocations exceeded 128 records during the counter window. The reverse
UDP diagnostic had no invocations above 32 during that window. Instrumented
runs are excluded from the performance comparisons.

This establishes a work-budget asymmetry, rather than proving it is the cause
of every TUN drop. The earlier kernel full-ring diagnosis and rejected larger
device budgets remain in [GATEWAY_TUN_QUEUE.md](GATEWAY_TUN_QUEUE.md).

## One follow-up instead of eight

The first prototype left unread datagrams in the socket and fetched only one
follow-up after a plain first datagram. It passed its functional offload test,
including subsequent delivery of unread messages. Two matched pairs per
workload, with opposite order in the second pair, gave 16 eight-second trials.
The table contains separate before/after medians, not median paired changes.

| Workload | Baseline | Rejected prototype |
|---|---:|---:|
| TCP4 forward, Gbit/s | 3.5371 | 3.5319 |
| TCP4 forward retransmissions | 0 | 172 |
| TCP4 forward ICMP p95, ms | 3.518 | 3.606 |
| TCP4 reverse, Gbit/s | 3.5005 | 3.5691 |
| TCP4 reverse retransmissions | 365.5 | 64 |
| TCP4 reverse gateway TUN TX drops | 861.5 | 0 |
| UDP4 reverse loss, % | 0.03996 | 0.35885 |
| UDP6 reverse loss, % | 0 | 0 |

Reverse TCP improved, while forward retransmissions and reverse IPv4 UDP loss
worsened. The worst prototype UDP4 trial lost 0.71769%. These mixed results do
not justify changing production defaults.

[Complete rejected-prototype evidence](benchmarks/arm64-queue-fairness-rejected-one.json.gz)
contains raw trials, source patches, diagnostics, build configuration, executable
fingerprints and execution-order proofs.

## Retain the received tail and yield between 32-record chunks

The second prototype kept the eight-message receive batch, owned any remaining
bytes per listening socket, and dispatched at most 32 records per invocation.
A Linux deferred-I/O FIFO gave real readiness events a turn before continuing
the retained data, including when no newer datagram arrived. Cancellation ran
before watcher deletion; buffers and address copies survived callback mutation.
No cryptographic or wire-format changes were made.

An earlier timer-based continuation was superseded before measurement because
wall-clock changes could delay queued data. The measured prototype used the
deferred FIFO and restored the generic timer implementation. Unit coverage
included partial aggregates, sender addresses, order, descriptor reuse,
callback cancellation/free, FIFO fairness, backward clock movement, and TUN
service between chunks. Release tests and ASan/UBSan checks established
correctness, not a speed improvement.

Another 16-trial balanced screen used the same four workloads. Its baseline
samples belong to this screen and must not be pooled with the previous one.

| Workload | Baseline | Rejected prototype |
|---|---:|---:|
| TCP4 forward, Gbit/s | 3.5695 | 3.5278 |
| TCP4 forward retransmissions | 24 | 49 |
| TCP4 forward ICMP p95, ms | 4.039 | 3.562 |
| TCP4 reverse, Gbit/s | 3.5680 | 3.5347 |
| TCP4 reverse retransmissions | 125 | 144.5 |
| TCP4 reverse ICMP p95, ms | 3.476 | 3.485 |
| TCP4 reverse ICMP p99, ms | 3.721 | 4.978 |
| UDP4 reverse loss, % | 0.00966 | 0.54238 |
| UDP4 reverse gateway TUN TX drops | 113.5 | 2412.5 |
| UDP6 reverse loss, % | 0.09918 | 0.00114 |

Forward TCP throughput decreased in both matched pairs. Reverse TCP latency
tails and UDP4 loss worsened; the worst UDP4 prototype trial lost 1.08476%.
The UDP6 improvement therefore does not establish an overall improvement.
TCP daemon CPU remained about 1.93 cores; UDP4 increased from 0.917 to 0.946.

[Complete deferred-prototype evidence](benchmarks/arm64-queue-fairness-rejected-deferred.json.gz)
contains the raw trials, paired changes and ranges, source snapshots, validation
logs and order/binary proofs. The
[unmeasured timer preliminary evidence](benchmarks/arm64-queue-fairness-timer-preliminary.json.gz)
is kept separately and contributes no performance samples.

## Authenticated control datagrams before data aggregates

After adding six-second idle maintenance, an original-baseline versus NAT-only
preservation matrix was stopped after 68 successful trials and one interrupted
trial. IPv6 forward UDP loss was higher in all three completed pairs; this
prevented a claim that default-workload UDP loss had been preserved. The
[interim evidence](benchmarks/arm64-nat-interim-controls.json.gz) retains the
planned 96-trial matrix, actual prefix, failed partial output and cleanup.
It is explicitly incomplete, not a completed final comparison.

One hypothesis was that a small service datagram received first could trigger
the eight-message follow-up path and create a data burst. A third prototype
yielded before that additional read only after an accepted control record from
an already-established SPTPS session. Application packets retained bulk batching.
It finished every already-read message and aggregate and kept watcher
invalidation priority. Seven packet-handler cases and the offload tests passed,
as did ASan/UBSan. No cryptographic acceptance or wire format changed.

This screen compares **NAT-only against NAT plus the rejected control-yield
prototype**, rather than the original baseline. Two balanced pairs for each
of TCP4 forward/reverse, UDP4 reverse and UDP6 forward give another 16 trials.

| Workload | NAT-only reference | Rejected control yield |
|---|---:|---:|
| TCP4 forward, Gbit/s | 3.5491 | 3.5533 |
| TCP4 forward retransmissions | 16 | 40 |
| TCP4 forward ICMP p95, ms | 3.146 | 4.081 |
| TCP4 reverse, Gbit/s | 3.5672 | 3.5582 |
| TCP4 reverse retransmissions | 64.5 | 68.5 |
| UDP4 reverse loss, % | 0.01944 | 0.41861 |
| UDP6 forward loss, % | 0 | 0.03264 |

The worst prototype UDP4 trial lost 0.83721%; the UDP6 worst case was 0.06528%.
The hypothesis was not established as a sufficient explanation or a reliable
fix. The [complete control-yield evidence](benchmarks/arm64-queue-fairness-rejected-control.json.gz)
retains all trials, paired statistics and tests; this implementation was reverted.

A separate 14-second instrumented NAT-only UDP6 forward run found just two
receive callbacks above 32 records during the counter window. The cumulative
maximum of 197 was already present before that window, during warmup, and is
not a measured-window maximum. Wider kernel snapshots also contained 1413
sender TUN drops and 1936 external-namespace UDP6 receive-buffer errors, with
no VPN-side namespace UDP4 errors. These counters cover different boundaries
from iperf loss and must not be added to claim an exact measured loss count.
The evidence does not attribute all losses to large GRO callbacks or keepalives.

## Separate timing and application-buffer diagnostics

A separate instrumented NAT-only build measured whole TUN/UDP callbacks,
keepalive-handler work and service gaps while TUN was already known to remain
readable. It used monotonic wall time and thread CPU time. The ordinary
`try_udp` implementation remained byte-identical; only calls from the keepalive
handler were timed. Instrumentation is not part of production.

One 20-second UDP6 forward trial at an offered 1 Gbit/s did **not** reproduce
measured application loss. After resetting the timing windows, the maximum
keepalive-handler wall times were 4.459 us on the client and 17.125 us on the
gateway. Maximum TUN callback times were 515.500 / 37.959 us, and maximum UDP
callback times were 44.625 / 434.958 us. The client's maximum qualified pending
TUN service gap was 36.459 us; the gateway had no new qualified gaps. Neither
node recorded an event of at least 1 ms or a clock/poll error. These observations
do not explain the losses in other trials. The wider counter window contained
624 external UDP6 receive-buffer errors despite zero measured iperf loss,
illustrating why those windows must remain separate.

Four further trials compared application socket buffers with the **same
unchanged NAT-only VPN executable** in both variants. Each used UDP6 forward,
1200-byte payloads, 1 Gbit/s offered rate and 14 measured seconds after one
omitted second. The second matched pair reversed execution order. Requesting
`--socket-buffer 1M` changed both applications' reported receive/send buffers
from 212,992 to 2,097,152 bytes.

| Matched pair | Default application loss, % | Larger-buffer loss, % | Client TUN drops, default / larger | External UDP6 buffer errors, default / larger |
|---|---:|---:|---:|---:|
| 1 | 0.02880 | 0.04855 | 252 / 708 | 168 / 0 |
| 2 | 0.06713 | 0.13481 | 507 / 2033 | 472 / 0 |

TUN and namespace error columns cover wider kernel-snapshot windows, rather
than the measured application interval. Gateway TUN drops and VPN-namespace
UDP4 receive-buffer errors were zero in all four trials. Increasing application
buffers removed the observed external socket errors but did not remove source
TUN drops or improve end-to-end loss. Both application socket directions were
changed together, so this does not isolate a receive-buffer effect. It is a
workload diagnostic, not a before/after VPN optimization result.

Only the task-owned guest's `rmem_max` and `wmem_max` were temporarily raised
from 212,992 to 1,048,576 for this control, identically for both variants. Defaults
remained unchanged. Both limits were restored and read back; namespaces and
test processes were removed. Inspection of the installed iperf3 3.18 Linux
source also showed that its deprecated `--pacing-timer` option did not control
the active sender pacing path, so changing it was not used as a smoothing fix.

[Timing and workload-control evidence](benchmarks/arm64-nat-loss-diagnostics.json.gz)
retains all raw runs, instrumentation, installed-source excerpts, buffer
readbacks, order/hash checks and restoration records. Loss attribution remains
incomplete; no new queue or buffer setting is enabled by these diagnostics.

All 91 saved Meson options match between the original and NAT-only release
builds, including optimization, hardening and feature settings. Exact compiler
and linker argument lists were not exported before removing the guest. The
executables differ in size; saved options alone do not establish the reason.
The archive records this reproducibility limit instead of supplying reconstructed
arguments as if they had been observed.

## Method and limits

All screens ran serially in one native Apple VZ ARM64 Ubuntu 24.04 VM on an
Apple M3 Pro, with Linux 6.8.0-147-generic, GCC 13.3, six guest CPUs and 2 GiB RAM.
The original baseline source was commit `03bfd922c1749b27769a3e3a5680efde64d45af0`;
the third screen's reference adds the NAT-only keepalive change.
Each candidate used identical release Meson options, nolegacy, UDP batch 32 and
GSO/GRO. Baseline and candidate binary hashes were pinned throughout each
series; both used the same installed iperf3 3.18. Builds, tracing and correctness
tests stopped during throughput measurements.

The client, VPN gateway and external application endpoint occupied isolated
namespaces. IPv4 used SNAT; IPv6 used routing. TUN MTU was 1400, with verified
NAPI/GRO 20 us, fq flow limit 6 and scheduler limit 8. Daemons used CPUs 2/3,
application processes 4/5, and TCP's 50 Hz ICMP probe CPU 0. Each measured
interval was eight seconds after omitting one. UDP offered 1 Gbit/s with
1200-byte payloads and no latency probe. Each workload ran baseline first once
and candidate first once. Actual order, nonoverlap and executable identity
checks passed for all three screens.

Iperf loss, throughput and retransmission windows differ from kernel counter
and CPU windows, which include startup/omitted time and sequential snapshots.
Namespace UDP receive-buffer errors include both VPN and application sockets;
they do not by themselves identify an underlay loss. Do not add TUN drops to
socket errors or equate them with measured application loss. ICMP percentiles
are summarized per trial, not pooled.

These are short screening experiments with two pairs per workload, one client
and no physical WAN. They justify rejecting the observed regressions; they do
not measure large-mesh behavior or native x86_64 performance. The optional
mixed TCP/UDP benchmark harness passed functional smokes, but its four smokes
are not an A/B performance comparison of any rejected prototype.
