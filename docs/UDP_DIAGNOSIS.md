# UDP loss diagnosis and corrected ARM64 measurements — 2026-11-04

The large forward UDP loss was dominated by the measurement application,
iperf3 3.16. Repeating the tests with iperf3 3.18 removed that bottleneck while
using **the same VPN executable**. This is a measurement-tool correction,
not a new VPN production-code speedup.

The series contains 42 trials: 18 paired UDP measurements, 15 fresh TCP
retention measurements and nine same-VM legacy TCP controls. The VPN source
under `src/` is byte-identical to the before snapshot.
One `tincd` binary was used throughout; its SHA-256 starts `b7b18c47648e`.
Complete binary/source hashes, tool provenance and individual results are in
[the raw data](benchmarks/2026-11-04-udp-diagnosis.json).

## Where the loss occurred

The previous short checks in [TUN_LATENCY.md](TUN_LATENCY.md) delivered about
370–377 Mbit/s at a 1 Gbit/s target and reported roughly 63% loss. Their socket
snapshots were taken before and after transfer, when the application's UDP data
socket did not exist. They showed the VPN socket's 2 MiB allowance, not the
application's much smaller receive allowance.

The new diagnostic samples run during transfer, near client start +2 seconds.
They retain raw `ss` output and `/proc/<pid>/net/udp{,6}`, and map socket inodes
to actual process file descriptors. This separates iperf's data socket from
`tincd`'s transport socket rather than assigning all namespace UDP errors to VPN.

| Forward target, iperf 3.16 | App socket drops near +2s | VPN socket drops near +2s |
|---|---:|---:|
| 1 Gbit/s | 129,932 | 3 |
| 2 Gbit/s | 333,455 | 2 |

These are medians of cumulative, socket-local counts at the sample time,
**not** eight-second loss totals. The samples identify the dominant drop
location; they are not an independently aligned wire-loss percentage.
The 1 Gbit/s application queue's median accounted occupancy was 214,272 bytes
against a 212,992-byte receive allowance. Accounted queue memory includes
kernel bookkeeping and must not be interpreted as payload bytes.

With iperf 3.18, the corresponding median application-socket drop sample was
zero at 1 Gbit/s and 828 at 2 Gbit/s. The application receive allowance remained
212,992 bytes at both endpoints: there was no larger-buffer workaround in the
formal comparison. At 1 Gbit/s forward, reported sender CPU fell from 98.7% to
18.2%, and receiver CPU from 78.6% to 17.1%. These are iperf's application CPU
statistics, not whole-host CPU-per-Gbit measurements.

## Why changing the tool matters

Upstream fixed two relevant CPU problems in the 3.18 release:

- [PR 1708](https://github.com/esnet/iperf/pull/1708) removes an obsolete UDP
  listener from the server's descriptor set, avoiding unnecessary receiver work.
- [PR 1743](https://github.com/esnet/iperf/pull/1743) makes rate-limited sending
  wait between sends instead of spinning. The problem was introduced with the
  threaded sending path; the old sender could consume a core while throttled.

The [3.18 release notes](https://github.com/esnet/iperf/releases/tag/3.18) also
include [PR 1379](https://github.com/esnet/iperf/pull/1379), which corrects UDP
send accounting when an interrupted/nonblocking send transmits no data.
Therefore this comparison changes CPU behavior, pacing and accounting together.
It does not isolate the contribution of one patch, and the before/after loss
percentages must not be represented as a VPN algorithm improvement.

Control checks support the diagnosis. With iperf 3.16, direct veth traffic
without VPN delivered 916.2 Mbit/s with 8.35% loss at the 1 Gbit/s target.
Requesting a 200 KiB application buffer, verified as 409,600 effective bytes,
delivered 960.2 Mbit/s with 3.97% loss. Direct iperf 3.18 with default buffers
delivered 1,000.0 Mbit/s and reported no loss in that single check.

Disabling the VPN's TUN NAPI profile while retaining iperf 3.16 still delivered
only 400.3 Mbit/s with 59.95% loss. That rejects NAPI as the dominant explanation
for this particular large loss. These controls are exploratory single runs,
not statistical before/after performance claims.

## Matched UDP results

Every cell below compares **iperf 3.16 → 3.18**, with unchanged VPN code and
settings. Values are medians of three eight-second trials. UDP payloads were
1,200 bytes; the first second of each measured command was omitted.

| Target and direction | Received Mbit/s | Reported loss % |
|---|---:|---:|
| 1 Gbit/s forward | 382.8 → 999.2 | 61.6873 → 0.0714 |
| 1 Gbit/s reverse | 999.6 → 999.4 | 0.0450 → 0.0582 |
| 2 Gbit/s forward | 391.2 → 1,994.0 | 80.4457 → 0.2927 |

Reverse UDP was already near the offered rate; it did not improve. Its small
median loss increase is retained rather than hidden. Forward loss is also not
universally zero: with 3.18 it ranged from 0.0068% to 0.3470% at 1 Gbit/s and
from 0.0784% to 1.4080% at 2 Gbit/s. Actual rates, intervals and loss counts are
retained; a target rate is not a strict shaper.

Some corrected runs still show TUN transmit drops and UDP receive errors.
The median namespace receive-buffer-error count at 2 Gbit/s was 1,784, and the
median TUN transmit-drop count was 3,207. Both include the omitted interval;
they cannot be equated directly to the reported eight-second application loss.
The daemon's own queue-drop medians were zero. These results establish that
the previous 61–80% loss was not the VPN's demonstrated transport capacity;
they do not establish loss-free UDP at every load or on every kernel.

## TCP retention with the corrected tool

Fresh iperf 3.18 results, three eight-second trials per case, using the same
VPN binary and the existing FQ/NAPI profile:

| Workload | Received Gbit/s | Sender TCP RTT ms | ICMP p95 ms | Retransmissions |
|---|---:|---:|---:|---:|
| Saturated forward | 3.539 | 1.731 | 3.620 | 0 |
| Saturated reverse | 3.544 | 1.818 | 2.803 | 11 |
| Four forward TCP streams | 3.499 | 2.750 | 4.260 | 742 |
| 3 Gbit/s target, forward | 3.000 | 0.508 | 0.775 | 1 |
| 3 Gbit/s target, reverse | 3.000 | 0.518 | 0.608 | 0 |

The observed throughput remains about 3.5 Gbit/s. Residual retransmissions and
probe loss remain under saturation; the four-flow median probe loss was 0.219%.
The four-flow retransmission count must not be compared directly with the
previous report's historical 522 as if this were a paired source change.
The current run uses another tool version and another VM run.

The earlier paced TCP measurements used affected iperf 3.16. They remain
historical observations of that application workload, not like-for-like
measurements of the corrected pacing implementation. This round does not
retroactively prove every previous latency percentage or a new VPN speedup.

### Same-VM legacy TCP controls

Nine additional unpaced TCP controls with iperf 3.16 were collected immediately
after the main 33 trials. These controls use the same current VM and VPN binary;
they were not alternated with the 3.18 TCP runs. Unpaced TCP is outside the
known rate-limited sender and UDP-receiver risk guarded by the harness.

| Workload | Received Gbit/s, 3.16 → 3.18 | TCP RTT ms | Retransmissions |
|---|---:|---:|---:|
| Saturated forward | 3.568 → 3.539 | 2.300 → 1.731 | 55 → 0 |
| Saturated reverse | 3.526 → 3.544 | 1.883 → 1.818 | 16 → 11 |
| Four forward TCP streams | 3.506 → 3.499 | 3.167 → 2.750 | 865 → 742 |

All median throughput differences are approximately 0.8% or less. The four-flow retransmission
count is 865 with the current 3.16 control, versus 742 with 3.18; the historical
522 belongs to another run. This supports retention of the observed TCP level,
without attributing run/tool variation to an unchanged VPN executable or
claiming a new production-code speedup.

## Reproduction and safeguards

The local machine is ARM64, using an Apple VZ Ubuntu 24.04 VM with six guest
CPUs, 2 GiB RAM and Linux 6.8.0-147-generic. This is hardware virtualization,
not CPU emulation. The VPN build is release `-O3`, SPTPS-only, with the previous
GSO/GRO configuration. Both UDP tools use the same VPN executable, MTU 1400,
underlay MTU 1500, NAPI GRO 20 us, fq `flow_limit=6` and scheduler `limit=8`.
No global sysctl, application-buffer or CPU policy was changed between tools.

Guest CPUs remain daemon A 2, daemon B 3, application client 4 and server 5;
TCP's ICMP probe uses 0. UDP tool order alternates per repetition. Builds,
profiling and other test workloads are stopped during measurements. Guest
pinning does not control physical host-CPU placement. The live UDP sampler is
bounded and identical for both tools, but adds diagnostic overhead.

The repository now records the resolved iperf executable, SHA-256 and version,
actual application buffers, live socket ownership/queues/drops, and logical
VPN send/receive counters. The latter include probes, are sampled sequentially
and precede authentication/application delivery; they are not alone proof of
zero end-to-end loss.

The benchmark rejects known-risk upstream 3.16/3.17.x for UDP or rate-limited
TCP before creating namespaces. `--allow-affected-iperf` permits explicit
diagnostics or verified vendor backports, and records the version risk and
override. Unpaced TCP remains allowed. An explicitly requested pacing-timer
control is checked against that executable's CLI, not assumed from its version.
Five pure Python regression tests cover version boundaries, override visibility,
early refusal, optional CLI checks and inode-based attribution.

The five tests passed directly and through the registered Meson target on
Linux. The actual 3.16 CLI was also refused before namespace setup. Production
sources were compared byte-for-byte: all 228 files under `src/` match the before
snapshot. No C code changed, so the earlier C sanitizer suite was not rerun in
this round. All 42 measurements verified the same VPN binary and actual
NAPI/GRO/qdisc parameters, with zero TUN write-error deltas.

The source chain is upstream `211e3dfaef32d8736962e25f0b096dad951b7104`, then
the review, throughput and latency snapshots linked by the earlier reports.
The [new source delta](benchmarks/2026-11-04-udp-diagnosis-source.patch) changes
only the benchmark, its Python regression test and Meson test registration.
Reconstruction passed `git apply --check`; source/tool/binary hashes and build
options are in the raw data. The previous raw measurements are preserved.

Use a fixed, installed iperf executable in PATH for both client and server;
the private 3.18 source checksum and build options are retained in the raw data.
No release binary or VM image is added to the repository. Remaining UDP loss,
forwarded/NAT traffic, Internet paths and native x86_64 performance are not
covered by a zero-loss or universal-throughput guarantee.
