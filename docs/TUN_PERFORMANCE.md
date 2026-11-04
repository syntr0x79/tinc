# TCP over TUN performance — 2026-11-04

The follow-up latency and retransmission work is recorded separately in
[TUN_LATENCY.md](TUN_LATENCY.md); measurements below retain this round's source.

This round measures application TCP through real Linux TUN interfaces on the
local ARM64 machine. It addresses UDP transport batching, receive-buffer caps
and the cost of delivering decrypted packets into the kernel TCP stack. The
repository contains source and measurements, without prebuilt releases.

## What the original regression establishes

The earlier comparison in [REVIEW_FIXES.md](REVIEW_FIXES.md) observed a roughly
20% single-stream TCP slowdown with user-space batching. Repeating the exact
archived executables with both the earlier and current benchmark harness did
not reproduce a stable penalty of that size. A crossover of sender and receiver
builds also failed to isolate a consistent ACK-side or data-side regression.

Consequently, the historical observations are retained, but they do not prove
one cause. In particular, it would be incorrect to attribute that entire
slowdown to delayed ACKs or to the unnecessary session reset found later. A
five-second run immediately after key setup is normally protected from that
reset by the ten-second restart guard.

User-space `sendmmsg` batching reduces system calls, but that alone does not
establish faster application TCP. The investigation therefore measured the
complete path and its receive-side costs.

## Confirmed constraints and selected changes

The daemon already requested a 1,048,576-byte UDP receive allowance, but normal
`SO_RCVBUF` configuration returned only 425,984 bytes on this Linux VM. Linux
returns an accounting value containing twice the requested allowance; the
request had been capped by `rmem_max=212992`. Successful configuration did not
mean the requested allowance had been granted.

The new socket helper reads the actual receive size and, only when capped,
tries `SO_RCVBUFFORCE` with the same configured value and existing privileges.
In the capability-enabled test environment this returned 2,097,152 bytes.
It changes no host-wide limits, requests no new privileges and does not enlarge
the configured allowance. Without permission or kernel support, the successful
normal setting remains usable. `UDPRcvBuf = 0` preserves the system default.
Size comparisons account for Linux's doubling without integer overflow.

Delivering every decrypted packet individually to an ordinary TUN also makes
the kernel process TCP and generate ACKs for small receive units. In screening,
NAPI with a verified 20-microsecond GRO flush timeout reduced the observed
ACK/data-record ratio from approximately 0.36 to 0.024 for a one-way TCP flow.
This reduces reverse-path packets, encryption and socket work; it is a measured
local observation rather than a universal ACK ratio.

The selected prototype combines receive-buffer handling, UDP segmentation and
aggregation, and this TUN receive configuration. Its two exploratory runs
delivered approximately 3.58–3.66 Gbit/s against 2.484–2.487 for the comparison
build. These screening samples selected the implementation for the final
matched comparison; they are not the final throughput result or evidence that
one component accounts for the whole difference.

## Final matched result

Medians of three eight-second application TCP measurements, Gbit/s. All runs
use the same ARM64 VM, pinned guest CPUs, TUN MTU 1400 and underlay MTU 1500.

| Direction/workload | Previous ordinary UDP | Previous sendmmsg | New offload + NAPI | Change vs ordinary |
|---|---:|---:|---:|---:|
| Forward, one TCP flow | 2.403 | 2.518 | 3.621 | +50.7% |
| Reverse, one TCP flow | 2.383 | 2.522 | 3.661 | +53.6% |
| Forward, four TCP flows | 2.508 | — | 3.587 | +43.1% |

Against the previous sendmmsg implementation, the new profile improved forward
and reverse medians by 43.8% and 45.2%. Forward run ranges were 2.381–2.486 for
previous ordinary UDP and 3.511–3.683 for the new profile; reverse ranges were
2.356–2.431 and 3.580–3.666 respectively.

An additional alternating comparison holds the new replay/buffer fixes and
NAPI TUN configuration constant: disabling both UDP offloads and batching gave
2.881 Gbit/s; enabling the new pipeline gave 3.631 (+26.0%). The new batch mode
is faster than its unbatched control on this workload. With ordinary TUN and
no NAPI request, the new default build measured 2.574 Gbit/s. The headline gain
therefore requires `IffNapi = yes`; the Linux client/server examples include it.

The higher saturation rate also comes with queueing: median forward TCP RTT
increased from 0.813 ms to 2.151 ms. Median retransmissions were 411 and 1308;
the new saturated runs showed TUN transmit-queue drops even when the daemon's
own queue and UDP receive-drop counters were zero. These are different delivered
rates at saturation, not a matched-rate latency comparison or a zero-loss result.
The profile targets bulk throughput; ordinary TUN remains selectable.

Mixed old/new peers transferred data in both directions. A single paced
application-UDP check offered 1 Gbit/s and delivered 986.5 Mbit/s with 1.350%
reported loss. A one-off four-flow check with 5 ms delay and configured 0.1%
loss per underlay direction delivered 667.0 Mbit/s. These load checks are not
statistical performance comparisons; offload can change the packet granularity
seen by netem. Namespace UDP counters also include the application's UDP socket.

[Raw repetitions and metadata](benchmarks/2026-11-04-tun-performance.json) contain
all final runs, actual features/buffers, binary hashes, retransmissions, queue
counters and scheduler snapshots.

## Wire and ownership safety

UDP GSO concatenates adjacent, equally sized, already encrypted SPTPS records
for the same socket and destination. Linux emits separate ordinary UDP
datagrams. IDs, nonce sequence numbers, ciphertext and authentication tags are
unchanged, and peers do not need a new wire format. IPv6 scope and flow fields
participate in destination matching. Aggregate and segment-count limits are
bounded; unsupported/path-specific sends fall back to individual datagrams.

The GRO reader checks ancillary-data bounds, source-address lengths and
truncation flags before splitting an aggregate. A short final segment is handled
individually. Each resulting record passes through the existing SPTPS MAC,
per-key budget and replay checks before application delivery. Source addresses
are copied per record because the existing handler can modify them. Dispatch
stops if a callback invalidates event watchers. Queue entries own their packet
and address bytes and identify nodes by ID rather than retained pointers.

On an authenticated forward sequence gap, SPTPS now advances its replay window
on the first valid record. The MAC and key budget are checked first. Previously
the library discarded four such records, and the caller could replace the whole
session after the restart guard expired. Old/duplicate records and forged tags
remain rejected, and the hard record limit per key still applies.

The rootless `udp_gap.py` fixture deliberately overflowed a small receive buffer:
1,024 records were sent while the receiver was stopped, seven were delivered
before a gap of 1,017 records. The archived build restarted SPTPS once and took
21.9 ms to deliver fresh traffic; the new build restarted it zero times and
took 0.6 ms. Those are single fixture observations, not a general throughput
or WAN recovery guarantee. The fixture waits beyond the restart guard and
asserts both actual packet loss and eventual fresh delivery.

## Feature selection and fallback

Linux builds default to `udp_batch_size=32` and `udp_offload=true`. On a kernel
without UDP segmentation support, the capability probe selects ordinary
`sendto` timing rather than retaining the old user-space queue. Setting
`-Dudp_offload=false` retains the earlier `sendmmsg` mode for comparison; that
mode alone is not the selected acceleration strategy. Other platforms retain
their existing transport path.

TUN NAPI remains opt-in through `IffNapi = yes`. It is attempted only for a
fresh, explicitly named native TUN, with root, kernel support and writable
sysfs. An exclusive creation flag prevents altering an existing interface.
The implementation verifies the attached interface and index, holds its sysfs
directory through attribute access, and confirms the 20-microsecond readback.
If configuration fails after creation, it closes its own new nonpersistent
device and reopens an ordinary nonblocking, close-on-exec TUN. Existing or
persistent interfaces, unavailable facilities and application-provided packet
FDs retain their ordinary setup. A failure of ordinary setup is still reported.

NAPI without the required timeout measured slower in screening, so an
incomplete optimization is rolled back. The short-record NEON prototype was
also rejected after its crypto microbenchmark measured roughly twice the cost
of the existing path. Sending the first packet or ACK earlier did not establish
a repeatable application-throughput benefit and was not adopted.

## Measurement and interpretation

The benchmark creates two temporary Linux network namespaces with a veth
underlay, one daemon and real TUN per namespace, and `iperf3` application
traffic. The environment is a Debian bookworm container in the local ARM64
Docker Desktop VM, using Linux 6.12.76-linuxkit and iperf 3.12. TUN MTU is 1400,
underlay MTU 1500, SPTPS is enabled and compression is disabled. Builds use
matching GCC 12.2 release settings. Keys and
PMTU are warmed and the requested transport is verified before measurement.
Final primary runs record eight seconds after a one-second iperf omit period.
The previous sendto, previous sendmmsg and current offload/NAPI configurations
each run three times per direction with rotating order. All four processes use
the same fixed guest CPUs (2, 3, 4, 5). Separate checks compare current batch 1
against 32, four TCP flows, and the current build with an ordinary TUN. No
compilation or profiling runs concurrently with measurement.

Use the same binaries, options, direction and stream count when comparing
variants. `--peer-tincd` tests asymmetric endpoints; `--reverse` reverses the
application direction; `--streams 4` checks several flows. `--tun-napi` requests
and verifies the native TUN setting. Optional `--cpu-affinity A B C D` assigns
distinct available guest CPUs to the two daemons, client and server. Actual
affinity, scheduler counters, binary hashes, tool versions and VM resources are
recorded. CPU pinning controls guest placement, not the host's physical CPU or
other workloads.

```sh
python3 test/network/tun_benchmark.py \
  --tinc "$PWD/build/src/tinc" --tincd "$PWD/build/src/tincd" \
  --seconds 8 --tun-napi
```

Run as root in an isolated Linux test environment with TUN support, `iproute2`
and `iperf3`. Namespace setup, command deadlines and cleanup are bounded. The
ordinary-TUN comparison omits `--tun-napi`; transmit batching/offload settings
belong to the build configuration and must also be recorded explicitly.

Kernel UDP counters and interface/TUN errors help distinguish receive drops
from the application's congestion response. Queue-local zero drops do not mean
zero kernel drops. GSO system-call counts are aggregates; `gso_packets` counts
their logical wire records. GRO calls/aggregates likewise differ from delivered
application packets. Counter deltas bracket the entire client command,
including its omit period, and are sampled sequentially outside the CPU
interval. Cumulative snapshots additionally include setup and the separate
warm-up transfer; they must not be confused with those deltas.

Daemon CPU covers the full client command, including the omitted second and
startup/teardown, whereas reported iperf throughput excludes omit. These values
also exclude iperf and kernel worker CPU; NAPI can change where kernel work is
accounted. They must not be presented as an exactly aligned total CPU-per-Gbit
improvement. The final
matched measurements must be assessed with their raw repetitions, loss,
retransmissions and actual enabled features; local VM rates do not establish
Internet VPN throughput.

## Validation and source reconstruction

The final privileged Linux ARM64 release suite passed 65 tests with two expected
failures and no unexpected failures or skips. This includes actual namespace,
TAP/raw-socket and compression-validation tests. The local test image needed
`ping` and `arping`; an inherited unsupported-compression fixture also needed
initialization, foreground mode and captured stderr to test its intended error.

With offload disabled, all 30 selected unit/crypto/fork tests passed with two
expected failures. AddressSanitizer/UndefinedBehaviorSanitizer passed all 32
selected tests with two expected failures. Offload tests validate actual IPv4
and IPv6 datagram boundaries with GRO both off and on, plus unsupported kernels,
partial sends, interruption/backpressure, malformed/truncated ancillary data,
mixed plain/aggregated receive batches and callback invalidation. NAPI tests
cover eligible setup and rollback/permission/old-kernel/existing-interface paths.

Reconstruct the before source from upstream
`211e3dfaef32d8736962e25f0b096dad951b7104` plus the existing
[before snapshot](benchmarks/2026-11-04-review-final-source.patch). The after
source additionally applies [this source delta](benchmarks/2026-11-04-tun-source.patch).
The delta includes new source files, Meson configuration and tests. Reconstruction
passed `git apply --check`; hashes and exact build profiles are in the raw JSON.
The patches preserve vendored-file line endings.

Use GCC 12.2, release `-O3`, SPTPS-only and identical disabled compression/library
options as recorded. Before builds select `-Dudp_batch_size=1` or `32`. After
builds select `-Dudp_batch_size=32 -Dudp_offload=true`; the unbatched after control
uses `-Dudp_batch_size=1 -Dudp_offload=false`. Run the current benchmark harness
against each binary, adding `--tun-napi` only for the selected after profile.

No prebuilt release is included. Native x86_64 speed is unmeasured in this round.
The added CI checks have not been executed through GitHub Actions from this
local checkout.
