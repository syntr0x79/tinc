# ARM64 client-to-gateway validation — 2026-11-04

The [TUN queue follow-up](GATEWAY_TUN_QUEUE.md) confirms kernel ring overflow
and retains the original packet budget after larger-budget prototypes failed
the combined performance/loss checks. The measurements below are preserved.

This round tests a client sending traffic through a tinc gateway to a separate
application endpoint. It found two correctness defects: TCP MSS option parsing
and simultaneous initial SPTPS requests. Both fixes have focused regressions.
The throughput measurements characterize this gateway topology; they are not
a new VPN algorithm speedup or a measurement of a public Internet connection.

## Topology and path checks

Three disposable Linux network namespaces contain the client, gateway and
external endpoint. Two real daemons authenticate and encrypt traffic over IPv4
UDP, with real kernel TUN interfaces. The application server is external to the
VPN, rather than running on a VPN endpoint.

- IPv4 uses gateway SNAT. The external endpoint has no route to the overlay;
  its accepted application connection must originate from the gateway address.
- IPv6 is routed without NAT, with an explicit return route through the gateway.
  The application server must observe the client's original IPv6 address.
- IPv4 firewall rules on the transport underlay permit tinc and related
  traffic, and block plaintext IPv4 forwarding through that interface. The
  configured route and daemon-pause control prove the IPv6 application path.
  Pausing only the gateway daemon makes the external ping fail; resuming it
  restores delivery, for both address families.
- External MTU 1280 checks require a gateway-generated IPv4 Fragmentation Needed
  or IPv6 Packet Too Big, advertising 1280. Gateway send and client receive ICMP
  counters must both increase. A local `message too long` is insufficient.
  Small and full-path-size probes, followed by TCP transfer, must also succeed.

All network configuration, forwarding and NAT are confined to the disposable
namespaces. The benchmark handles SIGTERM by unwinding through cleanup; a paused
daemon is resumed even when a probe is interrupted. Five pure regression tests
check PMTU proof rejection, path isolation and real signal cleanup.

## Correctness fixes

`clamp_mss()` previously checked the length of the first TCP option when it
encountered a later MSS option. Valid MSS options after NOP, SACK or timestamps
could be skipped. A malformed late MSS could instead cause payload bytes to be
rewritten. The length check now uses the current option's offset. A rootless
test sends complete IPv4/IPv6 TCP packets through two real daemons, checking
the entire delivered packet and its checksums in both directions. Before the
fix, 20 of 44 cases failed; the corrected parser passes all 44.

The sanitizer UDP recovery test also exposed crossed initial key requests.
Both peers could start as initiators, then replace their sessions with responder
sessions after receiving the other request. TCP fallback carried packets while
authenticated UDP never became ready. This was a startup failure before the
test's intentional loss injection, not a successful UDP recovery test.

The handler now preserves the lexicographically smaller peer's initial
initiator context during this collision. The condition is limited to initial
KEX before input/output keys exist; later handshakes and established sessions
still accept a peer restart. The winning peer does not resend or reset its KEX.
A deterministic test queues both initial requests before delivering either,
using the real request parser, SPTPS signatures and encrypted application
records. Both crossed delivery orders fail with the old handler and pass with
the fix. Four controls cover each one-sided initiator and peer restart during
SIG or after establishment; all six cases pass with the correction.

The final ARM64 release suite reports 70 successful targets and two expected
failures, with no unexpected failures, skips or timeouts. The serial
AddressSanitizer/UndefinedBehaviorSanitizer unit/crypto/fork suite reports 37
successful targets and two expected failures. Leak detection is disabled for
this sanitizer run; its exact environment is retained in the raw data.
The unchanged UDP gap fixture now passes both independently and in that suite.
Its two original readiness failures and the focused before/after logs are
preserved rather than omitted from the results.

## Measurements

All 24 primary measurements use the same final executable, SHA-256
`e5accd0f19f7edabd863b297e0c7b36bcc986a538eabde378dd5159ec44b2780`.
Each case uses three eight-second trials, omitting the first second. TCP uses
one saturated stream with a separate 50 Hz ICMP probe. UDP offers 1 Gbit/s with
1,200-byte application payloads and default socket buffers. Forward means client
to external endpoint; reverse means the opposite direction. Brackets show the
minimum and maximum, with the median outside brackets.

| TCP path | Received Gbit/s | Sender RTT ms | ICMP p95 ms | Retransmissions |
|---|---:|---:|---:|---:|
| IPv4 forward | 3.409 [3.389–3.455] | 1.704 | 4.030 | 16 [0–66] |
| IPv4 reverse | 3.519 [3.508–3.529] | 2.888 | 3.520 | 357 [341–620] |
| IPv6 forward | 3.412 [3.402–3.447] | 2.263 | 4.068 | 4 [2–102] |
| IPv6 reverse | 3.444 [3.396–3.454] | 2.640 | 3.550 | 777 [81–945] |

| UDP path, 1 Gbit/s target | Received Gbit/s | Reported loss % |
|---|---:|---:|
| IPv4 forward | 0.9996 [0.9993–1.0000] | 0.04092 [0.00000–0.04776] |
| IPv4 reverse | 0.9997 [0.9989–1.0000] | 0.03036 [0.00000–0.10728] |
| IPv6 forward | 0.9999 [0.9999–0.9999] | 0.00180 [0.00072–0.00264] |
| IPv6 reverse | 0.9995 [0.9788–1.0000] | 0.05100 [0.00348–2.11934] |

The third reverse IPv6 UDP trial is an important outlier, not discarded noise:
978.8 Mbit/s and 2.11934% reported loss. Its full-command counters include 11,127
gateway TUN TX drops, 5,401 client IPv6 UDP receive-buffer errors and 50 client
IPv4 UDP receive-buffer errors. Those differently timed counters identify
additional drop locations, but must not be added together and equated with the
8-second application's 17,662 missing datagrams.

Reverse saturated TCP also remains a priority: median gateway TUN TX-drop deltas
are 572 for IPv4 and 910 for IPv6, while gateway FQ-drop deltas are zero. Forward
TCP instead has median client FQ-drop deltas of 89 and 57. The distinct counters
and windows do not establish one specific kernel failure branch. Profiling the
gateway TUN transmit path and its queue/backpressure is the next optimization
target; the present fixes address correctness, without changing queue limits.

All final trials have zero daemon queue drops, hard UDP send errors, invalid
GRO packets and TUN write-error deltas. This does not imply zero kernel loss.
TCP ICMP probe loss ranged from zero to 0.437637% over the full probe commands;
each case's median was zero. UDP trials have no latency probe, so their missing
latency values are unavailable rather than zero.

The machine is an Apple M3 Pro ARM64 host using native Apple VZ virtualization,
Ubuntu 24.04, Linux 6.8.0-147-generic, six guest CPUs and 2 GiB RAM. The release
VPN uses `-O3`, nolegacy, UDP batch32 and GSO/GRO. A private installed iperf3 3.18
is selected for both application processes; the known affected system 3.16 is
not used. Build flags, source manifests, executable hashes and tool provenance
are retained in the raw data.

TUN MTU is 1400 and the normal external/underlay MTU is 1500. Both TUNs explicitly
request NAPI with GRO 20 us; actual flags and FQ `flow_limit=6`, `limit=8` are
checked in the recorded kernel state. These limits count kernel queue entries,
which can contain multiple segmented packets. Daemons use guest CPUs 2/3,
application client/server 4/5 and ping 0. Builds and other test workloads stop
during the serial measurement series. Guest affinity does not fix host physical
CPU placement or clock speed.

ICMP percentiles are computed within each trial's measured time window and then
summarized across trials. Probe loss uses the entire finite ping command,
including the omitted second and reply drain. Kernel/daemon counter windows
also include the omitted interval and sequential snapshots; they must not be
equated with the application's measured UDP loss. NAT rule counters count the
first packet of tracked flows, not all transmitted bytes.

## Reproduction and limits

Run inside an isolated Linux ARM64 test machine, using locally compiled
`tinc`/`tincd` and a fixed iperf3 >=3.18 executable in PATH:

```sh
sudo env PATH=/opt/iperf318/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  python3 test/network/gateway_benchmark.py \
  --tinc /path/to/build/src/tinc --tincd /path/to/build/src/tincd \
  --seconds 8 --cpu-affinity 2 3 4 5 --tun-napi \
  --latency-ping --ping-cpu 0
```

Add `--ipv6` or `--reverse` for the other cases. For UDP, use
`--udp --bandwidth 1G --packet-length 1200`. The focused path controls are
`--verify-path` and `--external-mtu 1280`.

This covers one client, one application stream and one Linux kernel in a
laboratory. It does not establish multi-client fairness, physical WAN behavior,
native x86_64 performance or loss-free forwarding at arbitrary offered rates.
The earlier endpoint results remain in [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md);
they use a different topology and are not a paired comparison for these fixes.

The [raw measurements and validation evidence](benchmarks/2026-11-04-gateway-validation.json)
retain every final trial, six final functional smokes, the preliminary runs,
failed pre-fix tests and final successful checks. The interrupted preliminary
matrix is labelled separately and excluded from final summary statistics.
The [production/test source delta](benchmarks/2026-11-04-gateway-source.patch)
follows the previous four source snapshots from upstream
`211e3dfaef32d8736962e25f0b096dad951b7104`. All five patches pass application
checks, and reconstruction matches all 228 production files plus the relevant
build/test files (237 files compared). Only `route.c` and `protocol_key.c`
changed under `src/` in this round. No compiled binary or VM image is added to
the repository. All test namespaces were removed; the task's ARM64 VM was
stopped and deleted after collecting the results.
