# Review fixes and controlled comparisons — 2026-11-04

This is the previous review round. The subsequent investigation and revised
Linux defaults are in [TUN_PERFORMANCE.md](TUN_PERFORMANCE.md).
Follow-up pacing and latency measurements are in [TUN_LATENCY.md](TUN_LATENCY.md).

Linux ARM64 is the measured target. All binaries are temporary test artifacts;
the repository contains source, examples, tests and measurement records.

## Correctness first

* Invalidate subnet caches before either tree removes a route. The global tree
  frees its subnet, so later invalidation was a use-after-free. Tests cover cached
  IPv4, IPv6 and MAC removal, fallback routes and node-owned routes.
* Request SPTPS rekey after 2^30 encrypted records under one key and refuse further
  encryption at 2^31. Handshake records and failed send callbacks consume the
  budget. Incoming authenticated sequence distance accounts for lost packets.
  Key installation resets the budget; wire sequence numbers remain continuous.
* Restore periodic KeyExpire in nolegacy builds and rotate independent metadata
  sessions as well as data sessions. Reject nonpositive lifetimes.
* Use modular serial ordering and a logical replay-bitmap head across 32-bit
  sequence wrap, including non-power-of-two replay windows. Bound ReplayWindow
  before allocation. Invalid MACs and replays do not replace healthy sessions;
  only authenticated future-sequence/key-budget failures can request recovery.
* Only drain shared FD sockets with MSG_DONTWAIT. A check of descriptor flags
  followed by read could block if the application's other thread changed them.
  The native Linux TUN backend still drains its owned nonblocking descriptor.
* Make subnet cache sizing explicit, defaulting to the previous effective 4096
  entries. Increasing it unconditionally would add memory and invalidation cost.

## SPTPS outage-fix branch integration

The `restart-sptps-unverifiable-udp` branch (`e59c7962`) addresses UDP recovery
after a long outage, when a known node ID no longer passes source verification.
Its original implementation restarted SPTPS on any verification failure, with
a ten-second rate limit. The source ID alone is not authenticated, so that
fallback would also let forged or replayed packets replace a healthy session.

The branch is integrated using the fork's newer recovery mechanism. A MAC-valid
future datagram passes source identification without changing replay state;
the authenticated receive path then advances the replay window. Forged and
replayed records remain rejected. A spent key budget requests recovery only
after authenticated reception, rather than using a stale error from the
nonmutating source-verification function. Record limits, periodic rekeying and
simultaneous-start arbitration are preserved.

The old unconditional restart block is therefore superseded during the merge.
The production source remains identical to the tested client/server branch.
Coverage includes [authenticated replay recovery](../test/crypto/sptps_replay.c),
[record limits](../test/crypto/sptps_limits.c),
[real-daemon UDP gap recovery without rekey](../test/network/udp_gap.py) and
[simultaneous session startup](../test/unit/test_sptps_start.c).

## Work done on remaining hot paths

* Linux sendmmsg combines SPTPS UDP records within a device/UDP callback. The
  queue owns all bytes and addresses, and stores node IDs rather than pointers.
  It flushes before callback return, rekey, probes, TCP fallback, and socket or
  priority changes. Partial sends, bounded EINTR retry, EAGAIN and EMSGSIZE are
  covered by syscall-controlled tests. Routing IDs are built directly in the
  owned packet, avoiding an extra ciphertext copy.
* TCP buffers grow geometrically and compact only when append needs prefix
  space. RED uses live queued bytes rather than including an already consumed
  prefix, and tiny output limits cannot call prng(0).
* Linux epoll changes an existing watch with MOD instead of DEL followed by ADD.
  Watch deletion still invalidates returned event pointers. Descriptor zero is
  treated as valid. Recovery tests cover missing/existing registrations.

See [UDP_BATCHING.md](UDP_BATCHING.md) and [ROUTING_CACHE.md](ROUTING_CACHE.md)
for controls and tradeoffs.

## Measurement method

The UDP comparison uses identical current source with explicit
`-Dudp_batch_size=1` versus `32`. Both contain the security fixes. The TCP
comparison disables UDP batching and restores only `src/buffer.c` and
`src/linux/event.c` from upstream `211e3dfaef32d8736962e25f0b096dad951b7104`
for its before variant; the live-byte RED fix is retained in
both. The cache comparison changes only subnet_cache_size. No compilation or
profiling runs concurrently with the measurements.

Runs alternate variant order, with three five-second repetitions per scenario.
Kernel-TUN tests use real iperf3 application traffic, including reverse and four
parallel streams. Packet-FD tests use 1400-byte and 64-byte inner IPv4 packets.
The same current C helper is measured directly over a Unix socketpair to check
its ceiling. Paced small application UDP and namespace-confined delay/loss are
additional load checks, not statistically established speedups.

CPU covers the entire command wall time, including the one-second iperf omit
period; its interval differs from reported application throughput. It must not
be presented as an exactly aligned CPU-per-Gbit figure. UDP telemetry includes
warm-up and probes and is labeled cumulative.

## Validation

The complete ARM64 release suites passed: default batch 1 has 56 successes,
two expected failures and four capability skips (62 registered); batch 32 adds
the queue test, with 57 successes (63 registered). The unit/crypto/fork sanitizer selection
passed with AddressSanitizer and UndefinedBehaviorSanitizer; the helper counter
test was rerun alone after its two-second subprocess startup timeout under
parallel compilation. No sanitizer error was reported. Focused SPTPS tests also
passed on macOS ARM64. Batch sizes 1, 2 and 64 passed real-daemon fork checks.

SPTPS tests include paired UDP/TCP rekeys, stalled peers, send failure, hard
limits, forged tags, nested callbacks, wrap with missing/reordered/duplicate
records and replay windows of 3, 5 and 16 bytes. Queue tests include partial
sends and each relevant error path. TCP tests include buffer lifetime and
overflow, live-byte drops and event deletion safety. Final TCP-entry barriers
also cover direct metaconnection fallback and pass a test that stages UDP data
before each TCP packet API. All eight final focused ASAN/UBSAN tests passed.
The scalar/32-bit-Poly1305 profile passed all nine crypto/fork checks; the
supervised-client profile passed all five crypto/client checks.

CI now includes native ARM64 and isolated kernel-TUN functional checks.
GitHub Actions has not been run from this local checkout. Native x86_64 speed
work is deferred until a test machine is available; emulation is not used for
speed claims.

## Results and defaults

Medians of three runs, Gbit/s. These are local VM observations, with substantial
variation in some runs; raw records retain minima, maxima, CPU, retransmissions,
loss and available kernel counters. They are not promised Internet VPN rates.

| Workload | Batch 1 | Batch 32 | Observed change |
|---|---:|---:|---:|
| Packet FD, 1400-byte inner IPv4 | 2.943 | 3.332 | +13.2% |
| Packet FD, 64-byte inner IPv4 | 0.268 | 0.362 | +35.0% |
| Real TUN, application TCP forward | 2.183 | 1.697 | -22.3% |
| Real TUN, application TCP reverse | 2.065 | 1.632 | -21.0% |
| Real TUN, four application TCP streams | 2.361 | 2.377 | +0.7% |

Batch 32 amortized roughly 32 data records per send call in the packet-FD test,
but the single-stream TUN regression rules it out as a general default. A second
alternating comparison with batch 8 found forward 2.177 -> 2.067 (-5.0%) and
reverse 2.099 -> 2.262 (+7.8%). That mixed result does not justify enabling it
globally. **udp_batch_size defaults to 1; batching remains optional.**

Queue-local drop counters do not cover kernel receive-buffer or TUN drops. The
later batch-8 runs observed nonzero kernel UDP RcvbufErrors at both settings.
No single cause for the batch-32 regression is established by these data.

With VPN transport forced to TCP, the combined buffer/epoll changes measured
0.800 -> 0.812 Gbit/s for one stream and 0.832 -> 0.802 for four. There is no
convincing end-to-end throughput gain in this sample. The changes reduce
allocation/compaction work and replace two watch-update syscalls with one;
the correctness fixes remain separately covered.

The current generator's direct ceiling was 18.523 Gbit/s at 1400 bytes and
1.060 Gbit/s at 64 bytes, above the corresponding daemon-path measurements.

At 50 Mbit/s offered application UDP with 64-byte payloads, the single load
checks delivered 49.945/49.831 Mbit/s for batch 1/32, losing 0.207%/0.569%.
With 5 ms delay and 0.1% configured loss in each underlay direction, four TCP
streams delivered 108.2/102.7 Mbit/s. These one-off checks establish functioning
transfers under those conditions, not a reliable performance difference.

The cache microbenchmark used 16,384 host routes and 50,000 deterministic
lookups. Increasing 4096 -> 65,536 entries reduced median lookup CPU time
1.468579 -> 0.000256 seconds, while 100 full invalidations increased
0.001669 -> 0.005638 seconds. This deliberately cache-sensitive lookup workload
does not measure complete VPN speed. **subnet_cache_size remains 4096**; larger
values are available for deployments with many destinations and enough memory.

## Reproduce this review comparison

[Raw measurements and build options](benchmarks/2026-11-04-review-performance.json)
include every accepted run, executable hashes, environment/tool versions and the
failed initial delay-test warm-up. That warm-up failure led to checking iperf
JSON and peer readiness rather than trusting exit status alone; the retried
delay/loss runs passed.

The [measured source snapshot](benchmarks/2026-11-04-review-source.patch) includes
tracked and new source/build inputs, based on
`211e3dfaef32d8736962e25f0b096dad951b7104`. The
[final source snapshot](benchmarks/2026-11-04-review-final-source.patch) additionally
contains the common TCP-entry flush guard and regression test, plus formatting.
The performance matrix predates that final guard; final release and sanitizer
validation includes it. Both patches passed `git apply --check` on a clean base
archive. SHA-256 values are pinned in the measurement JSON. Apply one patch to
the pinned clean checkout; they are alternative complete snapshots.

The snapshots cover this review comparison. The older comparison in
[PERFORMANCE.md](PERFORMANCE.md) retains binary hashes but lacks its old source
variants, and is historical evidence rather than a fully reconstructible baseline.

Build separate directories with GCC 12.2, the same release settings, and explicit
options; use batch 1, 8 or 32 as required:

```sh
meson setup build-b1 --buildtype=release -Dcrypto=nolegacy \
  -Dudp_batch_size=1 -Dsubnet_cache_size=4096 \
  -Dchacha_simd=true -Dpoly1305_64=true \
  -Ddocs=disabled -Dsystemd=disabled -Dlzo=disabled -Dlz4=disabled \
  -Dzlib=disabled -Dreadline=disabled -Dcurses=disabled -Dvde=disabled \
  --wrap-mode=nofallback
meson compile -C build-b1
python3 test/network/tun_benchmark.py \
  --tinc "$PWD/build-b1/src/tinc" --tincd "$PWD/build-b1/src/tincd" --seconds 5
```

TUN measurements require root and isolated Linux namespaces/TUN support. Add
`--reverse`, `--streams 4` or `--vpn-tcp-only` for the other cases. Run the same
flags for each variant, alternating order three times. For the TCP-before
variant restore only `src/buffer.c` and `src/linux/event.c` from the pinned base
in a separate source copy; keep the RED fix and all other source/options equal.

```sh
meson compile -C build-b1 packet_bench subnet_lookup
python3 test/network/fork_network.py --tinc "$PWD/build-b1/src/tinc" \
  --tincd "$PWD/build-b1/src/tincd" --mode udp \
  --benchmark "$PWD/build-b1/test/packet_bench" --seconds 5 --packet-length 1400
python3 test/network/generator_ceiling.py \
  --helper "$PWD/build-b1/test/packet_bench" --seconds 5 --packet-bytes 1400
./build-b1/test/subnet_lookup 16384 50000
```

Repeat packet-FD/ceiling with 64-byte packets. For the larger cache, build from
the same snapshot with `-Dsubnet_cache_size=65536` and otherwise identical flags.
Namespace setup and cleanup are automatic and bounded; delay/loss settings are
confined to temporary namespaces.
