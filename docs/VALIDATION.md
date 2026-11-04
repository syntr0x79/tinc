# Validation record — 2026-11-03

For the subsequent optimization and real kernel-TUN/application-TCP measurements,
see [PERFORMANCE.md](PERFORMANCE.md).

Scope: source changes based on `211e3dfa`. No release binaries or installer are
included in the repository. Windows/Android runtime validation is out of scope
for this Linux iteration.

## Linux aarch64

Debian bookworm container, GCC 12.2, Meson release build (`-O3`), SPTPS-only,
compression disabled. Tests ran in the container filesystem, rather than a
macOS bind-mounted build directory (whose permission semantics break upstream
executable-permission tests).

* Full suite: 44 successful tests, 2 intentionally failing tests, 5 platform or
  capability skips, **0 unexpected failures** (51 total).
* Application-managed client (`socket_guard=true`, `client_hooks=false`): both
  registered suites passed. Both `tinc` and `tincd` compiled. Undefined symbols
  of the compiled `script.c` object contain no process-launch/hook dependencies.
* AddressSanitizer + UndefinedBehaviorSanitizer: crypto and all three real-daemon
  network tests passed (4 tests).
* Scalar fallback was separately compiled and passed crypto, UDP, TCP multihop
  and idle setup tests on both Linux and macOS aarch64.

Rootless real-daemon tests use packet-preserving Unix socketpairs as TUN
replacements; the VPN transports themselves are real TCP/UDP sockets. In one
Linux run, first delivery took 13.6 ms over direct connectivity and 40.4 ms
through a TCP-only transit router. Idle peers exchanged data keys in 13.1 ms
without an application packet. These loopback observations include daemon
startup and are not WAN latency promises.

The same TCP multihop test against a separately compiled, unchanged upstream
`211e3dfa` failed to deliver within the 12-second test deadline. In the same
idle scenario upstream completed its key exchange after 5025.8 ms (on periodic
maintenance), compared with 13.1 ms in the fork's recorded run.
The fork tests require bidirectional delivery, not merely connection logs.

The upstream network-control test was adjusted to allow automatic reconnect
while `ConnectTo` remains configured. It still verifies disconnect notification,
reconnect and rejection of an unknown peer. Early UDP preparation makes relying
on a disconnected peer remaining absent until a later CLI command unreliable.

## Linux x86_64

Debian bookworm, GCC 12.2, release build under Docker amd64 emulation: all 19
selected unit/crypto/client/network tests completed as expected (17 successes,
2 intentional failures, 0 unexpected failures). The SIMD path was enabled.
Emulation results are correctness checks, not performance measurements.

## Crypto throughput

The reproducible `chacha_compare` microbenchmark compares the scalar reference
and the selected implementation in one executable, with identical compiler
settings. Each measurement processes 200,000 records of 1,451 bytes.

Five Linux VM runs (MiB/s):

| Run | Scalar | Four-block implementation |
|---|---:|---:|
| 1 | 597.83 | 874.29 |
| 2 | 667.77 | 677.54 |
| 3 | 728.33 | 916.82 |
| 4 | 414.45 | 902.82 |
| 5 | 782.96 | 955.48 |

Medians are 667.77 and 902.82 MiB/s. The VM measurements have substantial
variation; this is evidence of a faster crypto path, not a guaranteed speedup
for an actual VPN connection. An earlier native macOS Clang `-O2` measurement
was 788.39 versus 1152.42 MiB/s. Physical Linux host and WAN `iperf3` measurements
are still needed before publishing end-to-end throughput numbers.

See [FORK.md](FORK.md) for commands and [LINUX.md](LINUX.md) for client/server
setup. The GitHub fork workflow tests both the SIMD and scalar configurations.

## Actual VPN daemon packet-path throughput

Three alternating upstream/fork runs on the same Linux aarch64 VM, GCC 12.2
`-O3`, SPTPS-only, compression off. Each run used 5 seconds of saturating traffic,
after equal key/MTU warm-up. Real UDP carried encrypted traffic between two
`tincd` processes; packet FDs replaced TUN. Inner IPv4 packet size was 1,400 bytes.
Verbose logging was disabled, and UDP confirmation/path MTU were checked before
measurement. CPU figures sum the sender and receiver daemons, excluding the C
load generator.

| Run | Upstream Mbit/s | Fork Mbit/s | Upstream loss | Fork loss | Upstream CPU cores | Fork CPU cores |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 2319.42 | 2562.45 | 3.237% | 1.967% | 1.876 | 1.918 |
| 2 | 2381.87 | 2500.25 | 1.642% | 2.326% | 1.922 | 1.902 |
| 3 | 2321.25 | 2588.48 | 2.042% | 0.710% | 1.900 | 1.954 |

Median delivered rate: **2321.25 → 2562.45 Mbit/s (+10.4%)**.
This is a measured improvement of the complete daemon packet path, rather than
just its cipher. Saturation deliberately causes overload losses. The test does
not include physical TUN overhead, a WAN, NAT, or a TCP application's congestion
control, so it does not establish the user's Internet VPN speed. A slower uplink
can make both versions deliver the same rate. The benchmark is reproducible with
the source helper and commands in [FORK.md](FORK.md).

At a controlled offered rate of 1,000 Mbit/s (one additional run each), upstream
delivered 997.96 Mbit/s with 0.204% loss and
0.926 CPU cores; the fork delivered 995.27 Mbit/s
with 0.473% loss and 0.902 CPU cores. At that
rate both versions have enough capacity; there is no demonstrated throughput
gain, and the small delivery difference is within this VM's measurement noise.
