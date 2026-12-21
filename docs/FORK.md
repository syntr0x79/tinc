# Fork changes and compatibility

This fork retains tinc's peer-to-peer wire protocol and GPL-2.0-or-later license.
It is based on upstream `1.1` at `211e3dfa` (1.1pre18 development tree).
Linux is the supported target for this iteration. There are no prebuilt releases.
CI compiles for validation; inherited automatic binary-package publishing is removed.

## Imported changes

The following changes originate in syntr0x79's vpnshop project:

* **TCP SPTPS transit:** forward an already end-to-end encrypted record without
  requiring a separate data key between the relay and destination. This fixes
  delivery across TCP-only multihop paths. Destination/reachability checks remain.
* **UDP outage recovery:** authenticated future records from an unconfirmed
  source now reach the receive path. Previously the read-only source lookup
  rejected them forever without advancing replay-window recovery.
  Unlike the original restart-on-any-verification-failure patch, this port
  verifies the MAC before allowing recovery. A forged source ID alone cannot
  trigger a key restart. Replay checks still run before accepting application data.
* **Supervised clients:** optional Unix socket approval broker and numeric-only
  name resolution, plus optional disabling of script hooks. Initialization,
  daemon startup and control commands preserve application-owned private
  directory permissions instead of broadening them to the standalone default.
  Existing overly permissive directories are still restricted where needed.
* **Windows sources:** optional IPv4 Wintun device, physical-interface socket
  binding and foreground control shutdown when client hooks are disabled.
  These are preserved for future platform work; Windows is not validated here.

The Android `ifr_name` and numeric-port changes are already present in this
upstream tree; the old Autotools patch is replaced by Meson integration.

No vpnshop backend, account data, service secrets, Go application or UI is
required. A standalone Linux client and server both use `tincd`; `tinc` is the
configuration and control utility. Roles are configuration, not different protocols.

The [flat Linux Ethernet mesh profiles](LINUX_MESH.md) use the existing
TAP/switch mode with dynamic MAC learning, ARP and IPv6 neighbor discovery.
Three-node tests include relayed/direct UDP and a bridge-attached endpoint.

## Performance changes

The latest matched real-TUN/iperf3 latency and retransmission results are in
[TUN_LATENCY.md](TUN_LATENCY.md); earlier profiling is in
[PERFORMANCE.md](PERFORMANCE.md).

* Linux TUN/TAP and eligible FD devices drain at most 32 packets per readiness
  event, reducing event-loop overhead while preserving fairness and nonblocking
  semantics. Other backends keep single reads.
* Established direct UDP paths use a separate six-second keepalive scheduler,
  including peers without direct TCP metadata connections. This preserves idle
  mappings in the [short-timeout NAT regression](UDP_KEEPALIVE.md).
  The further [UDP receive fairness prototypes](QUEUE_FAIRNESS.md) were
  rejected after ARM64 regressions and are not enabled in production.
* Poly1305 uses 64-bit limbs and 128-bit intermediates where supported. Disable
  with `-Dpoly1305_64=false` to select the original implementation.
* Little-endian AArch64 ChaCha rotations use mandatory NEON operations; all
  rounds and outputs are checked against the scalar reference.
* Suppressed logger calls avoid unnecessary buffer initialization.
* TCP buffers use geometric growth and avoid unnecessary compaction. Linux epoll
  updates watch masks with MOD; output drops account only for unsent bytes.
* Linux UDP batching now uses GSO/GRO when available, preserving ordinary wire
  records. An optional verified NAPI/GRO TUN profile reduces TCP/ACK processing
  overhead. See [TUN_PERFORMANCE.md](TUN_PERFORMANCE.md) for the complete ARM64
  comparison; [REVIEW_FIXES.md](REVIEW_FIXES.md) retains the earlier measurements.
* The fresh NAPI TUN profile attempts fq socket pacing with a bounded per-flow
  queue. It preserves explicit qdiscs and falls back safely when the scheduler
  is unavailable, without configuring a maximum bandwidth.
* Fresh Linux NAPI TUNs use a reader queue of at least 4096 packets, preserving
  a larger system default. The experimental `UDPAdaptiveBuffer=yes` option
  increases receive capacity for UDP and restores the previous limit for bulk
  TCP. It is disabled by default and preserves explicit `UDPRcvBuf` settings.
  [UDP_LOAD_LOSS.md](UDP_LOAD_LOSS.md) records the ARM64 before/after results,
  the original failed comparison and its fixed precision extension, and limits.

* Direct SPTPS peers start exchanging keys when they become reachable. Only the
  lexicographically smaller name initiates, to avoid simultaneous restarts.
* UDP discovery starts immediately after the first successful data-key exchange,
  instead of waiting for periodic maintenance or a further application packet.
* ChaCha20 processes four independent blocks in parallel using 128-bit compiler
  vectors on GCC/Clang aarch64 and x86_64. The original scalar implementation
  handles short tails and unsupported targets. Disable with `-Dchacha_simd=false`.
  The rounds, nonce layout, counter and wire format are unchanged.
* Source identification authenticates without decrypting discarded plaintext.
* Existing Linux `recvmmsg` batching and TCP_NODELAY remain enabled.

The crypto regression compares every length 0..4096, in-place operation, 128/256
bit keys, counter carry, and the original zero-key ChaCha vector against the
scalar implementation. It also checks invalid tags, truncated tags, replay
rejection and authenticated future-packet recovery. Real-daemon tests cover
bidirectional UDP and TCP multihop delivery without requiring root or a TUN.

## Optional application-managed client

Normal standalone clients **do not need** socket guard or disabled hooks.
For an application that owns network setup:

```sh
meson setup build-client --buildtype=release -Dcrypto=nolegacy \
  -Dsocket_guard=true -Dclient_hooks=false
meson compile -C build-client
```

On Unix, set `TINC_SOCKET_GUARD` to an absolute Unix STREAM socket in a private
application directory. Each new AF_INET/AF_INET6 descriptor is passed with
SCM_RIGHTS and version byte `0x01` before bind/connect/use. The broker prepares
it (e.g. Android protect/bindSocket) and returns ACK `0x00`. Denial, disconnect or
5-second timeout closes the descriptor. AF_UNIX bypasses approval; other families
are denied. DNS names and named ports are denied; the application resolves them.
Accepted sockets inherit listener preparation; Android inheritance still requires
platform validation. The broker must exist before starting either guarded binary.

For a future Windows client, add `-Dwintun=true`; its socket guard uses
`QUANTWAY_PHYSICAL_IFINDEX` and only permits IPv4 TCP/UDP. Wintun currently
requires interface `qtm0` and router mode. Supply the official Wintun DLL beside
tincd. No DLL, Windows installer or cross-platform support claim is included.

## Validation and measurement

```sh
meson test -C build --suite unit --suite crypto --suite client --suite fork --print-errorlogs
meson test -C build --benchmark chacha_compare -v
python3 test/network/fork_network.py --tinc "$PWD/build/src/tinc" \
  --tincd "$PWD/build/src/tincd" --mode udp --idle-setup
```

The crypto benchmark runs scalar and selected implementations in the same
executable at the same compiler settings. Its MiB/s is a CPU microbenchmark,
not VPN throughput. On a real pair of Linux machines measure first usable
packet, `iperf3` in both directions, packet loss and CPU with identical build
flags, MTU and network conditions before making an end-to-end performance claim.

Linux test environment (development only):

```sh
docker build -t tinc-fork-test -f test/linux/Dockerfile .
docker run --rm -v "$PWD:/src:ro" tinc-fork-test sh -c '
  meson setup /tmp/build /src --buildtype=release -Dcrypto=nolegacy \
    -Ddocs=disabled -Dsystemd=disabled &&
  meson test -C /tmp/build --suite unit --suite crypto --suite client --suite fork --print-errorlogs'
```

### Real tincd packet-path throughput (Linux)

The optional load helper measures 1,400-byte IPv4/UDP packets through two real
`tincd` processes, including routing, SPTPS encryption/decryption and real UDP
transport. Packet-preserving Unix FDs replace kernel TUN interfaces. The script
warms data keys and MTU, checks UDP confirmation and MTU, and disables verbose
logging before measurement. It reports delivered inner-IP Mbit/s, packet loss
and CPU time of the two daemons. The generator itself is a compiled C helper.

```sh
meson compile -C build packet_bench
python3 test/network/fork_network.py --tinc "$PWD/build/src/tinc" \
  --tincd "$PWD/build/src/tincd" --mode udp \
  --benchmark "$PWD/build/test/packet_bench" --seconds 10
```

Run against upstream and fork builds with the same compiler flags, alternating
versions across several runs. Add `--rate-mbps 1000` for a controlled offered rate;
by default the test saturates the path and reports overload losses. CPU time
covers both daemons, excluding the generator. The result is a real VPN daemon
packet-path measurement on loopback, not a measurement of a WAN or application
TCP connection. Physical TUN, Internet RTT/loss and the user's uplink can impose
other limits. The benchmark does not change the system routing table.
