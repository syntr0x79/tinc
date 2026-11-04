# Linux UDP transmit batching

For application UDP throughput/loss testing, see
[UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md). The corrected ARM64 comparison separates
application socket drops from VPN transport counters and documents affected
iperf 3.16/3.17.x versions.

`udp_batch_size` is a Meson integer option from 1 to 64, defaulting to 32.
A value of 1 disables transmit batching. Larger values combine
SPTPS data records produced within one device or UDP receive callback. The
callback flushes its remaining records before returning; there is no timer or
queue retained across event loop iterations. Linux also defaults to
`udp_offload=true`: equal-length adjacent records for the same full destination
use UDP GSO, while GRO delivers received aggregates to the ordinary record
handler. Every segment retains its own IDs, sequence number, ciphertext and tag.
Other platforms keep their existing transport.

The queue owns its packet, address and node ID bytes. Rekeys, probes, TCP
fallback, changes of UDP socket, and inherited socket priority changes flush
earlier records first. Partial sends retry the remaining records. Interrupted
calls have a bounded retry count. A socket that would block drops its remaining
datagrams, allowing the event loop to continue. An oversized datagram is dropped
individually and updates that peer's MTU estimate.

GSO is bounded to 64 segments and 65,507 aggregate bytes. Runtime/path failures
fall back to individual sends. A kernel without segmentation support switches
to ordinary immediate `sendto`, so that unsupported offload does not retain the
old user-space waiting policy. Disabling `udp_offload` clears GRO on inherited
sockets; if its state is uncertain, the safe aggregate reader remains active.

Choose a batch size from repeated measurements of the intended workload. A
larger batch can reduce system calls during bursts, but does not combine packets
that arrive in separate callbacks or guarantee higher throughput.

The earlier user-space-only comparison is retained in
[REVIEW_FIXES.md](REVIEW_FIXES.md). The subsequent complete-path investigation,
new defaults and optional native TUN NAPI profile are documented in
[TUN_PERFORMANCE.md](TUN_PERFORMANCE.md). For a plain comparison, configure
`-Dudp_batch_size=1 -Dudp_offload=false`. Keeping offload disabled with a batch
greater than one selects the earlier `sendmmsg` implementation.

On a Linux build with `sendmmsg`, setting the running daemon's debug level to 2
or above also writes one `SPTPS UDP cumulative (including probes):` statistics
line to its normal log. For example:

```sh
tinc -c /path/to/config debug 2
```

The counters include immediate SPTPS UDP sends and probes, exclude legacy UDP,
and are cumulative since process startup. Capture snapshots before and after a
measurement and subtract them to exclude setup and warm-up traffic. The line
reports queued, sent and dropped records, sent bytes, batch and system call
counts, partial sends, would-block events, interruptions, hard errors and MTU
errors, plus GSO and GRO calls/aggregates/logical records. Kernel UDP counters
may count an aggregate rather than each record and are not directly comparable
to logical packet counts. Level 0 suppresses the snapshot.
