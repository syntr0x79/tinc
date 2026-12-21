# Idle direct UDP and short NAT timeouts

Established direct UDP paths now send connectivity probes at a nominal
**six-second interval**, including pairs that have no direct TCP metadata
connection. A separate maintenance timer selects the earliest peer deadline;
application traffic and metadata PING scheduling are not required to run it.
This matters in a flat mesh where two leaf nodes exchange data directly while
their TCP control connections go through another node.

Previously the implementation default was ten seconds and idle maintenance
called `try_tx` only for metadata neighbors. A direct data path between other
nodes could therefore send no UDP during an idle period. After a short-lived
NAT mapping expired, an incoming packet could be lost while tinc still regarded
that direct UDP path as confirmed.

## Configuration and behavior

The Linux client, server and flat-mesh profiles explicitly select:

```ini
UDPDiscoveryKeepaliveInterval = 6
```

Six seconds is also the compiled default. The existing option accepts positive
integer overrides; zero, negative and nonnumeric values are rejected. Choose an
interval shorter than the NAT's mapping lifetime. The interval is a scheduling
target, rather than a hard real-time guarantee from the operating system.

Maintenance covers reachable, confirmed direct UDP peers with usable send keys.
It respects `UDPDiscovery`, `TCPOnly`, `IndirectData` and static relay policy.
It does not initiate data paths to dormant or unconfirmed nodes. Existing
direct metadata neighbors remain eligible when `IndirectData` permits them.

The probes use tinc's existing authenticated `PKT_PROBE` path. The maintenance
request is small; existing probe replies and MTU feedback can add service
datagrams. These are handled by tinc and never injected into the application
interface. Path MTU discovery remains a separate source of probes.

Reloading configuration or changing the topology recomputes eligibility and
deadlines. Valid probe replies and completed key exchange rearm maintenance for
already-confirmed peers after their send state is restored. The global timer
stores no peer pointer, and shutdown cancels it before network cleanup.

## Native ARM64 regression

The regression runs three real tinc daemons in isolated Linux namespaces.
Two leaves have TCP metadata connections only to a seed; their data path is
direct authenticated UDP. Packet-FD devices remove kernel-generated application
traffic. A peer-specific `xt_recent` filter models an eight-second inbound
mapping refreshed exclusively by the receiving leaf's outbound UDP.

After warming the full-size direct path, the test injects no application
packets for at least nineteen seconds. Header-only captures record outbound
UDP timestamps using the monotonic clock. An inbound-only application marker
is then sent with the seed paused and direct leaf TCP prohibited, so relay or
TCP fallback cannot hide a failed direct path.

| Control | Outbound service during idle | Mapping | Inbound marker |
|---|---|---|---|
| Original baseline | None during 19.01 s | Expired | Dropped |
| New compiled default 6 | Maximum gaps 6.0108 / 6.0106 s | Preserved | Delivered |
| New code, explicit 10 | Service at the configured longer interval | Expired | Dropped |

The default-six run had no expired mapping windows; the final marker increased
the receiver's ACCEPT counter by one and DROP by zero. The original baseline
had a roughly 11.35-second expired window and three actual DROP increments
during the final probe. Application packet counters stayed unchanged throughout
the idle phase. All test namespaces were removed.

[Validation metadata](benchmarks/arm64-nat-keepalive-validation.json) and the
[complete compressed evidence](benchmarks/arm64-nat-keepalive-validation.json.gz)
retain all controls, captures, firewall counters, source fingerprints and test
logs. Release validation passed 69 targets with two expected failures and four
explicit skips; ASan/UBSan passed 41 targets plus two expected failures with
leak detection enabled. The separate real-TAP test covers the root-only flat
network case.

This is an outbound-refreshed firewall/NAT simulator, not a test of every
physical NAT implementation. It establishes the missing idle-maintenance
case and the six-versus-ten-second distinction on the tested SPTPS/nolegacy
build; it does not independently validate legacy interoperability.

The change fixes idle connectivity; it does not establish an additional VPN
throughput gain. Native ARM64 screening still reached about 3.5 Gbit/s TCP,
but preservation of default-workload UDP loss has not been established.
[The queue investigation](QUEUE_FAIRNESS.md) records the incomplete comparison,
rejected optimizations and the limits of the available loss diagnostics.

Run the controls inside an isolated Linux test machine with root privileges,
`iproute2`, `iptables`, Python 3 and kernel `xt_recent` support:

```sh
sudo modprobe xt_recent
sudo python3 test/network/nat_keepalive.py \
  --tinc "$PWD/build/src/tinc" --tincd "$PWD/build/src/tincd" > nat-six.json
sudo python3 test/network/nat_keepalive.py \
  --tinc "$PWD/build/src/tinc" --tincd "$PWD/build/src/tincd" \
  --negative-ten > nat-ten.json
```

Use `--expect-expiry` with the original baseline executable to reproduce the
missing maintenance. Nine C unit cases additionally cover timer cadence,
eligibility, independent peer deadlines, configuration reload, removed peers,
restored send state, and invalid intervals; seven pure Python checks cover the
test's capture and expiry analysis.

The [accepted source delta](benchmarks/arm64-nat-final-source.patch) applies to
baseline commit `03bfd922c1749b27769a3e3a5680efde64d45af0`.
[Reconstruction checks](benchmarks/arm64-nat-final-source-proof.json) compare
353 production, test, example and build files, including all 228 production
files. Rejected queue prototypes are documented separately in
[QUEUE_FAIRNESS.md](QUEUE_FAIRNESS.md).
