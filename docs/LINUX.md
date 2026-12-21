# Linux client and server from source

This creates a private routed VPN between two Linux machines. The server has a
reachable TCP **and** UDP port; the client may be behind NAT. It does not change
the default Internet route or install NAT/firewall rules. Choose a VPN subnet
that does not overlap either machine's existing networks.

For nodes that should share one Ethernet segment, including ARP and IPv6 neighbor
discovery, use the [flat TAP/switch mesh profile](LINUX_MESH.md).

Established direct UDP paths use [six-second authenticated keepalives](UDP_KEEPALIVE.md)
to preserve idle NAT mappings, including peers without a direct TCP control edge.

## Compile on both machines

For Debian/Ubuntu (equivalent development packages work on other distributions):

```sh
sudo apt-get update
sudo apt-get install -y build-essential meson ninja-build pkg-config python3 iproute2
meson setup build --buildtype=release -Dcrypto=nolegacy -Ddocs=disabled \
  -Dsystemd=disabled -Dlzo=disabled -Dlz4=disabled -Dzlib=disabled \
  -Dreadline=disabled -Dcurses=disabled -Dvde=disabled --wrap-mode=nofallback
meson compile -C build
sudo meson install -C build
```

The outputs are `build/src/tincd` (daemon) and `build/src/tinc` (management CLI),
installed under `/usr/local/sbin`. This SPTPS-only build does not accept legacy
1.0 peers. Leave socket guard off and client hooks on for these standalone roles.
For unit tests install `libcmocka-dev` **before** configuring, then use the commands
in [FORK.md](FORK.md). LTO (`-Db_lto=true`) is optional if your toolchain supports it.

Linux builds enable UDP GSO/GRO and a maximum transmit batch of 32 by default.
The examples also request `IffNapi = yes`: on a new named TUN, the daemon enables
NAPI with a 20-microsecond GRO flush interval. It verifies the kernel setting and
falls back to ordinary TUN if the optimization cannot be configured safely.
Existing interfaces retain the ordinary attachment path; their GRO timeout is
not changed. Set `IffNapi = no` to disable this optional TUN profile.

On a successfully created fresh NAPI TUN, the reader queue is set to at least
4096 packets, preserving a larger system default. This also applies with UDP
adaptation disabled. TAP and existing interfaces retain their ordinary path.

`UDPAdaptiveBuffer = yes` is an experimental, disabled-by-default option for
this fresh NAPI TUN profile. With no explicit `UDPRcvBuf`, it grows the receive
allowance for UDP and restores the previous limit for detected bulk TCP. It
requires the daemon's existing `CAP_NET_ADMIN` capability; it does not retain
or acquire privileges. See [UDP_LOAD_LOSS.md](UDP_LOAD_LOSS.md) for measured
results, privilege-failure behavior, mixed-traffic and startup limitations.

On the same fresh interface, the profile also attempts Linux `fq` pacing with
six queue entries per flow and scheduler `limit=8`, without a bandwidth ceiling. An existing
explicit qdisc is preserved. If fq is unavailable, NAPI remains enabled;
the latency improvement requires a kernel with fq support. No `tc` executable
is needed by the daemon. [TUN_LATENCY.md](TUN_LATENCY.md) records the matched
ARM64 throughput, latency and retransmission comparison.

For comparison or troubleshooting, `-Dudp_batch_size=1 -Dudp_offload=false`
selects the ordinary UDP path. [TUN_PERFORMANCE.md](TUN_PERFORMANCE.md) records
the ARM64 measurements and the distinction between defaults and the NAPI profile.

For UDP or rate-limited TCP benchmarks, use a corrected iperf version; this fork
was rechecked with 3.18. Upstream 3.16/3.17.x can distort these workloads, and
the benchmark refuses them unless explicitly overridden for diagnostics or a
verified vendor backport. [UDP_DIAGNOSIS.md](UDP_DIAGNOSIS.md) records the cause,
tool fingerprints and current TCP/UDP results. Iperf is not a VPN runtime dependency.

## Server

Run from the repository root. `qvpn`, `server` and `client` are example names;
start with an unused network/configuration directory.

```sh
sudo /usr/local/sbin/tinc -b -n qvpn init server
sudo cp examples/linux/server/tinc.conf /usr/local/etc/tinc/qvpn/tinc.conf
sudo install -m 0755 examples/linux/server/tinc-up /usr/local/etc/tinc/qvpn/tinc-up
sudo /usr/local/sbin/tinc -n qvpn set Subnet 10.77.0.1/32
sudo /usr/local/sbin/tinc -n qvpn set Address SERVER_PUBLIC_IP
sudo /usr/local/sbin/tinc -n qvpn export > server.host
```

Replace `SERVER_PUBLIC_IP` with a reachable server address. Allow TCP/UDP port
655 through the server firewall (and forward both ports if the server uses NAT).
The `server.host` file contains public configuration and the public key.

## Client

```sh
sudo /usr/local/sbin/tinc -b -n qvpn init client
sudo cp examples/linux/client/tinc.conf /usr/local/etc/tinc/qvpn/tinc.conf
sudo install -m 0755 examples/linux/client/tinc-up /usr/local/etc/tinc/qvpn/tinc-up
sudo /usr/local/sbin/tinc -n qvpn set Subnet 10.77.0.2/32
sudo /usr/local/sbin/tinc -n qvpn export > client.host
```

Transfer `server.host` to the client and `client.host` to the server over a trusted
channel. Verify the public keys with the other operator. On each machine import
only the other machine's public file:

```sh
# Client
sudo /usr/local/sbin/tinc -n qvpn import < server.host
# Server
sudo /usr/local/sbin/tinc -n qvpn import < client.host
```

Keep `ed25519_key.priv` private; never copy it to the other peer. For more clients,
generate a distinct key, name and /32 address for each one. Members of this
ordinary tinc VPN are trusted peers; it is not the per-device isolation layer
of the vpnshop application.

## Run and verify

On both machines, run in the foreground first:

```sh
sudo /usr/local/sbin/tincd -n qvpn -D -d2
```

From the client:

```sh
ping 10.77.0.1
sudo /usr/local/sbin/tinc -n qvpn dump nodes
sudo /usr/local/sbin/tinc -n qvpn dump connections
```

The `tinc-up` hooks configure interface `tinc0` automatically. Stop a daemon with
`sudo /usr/local/sbin/tinc -n qvpn stop`. Existing systemd templates are under
`systemd/` for operators who want boot-time service management; verify paths
against your installation prefix before installing a unit.

Keep UDP available for speed. `TCPOnly=yes` is a fallback for restricted networks;
it adds TCP retransmission/head-of-line effects. To measure actual transfer
speed, run `iperf3 -s -B 10.77.0.1` on the server and
`iperf3 -c 10.77.0.1` / `iperf3 -c 10.77.0.1 -R` on the client. Keep the same MTU
and compiler flags when comparing this fork to upstream. No fixed throughput
or Internet exit service is promised by this configuration.
