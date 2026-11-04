# Subnet lookup cache sizing

`subnet_cache_size` is a Meson integer option controlling the number of entries
in each IPv4, IPv6 and MAC lookup cache. It must be a power of two between 256
and 1,048,576. It is configured explicitly rather than inferred from a platform
macro: the former `_____LP64_____` test was misspelled and always selected 4,096.

The default remains **4,096**. A larger cache can reduce linear subnet scans
when traffic reaches many destinations, but costs memory and makes full cache
invalidation more expensive during topology changes. This is not an automatic
throughput improvement for a two-peer or one-flow VPN.

To compare a larger cache on a many-destination workload:

```sh
meson setup build-large --buildtype=release -Dcrypto=nolegacy \
  -Dsubnet_cache_size=65536
meson compile -C build-large subnet_lookup
./build-large/test/subnet_lookup 16384 10000
```

Run the same benchmark against a build with `-Dsubnet_cache_size=4096` and
identical compiler flags. It uses a deterministic address/access sequence,
checks route selection, and reports lookup CPU time and the CPU time of one
hundred full invalidations. Change the first argument for destination count and
the second for timed lookup count. Initial population and warm-up are outside
the lookup timing. No system network configuration or live VPN is used.

The benchmark is a cache microbenchmark. Confirm a chosen size using real
multi-client VPN traffic, cache-sensitive destinations and topology churn before
changing a deployment default. A 65,536-entry cache is a workload-specific choice,
not a general recommendation. Rough aggregate cache storage rises from about
0.2 MiB at 4,096 entries to 3.1 MiB at 65,536 on a 64-bit build.

## Shared packet descriptors

On Linux, the FD backend drains additional packets only from sockets, using
`MSG_DONTWAIT` without changing descriptor flags. Arbitrary non-socket packet
FDs receive only their normal readiness-driven read: checking `O_NONBLOCK` and
then reading cannot guarantee a nonblocking operation if the application shares
and changes the descriptor flags. The native Linux TUN/TAP backend keeps its
bounded drain because tinc owns its nonblocking descriptor.
