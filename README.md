# tinc — syntr0x79 fork

Source-only Linux VPN with client/server and flat Ethernet mesh profiles, based on tinc 1.1.
Both roles use `tincd`, with `tinc` for configuration and control.

- [Compile and configure a Linux client and server](docs/LINUX.md)
- [Configure a flat Ethernet mesh between Linux nodes](docs/LINUX_MESH.md)
- [Six-second keepalive for idle direct UDP and short NAT timeouts](docs/UDP_KEEPALIVE.md)
- [Fork changes, performance work, optional client integration and tests](docs/FORK.md)
- [VPN profiling and before/after throughput measurements](docs/PERFORMANCE.md)
- [ARM64 TCP-over-TUN throughput optimization](docs/TUN_PERFORMANCE.md)
- [ARM64 latency and retransmission comparison](docs/TUN_LATENCY.md)
- [UDP loss diagnosis and corrected ARM64 measurements](docs/UDP_DIAGNOSIS.md)
- [ARM64 IPv4 NAT and IPv6 gateway validation](docs/GATEWAY_VALIDATION.md)
- [ARM64 gateway TUN queue investigation and rejected optimizations](docs/GATEWAY_TUN_QUEUE.md)
- [ARM64 UDP receive fairness investigation](docs/QUEUE_FAIRNESS.md)
- [ARM64 UDP loss reduction and adaptive buffering validation](docs/UDP_LOAD_LOSS.md)
- [Initial validation results](docs/VALIDATION.md)

This fork adds TCP multihop delivery fixes, authenticated UDP outage recovery,
early data-key/UDP setup, bounded Linux device reads and accelerated
ChaCha20/Poly1305. No prebuilt packages are
published. The upstream introduction and license follow below.

# About tinc

Tinc is a peer-to-peer VPN daemon that supports VPNs with an arbitrary number of
nodes. Instead of configuring tunnels, you give tinc the location and public key
of a few nodes in the VPN. After making the initial connections to those nodes,
tinc will learn about all other nodes on the VPN, and will make connections
automatically. When direct connections are not possible, data will be forwarded
by intermediate nodes.

Tinc can operate in several routing modes. In the default mode, "router", every
node is associated with one or more IPv4 and/or IPv6 Subnets. The other two
modes, "switch" and "hub", let the tinc daemons work together to form a virtual
Ethernet network switch or hub.

## This is a pre-release

Please note that this is NOT a stable release. Until version 1.1.0 is released,
please use one of the 1.0.x versions if you need a stable version of tinc.

Although tinc 1.1 will be protocol compatible with tinc 1.0.x, the functionality
of the tinc program may still change, and the control socket protocol is not
fixed yet.

# Documentation

See [QUICKSTART.md](QUICKSTART.md) for a quick guide to get tinc up and running.
Read the [manual](https://www.tinc-vpn.org/documentation-1.1/) for more detailed
information.

# Getting tinc

## From your distribution

Many operating system distributions have packaged tinc. Check your package
manager first.

## Fork distribution

This fork is distributed as source. Compile it using the
[Linux client/server guide](docs/LINUX.md). Upstream packages do not contain
this fork's changes.

## Build it from source

See the file [INSTALL.md](INSTALL.md) for instructions of how to build and
install tinc from source.

# Copyright

tinc is Copyright © 1998-2022 Ivo Timmermans, Guus Sliepen <guus@tinc-vpn.org>,
and others.

For a complete list of authors see the [AUTHORS](AUTHORS) file.

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation; either version 2 of the License, or (at your option) any later
version. See the file COPYING for more details.
