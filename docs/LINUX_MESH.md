# Flat Ethernet network between Linux nodes

The `examples/linux/mesh` profile puts three Linux nodes in one logical Ethernet
segment. Each node has a TAP interface, a unique MAC address and addresses from
the same IPv4 and IPv6 prefixes. ARP, IPv6 neighbor discovery, Ethernet broadcast
and multicast cross the VPN. Node-to-node traffic needs neither IP forwarding
nor NAT, and the profile does not change the default Internet route.

This gives a flat Layer 2 network similar in purpose to a VXLAN segment. It uses
tinc's existing encrypted transport, not the VXLAN wire protocol. The logical
Ethernet segment does not require a direct physical link or a direct UDP session
between every pair of nodes. Tinc attempts direct data paths when reachability
allows; another node can relay traffic when a direct path is unavailable.

## Build and choose addresses

Compile and install the daemon and management CLI on each machine using
[LINUX.md](LINUX.md#compile-on-both-machines). These examples require Linux
TUN/TAP support, IPv6, `iproute2` and permission to create/configure interfaces.
Use a new tinc network name and an unused interface name. The commands below
assume the default installation prefix `/usr/local` and run from the repository
root.

TCP and UDP port 655 must be free on each machine. If another tinc network uses
that port, choose a different one for this instance, update its `Port` in
`tinc.conf` and use that same value with `tinc set Port` below before exporting
its public host configuration.

The example network name is `flatmesh`; the interface on each machine is
`tincmesh0`, with MTU 1400:

| Node name | MAC address | IPv4 address | IPv6 address |
|---|---|---|---|
| `mesh1` | `02:77:78:00:00:01` | `10.78.0.1/24` | `fd77:78::1/64` |
| `mesh2` | `02:77:78:00:00:02` | `10.78.0.2/24` | `fd77:78::2/64` |
| `mesh3` | `02:77:78:00:00:03` | `10.78.0.3/24` | `fd77:78::3/64` |

Choose unused prefixes before installation. Edit the common `tinc-up` hook if
the example addresses overlap your existing networks. Every node name, MAC and
IP address must be unique; add another explicit case to the hook when adding a
node. The hook rejects unknown node names before changing the interface. Keep
the MAC stable across restarts.

All nodes use `Mode = switch`, `DeviceType = tap`, `Broadcast = mst`,
`StrictSubnets = no` and `Compression = 0`. Switch mode learns MAC ownership
dynamically, so these profiles do not advertise IP `Subnet` routes. Use the same
broadcast mode throughout the VPN. Unlike the routed TUN example, this TAP
profile does not request `IffNapi`; the TUN performance measurements do not
establish TAP throughput.

`UDPDiscoveryKeepaliveInterval = 6` maintains established direct UDP paths with
periodic probes, including idle peer pairs without a direct metadata connection.
The interval is independent of metadata pings; use a positive override if your
network needs a different cadence. Unconfirmed peers are not kept active by
this maintenance timer.

## Initialize three independent nodes

Run the following on **each machine**, setting `mesh_node` to `mesh1`, `mesh2`
or `mesh3` as appropriate. Initialize only a new configuration directory; each
machine must generate its own private key.

```sh
mesh_node=mesh1
sudo /usr/local/sbin/tinc -b -n flatmesh init "$mesh_node"
sudo install -m 0644 "examples/linux/mesh/$mesh_node/tinc.conf" \
  /usr/local/etc/tinc/flatmesh/tinc.conf
sudo install -m 0755 examples/linux/mesh/tinc-up \
  /usr/local/etc/tinc/flatmesh/tinc-up
sudo install -m 0755 examples/linux/mesh/tinc-down \
  /usr/local/etc/tinc/flatmesh/tinc-down
sudo /usr/local/sbin/tinc -n flatmesh set Port 655
```

The final command also records the chosen port in the public host file; it
replaces any alternate port selected automatically by `tinc init`.

`mesh1` is the initial contact: `mesh2` and `mesh3` have `ConnectTo = mesh1`.
On **mesh1 only**, replace `MESH1_REACHABLE_ADDRESS` with its reachable underlay
IP address or DNS name:

```sh
sudo /usr/local/sbin/tinc -n flatmesh set Address MESH1_REACHABLE_ADDRESS
```

Allow TCP and UDP port 655 to mesh1; if it is behind NAT, forward both ports.
This address belongs to the underlying network, not `10.78.0.1`. For any other
node with a reachable listening address, set its own `Address` in the same way
and permit its TCP/UDP port before exporting. Peers behind NAT can start outgoing
connections to mesh1 without an inbound port forward; actual direct data-path
availability depends on the network.

All shipped profiles set `UDPDiscoveryKeepaliveInterval = 6`. The
[idle UDP maintenance](UDP_KEEPALIVE.md) also covers direct data paths between
mesh2 and mesh3, even though their configured TCP connections go through mesh1.

On each machine, export that node's public host configuration:

```sh
sudo /usr/local/sbin/tinc -n flatmesh export > "$mesh_node.host"
```

Transfer the three `.host` files over a trusted channel and verify their public
keys with the other operators. Each node imports the **other two** public files:

```sh
# On mesh1:
sudo /usr/local/sbin/tinc -n flatmesh import < mesh2.host
sudo /usr/local/sbin/tinc -n flatmesh import < mesh3.host

# On mesh2:
sudo /usr/local/sbin/tinc -n flatmesh import < mesh1.host
sudo /usr/local/sbin/tinc -n flatmesh import < mesh3.host

# On mesh3:
sudo /usr/local/sbin/tinc -n flatmesh import < mesh1.host
sudo /usr/local/sbin/tinc -n flatmesh import < mesh2.host
```

Keep `ed25519_key.priv` on its originating machine. Import files produced by
`tinc export`, which include the `Name` header needed by `tinc import`.

## Start and check the flat network

On each machine, start the daemon in the foreground:

```sh
sudo /usr/local/sbin/tincd -n flatmesh -D -d2
```

The common `tinc-up` hook uses the daemon's `NAME` and `INTERFACE` environment
variables to choose the node's addresses. Once IPv6 duplicate-address detection
has finished, run on mesh1:

```sh
ip -br address show dev tincmesh0
ping -c 3 10.78.0.2
ping -c 3 10.78.0.3
ping -6 -c 3 fd77:78::2
ping -6 -c 3 fd77:78::3
ip neighbor show dev tincmesh0
sudo /usr/local/sbin/tinc -n flatmesh dump nodes
sudo /usr/local/sbin/tinc -n flatmesh dump subnets
```

Repeat between mesh2 and mesh3. Neighbor entries should contain the other
nodes' MAC addresses; after traffic, the learned MACs should appear in tinc's
subnet table. A single Ethernet segment does not mean every `dump nodes` entry
must report a direct UDP connection. Broadcast uses tinc's minimum spanning
tree, and learned unicast can take a different path.

Stop a node with `sudo /usr/local/sbin/tinc -n flatmesh stop`. The `tinc-down`
hook takes its TAP down; closing the ordinary nonpersistent TAP removes the
interface and its addresses.

The initial three-node example depends on mesh1 for its configured control
connections. To add another initial contact, give a second node a reachable
underlay address, distribute its updated public host file, and add another
`ConnectTo` line on the other nodes. Test connectivity after stopping either
contact. Flat addressing alone does not provide control-path redundancy.

## Attach a local Ethernet segment when needed

The node interfaces alone already form the flat network; a Linux bridge is
needed only when attaching local container, VM or physical Ethernet ports.
For that variant, enslave `tincmesh0` and the selected local ports to a dedicated
bridge. Put the node's IP addresses on the bridge instead of its TAP, keep the
bridge's MAC stable and use compatible MTUs on all attached ports. Adjust the
hooks to manage only the bridge and ports owned by this VPN installation.

Avoid connecting the same external LAN through multiple mesh nodes without a
loop-control design. Enable and verify bridge STP where redundant Layer 2 paths
are intended; tinc's internal broadcast MST does not remove loops created by
external bridges. Check broadcast and multicast delivery before adding more
segments.

## Verification

The shipped profiles and hooks passed the three-node functional test on native
ARM64 Ubuntu 24.04, Linux 6.8.0-147-generic. Fifteen groups cover all directed
IPv4/IPv6 node pairs, exact ARP/NDP address-to-MAC mappings, learned MAC tables,
one-copy Ethernet broadcast/multicast, non-IP unicast, forced UDP relaying with
direct leaf UDP and TCP transport blocked, relay pause/recovery, direct UDP after
unblocking, a bridge-attached endpoint, MTU 1400 and rejection of oversized
packets. The test verifies that IP forwarding stays disabled and removes its
temporary namespaces on completion.

Run it inside an isolated Linux test machine with root privileges, `iproute2`,
`iptables`, Python 3, `ping` and TUN/TAP support:

```sh
sudo python3 test/network/mesh_network.py \
  --tinc "$PWD/build/src/tinc" --tincd "$PWD/build/src/tincd" > flat-mesh.json
```

[Validation metadata](benchmarks/arm64-flat-mesh-validation.json) and the
[complete compressed evidence](benchmarks/arm64-flat-mesh-validation.json.gz)
retain the profile contents, executable fingerprints, checks, daemon logs and
cleanup results. This validates functionality for three nodes; TAP throughput,
physical WAN behavior, MAC mobility and large meshes need separate measurements.
