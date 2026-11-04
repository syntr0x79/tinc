/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TINC_LINUX_UDP_GRO_H
#define TINC_LINUX_UDP_GRO_H
#include "../net.h"

/* A false callback result stops dispatch after a watcher/topology change. */
typedef bool (*udp_gro_packet_cb_t)(vpn_packet_t *packet, sockaddr_t *address, void *userdata);
/* Return the effective receive mode; disabled builds clear inherited GRO. */
extern bool udp_gro_enable(int fd);
extern void udp_gro_receive(int fd, udp_gro_packet_cb_t callback, void *userdata);
#endif
