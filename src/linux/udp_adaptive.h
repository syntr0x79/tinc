/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TINC_LINUX_UDP_ADAPTIVE_H
#define TINC_LINUX_UDP_ADAPTIVE_H
#include "../net.h"

typedef struct udp_adaptive_context_t {
	struct udp_adaptive_context_t *previous, *root;
	listen_socket_t *listener;
	int listener_index;
	const node_t *authenticated_node;
	bool outbound, active, grow_all;
	uint64_t now_us, grow_mask;
	uint64_t generations[MAXSOCKETS];
} udp_adaptive_context_t;

extern bool udp_adaptive_active;
void udp_adaptive_socket_init(listen_socket_t *listener);
void udp_adaptive_socket_close(listen_socket_t *listener);
void udp_adaptive_begin(udp_adaptive_context_t *context, listen_socket_t *listener, bool outbound);
void udp_adaptive_end(udp_adaptive_context_t *context);
const node_t *udp_adaptive_record_begin(const node_t *authenticated_node);
void udp_adaptive_record_end(const node_t *previous);
void udp_adaptive_inbound(const node_t *source, const vpn_packet_t *packet);
void udp_adaptive_outbound(const vpn_packet_t *packet);
void udp_adaptive_opaque(void);
void udp_adaptive_log_stats(void);

#endif
