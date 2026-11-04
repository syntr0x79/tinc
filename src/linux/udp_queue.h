/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TINC_LINUX_UDP_QUEUE_H
#define TINC_LINUX_UDP_QUEUE_H

#include "../net.h"

#ifdef HAVE_SENDMMSG
/* Single-event-loop queue. It owns packet/address bytes and only stores a node
 * ID for error reporting; callers may release their source buffers immediately. */
typedef void (*udp_queue_error_t)(const node_id_t *node, length_t original_length, int error);

typedef struct udp_queue_stats_t {
	uint64_t queued;
	uint64_t sent;
	uint64_t sent_bytes;
	uint64_t dropped;
	uint64_t batches;
	uint64_t sendmmsg_calls;
	uint64_t sendto_calls;
	uint64_t partial_batches;
	uint64_t gro_recv_calls;
	uint64_t gro_packets;
	uint64_t gro_aggregates;
	uint64_t gro_plain_packets;
	uint64_t gro_invalid;
	uint64_t gso_calls;
	uint64_t gso_packets;
	uint64_t gso_fallbacks;
	uint64_t would_block;
	uint64_t interrupted;
	uint64_t hard_errors;
	uint64_t mtu_errors;
} udp_queue_stats_t;

extern void udp_queue_begin(udp_queue_error_t on_error);
extern void udp_queue_end(void);
extern void udp_queue_flush(void);
extern bool udp_queue_active(void);
extern bool udp_queue_enqueue(size_t socket_index, int fd, const sockaddr_t *address,
                              const node_id_t *node, length_t original_length,
                              const void *prefix, size_t prefix_length,
                              const void *record, size_t record_length);
extern void udp_queue_record_immediate(ssize_t result, size_t length, int error);
extern const udp_queue_stats_t *udp_queue_get_stats(void);
extern void udp_queue_reset_stats(void);
extern void udp_queue_log_stats(void);
extern void udp_queue_record_gro_call(void);
extern void udp_queue_record_gro_packets(unsigned records, bool aggregate);
extern void udp_queue_record_gro_invalid(void);
#endif
#endif
