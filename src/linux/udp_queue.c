/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../system.h"
#ifdef HAVE_LINUX
#include "udp_adaptive.h"
#endif
#include "udp_queue.h"
#include "../logger.h"
#include <stddef.h>
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD
#include <netinet/udp.h>
#endif

#ifdef HAVE_SENDMMSG
/* At most one callback's worth of datagrams is retained. Changing the socket
 * flushes earlier data, so a node using multiple sockets does not get reordered
 * by our queue. The fixed per-socket storage is also bounded for jumbograms. */
typedef struct queued_datagram_t {
	uint8_t data[MAXSIZE];
	sockaddr_t address;
	node_id_t node;
	length_t original_length;
	size_t length;
} queued_datagram_t;

typedef struct socket_queue_t {
	queued_datagram_t packets[UDP_BATCH_SIZE];
	unsigned count;
	int fd;
} socket_queue_t;

static socket_queue_t queues[MAXSOCKETS];
static unsigned depth;
static size_t previous_socket = MAXSOCKETS;
static udp_queue_error_t error_handler;
static udp_queue_stats_t stats;

#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD
typedef enum offload_capability_t {
	OFFLOAD_UNKNOWN, OFFLOAD_READY, OFFLOAD_MMSG_ONLY, OFFLOAD_UNSUPPORTED,
} offload_capability_t;
#ifdef UDP_SEGMENT
static offload_capability_t offload_capability = OFFLOAD_UNKNOWN;
#else
static offload_capability_t offload_capability = OFFLOAD_UNSUPPORTED;
#endif

static void probe_offload(int fd) {
	if(offload_capability != OFFLOAD_UNKNOWN) {
		return;
	}

#ifdef UDP_SEGMENT
	int segment = 0;
	socklen_t length = sizeof(segment);
	int result = getsockopt(fd, SOL_UDP, UDP_SEGMENT, &segment, &length);

	if(result == 0 && length == sizeof(segment)) {
		offload_capability = OFFLOAD_READY;
	} else if(result < 0 && (errno == ENOPROTOOPT || errno == EOPNOTSUPP)) {
		offload_capability = OFFLOAD_UNSUPPORTED;
	} else {
		/* A permission/transient/readback error does not prove kernel absence. */
		offload_capability = OFFLOAD_MMSG_ONLY;
	}

#else
	(void)fd;
	offload_capability = OFFLOAD_UNSUPPORTED;
#endif
}
#endif

static bool would_block(int error) {
	if(error == EAGAIN) {
		return true;
	}

#if EWOULDBLOCK != EAGAIN

	if(error == EWOULDBLOCK) {
		return true;
	}

#endif
	return false;
}

static void dropped_packet(queued_datagram_t *packet, int error) {
	stats.dropped++;
	stats.hard_errors++;

	if(error == EMSGSIZE) {
		stats.mtu_errors++;
	}

	if(error_handler) {
		error_handler(&packet->node, packet->original_length, error);
	}
}

#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(UDP_SEGMENT)
/* Only join adjacent records: reordering destinations or segment boundaries
 * would change packet delivery. Include IPv6 scope and flow information, which
 * the generic sockaddrcmp() helper intentionally does not compare. */
static bool same_gso_destination(const sockaddr_t *a, const sockaddr_t *b) {
	if(a->sa.sa_family != b->sa.sa_family) {
		return false;
	}

	if(a->sa.sa_family == AF_INET) {
		return a->in.sin_port == b->in.sin_port &&
		       a->in.sin_addr.s_addr == b->in.sin_addr.s_addr;
	}

	return a->in6.sin6_port == b->in6.sin6_port &&
	       a->in6.sin6_scope_id == b->in6.sin6_scope_id &&
	       a->in6.sin6_flowinfo == b->in6.sin6_flowinfo &&
	       !memcmp(&a->in6.sin6_addr, &b->in6.sin6_addr, sizeof(a->in6.sin6_addr));
}

static unsigned gso_group_length(const socket_queue_t *queue, unsigned first) {
	const queued_datagram_t *head = &queue->packets[first];

	/* Conservative aggregate UDP payload bound for both IP families. Keep the
	 * older 64-segment ABI limit even on kernels which permit more segments. */
	if(!head->length || head->length > 65507) {
		return 1;
	}

	unsigned count = 1;

	while(first + count < queue->count && count < 64 &&
	                head->length <= 65507 / (count + 1)) {
		const queued_datagram_t *next = &queue->packets[first + count];

		if(next->length != head->length || !same_gso_destination(&head->address, &next->address)) {
			break;
		}

		count++;
	}

	return count;
}

static bool gso_fallback_error(int error) {
	return error == ENOPROTOOPT || error == EOPNOTSUPP || error == EINVAL ||
	       error == EIO || error == EMSGSIZE || would_block(error);
}

#endif

static void flush_socket(socket_queue_t *queue) {
	if(!queue->count) {
		return;
	}

	struct mmsghdr messages[UDP_BATCH_SIZE];

	struct iovec vectors[UDP_BATCH_SIZE];

	const unsigned count = queue->count;

	stats.batches++;

	for(unsigned i = 0; i < count; i++) {
		queued_datagram_t *packet = &queue->packets[i];
		vectors[i] = (struct iovec) {
			.iov_base = packet->data, .iov_len = packet->length
		};
		messages[i] = (struct mmsghdr) {
			.msg_hdr = {
				.msg_name = &packet->address.sa,
				.msg_namelen = SALEN(packet->address.sa),
				.msg_iov = &vectors[i], .msg_iovlen = 1,
			},
		};
	}

	unsigned first = 0, interrupts = 0;
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(UDP_SEGMENT)
	bool gso_enabled = offload_capability == OFFLOAD_READY;
#endif

	while(first < count) {
		int result, error;
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(UDP_SEGMENT)
		unsigned segments = gso_enabled ? gso_group_length(queue, first) : 1;

		if(segments > 1) {
			/* The iovec concatenation consists of complete existing wire records.
			 * The kernel segments it without changing their nonce, IDs or tag. */
			union {
				max_align_t alignment;
				unsigned char bytes[CMSG_SPACE(sizeof(uint16_t))];
			} control = {0};
			struct msghdr message = {
				.msg_name = &queue->packets[first].address.sa,
				.msg_namelen = SALEN(queue->packets[first].address.sa),
				.msg_iov = vectors + first, .msg_iovlen = segments,
				.msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
			};
			struct cmsghdr *cmsg = CMSG_FIRSTHDR(&message);
			cmsg->cmsg_level = SOL_UDP;
			cmsg->cmsg_type = UDP_SEGMENT;
			cmsg->cmsg_len = CMSG_LEN(sizeof(uint16_t));
			uint16_t segment_length = (uint16_t)queue->packets[first].length;
			memcpy(CMSG_DATA(cmsg), &segment_length, sizeof(segment_length));
			const size_t total = (size_t)segment_length * segments;
			stats.gso_calls++;
			ssize_t sent = sendmsg(queue->fd, &message, MSG_DONTWAIT);

			if(sent == (ssize_t)total) {
				stats.gso_packets += segments;
				stats.sent += segments;
				stats.sent_bytes += total;
				first += segments;
				continue;
			}

			/* Datagram sends are atomic. Do not replay an unexpected positive
			 * short result; it is not a known unsupported-GSO failure. */
			if(sent >= 0) {
				for(unsigned i = 0; i < segments; i++) {
					dropped_packet(&queue->packets[first + i], EIO);
				}

				first += segments;
				continue;
			}

			error = errno;

			if(!gso_fallback_error(error)) {
				goto send_error;
			}

			stats.gso_fallbacks++;
			/* Retry the original separate datagrams. This decision lasts only
			 * for this flush: MTU/offload failures may depend on the peer/path. */
			gso_enabled = false;
		}

#endif
		stats.sendmmsg_calls++;
		result = sendmmsg(queue->fd, messages + first, count - first, MSG_DONTWAIT);

		if(result > 0 && (unsigned)result <= count - first) {
			if((unsigned)result < count - first) {
				stats.partial_batches++;
			}

			for(unsigned i = 0; i < (unsigned)result; i++) {
				stats.sent_bytes += queue->packets[first + i].length;
			}

			stats.sent += (unsigned)result;
			first += (unsigned)result;
			continue;
		}

		error = result < 0 ? errno : EIO;
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(UDP_SEGMENT)
send_error:
#endif

		if(error == EINTR) {
			stats.interrupted++;

			if(++interrupts < 8) {
				continue;
			}

			stats.dropped += count - first;
			break;
		}

		if(would_block(error)) {
			stats.would_block++;
			stats.dropped += count - first;
			break;
		}

		dropped_packet(&queue->packets[first], error);
		first++;
	}

	queue->count = 0;
}

void udp_queue_flush(void) {
	for(size_t i = 0; i < MAXSOCKETS; i++) {
		flush_socket(&queues[i]);
	}

	previous_socket = MAXSOCKETS;
}

void udp_queue_begin(udp_queue_error_t on_error) {
	if(depth++ == 0) {
		error_handler = on_error;
	}
}

void udp_queue_end(void) {
	if(!depth) {
		return;
	}

	if(--depth == 0) {
		udp_queue_flush();
		error_handler = NULL;
	}
}

bool udp_queue_active(void) {
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD

	if(offload_capability == OFFLOAD_UNSUPPORTED) {
		return false;
	}

#endif
	return UDP_BATCH_SIZE > 1 && depth != 0;
}

bool udp_queue_enqueue(size_t socket_index, int fd, const sockaddr_t *address,
                       const node_id_t *node, length_t original_length,
                       const void *prefix, size_t prefix_length,
                       const void *record, size_t record_length) {
	if(!address || !node || (prefix_length && !prefix) || (record_length && !record) ||
	                !udp_queue_active() || socket_index >= MAXSOCKETS ||
	                prefix_length > MAXSIZE || record_length > MAXSIZE - prefix_length ||
	                (address->sa.sa_family != AF_INET && address->sa.sa_family != AF_INET6)) {
		errno = EINVAL;
		return false;
	}

#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD
	probe_offload(fd);

	if(offload_capability == OFFLOAD_UNSUPPORTED) {
		/* The first queued call discovers absence; subsequent callers bypass
		 * the queue through udp_queue_active(), keeping ordinary sendto timing. */
		uint8_t bytes[MAXSIZE];
		sockaddr_t destination = *address;
		node_id_t destination_node = *node;
		const size_t length = prefix_length + record_length;

		if(prefix_length) {
			memcpy(bytes, prefix, prefix_length);
		}

		if(record_length) {
			memcpy(bytes + prefix_length, record, record_length);
		}

		udp_queue_flush();
		ssize_t sent = sendto(fd, bytes, length, MSG_DONTWAIT, &destination.sa, SALEN(destination.sa));
		int error = sent < 0 ? errno : 0;
		udp_queue_record_immediate(sent, length, error);

		if(sent < 0 && !would_block(error) && error != EINTR && error_handler) {
			error_handler(&destination_node, original_length, error);
		}

		return true;
	}

#endif

	if(previous_socket != MAXSOCKETS && previous_socket != socket_index) {
		udp_queue_flush();
	}

	socket_queue_t *queue = &queues[socket_index];

	if(queue->count && queue->fd != fd) {
		flush_socket(queue);
	}

	if(queue->count == UDP_BATCH_SIZE) {
		flush_socket(queue);
	}

	queue->fd = fd;
	queued_datagram_t *packet = &queue->packets[queue->count++];
	packet->address = *address;
	packet->node = *node;
	packet->original_length = original_length;
	packet->length = prefix_length + record_length;

	if(prefix_length) {
		memcpy(packet->data, prefix, prefix_length);
	}

	if(record_length) {
		memcpy(packet->data + prefix_length, record, record_length);
	}

	stats.queued++;
	previous_socket = socket_index;

	if(queue->count == UDP_BATCH_SIZE) {
		flush_socket(queue);
	}

	return true;
}

void udp_queue_record_immediate(ssize_t result, size_t length, int error) {
	stats.sendto_calls++;

	if(result >= 0) {
		stats.sent++;
		stats.sent_bytes += length;
		return;
	}

	stats.dropped++;

	if(would_block(error)) {
		stats.would_block++;
	} else if(error == EINTR) {
		stats.interrupted++;
	} else {
		stats.hard_errors++;

		if(error == EMSGSIZE) {
			stats.mtu_errors++;
		}
	}
}

const udp_queue_stats_t *udp_queue_get_stats(void) {
	return &stats;
}

void udp_queue_reset_stats(void) {
	stats = (udp_queue_stats_t) {
		0
	};
}

void udp_queue_record_gro_call(void) {
	stats.gro_recv_calls++;
}
void udp_queue_record_gro_invalid(void) {
	stats.gro_invalid++;
}
void udp_queue_record_gro_packets(unsigned records, bool aggregate) {
	if(aggregate) {
		stats.gro_aggregates++;
		stats.gro_packets += records;
	} else {
		stats.gro_plain_packets += records;
	}
}

void udp_queue_log_stats(void) {
	logger(DEBUG_STATUS, LOG_INFO,
	       "SPTPS UDP cumulative (including probes): queued=%"PRIu64" sent=%"PRIu64
	       " sent_bytes=%"PRIu64" dropped=%"PRIu64" batches=%"PRIu64
	       " sendmmsg_calls=%"PRIu64" sendto_calls=%"PRIu64" partial_batches=%"PRIu64
	       " gro_recv_calls=%"PRIu64" gro_packets=%"PRIu64" gro_aggregates=%"PRIu64
	       " gro_plain_packets=%"PRIu64" gro_invalid=%"PRIu64
	       " gso_calls=%"PRIu64" gso_packets=%"PRIu64" gso_fallbacks=%"PRIu64
	       " would_block=%"PRIu64" interrupted=%"PRIu64" hard_errors=%"PRIu64" mtu_errors=%"PRIu64,
	       stats.queued, stats.sent, stats.sent_bytes, stats.dropped, stats.batches,
	       stats.sendmmsg_calls, stats.sendto_calls, stats.partial_batches,
	       stats.gro_recv_calls, stats.gro_packets, stats.gro_aggregates, stats.gro_plain_packets, stats.gro_invalid,
	       stats.gso_calls, stats.gso_packets, stats.gso_fallbacks, stats.would_block,
	       stats.interrupted, stats.hard_errors, stats.mtu_errors);
#ifdef HAVE_LINUX
	udp_adaptive_log_stats();
#endif
}
#endif
