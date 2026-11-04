/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../system.h"
#include "udp_gro.h"
#include "udp_queue.h"
#include "../logger.h"
#include "../utils.h"
#include <stddef.h>
#include <netinet/udp.h>

bool udp_gro_enable(int fd) {
#if defined(UDP_GRO)
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(HAVE_SENDMMSG)
	int desired = 1;
#else
	/* Inherited descriptors may have GRO enabled by a previous process. */
	int desired = 0;
#endif

	if(setsockopt(fd, SOL_UDP, UDP_GRO, &desired, sizeof(desired)) == 0) {
		return desired != 0;
	}

	int error = errno;

	if(error == ENOPROTOOPT || error == EOPNOTSUPP) {
		return false;
	}

	int effective = 0;
	socklen_t length = sizeof(effective);

	if(getsockopt(fd, SOL_UDP, UDP_GRO, &effective, &length) == 0 && length == sizeof(effective)) {
		return effective != 0;
	}

	/* Unknown state of an inherited socket: the GRO-safe reader also accepts
	 * plain UDP, so retaining that reader prevents silent truncation. */
	logger(DEBUG_STATUS, LOG_WARNING, "Could not determine UDP GRO state: %s", sockstrerror(error));
	return true;
#else
	(void)fd;
	return false;
#endif
}

#if defined(UDP_GRO)
static void gro_count_call(void) {
#ifdef HAVE_SENDMMSG
	udp_queue_record_gro_call();
#endif
}
static void gro_count_invalid(void) {
#ifdef HAVE_SENDMMSG
	udp_queue_record_gro_invalid();
#endif
}
static void gro_count_packets(unsigned records, bool aggregate) {
#ifdef HAVE_SENDMMSG
	udp_queue_record_gro_packets(records, aggregate);
#else
	(void)records;
	(void)aggregate;
#endif
}

#define GRO_BUFFER_SIZE 65536U
#define GRO_FOLLOWUP_MESSAGES 8

typedef union gro_control_t {
	max_align_t alignment;
	unsigned char bytes[128];
} gro_control_t;

static bool dispatch_gro_message(udp_gro_packet_cb_t callback, void *userdata, const uint8_t *bytes,
                                 size_t length, const struct msghdr *message,
                                 const sockaddr_t *address, bool *aggregated, bool *stopped) {
	*aggregated = false;
	*stopped = false;

	if((message->msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || !length ||
	                length > GRO_BUFFER_SIZE || message->msg_controllen > sizeof(gro_control_t) ||
	                (message->msg_controllen && !message->msg_control) ||
	                (message->msg_controllen && message->msg_controllen < CMSG_LEN(0)) ||
	                (address->sa.sa_family != AF_INET && address->sa.sa_family != AF_INET6) ||
	                message->msg_namelen < SALEN(address->sa)) {
		gro_count_invalid();
		return false;
	}

	int segment = 0;
	bool have_segment = false;
	const unsigned char *control = message->msg_control;
	const unsigned char *end = control ? control + message->msg_controllen : NULL;

	for(struct cmsghdr *cmsg = CMSG_FIRSTHDR(message); cmsg;
	                cmsg = CMSG_NXTHDR((struct msghdr *)message, cmsg)) {
		const unsigned char *position = (const unsigned char *)cmsg;

		if(position > end || (size_t)(end - position) < sizeof(*cmsg) ||
		                cmsg->cmsg_len < CMSG_LEN(0) || cmsg->cmsg_len > (size_t)(end - position)) {
			gro_count_invalid();
			return false;
		}

		if(cmsg->cmsg_level == SOL_UDP && cmsg->cmsg_type == UDP_GRO) {
			/* Linux udp_cmsg_recv() supplies an int, unlike UDP_SEGMENT's u16. */
			if(have_segment || cmsg->cmsg_len != CMSG_LEN(sizeof(segment))) {
				gro_count_invalid();
				return false;
			}

			memcpy(&segment, CMSG_DATA(cmsg), sizeof(segment));
			have_segment = true;
		}
	}

	if((have_segment && (segment <= 0 || (size_t)segment > MAXSIZE || (size_t)segment > length)) ||
	                (!have_segment && length > MAXSIZE)) {
		gro_count_invalid();
		return false;
	}

	*aggregated = have_segment;
	const size_t width = have_segment ? (size_t)segment : length;
	unsigned records = (unsigned)((length + width - 1) / width);
	gro_count_packets(records, have_segment);

	for(size_t offset = 0; offset < length; offset += width) {
		const size_t remaining = length - offset;
		const size_t size = remaining < width ? remaining : width;
		vpn_packet_t packet;
		packet.offset = 0;
		packet.priority = 0;
		packet.len = (length_t)size;
		memcpy(DATA(&packet), bytes + offset, size);
		sockaddr_t sender = *address; /* The existing handler may unmap its address. */

		if(!callback(&packet, &sender, userdata)) {
			*stopped = true;
			return false;
		}
	}

	return true;
}

void udp_gro_receive(int fd, udp_gro_packet_cb_t callback, void *userdata) {
	static uint8_t first_data[GRO_BUFFER_SIZE];
	gro_control_t first_control;
	sockaddr_t first_address = {0};
	struct iovec first_vector = {.iov_base = first_data, .iov_len = sizeof(first_data)};
	struct msghdr first_message = {
		.msg_name = &first_address.sa, .msg_namelen = sizeof(first_address),
		.msg_iov = &first_vector, .msg_iovlen = 1,
		.msg_control = first_control.bytes, .msg_controllen = sizeof(first_control.bytes),
	};
	gro_count_call();
	ssize_t length = recvmsg(fd, &first_message, MSG_DONTWAIT);

	if(length < 0) {
		if(!sockwouldblock(sockerrno)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "GRO receive failed: %s", sockstrerror(sockerrno));
		}

		return;
	}

	bool aggregated, stopped;

	if(!dispatch_gro_message(callback, userdata, first_data, (size_t)length, &first_message, &first_address, &aggregated, &stopped) || aggregated) {
		return; /* One aggregate per first read gives generated ACKs an event turn. */
	}

#ifdef HAVE_RECVMMSG
	/* A later datagram can be aggregated even when the first was plain. Every
	 * follow-up slot therefore needs full-size storage and its own control. */
	static uint8_t data[GRO_FOLLOWUP_MESSAGES][GRO_BUFFER_SIZE];
	static gro_control_t controls[GRO_FOLLOWUP_MESSAGES];
	static sockaddr_t addresses[GRO_FOLLOWUP_MESSAGES];
	struct iovec vectors[GRO_FOLLOWUP_MESSAGES];
	struct mmsghdr messages[GRO_FOLLOWUP_MESSAGES];

	for(unsigned i = 0; i < GRO_FOLLOWUP_MESSAGES; i++) {
		vectors[i] = (struct iovec) {
			.iov_base = data[i], .iov_len = sizeof(data[i])
		};
		messages[i] = (struct mmsghdr) {
			.msg_hdr = {
				.msg_name = &addresses[i].sa, .msg_namelen = sizeof(addresses[i]),
				.msg_iov = &vectors[i], .msg_iovlen = 1,
				.msg_control = controls[i].bytes, .msg_controllen = sizeof(controls[i].bytes),
			}
		};
	}

	gro_count_call();
	int count = recvmmsg(fd, messages, GRO_FOLLOWUP_MESSAGES, MSG_DONTWAIT, NULL);

	if(count < 0) {
		if(!sockwouldblock(sockerrno)) {
			logger(DEBUG_ALWAYS, LOG_ERR, "GRO batch receive failed: %s", sockstrerror(sockerrno));
		}

		return;
	}

	for(int i = 0; i < count; i++) {
		(void)dispatch_gro_message(callback, userdata, data[i], messages[i].msg_len, &messages[i].msg_hdr, &addresses[i], &aggregated, &stopped);

		if(stopped) {
			return;
		}
	}

#endif
}
#else
void udp_gro_receive(int fd, udp_gro_packet_cb_t callback, void *userdata) {
	(void)fd;
	(void)callback;
	(void)userdata;
}
#endif
