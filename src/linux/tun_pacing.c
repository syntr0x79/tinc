/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../system.h"
#include "tun_pacing.h"

#include <linux/netlink.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <poll.h>

#define PACING_ACK_TIMEOUT_MS 250
#define PACING_ATTEMPTS 16
#define PACING_SEQUENCE 1U
#define PACING_FLOW_LIMIT 6U
#define PACING_SCHEDULER_LIMIT 8U

static int remaining_timeout(const struct timespec *deadline) {
	struct timespec now;

	if(clock_gettime(CLOCK_MONOTONIC, &now)) {
		return -1;
	}

	int64_t remaining = (int64_t)(deadline->tv_sec - now.tv_sec) * 1000000000 +
	                    deadline->tv_nsec - now.tv_nsec;
	return remaining <= 0 ? 0 : (int)((remaining + 999999) / 1000000);
}

static bool receive_ack(int fd, const struct timespec *deadline) {
	for(unsigned attempt = 0; attempt < PACING_ATTEMPTS; attempt++) {
		int timeout = remaining_timeout(deadline);

		if(timeout <= 0) {
			if(!timeout) {
				errno = ETIMEDOUT;
			}

			return false;
		}

		struct pollfd ready = {.fd = fd, .events = POLLIN};

		int result = poll(&ready, 1, timeout);

		if(result < 0 && errno == EINTR) {
			continue;
		}

		if(result <= 0) {
			if(!result) {
				errno = ETIMEDOUT;
			}

			return false;
		}

		if(!(ready.revents & POLLIN)) {
			errno = ready.revents & POLLNVAL ? EBADF : EIO;
			return false;
		}

		union {
			max_align_t alignment;
			unsigned char bytes[1024];
		} buffer;

		struct sockaddr_nl sender = {0};
		struct iovec vector = {.iov_base = buffer.bytes, .iov_len = sizeof(buffer.bytes)};
		struct msghdr message = {
			.msg_name = &sender, .msg_namelen = sizeof(sender),
			.msg_iov = &vector, .msg_iovlen = 1,
		};
		ssize_t length = recvmsg(fd, &message, MSG_DONTWAIT);

		if(length < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
			continue;
		}

		if(length < 0) {
			return false;
		}

		if((message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || (size_t)length > sizeof(buffer.bytes)) {
			errno = EMSGSIZE;
			return false;
		}

		/* nlmsg_pid in an ACK may be our port ID; only its socket address
		 * establishes kernel origin. Unrelated replies cannot acknowledge us. */
		if(message.msg_namelen != sizeof(sender) || sender.nl_family != AF_NETLINK ||
		                sender.nl_pid || sender.nl_groups) {
			errno = EPROTO;
			return false;
		}

		int available = (int)length;

		for(struct nlmsghdr *header = (struct nlmsghdr *)buffer.bytes;
		                NLMSG_OK(header, available); header = NLMSG_NEXT(header, available)) {
			if(header->nlmsg_seq != PACING_SEQUENCE) {
				continue;
			}

			if(header->nlmsg_type != NLMSG_ERROR || header->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
				errno = EPROTO;
				return false;
			}

			struct nlmsgerr reply;

			memcpy(&reply, NLMSG_DATA(header), sizeof(reply));

			if(reply.error > 0 || reply.error < -4095 || reply.msg.nlmsg_seq != PACING_SEQUENCE ||
			                reply.msg.nlmsg_type != RTM_NEWQDISC) {
				errno = EPROTO;
				return false;
			}

			errno = -reply.error;
			return !reply.error;
		}

		if(available) {
			errno = EPROTO;
			return false;
		}
	}

	errno = ETIMEDOUT;
	return false;
}

bool tun_pacing_setup(unsigned ifindex) {
	if(!ifindex || ifindex > INT_MAX) {
		errno = EINVAL;
		return false;
	}

	struct timespec deadline;

	if(clock_gettime(CLOCK_MONOTONIC, &deadline)) {
		return false;
	}

	deadline.tv_nsec += PACING_ACK_TIMEOUT_MS * 1000000L;
	deadline.tv_sec += deadline.tv_nsec / 1000000000L;
	deadline.tv_nsec %= 1000000000L;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);

	if(fd < 0) {
		return false;
	}

	struct {
		struct nlmsghdr header;
		struct tcmsg parameters;
		struct rtattr attribute;
		char kind[RTA_ALIGN(sizeof("fq"))];
		struct rtattr options;
		struct rtattr flow_limit;
		uint32_t flow_limit_value;
		struct rtattr scheduler_limit;
		uint32_t scheduler_limit_value;
	} request = {

		.header = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)) + RTA_ALIGN(RTA_LENGTH(sizeof("fq"))) +
			             RTA_ALIGN(RTA_LENGTH(2 * RTA_LENGTH(sizeof(uint32_t)))),
			.nlmsg_type = RTM_NEWQDISC,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
			.nlmsg_seq = PACING_SEQUENCE,
		},
		/* A zero handle can graft over an existing qdisc despite EXCL. A fixed
		 * nonzero handle makes both matching and different custom roots fail
		 * with EEXIST unless REPLACE is explicitly requested, which we never do. */
		.parameters = {.tcm_family = AF_UNSPEC, .tcm_ifindex = (int)ifindex,
		               .tcm_handle = TC_H_MAKE(1U << 16, 0), .tcm_parent = TC_H_ROOT},
		.attribute = {.rta_len = RTA_LENGTH(sizeof("fq")), .rta_type = TCA_KIND},
		.kind = "fq",
		.options = {.rta_len = RTA_LENGTH(2 * RTA_LENGTH(sizeof(uint32_t))), .rta_type = TCA_OPTIONS},
		.flow_limit = {.rta_len = RTA_LENGTH(sizeof(uint32_t)), .rta_type = TCA_FQ_FLOW_PLIMIT},
		.flow_limit_value = PACING_FLOW_LIMIT,
		.scheduler_limit = {.rta_len = RTA_LENGTH(sizeof(uint32_t)), .rta_type = TCA_FQ_PLIMIT},
		.scheduler_limit_value = PACING_SCHEDULER_LIMIT,
	};
	const struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
	bool success = false;

	for(unsigned attempt = 0; attempt < PACING_ATTEMPTS; attempt++) {
		ssize_t sent = sendto(fd, &request, request.header.nlmsg_len, MSG_DONTWAIT,
		                      (const struct sockaddr *)&kernel, sizeof(kernel));

		if(sent < 0 && errno == EINTR) {
			continue;
		}

		if(sent == (ssize_t)request.header.nlmsg_len) {
			success = receive_ack(fd, &deadline);
		} else if(sent >= 0) {
			errno = EIO;
		}

		break;
	}

	int error = errno;
	close(fd);
	errno = error;
	return success;
}
