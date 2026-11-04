/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/linux/tun_pacing.h"
#include <linux/netlink.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <poll.h>

enum scenario_t {
	SUCCESS, SOCKET_FAIL, SEND_FAIL, SEND_SHORT, SEND_EINTR, SEND_ALWAYS_EINTR,
	POLL_EINTR, POLL_TIMEOUT, POLL_FAIL, POLL_ERROR, READ_EINTR, READ_AGAIN,
	READ_FAIL, TRUNCATED, CONTROL_TRUNCATED, SHORT_ADDRESS, BAD_FAMILY,
	NONKERNEL, MULTICAST, WRONG_SEQUENCE, ALWAYS_WRONG_SEQUENCE, SHORT_HEADER,
	SHORT_ACK, BAD_TYPE, BAD_ECHO_SEQUENCE, BAD_ECHO_TYPE, POSITIVE_ERROR,
	INVALID_ERROR, DENIED, EXISTING_QDISC, UNSUPPORTED, CLOCK_FAIL, EXPIRED,
};
static enum scenario_t scenario;
static unsigned sockets, sends, polls, receives, closes, clocks;
static uint32_t sequence;

int __wrap_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buffer, size_t length, int flags,
                      const struct sockaddr *address, socklen_t address_length);
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout);
int __wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t buffer_size);
ssize_t __wrap_recvmsg(int fd, struct msghdr *message, int flags);
int __wrap_clock_gettime(clockid_t clock, struct timespec *time);
int __wrap_close(int fd);

int __wrap_socket(int domain, int type, int protocol) {
	assert_int_equal(domain, AF_NETLINK);
	assert_int_equal(type, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK);
	assert_int_equal(protocol, NETLINK_ROUTE);
	sockets++;

	if(scenario == SOCKET_FAIL) {
		errno = EPERM;
		return -1;
	}

	return 42;
}

ssize_t __wrap_sendto(int fd, const void *buffer, size_t length, int flags,
                      const struct sockaddr *address, socklen_t address_length) {
	assert_int_equal(fd, 42);
	assert_int_equal(flags, MSG_DONTWAIT);
	assert_int_equal(address_length, sizeof(struct sockaddr_nl));
	const struct sockaddr_nl *kernel = (const struct sockaddr_nl *)address;
	assert_int_equal(kernel->nl_family, AF_NETLINK);
	assert_int_equal(kernel->nl_pid, 0);
	assert_int_equal(kernel->nl_groups, 0);
	const struct nlmsghdr *header = buffer;
	assert_int_equal(header->nlmsg_len, length);
	assert_int_equal(header->nlmsg_type, RTM_NEWQDISC);
	assert_int_equal(header->nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
	assert_true(header->nlmsg_seq != 0);
	sequence = header->nlmsg_seq;
	const struct tcmsg *parameters = NLMSG_DATA(header);
	assert_int_equal(parameters->tcm_family, AF_UNSPEC);
	assert_int_equal(parameters->tcm_ifindex, 7);
	assert_int_equal(parameters->tcm_parent, TC_H_ROOT);
	assert_int_equal(parameters->tcm_handle, TC_H_MAKE(1U << 16, 0));
	assert_int_equal(parameters->tcm_info, 0);
	const struct rtattr *kind = (const struct rtattr *)((const char *)parameters + NLMSG_ALIGN(sizeof(*parameters)));
	assert_int_equal(kind->rta_type, TCA_KIND);
	assert_int_equal(kind->rta_len, RTA_LENGTH(sizeof("fq")));
	assert_memory_equal(RTA_DATA(kind), "fq", sizeof("fq"));
	const struct rtattr *options = (const struct rtattr *)((const char *)kind + RTA_ALIGN(kind->rta_len));
	assert_int_equal(options->rta_type, TCA_OPTIONS);
	assert_int_equal(options->rta_len, RTA_LENGTH(2 * RTA_LENGTH(sizeof(uint32_t))));
	const struct rtattr *flow_limit = RTA_DATA(options);
	assert_int_equal(flow_limit->rta_type, TCA_FQ_FLOW_PLIMIT);
	assert_int_equal(flow_limit->rta_len, RTA_LENGTH(sizeof(uint32_t)));
	uint32_t flow_limit_value;
	memcpy(&flow_limit_value, RTA_DATA(flow_limit), sizeof(flow_limit_value));
	assert_int_equal(flow_limit_value, 6);
	const struct rtattr *scheduler_limit = (const struct rtattr *)((const char *)flow_limit + RTA_ALIGN(flow_limit->rta_len));
	assert_int_equal(scheduler_limit->rta_type, TCA_FQ_PLIMIT);
	assert_int_equal(scheduler_limit->rta_len, RTA_LENGTH(sizeof(uint32_t)));
	uint32_t scheduler_limit_value;
	memcpy(&scheduler_limit_value, RTA_DATA(scheduler_limit), sizeof(scheduler_limit_value));
	assert_int_equal(scheduler_limit_value, 8);
	assert_int_equal(length, NLMSG_LENGTH(sizeof(*parameters)) + RTA_ALIGN(kind->rta_len) + RTA_ALIGN(options->rta_len));
	assert_int_equal(length, 64);
	sends++;

	if(scenario == SEND_ALWAYS_EINTR || (scenario == SEND_EINTR && sends == 1)) {
		errno = EINTR;
		return -1;
	}

	if(scenario == SEND_FAIL) {
		errno = EACCES;
		return -1;
	}

	return (ssize_t)length - (scenario == SEND_SHORT);
}

int __wrap_clock_gettime(clockid_t clock, struct timespec *time) {
	assert_int_equal(clock, CLOCK_MONOTONIC);
	clocks++;

	if(scenario == CLOCK_FAIL) {
		errno = EIO;
		return -1;
	}

	time->tv_sec = 1;
	time->tv_nsec = scenario == EXPIRED && clocks > 1 ? 300000000 : (long)clocks * 1000000;
	return 0;
}

int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout) {
	assert_int_equal(count, 1);
	assert_int_equal(fds->fd, 42);
	assert_int_equal(fds->events, POLLIN);
	assert_true(timeout > 0 && timeout <= 250);
	polls++;

	if(scenario == POLL_EINTR && polls == 1) {
		errno = EINTR;
		return -1;
	}

	if(scenario == POLL_FAIL) {
		errno = EBADF;
		return -1;
	}

	if(scenario == POLL_TIMEOUT) {
		return 0;
	}

	fds->revents = scenario == POLL_ERROR ? POLLERR : POLLIN;
	return 1;
}
int __wrap___poll_chk(struct pollfd *fds, nfds_t count, int timeout, size_t buffer_size) {
	assert_true(count <= buffer_size / sizeof(*fds));
	return __wrap_poll(fds, count, timeout);
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *message, int flags) {
	assert_int_equal(fd, 42);
	assert_int_equal(flags, MSG_DONTWAIT);
	assert_int_equal(message->msg_iovlen, 1);
	assert_int_equal(message->msg_namelen, sizeof(struct sockaddr_nl));
	receives++;

	if((scenario == READ_EINTR || scenario == READ_AGAIN) && receives == 1) {
		errno = scenario == READ_EINTR ? EINTR : EAGAIN;
		return -1;
	}

	if(scenario == READ_FAIL) {
		errno = ENOBUFS;
		return -1;
	}

	struct sockaddr_nl *sender = message->msg_name;

	*sender = (struct sockaddr_nl) {
		.nl_family = AF_NETLINK
	};

	struct {
		struct nlmsghdr header;
		struct nlmsgerr reply;
	} response = {

		.header = {
			.nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr)),
			.nlmsg_type = NLMSG_ERROR, .nlmsg_seq = sequence,
			.nlmsg_pid = 12345, /* Recipient port ID is valid in a kernel ACK. */
		},
		.reply.msg = {.nlmsg_type = RTM_NEWQDISC, .nlmsg_seq = sequence},
	};

	switch((int)scenario) {
	case TRUNCATED:
		message->msg_flags = MSG_TRUNC;
		break;

	case CONTROL_TRUNCATED:
		message->msg_flags = MSG_CTRUNC;
		break;

	case SHORT_ADDRESS:
		message->msg_namelen--;
		break;

	case BAD_FAMILY:
		sender->nl_family = AF_INET;
		break;

	case NONKERNEL:
		sender->nl_pid = 12345;
		break;

	case MULTICAST:
		sender->nl_groups = 1;
		break;

	case WRONG_SEQUENCE:
		response.header.nlmsg_seq += receives == 1;
		break;

	case ALWAYS_WRONG_SEQUENCE:
		response.header.nlmsg_seq++;
		break;

	case SHORT_HEADER:
		return sizeof(struct nlmsghdr) - 1;

	case SHORT_ACK:
		response.header.nlmsg_len--;
		break;

	case BAD_TYPE:
		response.header.nlmsg_type = NLMSG_DONE;
		break;

	case BAD_ECHO_SEQUENCE:
		response.reply.msg.nlmsg_seq++;
		break;

	case BAD_ECHO_TYPE:
		response.reply.msg.nlmsg_type = RTM_DELQDISC;
		break;

	case POSITIVE_ERROR:
		response.reply.error = 1;
		break;

	case INVALID_ERROR:
		response.reply.error = -5000;
		break;

	case DENIED:
		response.reply.error = -EPERM;
		break;

	case EXISTING_QDISC:
		response.reply.error = -EEXIST;
		break;

	case UNSUPPORTED:
		response.reply.error = -ENOENT;
		break;

	default:
		break;
	}

	assert_true(message->msg_iov->iov_len >= sizeof(response));
	memcpy(message->msg_iov->iov_base, &response, sizeof(response));
	return response.header.nlmsg_len;
}

int __wrap_close(int fd) {
	assert_int_equal(fd, 42);
	closes++;
	errno = EBADF; /* Cleanup must not replace the actual setup error. */
	return 0;
}

static void reset(enum scenario_t next) {
	scenario = next;
	sockets = sends = polls = receives = closes = clocks = 0;
	sequence = 0;
	errno = 0;
}

static void test_success_and_bounded_retry(void **state) {
	(void)state;
	const enum scenario_t cases[] = {SUCCESS, SEND_EINTR, POLL_EINTR, READ_EINTR, READ_AGAIN, WRONG_SEQUENCE};

	for(unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		reset(cases[i]);
		assert_true(tun_pacing_setup(7));
		assert_int_equal(sockets, 1);
		assert_int_equal(closes, 1);
		assert_int_equal(sends, cases[i] == SEND_EINTR ? 2 : 1);
		assert_int_equal(receives, cases[i] == READ_EINTR || cases[i] == READ_AGAIN || cases[i] == WRONG_SEQUENCE ? 2 : 1);
	}
}

static void test_kernel_refusals_preserve_errno(void **state) {
	(void)state;
	const enum scenario_t cases[] = {DENIED, EXISTING_QDISC, UNSUPPORTED};
	const int errors[] = {EPERM, EEXIST, ENOENT};

	for(unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		reset(cases[i]);
		assert_false(tun_pacing_setup(7));
		assert_int_equal(errno, errors[i]);
		assert_int_equal(closes, 1);
		assert_int_equal(sends, 1); /* No replacement or recovery mutation. */
	}
}

static void test_malformed_or_untrusted_ack_is_rejected(void **state) {
	(void)state;
	const enum scenario_t cases[] = {SHORT_ADDRESS, BAD_FAMILY, NONKERNEL, MULTICAST,
	                                 SHORT_HEADER, SHORT_ACK, BAD_TYPE, BAD_ECHO_SEQUENCE,
	                                 BAD_ECHO_TYPE, POSITIVE_ERROR, INVALID_ERROR
	                                };

	for(unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		reset(cases[i]);
		assert_false(tun_pacing_setup(7));
		assert_int_equal(errno, EPROTO);
		assert_int_equal(closes, 1);
	}

	for(unsigned i = 0; i < 2; i++) {
		reset(i ? TRUNCATED : CONTROL_TRUNCATED);
		assert_false(tun_pacing_setup(7));
		assert_int_equal(errno, EMSGSIZE);
		assert_int_equal(closes, 1);
	}
}

static void test_io_failures_and_deadlines_are_bounded(void **state) {
	(void)state;
	const enum scenario_t cases[] = {SOCKET_FAIL, SEND_FAIL, SEND_SHORT, SEND_ALWAYS_EINTR,
	                                 POLL_TIMEOUT, POLL_FAIL, POLL_ERROR, READ_FAIL,
	                                 ALWAYS_WRONG_SEQUENCE, CLOCK_FAIL, EXPIRED
	                                };
	const int errors[] = {EPERM, EACCES, EIO, EINTR, ETIMEDOUT, EBADF, EIO, ENOBUFS,
	                      ETIMEDOUT, EIO, ETIMEDOUT
	                     };

	for(unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		reset(cases[i]);
		assert_false(tun_pacing_setup(7));
		assert_int_equal(errno, errors[i]);
		assert_int_equal(closes, cases[i] == SOCKET_FAIL || cases[i] == CLOCK_FAIL ? 0 : 1);
		assert_true(sends <= 16 && polls <= 16 && receives <= 16);
	}
}

static void test_invalid_interface_never_opens_socket(void **state) {
	(void)state;
	const unsigned invalid[] = {0, UINT_MAX};

	for(unsigned i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
		reset(SUCCESS);
		assert_false(tun_pacing_setup(invalid[i]));
		assert_int_equal(errno, EINVAL);
		assert_int_equal(sockets, 0);
		assert_int_equal(clocks, 0);
	}
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_success_and_bounded_retry),
		cmocka_unit_test(test_kernel_refusals_preserve_errno),
		cmocka_unit_test(test_malformed_or_untrusted_ack_is_rejected),
		cmocka_unit_test(test_io_failures_and_deadlines_are_bounded),
		cmocka_unit_test(test_invalid_interface_never_opens_socket),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
