/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/linux/udp_queue.h"
#include "../../src/linux/udp_gro.h"
#include <netinet/udp.h>
#include <sys/wait.h>
#include <poll.h>

#if defined(UDP_SEGMENT) && defined(UDP_GRO)

#define CHECK(condition) do { if(!(condition)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); _exit(1); } } while(0)
static bool real_io;
static int probe_error, send_error, set_error, effective_gro;
static int mode;
static unsigned probes, sends, mmsgs, direct_sends, sets, last_setting;
static unsigned captured, callbacks, errors;
static uint8_t markers[256];
static size_t lengths[256];
static bool stop_first;

int __real_getsockopt(int, int, int, void *, socklen_t *);
int __real_setsockopt(int, int, int, const void *, socklen_t);
ssize_t __real_sendmsg(int, const struct msghdr *, int);
ssize_t __real_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
int __real_sendmmsg(int, struct mmsghdr *, unsigned, int);
ssize_t __real_recvmsg(int, struct msghdr *, int);
int __real_recvmmsg(int, struct mmsghdr *, unsigned, int, struct timespec *);
int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length);
int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t length);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags);
ssize_t __wrap_sendto(int fd, const void *bytes, size_t length, int flags, const struct sockaddr *address, socklen_t address_length);
int __wrap_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *message, int flags);
int __wrap_recvmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags, struct timespec *timeout);

int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
	if(real_io) {
		return __real_getsockopt(fd, level, option, value, length);
	}

	CHECK(level == SOL_UDP);

	if(option == UDP_SEGMENT) {
		probes++;

		if(probe_error) {
			errno = probe_error;
			return -1;
		}

		*(int *)value = 0;
	} else {
		CHECK(option == UDP_GRO);
		*(int *)value = effective_gro;
	}

	*length = sizeof(int);
	return 0;
}
int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t length) {
	if(real_io) {
		return __real_setsockopt(fd, level, option, value, length);
	}

	CHECK(level == SOL_UDP && option == UDP_GRO && length == sizeof(int));
	sets++;
	last_setting = (unsigned) * (const int *)value;

	if(set_error) {
		errno = set_error;
		return -1;
	}

	effective_gro = (int)last_setting;
	return 0;
}
static void capture(const void *bytes, size_t length) {
	CHECK(captured < 256 && length > 0 && length <= MAXSIZE);
	markers[captured] = *(const uint8_t *)bytes;

	for(size_t i = 0; i < length; i++) {
		CHECK(((const uint8_t *)bytes)[i] == markers[captured]);
	}

	lengths[captured++] = length;
}
ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags) {
	if(real_io) {
		return __real_sendmsg(fd, message, flags);
	}

	CHECK(flags == MSG_DONTWAIT);
	sends++;

	if(send_error) {
		errno = send_error;
		return -1;
	}

	struct cmsghdr *cmsg = CMSG_FIRSTHDR(message);

	CHECK(cmsg && cmsg->cmsg_level == SOL_UDP && cmsg->cmsg_type == UDP_SEGMENT);

	CHECK(cmsg->cmsg_len == CMSG_LEN(sizeof(uint16_t)));

	uint16_t segment;

	memcpy(&segment, CMSG_DATA(cmsg), sizeof(segment));

	CHECK(segment > 0 && message->msg_iovlen >= 2 && message->msg_iovlen <= 64);

	size_t total = 0;

	for(size_t i = 0; i < message->msg_iovlen; i++) {
		CHECK(message->msg_iov[i].iov_len == segment);
		total += message->msg_iov[i].iov_len;
		capture(message->msg_iov[i].iov_base, message->msg_iov[i].iov_len);
	}

	CHECK(total <= 65507);
	return (ssize_t)total;
}
ssize_t __wrap_sendto(int fd, const void *bytes, size_t length, int flags, const struct sockaddr *address, socklen_t address_length) {
	if(real_io) {
		return __real_sendto(fd, bytes, length, flags, address, address_length);
	}

	CHECK(flags == MSG_DONTWAIT);
	direct_sends++;
	capture(bytes, length);
	return (ssize_t)length;
}
int __wrap_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags) {
	if(real_io) {
		return __real_sendmmsg(fd, messages, count, flags);
	}

	CHECK(flags == MSG_DONTWAIT);
	mmsgs++;

	if(mode == 30 && mmsgs == 1) {
		count = 1;
	} else if(mode == 30) {
		errno = EAGAIN;
		return -1;
	}

	for(unsigned i = 0; i < count; i++) {
		capture(messages[i].msg_hdr.msg_iov[0].iov_base, messages[i].msg_hdr.msg_iov[0].iov_len);
	}

	return (int)count;
}
static void fill_message(struct msghdr *message, uint8_t marker, size_t bytes, int segment, int flags) {
	CHECK(message->msg_iovlen == 1 && message->msg_iov[0].iov_len >= bytes);

	for(size_t i = 0; i < bytes; i++) {
		((uint8_t *)message->msg_iov[0].iov_base)[i] = (uint8_t)(marker + (segment > 0 ? i / (size_t)segment : 0));
	}

	sockaddr_t address = {.in = {.sin_family = AF_INET, .sin_port = htons(1234)}};
	memcpy(message->msg_name, &address.in, sizeof(address.in));
	message->msg_namelen = sizeof(address.in);
	message->msg_flags = flags;

	if(segment >= 0) {
		CHECK(message->msg_controllen >= CMSG_SPACE(sizeof(int)));
		struct cmsghdr *cmsg = CMSG_FIRSTHDR(message);
		cmsg->cmsg_level = SOL_UDP;
		cmsg->cmsg_type = UDP_GRO;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &segment, sizeof(segment));
		message->msg_controllen = CMSG_SPACE(sizeof(int));
	} else {
		message->msg_controllen = 0;
	}
}
ssize_t __wrap_recvmsg(int fd, struct msghdr *message, int flags) {
	if(real_io) {
		return __real_recvmsg(fd, message, flags);
	}

	CHECK(flags == MSG_DONTWAIT);

	if(mode == 10) {
		fill_message(message, 1, 4, -1, 0);
		return 4;
	}

	fill_message(message, 1, 10, 4, mode == 11 ? MSG_TRUNC : mode == 12 ? MSG_CTRUNC : 0);

	if(mode == 13) {
		((struct cmsghdr *)message->msg_control)->cmsg_len = CMSG_LEN(sizeof(int)) - 1;
	}

	if(mode == 14) {
		int value = 0;
		memcpy(CMSG_DATA(CMSG_FIRSTHDR(message)), &value, sizeof(value));
	}

	if(mode == 15) {
		message->msg_controllen = 1;
	}

	if(mode == 16) {
		message->msg_control = NULL;
		message->msg_controllen = 1;
	}

	if(mode == 17) {
		message->msg_controllen = 0;
	}

	return mode == 17 ? MAXSIZE + 1 : 10;
}
int __wrap_recvmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags, struct timespec *timeout) {
	if(real_io) {
		return __real_recvmmsg(fd, messages, count, flags, timeout);
	}

	CHECK(mode == 10 && count == 8 && flags == MSG_DONTWAIT && !timeout);
	fill_message(&messages[0].msg_hdr, 2, 8, 4, 0);
	messages[0].msg_len = 8;
	fill_message(&messages[1].msg_hdr, 9, 4, 0, MSG_CTRUNC);
	messages[1].msg_len = 4;
	fill_message(&messages[2].msg_hdr, 4, 4, -1, 0);
	messages[2].msg_len = 4;
	return 3;
}
static bool receive_packet(vpn_packet_t *packet, sockaddr_t *address, void *userdata) {
	(void)userdata;
	CHECK(packet->offset == 0 && packet->priority == 0 && (address->sa.sa_family == AF_INET || (real_io && address->sa.sa_family == AF_INET6)));
	capture(DATA(packet), packet->len);
	callbacks++;
	return !(stop_first && callbacks == 1);
}
static void on_error(const node_id_t *node, length_t original_length, int error) {
	(void)node;
	(void)original_length;
	(void)error;
	errors++;
}
static void enqueue_packet(int fd, const sockaddr_t *address, uint8_t marker, size_t length) {
	uint8_t bytes[MAXSIZE];
	memset(bytes, marker, length);
	node_id_t node = {{marker}};
	CHECK(udp_queue_enqueue(0, fd, address, &node, (length_t)length, NULL, 0, bytes, length));
	memset(bytes, 0, length);
}
static void queue_case(unsigned which) {
	sockaddr_t address = {.in6 = {.sin6_family = AF_INET6, .sin6_port = htons(1234), .sin6_scope_id = 1, .sin6_flowinfo = 1}};

	if(which == 1) {
		probe_error = ENOPROTOOPT;
	}

	if(which == 2) {
		probe_error = EIO;
	}

	if(which == 3) {
		send_error = EINVAL;
	}

	if(which == 4) {
		send_error = EIO;
	}

	if(which == 5) {
		send_error = EMSGSIZE;
	}

	if(which == 6) {
		send_error = EINTR;
	}

	if(which == 7) {
		send_error = EAGAIN;
		mode = 30;
	}

	udp_queue_reset_stats();
	udp_queue_begin(on_error);
	enqueue_packet(42, &address, 1, 4);

	if(which == 1) {
		CHECK(!udp_queue_active() && direct_sends == 1 && probes == 1);
		udp_queue_end();
		CHECK(captured == 1);
		return;
	}

	enqueue_packet(42, &address, 2, 4);

	if(which == 8) {
		address.in6.sin6_scope_id = 2;
		enqueue_packet(42, &address, 3, 4);
		enqueue_packet(42, &address, 4, 4);
		address.in6.sin6_flowinfo = 2;
		enqueue_packet(42, &address, 5, 4);
		enqueue_packet(42, &address, 6, 4);
		enqueue_packet(42, &address, 7, 5);
		enqueue_packet(42, &address, 8, 5);
	}

	udp_queue_end();
	const udp_queue_stats_t *stats = udp_queue_get_stats();

	if(which == 6) {
		CHECK(sends == 8 && stats->interrupted == 8 && stats->dropped == 2 && captured == 0);
		return;
	}

	if(which == 7) {
		CHECK(sends == 1 && mmsgs == 2 && stats->sent == 1 && stats->dropped == 1);
		return;
	}

	CHECK(captured == (which == 8 ? 8U : 2U));

	for(unsigned i = 0; i < captured; i++) {
		CHECK(markers[i] == i + 1);
	}

	if(which == 2) {
		CHECK(sends == 0 && mmsgs == 1);
	} else if(which >= 3 && which <= 5) {
		CHECK(sends == 1 && mmsgs == 1 && stats->gso_fallbacks == 1);
	} else {
		CHECK(mmsgs == 0 && sends == (which == 8 ? 4U : 1U));
	}

	CHECK(probes == 1);
}
static void limit_case(void) {
	sockaddr_t address = {.in = {.sin_family = AF_INET, .sin_port = htons(1234)}};
	udp_queue_begin(NULL);

	for(unsigned i = 0; i < UDP_BATCH_SIZE; i++) {
		enqueue_packet(42, &address, (uint8_t)i, MAXSIZE);
	}

	udp_queue_end();
	CHECK(captured == UDP_BATCH_SIZE);
}
static void gro_case(unsigned which) {
	mode = (int)which;
	stop_first = which == 18;
	udp_queue_reset_stats();
	udp_gro_receive(42, receive_packet, NULL);

	if(which >= 11 && which <= 17) {
		CHECK(captured == 0 && udp_queue_get_stats()->gro_invalid == 1);
	} else if(which == 10) {
		CHECK(captured == 4 && markers[0] == 1 && markers[1] == 2 && markers[2] == 3 && markers[3] == 4);
	} else if(which == 18) {
		CHECK(captured == 1);
	} else {
		CHECK(captured == 3 && lengths[0] == 4 && lengths[1] == 4 && lengths[2] == 2);
	}
}
static void enable_case(unsigned which) {
	if(which == 21) {
		set_error = ENOPROTOOPT;
		CHECK(!udp_gro_enable(42));
	} else if(which == 22) {
		set_error = EPERM;
		effective_gro = 1;
		CHECK(udp_gro_enable(42));
	} else {
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD
		CHECK(udp_gro_enable(42));
		CHECK(last_setting == 1);
#else
		CHECK(!udp_gro_enable(42));
		CHECK(last_setting == 0);
#endif
	}

	CHECK(sets == 1);
}
static void real_boundaries(int family) {
	real_io = true;
	int receiver = socket(family, SOCK_DGRAM, IPPROTO_UDP);
	int sender = socket(family, SOCK_DGRAM, IPPROTO_UDP);

	if(receiver < 0 || sender < 0) {
		if(errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT) {
			_exit(77);
		}

		CHECK(false);
	}

	sockaddr_t address = {0};
	socklen_t address_length;

	if(family == AF_INET) {
		address.in.sin_family = AF_INET;
		address.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		address_length = sizeof(address.in);
	} else {
		address.in6.sin6_family = AF_INET6;
		address.in6.sin6_addr = in6addr_loopback;
		address_length = sizeof(address.in6);
	}

	CHECK(bind(receiver, &address.sa, address_length) == 0);
	CHECK(getsockname(receiver, &address.sa, &address_length) == 0);

	for(int enabled = 0; enabled <= 1; enabled++) {
		if(__real_setsockopt(receiver, SOL_UDP, UDP_GRO, &enabled, sizeof(enabled)) < 0) {
			CHECK(errno == ENOPROTOOPT || errno == EOPNOTSUPP);

			if(enabled) {
				break;
			}
		}

		captured = callbacks = 0;
		udp_queue_reset_stats();
		udp_queue_begin(NULL);

		for(uint8_t id = 1; id <= 2; id++) {
			if(udp_queue_active()) {
				enqueue_packet(sender, &address, id, 4);
			} else {
				uint8_t bytes[4] = {id, id, id, id};
				CHECK(__real_sendto(sender, bytes, sizeof(bytes), MSG_DONTWAIT, &address.sa, address_length) == sizeof(bytes));
			}
		}

		udp_queue_end();

		for(unsigned tries = 0; captured < 2 && tries < 4; tries++) {
			struct pollfd descriptor = {.fd = receiver, .events = POLLIN};
			CHECK(poll(&descriptor, 1, 1000) == 1);
			udp_gro_receive(receiver, receive_packet, NULL);
		}

		CHECK(captured == 2 && markers[0] == 1 && markers[1] == 2 && lengths[0] == 4 && lengths[1] == 4);

		if(enabled && udp_queue_get_stats()->gso_packets) {
			CHECK(udp_queue_get_stats()->gro_aggregates > 0);
		}
	}

	close(receiver);
	close(sender);
}

static void run_child(unsigned which) {
	pid_t child = fork();
	assert_true(child >= 0);

	if(!child) {
		if(which == 40 || which == 41) {
			real_boundaries(which == 40 ? AF_INET : AF_INET6);
		} else if(which <= 8) {
			queue_case(which);
		} else if(which == 9) {
			limit_case();
		} else if(which <= 19) {
			gro_case(which);
		} else {
			enable_case(which);
		}

		_exit(0);
	}

	int status;
	assert_int_equal(waitpid(child, &status, 0), child);
	assert_true(WIFEXITED(status));

	if(WEXITSTATUS(status) == 77) {
		skip();
	}

	assert_int_equal(WEXITSTATUS(status), 0);
}
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(UDP_SEGMENT) && UDP_BATCH_SIZE >= 8
static void test_gso(void **state) {
	(void)state;

	for(unsigned i = 0; i <= 9; i++) {
		run_child(i);
	}
}
#endif

static void test_gro(void **state) {
	(void)state;

	for(unsigned i = 10; i <= 19; i++) {
		run_child(i);
	}
}
static void test_enable(void **state) {
	(void)state;

	for(unsigned i = 20; i <= 22; i++) {
		run_child(i);
	}
}
static void test_real_ipv4(void **state) {
	(void)state;
	run_child(40);
}
static void test_real_ipv6(void **state) {
	(void)state;
	run_child(41);
}
int main(void) {
	const struct CMUnitTest tests[] = {
#if defined(ENABLE_UDP_OFFLOAD) && ENABLE_UDP_OFFLOAD && defined(UDP_SEGMENT) && UDP_BATCH_SIZE >= 8
		cmocka_unit_test(test_gso),
#endif
		cmocka_unit_test(test_gro), cmocka_unit_test(test_enable),
		cmocka_unit_test(test_real_ipv4), cmocka_unit_test(test_real_ipv6),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}

#else
int main(void) {
	return 77;
}
#endif
