/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/protocol.h"
#include "../../src/buffer.h"

#if defined(HAVE_SENDMMSG) && UDP_BATCH_SIZE > 1
#include "../../src/linux/udp_queue.h"
static uint64_t expected_udp_sent;

int __wrap_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags);
int __wrap_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags) {
	(void)fd;
	(void)messages;
	assert_int_equal(flags, MSG_DONTWAIT);
	return (int)count;
}
#endif

static unsigned requests, payloads;
bool __wrap_send_request(connection_t *c, const char *format, ...);
bool __wrap_send_meta(connection_t *c, const void *data, size_t len);
void __wrap_send_meta_raw(connection_t *c, const void *data, size_t len);

bool __wrap_send_request(connection_t *c, const char *format, ...) {
	(void)c;
	(void)format;
#if defined(HAVE_SENDMMSG) && UDP_BATCH_SIZE > 1

	if(expected_udp_sent) {
		assert_int_equal(udp_queue_get_stats()->sent, expected_udp_sent);
	}

#endif
	requests++;
	return true;
}
bool __wrap_send_meta(connection_t *c, const void *data, size_t len) {
	(void)c;
	(void)data;
	(void)len;
	payloads++;
	return true;
}
void __wrap_send_meta_raw(connection_t *c, const void *data, size_t len) {
	(void)__wrap_send_meta(c, data, len);
}
static void test_consumed_prefix_is_not_congestion(void **state) {
	(void)state;
	int saved_limit = maxoutbufsize;
	maxoutbufsize = 4096;
	connection_t c = {0};
	char *bytes = buffer_prepare(&c.outbuf, 8192);
	memset(bytes, 0, 8192);
	assert_non_null(buffer_read(&c.outbuf, 8092));
	assert_int_equal(c.outbuf.len - c.outbuf.offset, 100);
	vpn_packet_t packet = {.offset = DEFAULT_PACKET_OFFSET, .len = 32};
	requests = payloads = 0;
	assert_true(send_tcppacket(&c, &packet));
	assert_true(send_sptps_tcppacket(&c, DATA(&packet), packet.len));
	assert_int_equal(requests, 2);
	assert_int_equal(payloads, 2);
	buffer_clear(&c.outbuf);
	maxoutbufsize = saved_limit;
}
static void test_real_backlog_still_drops(void **state) {
	(void)state;
	int saved_limit = maxoutbufsize;
	maxoutbufsize = 4096;
	connection_t c = {0};
	(void)buffer_prepare(&c.outbuf, 8192);
	vpn_packet_t packet = {.offset = DEFAULT_PACKET_OFFSET, .len = 32};
	requests = payloads = 0;
	assert_true(send_tcppacket(&c, &packet));
	assert_true(send_sptps_tcppacket(&c, DATA(&packet), packet.len));
	assert_int_equal(requests, 0);
	assert_int_equal(payloads, 0);
	buffer_clear(&c.outbuf);
	maxoutbufsize = saved_limit;
}
static void test_tiny_limits_do_not_divide_by_zero(void **state) {
	(void)state;
	int saved_limit = maxoutbufsize;
	connection_t c = {0};
	(void)buffer_prepare(&c.outbuf, 1);
	vpn_packet_t packet = {.offset = DEFAULT_PACKET_OFFSET, .len = 32};

	for(int limit = 0; limit <= 1; limit++) {
		maxoutbufsize = limit;
		requests = payloads = 0;
		assert_true(send_tcppacket(&c, &packet));
		assert_int_equal(requests, 0);
		assert_int_equal(payloads, 0);
	}

	buffer_clear(&c.outbuf);
	maxoutbufsize = saved_limit;
}

#if defined(HAVE_SENDMMSG) && UDP_BATCH_SIZE > 1
static void test_tcp_fallback_flushes_staged_udp(void **state) {
	(void)state;
	int saved_limit = maxoutbufsize;
	maxoutbufsize = 4096;
	connection_t c = {0};
	vpn_packet_t packet = {.offset = DEFAULT_PACKET_OFFSET, .len = 32};
	sockaddr_t address = {.in = {.sin_family = AF_INET}};
	node_id_t node = {{1}};
	udp_queue_reset_stats();
	udp_queue_begin(NULL);

	for(unsigned i = 1; i <= 2; i++) {
		assert_true(udp_queue_enqueue(0, 42, &address, &node, packet.len,
		                              NULL, 0, DATA(&packet), packet.len));
		expected_udp_sent = i;

		if(i == 1) {
			assert_true(send_tcppacket(&c, &packet));
		} else {
			assert_true(send_sptps_tcppacket(&c, DATA(&packet), packet.len));
		}
	}

	expected_udp_sent = 0;
	udp_queue_end();
	maxoutbufsize = saved_limit;
}
#endif
int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_consumed_prefix_is_not_congestion),
		cmocka_unit_test(test_real_backlog_still_drops),
		cmocka_unit_test(test_tiny_limits_do_not_divide_by_zero),
#if defined(HAVE_SENDMMSG) && UDP_BATCH_SIZE > 1
		cmocka_unit_test(test_tcp_fallback_flushes_staged_udp),
#endif
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
