/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/linux/udp_queue.h"

#define CAPTURE_MAX 256
static struct action {
	int result, error;
} actions[128];
static unsigned action_count, action_position, captured_count, error_count;
static uint8_t captured[CAPTURE_MAX][4], error_nodes[CAPTURE_MAX];
static int error_codes[CAPTURE_MAX];
static int call_fds[CAPTURE_MAX];
static unsigned calls;

int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length);
int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
	(void)fd;
	(void)level;
	(void)option;
	(void)value;
	(void)length;
	/* Existing cases exercise the mmsg fallback independently of offload. */
	errno = EIO;
	return -1;
}


int __wrap_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags);
int __wrap_sendmmsg(int fd, struct mmsghdr *messages, unsigned count, int flags) {
	assert_int_equal(flags, MSG_DONTWAIT);
	assert_true(calls < CAPTURE_MAX);
	call_fds[calls++] = fd;
	int result = (int)count;

	if(action_position < action_count) {
		struct action action = actions[action_position++];
		result = action.result;

		if(result < 0) {
			errno = action.error;
		}
	}

	if(result > 0) {
		assert_true((unsigned)result <= count);

		for(unsigned i = 0; i < (unsigned)result; i++) {
			assert_true(captured_count < CAPTURE_MAX);
			assert_int_equal(messages[i].msg_hdr.msg_iovlen, 1);
			assert_int_equal(messages[i].msg_hdr.msg_iov[0].iov_len, 4);
			assert_int_equal(messages[i].msg_hdr.msg_namelen, sizeof(struct sockaddr_in));
			const struct sockaddr_in *address = messages[i].msg_hdr.msg_name;
			uint8_t *bytes = messages[i].msg_hdr.msg_iov[0].iov_base;
			assert_int_equal(ntohs(address->sin_port), 1000 + bytes[2]);
			memcpy(captured[captured_count++], bytes, 4);
		}
	}

	return result;
}

static void on_error(const node_id_t *node, length_t length, int error) {
	assert_true(error_count < CAPTURE_MAX);
	assert_int_equal(length, 1400);
	error_nodes[error_count] = node->x[0];
	error_codes[error_count++] = error;
}

static void action(int result, int error) {
	assert_true(action_count < 128);
	actions[action_count++] = (struct action) {
		result, error
	};
}

static void enqueue(size_t socket_index, int fd, uint8_t marker) {
	sockaddr_t address = {.in = {.sin_family = AF_INET, .sin_port = htons((uint16_t)(1000 + marker))}};
	node_id_t node = {{marker}};
	uint8_t prefix[2] = {10, 20}, record[2] = {marker, 40};
	assert_true(udp_queue_enqueue(socket_index, fd, &address, &node, 1400, prefix, sizeof(prefix), record, sizeof(record)));
	/* Sources no longer exist by flush time; the queued packet owns all bytes. */
	memset(&address, 0xff, sizeof(address));
	memset(&node, 0xff, sizeof(node));
	memset(prefix, 0xff, sizeof(prefix));
	memset(record, 0xff, sizeof(record));
}

static int setup(void **state) {
	(void)state;
	action_count = action_position = captured_count = error_count = calls = 0;
	udp_queue_reset_stats();
	udp_queue_begin(on_error);
	return 0;
}

static int teardown(void **state) {
	(void)state;
	udp_queue_end();
	assert_int_equal(action_position, action_count);
	return 0;
}

static void test_owned_packet_and_callback_flush(void **state) {
	(void)state;
	enqueue(0, 41, 1);
	assert_int_equal(calls, 0);
	udp_queue_end();
	assert_int_equal(calls, 1);
	const uint8_t expected[4] = {10, 20, 1, 40};
	assert_memory_equal(captured[0], expected, sizeof(expected));
	assert_int_equal(udp_queue_get_stats()->sent, 1);
	assert_int_equal(udp_queue_get_stats()->sent_bytes, 4);
}

static void test_partial_send_retries_remaining_packets(void **state) {
	(void)state;
	const unsigned count = UDP_BATCH_SIZE < 3 ? UDP_BATCH_SIZE : 3;
	action(1, 0);
	action((int)count - 1, 0);

	for(uint8_t i = 0; i < count; i++) {
		enqueue(0, 41, i);
	}

	udp_queue_end();
	assert_int_equal(calls, 2);
	assert_int_equal(captured_count, count);

	for(unsigned i = 0; i < count; i++) {
		assert_int_equal(captured[i][2], i);
	}

	assert_int_equal(udp_queue_get_stats()->partial_batches, 1);
	assert_int_equal(udp_queue_get_stats()->dropped, 0);
}

static void test_interrupt_then_success(void **state) {
	(void)state;
	enqueue(0, 41, 1);
	action(-1, EINTR);
	action(1, 0);
	udp_queue_end();
	assert_int_equal(captured_count, 1);
	assert_int_equal(udp_queue_get_stats()->interrupted, 1);
	assert_int_equal(udp_queue_get_stats()->dropped, 0);
}

static void test_persistent_interrupt_is_bounded(void **state) {
	(void)state;
	enqueue(0, 41, 1);

	for(unsigned i = 0; i < 8; i++) {
		action(-1, EINTR);
	}

	udp_queue_end();
	assert_int_equal(calls, 8);
	assert_int_equal(udp_queue_get_stats()->dropped, 1);
	assert_int_equal(error_count, 0);
}

static void test_mtu_error_only_drops_failing_packet(void **state) {
	(void)state;
	action(-1, EMSGSIZE);
	action(1, 0);
	enqueue(0, 41, 1);
	enqueue(0, 41, 2);
	udp_queue_end();
	assert_int_equal(error_count, 1);
	assert_int_equal(error_nodes[0], 1);
	assert_int_equal(error_codes[0], EMSGSIZE);
	assert_int_equal(captured_count, 1);
	assert_int_equal(captured[0][2], 2);
	assert_int_equal(udp_queue_get_stats()->dropped, 1);
	assert_int_equal(udp_queue_get_stats()->mtu_errors, 1);
}

static void test_capacity_backpressure_does_not_poison_next_batch(void **state) {
	(void)state;
	action(-1, EAGAIN);

	for(unsigned i = 0; i < UDP_BATCH_SIZE; i++) {
		enqueue(0, 41, (uint8_t)i);
	}

	assert_int_equal(udp_queue_get_stats()->dropped, UDP_BATCH_SIZE);
	assert_int_equal(udp_queue_get_stats()->would_block, 1);
	enqueue(0, 41, 99);
	udp_queue_end();
	assert_int_equal(captured_count, 1);
	assert_int_equal(captured[0][2], 99);
	assert_int_equal(error_count, 0);
}

static void test_socket_switch_preserves_enqueue_order(void **state) {
	(void)state;
	enqueue(0, 41, 1);
	enqueue(1, 42, 2);
	enqueue(0, 41, 3);
	udp_queue_end();
	assert_int_equal(calls, 3);
	assert_int_equal(call_fds[0], 41);
	assert_int_equal(call_fds[1], 42);
	assert_int_equal(call_fds[2], 41);

	for(unsigned i = 0; i < 3; i++) {
		assert_int_equal(captured[i][2], i + 1);
	}
}

static void test_explicit_flush_before_probe_order(void **state) {
	(void)state;
	enqueue(0, 41, 1);
	udp_queue_flush();
	assert_int_equal(captured_count, 1);
	enqueue(0, 41, 2);
	udp_queue_end();
	assert_int_equal(captured_count, 2);
	assert_int_equal(calls, 2);
}

static void test_immediate_statistics(void **state) {
	(void)state;
	udp_queue_record_immediate(4, 4, 0);
	udp_queue_record_immediate(-1, 4, EAGAIN);
	udp_queue_record_immediate(-1, 4, EINTR);
	udp_queue_record_immediate(-1, 4, EMSGSIZE);
	const udp_queue_stats_t *stats = udp_queue_get_stats();
	assert_int_equal(stats->sendto_calls, 4);
	assert_int_equal(stats->sent, 1);
	assert_int_equal(stats->dropped, 3);
	assert_int_equal(stats->would_block, 1);
	assert_int_equal(stats->interrupted, 1);
	assert_int_equal(stats->mtu_errors, 1);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_owned_packet_and_callback_flush, setup, teardown),
		cmocka_unit_test_setup_teardown(test_partial_send_retries_remaining_packets, setup, teardown),
		cmocka_unit_test_setup_teardown(test_interrupt_then_success, setup, teardown),
		cmocka_unit_test_setup_teardown(test_persistent_interrupt_is_bounded, setup, teardown),
		cmocka_unit_test_setup_teardown(test_mtu_error_only_drops_failing_packet, setup, teardown),
		cmocka_unit_test_setup_teardown(test_capacity_backpressure_does_not_poison_next_batch, setup, teardown),
		cmocka_unit_test_setup_teardown(test_socket_switch_preserves_enqueue_order, setup, teardown),
		cmocka_unit_test_setup_teardown(test_explicit_flush_before_probe_order, setup, teardown),
		cmocka_unit_test_setup_teardown(test_immediate_statistics, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
