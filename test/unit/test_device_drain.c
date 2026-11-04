/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/device.h"
#include "../../src/node.h"
#include "../../src/route.h"

static node_t self;
static node_t *saved_myself;
static devops_t saved_devops;
static unsigned available, reads, routed, sleeps, exits;
static int failure_errno;
static bool invalidate_watcher;

void __wrap_route(node_t *source, vpn_packet_t *packet);
bool __wrap_sleep_millis(unsigned int ms);
void __wrap_event_exit(void);

void __wrap_route(node_t *source, vpn_packet_t *packet) {
	assert_ptr_equal(source, myself);
	routed++;
	/* Each read must get a newly initialized packet, even when routing altered it. */
	packet->offset = 7;
	packet->priority = 99;

	if(invalidate_watcher) {
		io_tree.generation++;
	}
}

bool __wrap_sleep_millis(unsigned int ms) {
	(void)ms;
	sleeps++;
	return true;
}

void __wrap_event_exit(void) {
	exits++;
}

static bool read_packet(vpn_packet_t *packet) {
	assert_int_equal(packet->offset, DEFAULT_PACKET_OFFSET);
	assert_int_equal(packet->priority, 0);
	reads++;

	if(!available) {
		errno = failure_errno;
		return false;
	}

	available--;
	packet->len = 64;
	return true;
}

static int setup(void **state) {
	(void)state;
	saved_myself = myself;
	saved_devops = devops;
	memset(&self, 0, sizeof(self));
	myself = &self;
	devops = (devops_t) {
		.read = read_packet, .read_nonblocking = read_packet
	};
	available = reads = routed = sleeps = exits = 0;
	failure_errno = EAGAIN;
	invalidate_watcher = false;
	return 0;
}

static int teardown(void **state) {
	(void)state;
	/* Reset handle_device_data's consecutive-error counter for the next test. */
	available = 1;
	invalidate_watcher = false;
	devops.read_nonblocking = NULL;
	handle_device_data(NULL, 0);
	devops = saved_devops;
	myself = saved_myself;
	return 0;
}

static void test_burst_is_bounded(void **state) {
	(void)state;
	available = 100;
	handle_device_data(NULL, 0);
	assert_int_equal(reads, 32);
	assert_int_equal(routed, 32);
	assert_int_equal(myself->in_packets, 32);
	assert_int_equal(myself->in_bytes, 32 * 64);
}

static void test_backend_without_nonblocking_callback_reads_once(void **state) {
	(void)state;
	available = 100;
	devops.read_nonblocking = NULL;
	handle_device_data(NULL, 0);
	assert_int_equal(reads, 1);
	assert_int_equal(routed, 1);
}

static void test_empty_device_is_not_an_error(void **state) {
	(void)state;

	for(unsigned i = 0; i < 16; i++) {
		handle_device_data(NULL, 0);
	}

	assert_int_equal(sleeps, 0);
	assert_int_equal(exits, 0);
	assert_int_equal(routed, 0);
}

static void test_io_invalidation_ends_burst(void **state) {
	(void)state;
	available = 100;
	invalidate_watcher = true;
	handle_device_data(NULL, 0);
	assert_int_equal(reads, 1);
	assert_int_equal(routed, 1);
}

static void test_real_errors_retain_backoff_and_exit(void **state) {
	(void)state;
	failure_errno = EIO;

	for(unsigned i = 0; i < 11; i++) {
		handle_device_data(NULL, 0);
	}

	assert_int_equal(sleeps, 11);
	assert_int_equal(exits, 1);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_burst_is_bounded, setup, teardown),
		cmocka_unit_test_setup_teardown(test_backend_without_nonblocking_callback_reads_once, setup, teardown),
		cmocka_unit_test_setup_teardown(test_empty_device_is_not_an_error, setup, teardown),
		cmocka_unit_test_setup_teardown(test_io_invalidation_ends_burst, setup, teardown),
		cmocka_unit_test_setup_teardown(test_real_errors_retain_backoff_and_exit, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
