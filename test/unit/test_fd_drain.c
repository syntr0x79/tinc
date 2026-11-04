/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/conf.h"
#include "../../src/device.h"
#include "../../src/route.h"

static void configure_device(int fd) {
	char value[32];
	snprintf(value, sizeof(value), "%d", fd);
	config_t *config = new_config();
	config->variable = strdup("Device");
	config->value = strdup(value);
	config_add(&config_tree, config);
	routing_mode = RMODE_ROUTER;
	assert_true(fd_devops.setup());
}

static void close_device(void) {
	fd_devops.close();
	splay_empty_tree(&config_tree);
}

static void test_shared_pipe_never_drains(void **state) {
	(void)state;
	int descriptors[2];
	assert_int_equal(pipe(descriptors), 0);
	configure_device(descriptors[0]);
	const uint8_t payload[] = {0x45, 1, 2, 3};
	assert_int_equal(write(descriptors[1], payload, sizeof(payload)), sizeof(payload));
	int original = fcntl(descriptors[0], F_GETFL);
	assert_true(original >= 0);
	assert_int_equal(fcntl(descriptors[0], F_SETFL, original | O_NONBLOCK), 0);
	vpn_packet_t packet = {.offset = DEFAULT_PACKET_OFFSET};
	errno = 0;
	assert_false(fd_devops.read_nonblocking(&packet));
	assert_int_equal(errno, EAGAIN);
	assert_int_equal(fcntl(descriptors[0], F_GETFL), original | O_NONBLOCK);
	uint8_t received[sizeof(payload)];
	assert_int_equal(read(descriptors[0], received, sizeof(received)), sizeof(payload));
	assert_memory_equal(received, payload, sizeof(payload));

	/* Another owner may clear O_NONBLOCK after setup. No speculative read is
	   permitted on an empty descriptor, regardless of its current flags. */
	assert_int_equal(fcntl(descriptors[0], F_SETFL, original), 0);
	alarm(2);
	errno = 0;
	assert_false(fd_devops.read_nonblocking(&packet));
	assert_int_equal(errno, EAGAIN);
	alarm(0);
	assert_int_equal(fcntl(descriptors[0], F_GETFL), original);
	close(descriptors[1]);
	close_device();
}

static void test_blocking_socket_drains_without_changing_flags(void **state) {
	(void)state;
	int descriptors[2];
	assert_int_equal(socketpair(AF_UNIX, SOCK_DGRAM, 0, descriptors), 0);
	configure_device(descriptors[0]);
	int original = fcntl(descriptors[0], F_GETFL);
	assert_int_equal(original & O_NONBLOCK, 0);
	const uint8_t payload[20] = {0x45};
	assert_int_equal(send(descriptors[1], payload, sizeof(payload), 0), sizeof(payload));
	vpn_packet_t packet = {.offset = DEFAULT_PACKET_OFFSET};
	assert_true(fd_devops.read_nonblocking(&packet));
	assert_int_equal(packet.len, sizeof(payload) + 14);
	assert_memory_equal(DATA(&packet) + 14, payload, sizeof(payload));
	assert_int_equal(fcntl(descriptors[0], F_GETFL), original);

	packet.offset = DEFAULT_PACKET_OFFSET;
	alarm(2);
	errno = 0;
	assert_false(fd_devops.read_nonblocking(&packet));
	assert_int_equal(errno, EAGAIN);
	alarm(0);
	assert_int_equal(fcntl(descriptors[0], F_GETFL), original);
	close(descriptors[1]);
	close_device();
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_shared_pipe_never_drains),
		cmocka_unit_test(test_blocking_socket_drains_without_changing_flags),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
