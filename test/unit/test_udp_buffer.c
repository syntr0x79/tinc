/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/net.h"
#include "../../src/logger.h"

#if defined(HAVE_LINUX) && defined(SO_RCVBUFFORCE)
typedef struct buffer_call {
	bool setting;
	int option;
	int value;
	socklen_t length;
	int error;
} buffer_call;

static buffer_call calls[32];
static unsigned call_count, position, log_count, expected_logs;
static char last_log[512];

int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t length);
int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length);
void __wrap_logger(debug_t level, int priority, const char *format, ...);

static buffer_call *next_call(int fd, int level, int option, bool setting) {
	assert_int_equal(fd, 42);
	assert_int_equal(level, SOL_SOCKET);
	assert_true(position < call_count);
	buffer_call *call = &calls[position++];
	assert_int_equal(call->option, option);
	assert_int_equal(call->setting, setting);
	return call;
}

int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t length) {
	buffer_call *call = next_call(fd, level, option, true);
	assert_non_null(value);
	assert_int_equal(length, sizeof(int));
	assert_int_equal(*(const int *)value, call->value);

	if(call->error) {
		errno = call->error;
		return -1;
	}

	return 0;
}

int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
	buffer_call *call = next_call(fd, level, option, false);
	assert_non_null(value);
	assert_non_null(length);
	assert_int_equal(*length, sizeof(int));

	if(call->error) {
		errno = call->error;
		return -1;
	}

	*(int *)value = call->value;
	*length = call->length;
	return 0;
}

void __wrap_logger(debug_t level, int priority, const char *format, ...) {
	assert_int_equal(level, DEBUG_ALWAYS);
	assert_int_equal(priority, LOG_WARNING);
	log_count++;
	va_list ap;
	va_start(ap, format);
	vsnprintf(last_log, sizeof(last_log), format, ap);
	va_end(ap);
}

static void set_call(int option, int value, int error) {
	assert_true(call_count < sizeof(calls) / sizeof(*calls));
	calls[call_count++] = (buffer_call) {
		.setting = true, .option = option, .value = value, .error = error,
	};
}

static void get_call(int option, int value, socklen_t length, int error) {
	assert_true(call_count < sizeof(calls) / sizeof(*calls));
	calls[call_count++] = (buffer_call) {
		.option = option, .value = value, .length = length, .error = error,
	};
}

static int setup(void **state) {
	(void)state;
	call_count = position = log_count = expected_logs = 0;
	last_log[0] = 0;
	return 0;
}

static int teardown(void **state) {
	(void)state;
	assert_int_equal(position, call_count);
	assert_int_equal(log_count, expected_logs);
	return 0;
}

static void test_normal_receive_not_capped(void **state) {
	(void)state;
	set_call(SO_RCVBUF, 1048576, 0);
	get_call(SO_RCVBUF, 2097152, sizeof(int), 0);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, false);
}

static void test_force_receive_when_capped(void **state) {
	(void)state;
	set_call(SO_RCVBUF, 1048576, 0);
	/* The old actual < requested comparison missed this cap: Linux's
	   returned accounting value must reach twice the input allowance. */
	get_call(SO_RCVBUF, 1572864, sizeof(int), 0);
	set_call(SO_RCVBUFFORCE, 1048576, 0);
	get_call(SO_RCVBUF, 2097152, sizeof(int), 0);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, true);
}

static void test_force_unavailable_falls_back(void **state) {
	(void)state;
	const int errors[] = {EPERM, ENOPROTOOPT};

	for(unsigned i = 0; i < sizeof(errors) / sizeof(*errors); i++) {
		set_call(SO_RCVBUF, 1048576, 0);
		get_call(SO_RCVBUF, 425984, sizeof(int), 0);
		set_call(SO_RCVBUFFORCE, 1048576, errors[i]);
		configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, false);
	}
}

static void test_explicit_warning_once_without_capability(void **state) {
	(void)state;
	set_call(SO_RCVBUF, 1048576, 0);
	get_call(SO_RCVBUF, 425984, sizeof(int), 0);
	set_call(SO_RCVBUFFORCE, 1048576, EPERM);
	expected_logs = 1;
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, true);
	assert_non_null(strstr(last_log, "425984"));
}

static void test_zero_disables_configuration(void **state) {
	(void)state;
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 0, true);
	configure_udp_buffer(42, SO_SNDBUF, "SO_SNDBUF", 0, true);
}

static void test_negative_internal_size_is_harmless(void **state) {
	(void)state;
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", -1, true);
}

static void test_normal_setting_failure_keeps_socket(void **state) {
	(void)state;
	set_call(SO_RCVBUF, 1048576, ENOMEM);
	expected_logs = 1;
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, false);
}

static void test_readback_failure_skips_force(void **state) {
	(void)state;

	for(unsigned warnings = 0; warnings <= 1; warnings++) {
		set_call(SO_RCVBUF, 1048576, 0);
		get_call(SO_RCVBUF, 0, 0, EIO);
		configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, warnings);
	}

	expected_logs = 1;
}

static void test_invalid_readback_skips_force(void **state) {
	(void)state;
	const socklen_t lengths[] = {0, sizeof(int) + 1};

	for(unsigned i = 0; i < sizeof(lengths) / sizeof(*lengths); i++) {
		set_call(SO_RCVBUF, 1048576, 0);
		get_call(SO_RCVBUF, 425984, lengths[i], 0);
		configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, true);
	}

	set_call(SO_RCVBUF, 1048576, 0);
	get_call(SO_RCVBUF, -1, sizeof(int), 0);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, true);
	expected_logs = 3;
}

static void test_forced_readback_failure_is_best_effort(void **state) {
	(void)state;
	set_call(SO_RCVBUF, 1048576, 0);
	get_call(SO_RCVBUF, 425984, sizeof(int), 0);
	set_call(SO_RCVBUFFORCE, 1048576, 0);
	get_call(SO_RCVBUF, 0, 0, EIO);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1048576, false);
}

static void test_only_receive_can_force(void **state) {
	(void)state;
	set_call(SO_SNDBUF, 1048576, 0);
	configure_udp_buffer(42, SO_SNDBUF, "SO_SNDBUF", 1048576, false);
	set_call(SO_SNDBUF, 1048576, 0);
	get_call(SO_SNDBUF, 425984, sizeof(int), 0);
	expected_logs = 1;
	configure_udp_buffer(42, SO_SNDBUF, "SO_SNDBUF", 1048576, true);
}

static void test_large_integer_bounds(void **state) {
	(void)state;
	set_call(SO_RCVBUF, INT_MAX, 0);
	get_call(SO_RCVBUF, INT_MAX - 1, sizeof(int), 0);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", INT_MAX, true);
	set_call(SO_RCVBUF, INT_MAX / 2 + 1, 0);
	get_call(SO_RCVBUF, INT_MAX / 2, sizeof(int), 0);
	set_call(SO_RCVBUFFORCE, INT_MAX / 2 + 1, 0);
	get_call(SO_RCVBUF, INT_MAX - 1, sizeof(int), 0);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", INT_MAX / 2 + 1, true);
}

static void test_kernel_minimum_satisfies_small_request(void **state) {
	(void)state;
	set_call(SO_RCVBUF, 1, 0);
	get_call(SO_RCVBUF, 2304, sizeof(int), 0);
	configure_udp_buffer(42, SO_RCVBUF, "SO_RCVBUF", 1, true);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_normal_receive_not_capped, setup, teardown),
		cmocka_unit_test_setup_teardown(test_force_receive_when_capped, setup, teardown),
		cmocka_unit_test_setup_teardown(test_force_unavailable_falls_back, setup, teardown),
		cmocka_unit_test_setup_teardown(test_explicit_warning_once_without_capability, setup, teardown),
		cmocka_unit_test_setup_teardown(test_zero_disables_configuration, setup, teardown),
		cmocka_unit_test_setup_teardown(test_negative_internal_size_is_harmless, setup, teardown),
		cmocka_unit_test_setup_teardown(test_normal_setting_failure_keeps_socket, setup, teardown),
		cmocka_unit_test_setup_teardown(test_readback_failure_skips_force, setup, teardown),
		cmocka_unit_test_setup_teardown(test_invalid_readback_skips_force, setup, teardown),
		cmocka_unit_test_setup_teardown(test_forced_readback_failure_is_best_effort, setup, teardown),
		cmocka_unit_test_setup_teardown(test_only_receive_can_force, setup, teardown),
		cmocka_unit_test_setup_teardown(test_large_integer_bounds, setup, teardown),
		cmocka_unit_test_setup_teardown(test_kernel_minimum_satisfies_small_request, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
#else
int main(void) {
	return 77;
}
#endif
