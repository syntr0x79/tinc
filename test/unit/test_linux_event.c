#include "unittest.h"
#include "../../src/event.h"
#include <sys/epoll.h>

int __wrap_epoll_create(int size);
int __wrap_epoll_ctl(int set, int operation, int fd, struct epoll_event *event);
int __wrap_epoll_wait(int set, struct epoll_event *events, int count, int timeout);
int __wrap_close(int fd);
int __real_close(int fd);
struct timeval *__wrap_timeout_execute(struct timeval *diff);

static unsigned creates, closes, calls;
static int operations[16], descriptors[16];
static uint32_t masks[16];
static int failing_operation, failure_errno;
static bool fail_once;
static io_t *delivered_io[2];
static unsigned callback_calls;

int __wrap_epoll_create(int size) {
	assert_true(size > 0);
	creates++;
	/* A valid epoll descriptor may be zero when standard input is closed. */
	return 0;
}

int __wrap_epoll_ctl(int set, int operation, int fd, struct epoll_event *event) {
	assert_int_equal(set, 0);
	assert_true(calls < sizeof(operations) / sizeof(*operations));
	operations[calls] = operation;
	descriptors[calls] = fd;
	masks[calls] = event ? event->events : 0;
	calls++;

	if(fail_once && operation == failing_operation) {
		fail_once = false;
		errno = failure_errno;
		return -1;
	}

	return 0;
}

int __wrap_epoll_wait(int set, struct epoll_event *events, int count, int timeout) {
	assert_int_equal(set, 0);
	assert_true(count >= 2);
	assert_true(timeout >= 0);

	if(delivered_io[0]) {
		events[0] = (struct epoll_event) {
			.events = EPOLLIN | EPOLLOUT, .data.ptr = delivered_io[0]
		};
		events[1] = (struct epoll_event) {
			.events = EPOLLIN, .data.ptr = delivered_io[1]
		};
		delivered_io[0] = NULL;
		return 2;
	}

	event_exit();
	return 0;
}

int __wrap_close(int fd) {
	if(fd == 0) {
		closes++;
		return 0;
	}

	return __real_close(fd);
}

struct timeval *__wrap_timeout_execute(struct timeval *diff) {
	*diff = (struct timeval) {
		.tv_sec = 1
	};
	return diff;
}

static void idle_callback(void *data, int flags) {
	(void)data;
	(void)flags;
	fail_msg("unexpected callback");
}

static int setup(void **state) {
	(void)state;
	/* event_loop deinitializes the static backend even when no events fire. */
	delivered_io[0] = NULL;
	assert_true(event_loop());
	creates = closes = calls = callback_calls = 0;
	fail_once = false;
	return 0;
}

static int teardown(void **state) {
	(void)state;
	delivered_io[0] = NULL;
	assert_true(event_loop());
	return 0;
}

static void test_masks_use_add_mod_delete(void **state) {
	(void)state;
	io_t io = {0};
	unsigned generation = io_tree.generation;
	io_add(&io, idle_callback, NULL, 42, IO_READ);
	io_set(&io, IO_READ | IO_WRITE);
	io_set(&io, IO_READ);
	assert_int_equal(creates, 1);
	assert_int_equal(calls, 3);
	assert_int_equal(operations[0], EPOLL_CTL_ADD);
	assert_int_equal(operations[1], EPOLL_CTL_MOD);
	assert_int_equal(operations[2], EPOLL_CTL_MOD);
	assert_int_equal(masks[0], EPOLLIN);
	assert_int_equal(masks[1], EPOLLIN | EPOLLOUT);
	assert_int_equal(masks[2], EPOLLIN);
	assert_int_equal(io_tree.generation, generation);

	io_set(&io, IO_READ);
	assert_int_equal(calls, 3);
	io_del(&io);
	assert_int_equal(calls, 4);
	assert_int_equal(operations[3], EPOLL_CTL_DEL);
	assert_int_equal(io_tree.generation, generation + 1);
	assert_null(io.cb);
	io_del(&io);
	assert_int_equal(calls, 4);
}

static void test_missing_registration_recovers_with_add(void **state) {
	(void)state;
	io_t io = {0};
	io_add(&io, idle_callback, NULL, 42, IO_READ);
	failing_operation = EPOLL_CTL_MOD;
	failure_errno = ENOENT;
	fail_once = true;
	io_set(&io, IO_READ | IO_WRITE);
	assert_int_equal(calls, 3);
	assert_int_equal(operations[1], EPOLL_CTL_MOD);
	assert_int_equal(operations[2], EPOLL_CTL_ADD);
	assert_int_equal(masks[2], EPOLLIN | EPOLLOUT);
	io_del(&io);
}

static void test_existing_registration_recovers_with_mod(void **state) {
	(void)state;
	io_t io = {0};
	failing_operation = EPOLL_CTL_ADD;
	failure_errno = EEXIST;
	fail_once = true;
	io_add(&io, idle_callback, NULL, 42, IO_WRITE);
	assert_int_equal(calls, 2);
	assert_int_equal(operations[0], EPOLL_CTL_ADD);
	assert_int_equal(operations[1], EPOLL_CTL_MOD);
	assert_int_equal(masks[1], EPOLLOUT);
	assert_int_equal(descriptors[1], 42);
	io_del(&io);
}

static void deleting_callback(void *data, int flags) {
	assert_int_equal(flags, IO_WRITE);
	callback_calls++;
	io_del(data);
	event_exit();
}

static void test_deletion_invalidates_returned_events(void **state) {
	(void)state;
	io_t first = {0}, second = {0};
	io_add(&first, deleting_callback, &first, 42, IO_READ | IO_WRITE);
	io_add(&second, idle_callback, NULL, 43, IO_READ);
	delivered_io[0] = &first;
	delivered_io[1] = &second;
	assert_true(event_loop());
	assert_int_equal(callback_calls, 1);
	assert_int_equal(closes, 1);
	assert_null(first.cb);
	/* The second queued event must not run after the generation changes. */
	io_del(&second);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_masks_use_add_mod_delete, setup, teardown),
		cmocka_unit_test_setup_teardown(test_missing_registration_recovers_with_add, setup, teardown),
		cmocka_unit_test_setup_teardown(test_existing_registration_recovers_with_mod, setup, teardown),
		cmocka_unit_test_setup_teardown(test_deletion_invalidates_returned_events, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
