/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/linux/tun_napi.h"
#include "../../src/linux/tun_pacing.h"
#include "../../src/logger.h"
#include <linux/if_tun.h>
#include <sys/statvfs.h>
#include <stdarg.h>

enum scenario_t {
	SUCCESS, NONROOT, READONLY_FS, NO_SYSFS, OLD_KERNEL, EXISTING, EXISTING_RACE,
	UNSUPPORTED_IOCTL, MISSING_NAPI, MISSING_DIRECTORY, BAD_INDEX, NO_INDEX,
	INVALID_INDEX, DENIED_WRITE, SHORT_WRITE, WRONG_READBACK, REOPEN_FAIL,
	ORDINARY_FAIL, PACING_FAIL,
};
static enum scenario_t scenario;
static bool created, device_closed;
static unsigned napi_requests, ordinary_requests, writes, opens, closes;
static unsigned pacing_requests, pacing_logs;

uid_t __wrap_geteuid(void);
int __wrap_fstatvfs(int fd, struct statvfs *filesystem);
int __wrap_fstatvfs64(int fd, struct statvfs *filesystem);
int __wrap_open(const char *path, int flags, ...);
int __wrap_open64(const char *path, int flags, ...);
int __wrap_openat(int directory, const char *name, int flags, ...);
int __wrap_openat64(int directory, const char *name, int flags, ...);
int __wrap_ioctl(int fd, unsigned long request, ...);
unsigned __wrap_if_nametoindex(const char *name);
ssize_t __wrap_read(int fd, void *buffer, size_t count);
ssize_t __wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size);
ssize_t __wrap_write(int fd, const void *buffer, size_t count);
int __wrap_close(int fd);
bool __wrap_tun_pacing_setup(unsigned ifindex);
void __wrap_logger(debug_t level, int priority, const char *format, ...);

bool __wrap_tun_pacing_setup(unsigned ifindex) {
	assert_int_equal(ifindex, 7);
	assert_true(created);
	assert_false(device_closed);
	assert_int_equal(writes, 1);
	pacing_requests++;

	if(scenario == PACING_FAIL) {
		errno = EOPNOTSUPP;
		return false;
	}

	return true;
}
void __wrap_logger(debug_t level, int priority, const char *format, ...) {
	assert_int_equal(level, DEBUG_STATUS);
	assert_int_equal(priority, LOG_INFO);
	assert_non_null(format);
	pacing_logs++;
}

uid_t __wrap_geteuid(void) {
	return scenario == NONROOT ? 1000 : 0;
}
int __wrap_fstatvfs(int fd, struct statvfs *filesystem) {
	assert_int_equal(fd, 20);
	memset(filesystem, 0, sizeof(*filesystem));
	filesystem->f_flag = scenario == READONLY_FS || scenario == ORDINARY_FAIL ? ST_RDONLY : 0;
	return 0;
}
/* Meson enables 64-bit file offsets: glibc redirects these calls while musl
 * may retain the base names. Both wrappers use the caller's statvfs layout. */
int __wrap_fstatvfs64(int fd, struct statvfs *filesystem) {
	return __wrap_fstatvfs(fd, filesystem);
}
int __wrap_open64(const char *path, int flags, ...) {
	return __wrap_open(path, flags);
}
int __wrap_openat64(int directory, const char *name, int flags, ...) {
	return __wrap_openat(directory, name, flags);
}
int __wrap_open(const char *path, int flags, ...) {
	assert_true(flags & O_CLOEXEC);

	if(!strcmp(path, "/sys/class/net")) {
		assert_true(flags & O_DIRECTORY);

		if(scenario == NO_SYSFS) {
			errno = EACCES;
			return -1;
		}

		opens++;
		return 20;
	}

	assert_string_equal(path, "/dev/net/tun");
	assert_true(device_closed);
	assert_true(flags & O_RDWR);
	assert_true(flags & O_NONBLOCK);

	if(scenario == REOPEN_FAIL) {
		errno = EMFILE;
		return -1;
	}

	opens++;
	return 11;
}
int __wrap_openat(int directory, const char *name, int flags, ...) {
	assert_true(flags & O_CLOEXEC);

	if(directory == 20) {
		assert_string_equal(name, "testtun0");
		assert_true(flags & O_DIRECTORY);

		if(!created && scenario != EXISTING) {
			errno = ENOENT;
			return -1;
		}

		if(scenario == MISSING_DIRECTORY) {
			errno = ENOENT;
			return -1;
		}

		opens++;
		return 21;
	}

	assert_int_equal(directory, 21);
	assert_true(flags & O_NOFOLLOW);

	if(!strcmp(name, "ifindex")) {
		opens++;
		return 22;
	}

	assert_string_equal(name, "gro_flush_timeout");

	if(flags & O_WRONLY) {
		if(scenario == DENIED_WRITE) {
			errno = EACCES;
			return -1;
		}

		opens++;
		return 23;
	}

	opens++;
	return 24;
}
int __wrap_ioctl(int fd, unsigned long request, ...) {
	va_list arguments;
	va_start(arguments, request);
	assert_true(fd == 10 || fd == 11);

	if(request == TUNGETFEATURES) {
		unsigned *features = va_arg(arguments, unsigned *);
		va_end(arguments);
		*features = scenario == OLD_KERNEL ? 0 : IFF_NAPI;
		return 0;
	}

	struct ifreq *interface = va_arg(arguments, struct ifreq *);

	va_end(arguments);

	if(request == TUNGETIFF) {
		assert_true(created);
		strcpy(interface->ifr_name, "testtun0");
		interface->ifr_flags = IFF_TUN | (scenario == MISSING_NAPI ? 0 : IFF_NAPI);
		return 0;
	}

	assert_int_equal(request, TUNSETIFF);

	if(interface->ifr_flags & IFF_NAPI) {
		napi_requests++;
		assert_true(interface->ifr_flags & IFF_TUN_EXCL);

		if(scenario == UNSUPPORTED_IOCTL || scenario == EXISTING_RACE) {
			errno = scenario == EXISTING_RACE ? EBUSY : EINVAL;
			return -1;
		}

		created = true;
		return 0;
	}

	assert_false(interface->ifr_flags & IFF_TUN_EXCL);
	ordinary_requests++;

	if(scenario == ORDINARY_FAIL) {
		errno = EPERM;
		return -1;
	}

	return 0;
}
unsigned __wrap_if_nametoindex(const char *name) {
	assert_string_equal(name, "testtun0");
	return scenario == NO_INDEX ? 0 : 7;
}
ssize_t __wrap_read(int fd, void *buffer, size_t count) {
	const char *text;

	if(fd == 22) {
		text = scenario == BAD_INDEX ? "8\n" : scenario == INVALID_INDEX ? "7junk\n" : "7\n";
	} else {
		assert_int_equal(fd, 24);
		text = scenario == WRONG_READBACK ? "0\n" : "20000\n";
	}

	size_t length = strlen(text);
	assert_true(length < count);
	memcpy(buffer, text, length);
	return (ssize_t)length;
}
/* Fortified glibc may keep the checked alias in an instrumented build. */
ssize_t __wrap___read_chk(int fd, void *buffer, size_t count, size_t buffer_size) {
	assert_true(count <= buffer_size);
	return __wrap_read(fd, buffer, count);
}
ssize_t __wrap_write(int fd, const void *buffer, size_t count) {
	assert_int_equal(fd, 23);
	assert_int_equal(count, 6);
	assert_memory_equal(buffer, "20000\n", 6);
	writes++;
	return scenario == SHORT_WRITE || scenario == REOPEN_FAIL ? 5 : 6;
}
int __wrap_close(int fd) {
	assert_true(fd == 10 || (fd >= 20 && fd <= 24));

	if(fd == 10) {
		assert_true(created);
		device_closed = true;
		created = false;
	}

	closes++;
	return 0;
}

static void reset(enum scenario_t next) {
	scenario = next;
	created = device_closed = false;
	napi_requests = ordinary_requests = writes = opens = closes = 0;
	pacing_requests = pacing_logs = 0;
}
static struct ifreq ordinary_request(void) {
	struct ifreq request = {.ifr_flags = IFF_TUN};
	strcpy(request.ifr_name, "testtun0");
	return request;
}
static void test_enabled_only_after_verified_timeout(void **state) {
	(void)state;
	reset(SUCCESS);
	int fd = 10;
	bool enabled = false;
	struct ifreq request = ordinary_request();
	assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), 0);
	assert_true(enabled);
	assert_int_equal(fd, 10);
	assert_int_equal(napi_requests, 1);
	assert_int_equal(ordinary_requests, 0);
	assert_int_equal(writes, 1);
	assert_int_equal(pacing_requests, 1);
	assert_int_equal(pacing_logs, 0);
	assert_false(device_closed);
	assert_int_equal(opens, closes);
}
static void test_unavailable_keeps_existing_normal_path(void **state) {
	(void)state;
	const enum scenario_t unavailable[] = {NONROOT, READONLY_FS, NO_SYSFS, OLD_KERNEL, EXISTING,
	                                       EXISTING_RACE, UNSUPPORTED_IOCTL
	                                      };

	for(unsigned i = 0; i < sizeof(unavailable) / sizeof(*unavailable); i++) {
		reset(unavailable[i]);
		int fd = 10;
		bool enabled = true;
		struct ifreq request = ordinary_request();
		assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), 0);
		assert_false(enabled);
		assert_int_equal(fd, 10);
		assert_int_equal(ordinary_requests, 1);
		assert_int_equal(writes, 0);
		assert_int_equal(pacing_requests, 0);
		assert_false(device_closed);
		assert_false(request.ifr_flags & (IFF_NAPI | IFF_TUN_EXCL));
		assert_int_equal(opens, closes);
	}
}
static void test_failed_configuration_reopens_without_napi(void **state) {
	(void)state;
	const enum scenario_t failures[] = {MISSING_NAPI, MISSING_DIRECTORY, BAD_INDEX, NO_INDEX,
	                                    INVALID_INDEX, DENIED_WRITE, SHORT_WRITE, WRONG_READBACK
	                                   };

	for(unsigned i = 0; i < sizeof(failures) / sizeof(*failures); i++) {
		reset(failures[i]);
		int fd = 10;
		bool enabled = true;
		struct ifreq request = ordinary_request();
		assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), 0);
		assert_false(enabled);
		assert_true(device_closed);
		assert_int_equal(fd, 11);
		assert_int_equal(napi_requests, 1);
		assert_int_equal(ordinary_requests, 1);
		assert_int_equal(pacing_requests, 0);
		assert_false(request.ifr_flags & (IFF_NAPI | IFF_TUN_EXCL));
		assert_int_equal(opens, closes);
	}
}
static void test_reopen_and_normal_attach_errors_propagate(void **state) {
	(void)state;
	reset(REOPEN_FAIL);
	int fd = 10;
	bool enabled = true;
	struct ifreq request = ordinary_request();
	assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), -1);
	assert_int_equal(fd, -1);
	assert_false(enabled);
	assert_int_equal(errno, EMFILE);
	assert_int_equal(ordinary_requests, 0);
	assert_int_equal(closes, opens + 1);
	reset(ORDINARY_FAIL);
	fd = 10;
	request = ordinary_request();
	assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), -1);
	assert_int_equal(errno, EPERM);
	assert_false(device_closed);
	assert_int_equal(opens, closes);
}
static void test_tap_and_automatic_names_skip_optimization(void **state) {
	(void)state;

	for(unsigned i = 0; i < 3; i++) {
		reset(SUCCESS);
		int fd = 10;
		bool enabled = true;
		struct ifreq request = ordinary_request();

		if(i == 0) {
			request.ifr_flags = IFF_TAP;
		} else {
			strcpy(request.ifr_name, i == 1 ? "tun%d" : "");
		}

		assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), 0);
		assert_false(enabled);
		assert_int_equal(napi_requests, 0);
		assert_int_equal(ordinary_requests, 1);
		assert_int_equal(writes, 0);
		assert_int_equal(pacing_requests, 0);
		assert_int_equal(opens, 0);
	}
}
static void test_pacing_failure_keeps_verified_napi(void **state) {
	(void)state;
	reset(PACING_FAIL);
	int fd = 10;
	bool enabled = false;
	struct ifreq request = ordinary_request();
	assert_int_equal(tun_napi_setup("/dev/net/tun", &fd, &request, &enabled), 0);
	assert_true(enabled);
	assert_int_equal(fd, 10);
	assert_false(device_closed);
	assert_int_equal(napi_requests, 1);
	assert_int_equal(ordinary_requests, 0);
	assert_int_equal(writes, 1);
	assert_int_equal(pacing_requests, 1);
	assert_int_equal(pacing_logs, 1);
	assert_int_equal(opens, closes);
}
int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_enabled_only_after_verified_timeout),
		cmocka_unit_test(test_unavailable_keeps_existing_normal_path),
		cmocka_unit_test(test_failed_configuration_reopens_without_napi),
		cmocka_unit_test(test_reopen_and_normal_attach_errors_propagate),
		cmocka_unit_test(test_tap_and_automatic_names_skip_optimization),
		cmocka_unit_test(test_pacing_failure_keeps_verified_napi),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
