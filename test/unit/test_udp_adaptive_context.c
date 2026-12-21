/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Real callback glue with mocked sockets/clock: no network or privileges. */
#include "../../src/linux/udp_adaptive.h"
#include "../../src/logger.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>

static int actual[MAXSOCKETS], force_error[MAXSOCKETS];
static unsigned sets, reads, clocks, logs;
static uint64_t clock_us;
static bool clock_error;
static node_t peers[2];

int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t length);
int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length);
int __wrap_clock_gettime(clockid_t clock_id, struct timespec *time);
void __wrap_logger(debug_t level, int priority, const char *format, ...);

int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t length) {
	assert(fd >= 0 && fd < MAXSOCKETS);
	assert(level == SOL_SOCKET && length == sizeof(int));
	assert(option == SO_RCVBUFFORCE || option == SO_RCVBUF);
	sets++;
	if(option == SO_RCVBUFFORCE && force_error[fd]) {
		errno = force_error[fd];
		return -1;
	}
	int requested;
	memcpy(&requested, value, sizeof(requested));
	assert(requested == UDP_ADAPTIVE_LOW_REQUEST || requested == UDP_ADAPTIVE_HIGH_REQUEST);
	actual[fd] = requested * 2;
	return 0;
}

int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *length) {
	assert(fd >= 0 && fd < MAXSOCKETS);
	assert(level == SOL_SOCKET && option == SO_RCVBUF && *length == sizeof(int));
	memcpy(value, &actual[fd], sizeof(int));
	*length = sizeof(int);
	reads++;
	return 0;
}

int __wrap_clock_gettime(clockid_t clock_id, struct timespec *time) {
	assert(clock_id == CLOCK_MONOTONIC);
	clocks++;
	if(clock_error) {
		errno = EIO;
		return -1;
	}
	time->tv_sec = (time_t)(clock_us / UINT64_C(1000000));
	time->tv_nsec = (long)(clock_us % UINT64_C(1000000)) * 1000;
	return 0;
}

void __wrap_logger(debug_t level, int priority, const char *format, ...) {
	(void)level;
	(void)priority;
	assert(format);
	logs++;
}

static void callback(void *data, int flags) {
	(void)data;
	(void)flags;
}

static void reset(unsigned sockets, bool requested, bool ready) {
	for(int i = 0; i < listen_sockets; i++) {
		udp_adaptive_socket_close(&listen_socket[i]);
	}
	memset(listen_socket, 0, sizeof(listen_socket));
	memset(force_error, 0, sizeof(force_error));
	sets = reads = clocks = logs = 0;
	clock_us = UINT64_C(1000000);
	clock_error = false;
	udp_adaptive_requested = requested;
	udp_adaptive_device_ready = ready;
	listen_sockets = (int)sockets;
	for(int i = 0; i < listen_sockets; i++) {
		actual[i] = UDP_ADAPTIVE_LOW_REQUEST * 2;
		listen_socket[i].udp.fd = i; /* fd zero is a valid owned descriptor. */
		listen_socket[i].udp.cb = callback;
		udp_adaptive_socket_init(&listen_socket[i]);
	}
}

static void put16(uint8_t *bytes, unsigned value) {
	bytes[0] = (uint8_t)(value >> 8);
	bytes[1] = (uint8_t)value;
}

static vpn_packet_t packet(unsigned protocol, unsigned payload) {
	vpn_packet_t result = {0};
	result.offset = DEFAULT_PACKET_OFFSET;
	unsigned transport = protocol == 6 ? 20 : 8;
	result.len = (length_t)(14 + 20 + transport + payload);
	assert(result.len <= MTU);
	uint8_t *ethernet = DATA(&result), *ip = ethernet + 14, *header = ip + 20;
	put16(ethernet + 12, 0x0800);
	ip[0] = 0x45;
	put16(ip + 2, 20 + transport + payload);
	ip[9] = (uint8_t)protocol;
	if(protocol == 6) {
		header[12] = 0x50;
		header[13] = 0x10;
	} else if(protocol == 17) {
		put16(header + 4, transport + payload);
	}
	return result;
}

static void accepted(const vpn_packet_t *value, const node_t *source) {
	const node_t *previous = udp_adaptive_record_begin(source);
	udp_adaptive_inbound(source, value);
	udp_adaptive_record_end(previous);
}

static void seed_clock(void) {
	udp_adaptive_context_t context;
	udp_adaptive_begin(&context, NULL, true);
	udp_adaptive_end(&context);
	clock_us += UDP_RX_QUIET_US;
}

static void grow_all(void) {
	udp_adaptive_context_t context;
	vpn_packet_t udp = packet(17, 10);
	udp_adaptive_begin(&context, NULL, true);
	udp_adaptive_outbound(&udp);
	udp_adaptive_end(&context);
}

static void test_ineligible_has_no_socket_or_clock_calls(void) {
	for(unsigned variant = 0; variant < 2; variant++) {
		reset(2, variant != 0, variant == 0);
		udp_adaptive_context_t context;
		vpn_packet_t udp = packet(17, 10);
		udp_adaptive_begin(&context, &listen_socket[0], false);
		accepted(&udp, &peers[0]);
		udp_adaptive_end(&context);
		assert(!udp_adaptive_active && !sets && !reads && !clocks);
	}
}

static void test_startup_quiet_and_one_apply_per_callback(void) {
	reset(1, true, true);
	assert(listen_socket[0].udp_adaptive.enabled && reads == 1);
	seed_clock();
	clock_us--;
	grow_all();
	assert(!sets && actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST);
	clock_us++;
	udp_adaptive_context_t context;
	vpn_packet_t udp = packet(17, 10);
	udp_adaptive_begin(&context, &listen_socket[0], false);
	for(unsigned i = 0; i < 128; i++) {
		accepted(&udp, &peers[0]);
	}
	assert(!sets);
	udp_adaptive_end(&context);
	assert(sets == 1 && reads == 2 && clocks == 3);
	assert(actual[0] == 2 * UDP_ADAPTIVE_HIGH_REQUEST);
	assert(listen_socket[0].udp_adaptive.stats.growth == 1);
}

static void test_auth_scope_and_record_restoration(void) {
	reset(1, true, true);
	seed_clock();
	udp_adaptive_context_t context;
	vpn_packet_t udp = packet(17, 10);
	udp_adaptive_begin(&context, &listen_socket[0], false);
	udp_adaptive_inbound(&peers[0], &udp);
	const node_t *outer = udp_adaptive_record_begin(&peers[0]);
	assert(!outer);
	udp_adaptive_inbound(&peers[1], &udp);
	udp_adaptive_record_end(outer);
	udp_adaptive_inbound(&peers[0], &udp);
	udp_adaptive_end(&context);
	assert(!sets);
	udp_adaptive_begin(&context, &listen_socket[0], false);
	outer = udp_adaptive_record_begin(&peers[0]);
	const node_t *inner = udp_adaptive_record_begin(&peers[1]);
	assert(inner == &peers[0]);
	udp_adaptive_record_end(inner);
	udp_adaptive_inbound(&peers[0], &udp);
	udp_adaptive_record_end(outer);
	udp_adaptive_end(&context);
	assert(sets == 1 && actual[0] == 2 * UDP_ADAPTIVE_HIGH_REQUEST);
}

static void test_nested_context_is_scoped_and_applies_only_at_outer_end(void) {
	reset(2, true, true);
	seed_clock();
	udp_adaptive_context_t outer, inner;
	vpn_packet_t udp = packet(17, 10);
	udp_adaptive_begin(&outer, &listen_socket[0], false);
	const node_t *saved = udp_adaptive_record_begin(&peers[0]);
	unsigned clock_before = clocks;
	udp_adaptive_begin(&inner, &listen_socket[1], false);
	udp_adaptive_inbound(&peers[0], &udp); /* Outer record auth must not leak. */
	accepted(&udp, &peers[1]);
	udp_adaptive_end(&inner);
	assert(!sets && clocks == clock_before);
	const node_t *restored = udp_adaptive_record_begin(&peers[1]);
	assert(restored == &peers[0]);
	udp_adaptive_record_end(restored);
	udp_adaptive_record_end(saved);
	udp_adaptive_end(&outer);
	assert(sets == 1);
	assert(actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST);
	assert(actual[1] == 2 * UDP_ADAPTIVE_HIGH_REQUEST);
}

static void test_outbound_tcp_protects_ack_listener_and_quiet_reopens_udp(void) {
	reset(2, true, true);
	seed_clock();
	grow_all();
	assert(sets == 2);
	udp_adaptive_context_t context;
	vpn_packet_t tcp = packet(6, 1200), ack = packet(6, 0), udp = packet(17, 10);
	udp_adaptive_begin(&context, NULL, true);
	for(unsigned i = 0; i < 56; i++) {
		udp_adaptive_outbound(&tcp);
	}
	assert(sets == 2);
	udp_adaptive_end(&context);
	assert(sets == 4 && actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST && actual[1] == actual[0]);
	clock_us += UDP_RX_QUIET_US - 1;
	udp_adaptive_begin(&context, &listen_socket[0], false);
	accepted(&ack, &peers[0]);
	accepted(&udp, &peers[0]);
	udp_adaptive_end(&context);
	assert(sets == 4);
	clock_us++;
	udp_adaptive_begin(&context, &listen_socket[1], false);
	accepted(&udp, &peers[1]);
	udp_adaptive_end(&context);
	assert(sets == 5 && actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST && actual[1] == 2 * UDP_ADAPTIVE_HIGH_REQUEST);
	udp_adaptive_begin(&context, NULL, true);
	for(unsigned i = 0; i < 56; i++) {
		udp_adaptive_outbound(&tcp);
	}
	udp_adaptive_end(&context);
	assert(sets == 6 && actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST && actual[1] == actual[0]);
	assert(listen_socket[1].udp_adaptive.stats.shrink == 2);
}

static void test_unknown_blocks_but_ping_is_neutral(void) {
	reset(1, true, true);
	seed_clock();
	udp_adaptive_context_t context;
	vpn_packet_t udp = packet(17, 10), ping = packet(1, 0);
	udp_adaptive_begin(&context, &listen_socket[0], false);
	accepted(&udp, &peers[0]);
	udp_adaptive_opaque();
	udp_adaptive_end(&context);
	assert(!sets);
	clock_us += UDP_RX_QUIET_US;
	for(unsigned i = 0; i < 25; i++) {
		udp_adaptive_begin(&context, &listen_socket[0], false);
		accepted(&ping, &peers[0]);
		accepted(&udp, &peers[0]);
		udp_adaptive_end(&context);
		clock_us += 10000;
	}
	assert(sets == 1 && actual[0] == 2 * UDP_ADAPTIVE_HIGH_REQUEST);
}

static void test_closed_reused_or_changed_socket_is_skipped(void) {
	for(unsigned variant = 0; variant < 4; variant++) {
		reset(2, true, true);
		seed_clock();
		udp_adaptive_context_t context;
		vpn_packet_t udp = packet(17, 10);
		udp_adaptive_begin(&context, &listen_socket[1], false);
		accepted(&udp, &peers[1]);
		if(variant < 2) {
			udp_adaptive_socket_close(&listen_socket[1]);
			if(variant == 1) {
				udp_adaptive_socket_init(&listen_socket[1]);
			}
		} else if(variant == 2) {
			listen_socket[1].udp.cb = NULL;
		} else {
			listen_socket[1].udp.fd = 2;
		}
		udp_adaptive_end(&context);
		assert(!sets && actual[1] == 2 * UDP_ADAPTIVE_LOW_REQUEST);
		listen_socket[1].udp.fd = 1;
		listen_socket[1].udp.cb = callback;
	}
}

static void test_inactive_nested_callback_does_not_lose_outer_context(void) {
	reset(1, true, true);
	seed_clock();
	udp_adaptive_context_t outer, inner;
	udp_adaptive_begin(&outer, NULL, true);
	udp_adaptive_socket_close(&listen_socket[0]);
	udp_adaptive_begin(&inner, NULL, true);
	assert(!inner.active);
	udp_adaptive_end(&inner);
	udp_adaptive_socket_init(&listen_socket[0]);
	vpn_packet_t udp = packet(17, 10);
	udp_adaptive_outbound(&udp);
	udp_adaptive_end(&outer);
	assert(!sets); /* Newly initialized socket did not inherit the old action. */
	seed_clock();
	grow_all();
	assert(sets == 1);
}

static void test_clock_failure_or_reversal_shrinks_and_never_grows_again(void) {
	for(unsigned variant = 0; variant < 2; variant++) {
		reset(1, true, true);
		seed_clock();
		grow_all();
		assert(sets == 1);
		if(variant) {
			clock_us--;
		} else {
			clock_error = true;
		}
		grow_all();
		assert(sets == 2 && actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST);
		clock_error = false;
		clock_us += UINT64_C(1000000);
		grow_all();
		assert(sets == 2);
	}
}

static void test_failed_growth_is_terminal_and_does_not_change_old_buffer(void) {
	reset(2, true, true);
	seed_clock();
	force_error[0] = EPERM;
	grow_all();
	assert(sets == 2 && reads == 3);
	assert(actual[0] == 2 * UDP_ADAPTIVE_LOW_REQUEST && actual[1] == 2 * UDP_ADAPTIVE_HIGH_REQUEST);
	assert(listen_socket[0].udp_adaptive.no_growth && listen_socket[0].udp_adaptive.actual_known);
	for(unsigned i = 0; i < 100; i++) {
		grow_all();
	}
	assert(sets == 2 && reads == 3);
	unsigned before = logs;
	udp_adaptive_log_stats();
	assert(logs >= before + 3 && sets == 2 && reads == 3);
}

static void test_bulk_wins_over_growth_in_same_nested_callback(void) {
	reset(2, true, true);
	seed_clock();
	udp_adaptive_context_t outer, inner;
	vpn_packet_t udp = packet(17, 10), tcp = packet(6, 1200);
	udp_adaptive_begin(&outer, &listen_socket[0], false);
	accepted(&udp, &peers[0]);
	udp_adaptive_begin(&inner, NULL, true);
	for(unsigned i = 0; i < 56; i++) {
		udp_adaptive_outbound(&tcp);
	}
	udp_adaptive_end(&inner);
	udp_adaptive_end(&outer);
	assert(!sets && reads == 2);
}

int main(void) {
	void (*const tests[])(void) = {
		test_ineligible_has_no_socket_or_clock_calls,
		test_startup_quiet_and_one_apply_per_callback,
		test_auth_scope_and_record_restoration,
		test_nested_context_is_scoped_and_applies_only_at_outer_end,
		test_outbound_tcp_protects_ack_listener_and_quiet_reopens_udp,
		test_unknown_blocks_but_ping_is_neutral,
		test_closed_reused_or_changed_socket_is_skipped,
		test_inactive_nested_callback_does_not_lose_outer_context,
		test_clock_failure_or_reversal_shrinks_and_never_grows_again,
		test_failed_growth_is_terminal_and_does_not_change_old_buffer,
		test_bulk_wins_over_growth_in_same_nested_callback,
	};
	puts("1..11");
	for(unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		tests[i]();
		printf("ok %u - adaptive callback context\n", i + 1);
	}
	reset(0, false, false);
	return 0;
}
