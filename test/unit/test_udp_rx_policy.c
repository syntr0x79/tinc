/* Standalone pure tests; no sockets, traffic, timers or daemon integration. */
#include "../../src/linux/udp_rx_policy.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put16(uint8_t *p, unsigned value) {
	p[0] = (uint8_t)(value >> 8);
	p[1] = (uint8_t)value;
}

static size_t tcp4(uint8_t *p, unsigned payload, uint8_t flags) {
	size_t length = 14 + 20 + 20 + payload;
	memset(p, 0, length);
	put16(p + 12, 0x0800);
	p[14] = 0x45;
	put16(p + 16, 40 + payload);
	p[23] = 6;
	p[46] = 0x50;
	p[47] = flags;
	return length;
}

static size_t tcp6(uint8_t *p, unsigned payload, uint8_t flags) {
	size_t length = 14 + 40 + 20 + payload;
	memset(p, 0, length);
	put16(p + 12, 0x86dd);
	p[14] = 0x60;
	put16(p + 18, 20 + payload);
	p[20] = 6;
	p[66] = 0x50;
	p[67] = flags;
	return length;
}

static void expect(const uint8_t *p, size_t length, udp_rx_kind_t kind, uint32_t bytes) {
	udp_rx_classification_t result = udp_rx_classify(p, length);
	assert(result.kind == kind);
	assert(result.tcp_payload_bytes == bytes);
}

static void test_tcp_data_and_control(void) {
	uint8_t packet[256], original[256];
	size_t length = tcp4(packet, 100, 0x18); /* Normal ACK+PSH payload is bulk data. */
	memcpy(original, packet, length);
	expect(packet, length, UDP_RX_TCP_PAYLOAD, 100);
	assert(!memcmp(packet, original, length));
	length = tcp4(packet, 0, 0x10);
	expect(packet, length, UDP_RX_TCP_CONTROL, 0);
	const uint8_t protected_flags[] = {0x02, 0x01, 0x04, 0x20};
	for(size_t i = 0; i < sizeof(protected_flags); i++) {
		length = tcp4(packet, 100, 0x10 | protected_flags[i]);
		expect(packet, length, UDP_RX_TCP_CONTROL, 0);
	}
	length = tcp6(packet, 100, 0x18);
	expect(packet, length, UDP_RX_TCP_PAYLOAD, 100);
}

static void test_lengths_offsets_and_padding(void) {
	uint8_t packet[256], unaligned[257];
	size_t length = tcp4(packet, 3, 0x10);
	for(size_t i = 0; i < length; i++) {
		expect(packet, i, UDP_RX_UNKNOWN, 0);
	}
	expect(NULL, length, UDP_RX_UNKNOWN, 0);
	memset(packet + length, 0xa5, 8);
	expect(packet, length + 8, UDP_RX_TCP_PAYLOAD, 3); /* Ethernet padding is not TCP payload. */
	memcpy(unaligned + 1, packet, length);
	expect(unaligned + 1, length, UDP_RX_TCP_PAYLOAD, 3);
	packet[46] = 0x40;
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	packet[46] = 0xf0;
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	packet[46] = 0x51;
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	length = tcp4(packet, 3, 0x10);
	put16(packet + 16, 19);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
}

static void test_options_fragments_and_other_l2(void) {
	uint8_t packet[256];
	size_t length = tcp4(packet, 7, 0x10);
	memmove(packet + 38, packet + 34, length - 34);
	memset(packet + 34, 1, 4);
	packet[14] = 0x46;
	put16(packet + 16, 51);
	length += 4;
	expect(packet, length, UDP_RX_TCP_PAYLOAD, 7);
	put16(packet + 20, 0x4000);
	expect(packet, length, UDP_RX_TCP_PAYLOAD, 7); /* DF is not fragmentation. */
	put16(packet + 20, 0x2000);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	put16(packet + 20, 1);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	put16(packet + 12, 0x8100);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	put16(packet + 12, 0x0806);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
}

static void test_udp_and_extensions(void) {
	uint8_t packet[512];
	size_t length = tcp4(packet, 0, 0x10);
	packet[23] = 17;
	put16(packet + 38, 8);
	expect(packet, length, UDP_RX_UDP, 0);
	put16(packet + 38, 7);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	put16(packet + 38, 21);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	length = tcp6(packet, 7, 0x10);
	memmove(packet + 62, packet + 54, length - 54);
	memset(packet + 54, 0, 8);
	packet[20] = 60;
	packet[54] = 6;
	put16(packet + 18, 35);
	length += 8;
	expect(packet, length, UDP_RX_TCP_PAYLOAD, 7);
	expect(packet, length - 1, UDP_RX_UNKNOWN, 0);
	packet[20] = 44;
	expect(packet, length, UDP_RX_UNKNOWN, 0); /* Includes atomic fragments. */
	packet[20] = 51;
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	packet[20] = 60;
	packet[55] = 255;
	expect(packet, length, UDP_RX_UNKNOWN, 0);
	put16(packet + 18, 0);
	expect(packet, length, UDP_RX_UNKNOWN, 0);
}

static void note(udp_rx_policy_t *p, udp_rx_kind_t kind, uint32_t bytes) {
	udp_rx_policy_note(p, (udp_rx_classification_t) {kind, bytes});
}

static void test_gates_and_positive_growth(void) {
	udp_rx_policy_t p;
	udp_rx_policy_init(&p, false); /* Explicit0/positive, TAP, fallback, other OS. */
	udp_rx_policy_begin(&p, 0);
	note(&p, UDP_RX_UDP, 0);
	note(&p, UDP_RX_UNKNOWN, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_KEEP);
	udp_rx_policy_init(&p, true);
	udp_rx_policy_begin(&p, 0); /* No accepted records: do not grow. */
	assert(udp_rx_policy_finish(&p) == UDP_RX_KEEP);
	note(&p, UDP_RX_TCP_CONTROL, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_KEEP);
	note(&p, UDP_RX_UDP, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_HIGH);
	udp_rx_policy_begin(&p, 1);
	note(&p, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_HIGH);
}

static void test_bulk_and_exact_quiet_boundary(void) {
	udp_rx_policy_t p;
	udp_rx_policy_init(&p, true);
	udp_rx_policy_begin(&p, 0);
	note(&p, UDP_RX_TCP_PAYLOAD, 65535);
	note(&p, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_HIGH);
	udp_rx_policy_begin(&p, 99999);
	note(&p, UDP_RX_TCP_PAYLOAD, 1);
	assert(udp_rx_policy_finish(&p) == UDP_RX_BASELINE);
	udp_rx_policy_begin(&p, 199998);
	note(&p, UDP_RX_TCP_PAYLOAD, 1); /* Every payload extends the latched bulk hold. */
	assert(udp_rx_policy_finish(&p) == UDP_RX_BASELINE);
	udp_rx_policy_begin(&p, 299997);
	note(&p, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_BASELINE);
	udp_rx_policy_begin(&p, 299998);
	note(&p, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_HIGH);
}

static void test_callback_precedence_and_independence(void) {
	udp_rx_policy_t a, b;
	udp_rx_policy_init(&a, true);
	udp_rx_policy_init(&b, true);
	udp_rx_policy_begin(&a, 10);
	udp_rx_policy_begin(&b, 10);
	note(&a, UDP_RX_UDP, 0);
	note(&a, UDP_RX_TCP_PAYLOAD, UINT32_MAX); /* Saturate, never wrap the byte sum. */
	note(&b, UDP_RX_UDP, 0);
	assert(udp_rx_policy_finish(&a) == UDP_RX_BASELINE);
	assert(udp_rx_policy_finish(&b) == UDP_RX_HIGH);
	assert(a.window_tcp_bytes == UDP_RX_BULK_BYTES);
	udp_rx_policy_begin(&b, 20);
	note(&b, UDP_RX_UDP, 0);
	note(&b, UDP_RX_UNKNOWN, 0);
	assert(udp_rx_policy_finish(&b) == UDP_RX_BASELINE);
	udp_rx_policy_begin(&b, 100019);
	note(&b, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&b) == UDP_RX_BASELINE);
	udp_rx_policy_begin(&b, 100020);
	note(&b, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&b) == UDP_RX_HIGH);
}

static void test_window_limits_and_control_stream(void) {
	udp_rx_policy_t p;
	udp_rx_policy_init(&p, true);
	for(unsigned i = 0; i < 48; i++) {
		udp_rx_policy_begin(&p, i * 1000);
		note(&p, UDP_RX_TCP_PAYLOAD, 1024); /* Small TCP control payload, below threshold. */
		note(&p, UDP_RX_UDP, 0);
		assert(udp_rx_policy_finish(&p) == UDP_RX_HIGH);
	}
	/* Explicit limitation: anchored half-open windows are not exact sliding windows. */
	udp_rx_policy_init(&p, true);
	udp_rx_policy_begin(&p, 0);
	note(&p, UDP_RX_TCP_PAYLOAD, 1);
	udp_rx_policy_begin(&p, 99999);
	note(&p, UDP_RX_TCP_PAYLOAD, 40000);
	udp_rx_policy_begin(&p, 100000);
	note(&p, UDP_RX_TCP_PAYLOAD, 40000);
	assert(!p.bulk);
	assert(p.window_tcp_bytes == 40000);
}

static void test_fail_closed_clock_and_growth(void) {
	udp_rx_policy_t p;
	udp_rx_policy_init(&p, true);
	udp_rx_policy_begin(&p, 100);
	note(&p, UDP_RX_UDP, 0);
	udp_rx_policy_growth_failed(&p);
	udp_rx_policy_begin(&p, 101);
	note(&p, UDP_RX_UDP, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_BASELINE);
	udp_rx_policy_init(&p, true);
	udp_rx_policy_begin(&p, 100);
	udp_rx_policy_begin(&p, 99);
	note(&p, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_BASELINE);
	udp_rx_policy_init(&p, true);
	udp_rx_policy_begin(&p, UINT64_MAX - 10);
	note(&p, UDP_RX_TCP_PAYLOAD, 65536);
	udp_rx_policy_begin(&p, UINT64_MAX);
	note(&p, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&p) == UDP_RX_BASELINE);
}

static void test_outbound_bulk_blocks_ack_only_listener(void) {
	udp_rx_policy_t shared, receiving, explicit_option;
	udp_rx_policy_init(&shared, true);
	udp_rx_policy_init(&receiving, true);
	udp_rx_policy_init(&explicit_option, false);
	udp_rx_policy_begin(&shared, 0);
	note(&shared, UDP_RX_TCP_PAYLOAD, 65536); /* Owned-TUN outbound TCP data. */
	udp_rx_policy_begin(&receiving, 0);
	note(&receiving, UDP_RX_TCP_CONTROL, 0); /* Incoming ACKs have no payload. */
	note(&receiving, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish(&receiving) == UDP_RX_HIGH);
	assert(udp_rx_policy_finish_with_global(&receiving, udp_rx_policy_blocks_growth(&shared)) == UDP_RX_BASELINE);
	assert(udp_rx_policy_finish_with_global(&explicit_option, true) == UDP_RX_KEEP);
	udp_rx_policy_begin(&shared, 99999);
	note(&shared, UDP_RX_TCP_PAYLOAD, 1); /* Outbound activity extends the global hold. */
	udp_rx_policy_begin(&shared, 100000);
	note(&shared, UDP_RX_TCP_CONTROL, 0); /* Pure ACK does not extend it. */
	assert(udp_rx_policy_blocks_growth(&shared));
	udp_rx_policy_begin(&shared, 199999);
	assert(!udp_rx_policy_blocks_growth(&shared));
	udp_rx_policy_begin(&receiving, 199999);
	note(&receiving, UDP_RX_PROBE, 0);
	assert(udp_rx_policy_finish_with_global(&receiving, udp_rx_policy_blocks_growth(&shared)) == UDP_RX_HIGH);
}

static void test_ping_is_neutral_during_udp(void) {
	uint8_t packet[256];
	tcp4(packet, 0, 0x10);
	packet[23] = 1;
	put16(packet + 16, 28);
	expect(packet, 42, UDP_RX_IP_CONTROL, 0);
	expect(packet, 41, UDP_RX_UNKNOWN, 0);
	packet[23] = 58;
	expect(packet, 42, UDP_RX_UNKNOWN, 0);
	tcp6(packet, 0, 0x10);
	packet[20] = 58;
	put16(packet + 18, 8);
	expect(packet, 62, UDP_RX_IP_CONTROL, 0);
	expect(packet, 61, UDP_RX_UNKNOWN, 0);
	packet[20] = 1;
	expect(packet, 62, UDP_RX_UNKNOWN, 0);
	udp_rx_policy_t p;
	udp_rx_policy_init(&p, true);
	for(unsigned i = 0; i < 30; i++) {
		udp_rx_policy_begin(&p, i * 10000);
		note(&p, UDP_RX_IP_CONTROL, 0);
		note(&p, UDP_RX_UDP, 0);
		assert(!udp_rx_policy_blocks_growth(&p));
		assert(udp_rx_policy_finish(&p) == UDP_RX_HIGH);
	}
}

int main(void) {
	puts("1..11");
	test_tcp_data_and_control();
	puts("ok 1 - test_tcp_data_and_control");
	test_lengths_offsets_and_padding();
	puts("ok 2 - test_lengths_offsets_and_padding");
	test_options_fragments_and_other_l2();
	puts("ok 3 - test_options_fragments_and_other_l2");
	test_udp_and_extensions();
	puts("ok 4 - test_udp_and_extensions");
	test_gates_and_positive_growth();
	puts("ok 5 - test_gates_and_positive_growth");
	test_bulk_and_exact_quiet_boundary();
	puts("ok 6 - test_bulk_and_exact_quiet_boundary");
	test_callback_precedence_and_independence();
	puts("ok 7 - test_callback_precedence_and_independence");
	test_window_limits_and_control_stream();
	puts("ok 8 - test_window_limits_and_control_stream");
	test_fail_closed_clock_and_growth();
	puts("ok 9 - test_fail_closed_clock_and_growth");
	test_outbound_bulk_blocks_ack_only_listener();
	puts("ok 10 - test_outbound_bulk_blocks_ack_only_listener");
	test_ping_is_neutral_during_udp();
	puts("ok 11 - test_ping_is_neutral_during_udp");
	return 0;
}
