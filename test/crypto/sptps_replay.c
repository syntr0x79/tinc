/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/system.h"
#include "../../src/sptps.h"

#define CHECK(x) do { if(!(x)) { fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while(0)

typedef struct receiver {
	sptps_t s;
	chacha_poly1305_ctx_t *sender;
	unsigned delivered;
	bool reenter;
} receiver;

static size_t make_packet(receiver *r, uint32_t sequence, uint8_t *packet, uint8_t type);

static bool receive_record(void *handle, uint8_t type, const void *data, uint16_t len) {
	receiver *r = handle;
	CHECK(type == 0 && len == 4 && !memcmp(data, "test", 4));
	r->delivered++;

	if(r->reenter) {
		r->reenter = false;
		uint8_t packet[25];
		size_t length = make_packet(r, r->s.inkeyseqno + SPTPS_KEY_RECORDS_LIMIT, packet, 0);
		CHECK(!sptps_receive_data(&r->s, packet, length));
		CHECK(r->s.receive_error == SPTPS_RECEIVE_KEY_EXHAUSTED);
		return false;
	}

	return true;
}

static void init_receiver(receiver *r, uint32_t start, unsigned window) {
	memset(r, 0, sizeof(*r));
	uint8_t key[64] = {0};
	r->sender = chacha_poly1305_init();
	r->s = (sptps_t) {
		.state = SPTPS_SECONDARY_KEX, .datagram = true, .instate = true,
		.incipher = chacha_poly1305_init(), .inseqno = start, .inkeyseqno = start,
		.replaywin = window, .handle = r, .receive_record = receive_record
	};
	CHECK(r->sender && r->s.incipher);
	CHECK(chacha_poly1305_set_key(r->sender, key));
	CHECK(chacha_poly1305_set_key(r->s.incipher, key));

	if(window) {
		r->s.late = calloc(1, window);
		CHECK(r->s.late);
	}
}

static void close_receiver(receiver *r) {
	chacha_poly1305_exit(r->sender);
	sptps_stop(&r->s);
}

static void check_unchanged_replay_state(const receiver *r, const sptps_t *original,
                const uint8_t *late, unsigned delivered) {
	CHECK(r->s.state == original->state && r->s.instate == original->instate && r->s.outstate == original->outstate);
	CHECK(r->s.inseqno == original->inseqno && r->s.inkeyseqno == original->inkeyseqno);
	CHECK(r->s.inrecords == original->inrecords && r->s.received == original->received);
	CHECK(r->s.replayhead == original->replayhead && r->s.farfuture == original->farfuture);
	CHECK(r->s.replaywin == original->replaywin && r->s.late == original->late);
	CHECK(r->s.outseqno == original->outseqno && r->s.outrecords == original->outrecords);
	CHECK(r->s.incipher == original->incipher && r->s.outcipher == original->outcipher);
	CHECK(r->s.inbuf == original->inbuf && r->s.buflen == original->buflen && r->s.reclen == original->reclen);
	CHECK(!memcmp(late, r->s.late, r->s.replaywin) && r->delivered == delivered);
}

static size_t make_packet(receiver *r, uint32_t sequence, uint8_t *packet, uint8_t type) {
	uint32_t wire = htonl(sequence);
	memcpy(packet, &wire, 4);
	const uint8_t data[5] = {type, 't', 'e', 's', 't'};
	size_t length;
	CHECK(chacha_poly1305_encrypt(r->sender, sequence, data, sizeof(data), packet + 4, &length));
	return length + 4;
}

static void accept_packet(receiver *r, uint32_t sequence) {
	uint8_t packet[25];
	size_t length = make_packet(r, sequence, packet, 0);
	unsigned delivered = r->delivered;
	CHECK(sptps_verify_datagram(&r->s, packet, length));
	CHECK(sptps_receive_data(&r->s, packet, length) == length);
	CHECK(r->s.receive_error == SPTPS_RECEIVE_NONE && r->delivered == delivered + 1);
}

static void reject_replay(receiver *r, uint32_t sequence) {
	uint8_t packet[25];
	size_t length = make_packet(r, sequence, packet, 0);
	unsigned delivered = r->delivered;
	CHECK(!sptps_verify_datagram(&r->s, packet, length));
	CHECK(!sptps_receive_data(&r->s, packet, length));
	CHECK(r->s.receive_error == SPTPS_RECEIVE_REPLAY && r->delivered == delivered);
}

static void test_wrap_reordering(void) {
	receiver r;
	uint32_t start = UINT32_MAX - 20;
	init_receiver(&r, start, 3); /* 24 bits does not divide the 32-bit space */
	accept_packet(&r, start + 1); /* leave start pending */
	accept_packet(&r, 0);         /* lose a range spanning the wire wrap */
	CHECK(r.s.inseqno == 1);
	reject_replay(&r, start + 1);
	accept_packet(&r, UINT32_MAX - 15); /* aliases raw sequence zero with old indexing */
	reject_replay(&r, UINT32_MAX - 15);
	accept_packet(&r, start);
	reject_replay(&r, start);
	accept_packet(&r, UINT32_MAX);
	reject_replay(&r, UINT32_MAX);
	accept_packet(&r, 1);
	accept_packet(&r, 2);
	accept_packet(&r, start + 2); /* still inside the window, and never delivered */
	reject_replay(&r, start + 2);

	for(uint32_t seq = 3; seq <= 25; seq++) {
		accept_packet(&r, seq);
	}

	reject_replay(&r, start + 3); /* expired without being delivered */
	close_receiver(&r);
}

static void test_bad_auth_and_budget(void) {
	receiver r;
	init_receiver(&r, UINT32_MAX - 10, 3);
	uint8_t packet[25], saved[3];
	size_t length = make_packet(&r, r.s.inseqno + 5, packet, 0);
	memcpy(saved, r.s.late, sizeof(saved));
	uint32_t expected = r.s.inseqno;
	packet[length - 1] ^= 1;
	CHECK(!sptps_receive_data(&r.s, packet, length));
	CHECK(r.s.receive_error == SPTPS_RECEIVE_UNAUTHENTICATED);
	CHECK(r.s.inseqno == expected && r.s.inrecords == 0 && r.s.replayhead == 0 && r.s.farfuture == 0);
	CHECK(!memcmp(saved, r.s.late, sizeof(saved)) && !r.delivered);
	CHECK(!sptps_receive_data(&r.s, packet, 4));
	CHECK(r.s.receive_error == SPTPS_RECEIVE_UNAUTHENTICATED && r.s.inrecords == 0);
	length = make_packet(&r, r.s.inkeyseqno + SPTPS_KEY_RECORDS_LIMIT, packet, 0);
	CHECK(!sptps_receive_data(&r.s, packet, length));
	CHECK(r.s.receive_error == SPTPS_RECEIVE_KEY_EXHAUSTED);
	CHECK(r.s.inseqno == expected && r.s.inrecords == 0 && r.s.replayhead == 0 && r.s.farfuture == 0);
	CHECK(!memcmp(saved, r.s.late, sizeof(saved)) && !r.delivered);
	length = make_packet(&r, expected, packet, SPTPS_ALERT);
	CHECK(!sptps_receive_data(&r.s, packet, length));
	CHECK(r.s.receive_error == SPTPS_RECEIVE_OTHER);
	close_receiver(&r);
}

static void test_authenticated_future(void) {
	const unsigned windows[] = {3, 5, 16};

	for(size_t w = 0; w < sizeof(windows) / sizeof(windows[0]); w++) {
		receiver r;
		uint32_t start = UINT32_MAX - 70;
		init_receiver(&r, start, windows[w]);
		accept_packet(&r, start);
		accept_packet(&r, start + 3); /* retain a nonempty missing-record bitmap */
		uint32_t future = r.s.inseqno + 400;
		uint8_t packet[25], saved[16];
		size_t length = make_packet(&r, future, packet, 0);
		sptps_t original = r.s;
		unsigned delivered = r.delivered;
		memcpy(saved, r.s.late, windows[w]);
		CHECK(sptps_verify_datagram(&r.s, packet, length));
		CHECK(r.s.receive_error == SPTPS_RECEIVE_NONE);
		check_unchanged_replay_state(&r, &original, saved, delivered);

		packet[length - 1] ^= 1;
		CHECK(!sptps_verify_datagram(&r.s, packet, length));
		CHECK(!sptps_receive_data(&r.s, packet, length));
		CHECK(r.s.receive_error == SPTPS_RECEIVE_UNAUTHENTICATED);
		check_unchanged_replay_state(&r, &original, saved, delivered);

		accept_packet(&r, future); /* the first authentic future record recovers */
		CHECK(r.s.inseqno == future + 1);
		CHECK(r.s.inrecords == (uint32_t)(future - start) + 1);
		reject_replay(&r, future);
		accept_packet(&r, future - 1);
		reject_replay(&r, future - 1);
		accept_packet(&r, future + 1 - windows[w] * 8); /* oldest pending record */
		reject_replay(&r, future + 1 - windows[w] * 8);
		reject_replay(&r, future - windows[w] * 8); /* expired without delivery */
		reject_replay(&r, start);
		accept_packet(&r, future + 1);
		reject_replay(&r, future + 1 - windows[w] * 8);
		close_receiver(&r);
	}
}


static void test_reference_reordering(void) {
	const unsigned windows[] = {3, 5, 16};

	for(size_t w = 0; w < sizeof(windows) / sizeof(windows[0]); w++) {
		receiver r;
		uint32_t start = UINT32_MAX - 100, expected = 0, random = 0x1862832U;
		unsigned width = windows[w] * 8;
		bool *seen = calloc(131072, sizeof(*seen));
		CHECK(seen);
		init_receiver(&r, start, windows[w]);

		for(unsigned iteration = 0; iteration < 1000; iteration++) {
			random = random * 1664525U + 1013904223U;
			uint32_t lower = expected > width + 3 ? expected - width - 3 : 0;
			uint32_t candidate = lower + random % (expected + width - lower);
			CHECK(candidate < 131072);
			bool wanted = candidate >= expected || (expected - candidate <= width && !seen[candidate]);
			uint8_t packet[25];
			size_t length = make_packet(&r, start + candidate, packet, 0);
			CHECK(sptps_verify_datagram(&r.s, packet, length) == wanted);
			CHECK(!!sptps_receive_data(&r.s, packet, length) == wanted);

			if(wanted) {
				seen[candidate] = true;

				if(candidate >= expected) {
					expected = candidate + 1;
				}

				CHECK(r.s.receive_error == SPTPS_RECEIVE_NONE);
			} else {
				CHECK(r.s.receive_error == SPTPS_RECEIVE_REPLAY);
			}

			CHECK(r.s.inseqno == start + expected);
		}

		close_receiver(&r);
		free(seen);
	}
}

static void test_stream_classification(void) {
	receiver r;
	init_receiver(&r, UINT32_MAX, 3);
	r.s.datagram = false;
	r.s.inbuf = calloc(1, 7);
	CHECK(r.s.inbuf);
	uint8_t record[23];
	uint16_t wire = htons(4);
	const uint8_t data[5] = {0, 't', 'e', 's', 't'};
	memcpy(record, &wire, 2);
	CHECK(chacha_poly1305_encrypt(r.sender, UINT32_MAX, data, sizeof(data), record + 2, NULL));
	CHECK(sptps_receive_data(&r.s, record, 1) == 1);
	CHECK(r.s.receive_error == SPTPS_RECEIVE_NONE && r.s.inrecords == 0);
	CHECK(sptps_receive_data(&r.s, record + 1, 3) == 3);
	CHECK(r.s.receive_error == SPTPS_RECEIVE_NONE && r.s.inrecords == 0);
	CHECK(sptps_receive_data(&r.s, record + 4, sizeof(record) - 4) == sizeof(record) - 4);
	CHECK(r.s.receive_error == SPTPS_RECEIVE_NONE && r.s.inrecords == 1 && !r.s.inseqno);
	CHECK(chacha_poly1305_encrypt(r.sender, 0, data, sizeof(data), record + 2, NULL));
	record[sizeof(record) - 1] ^= 1;
	CHECK(!sptps_receive_data(&r.s, record, sizeof(record)));
	CHECK(r.s.receive_error == SPTPS_RECEIVE_UNAUTHENTICATED && r.s.inrecords == 1 && !r.s.inseqno);
	close_receiver(&r);

	init_receiver(&r, 100, 3);
	r.s.datagram = false;
	r.s.inbuf = calloc(1, 7);
	CHECK(r.s.inbuf);
	r.s.inkeyseqno = 100 - SPTPS_KEY_RECORDS_LIMIT;
	CHECK(chacha_poly1305_encrypt(r.sender, 100, data, sizeof(data), record + 2, NULL));
	CHECK(!sptps_receive_data(&r.s, record, sizeof(record)));
	CHECK(r.s.receive_error == SPTPS_RECEIVE_KEY_EXHAUSTED && r.s.inseqno == 100 && !r.s.inrecords);
	close_receiver(&r);
}

static void test_reentrant_error_classification(void) {
	receiver r;
	init_receiver(&r, 500, 16);
	r.reenter = true;
	uint8_t packet[25];
	size_t length = make_packet(&r, 500, packet, 0);
	CHECK(!sptps_receive_data(&r.s, packet, length));
	/* A nested failure cannot turn an application callback rejection into a
	   recoverable outer receive error. */
	CHECK(r.s.receive_error == SPTPS_RECEIVE_OTHER);
	accept_packet(&r, 501);
	close_receiver(&r);
}

static void test_disabled_and_invalid_window(void) {
	receiver r;
	init_receiver(&r, UINT32_MAX - 1, 0);
	accept_packet(&r, UINT32_MAX - 1);
	accept_packet(&r, 0);
	accept_packet(&r, UINT32_MAX);
	close_receiver(&r);
	unsigned saved = sptps_replaywin;
	sptps_replaywin = SPTPS_MAX_REPLAY_WINDOW + 1;
	sptps_t invalid;
	CHECK(!sptps_start(&invalid, NULL, true, true, NULL, NULL, "", 0, NULL, NULL));
	CHECK(errno == EINVAL);
	sptps_stop(&invalid);
	sptps_replaywin = saved;
}

int main(void) {
	sptps_log = sptps_log_quiet;
	test_wrap_reordering();
	test_bad_auth_and_budget();
	test_authenticated_future();
	test_reference_reordering();
	test_stream_classification();
	test_reentrant_error_classification();
	test_disabled_and_invalid_window();
	puts("SPTPS modular replay window and authenticated error classification: PASS");
	return 0;
}
