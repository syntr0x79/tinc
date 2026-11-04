/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/system.h"
#include "../../src/sptps.h"
#include "../../src/ecdsagen.h"
#include "../../src/random.h"
#include "../../src/crypto.h"

#define CHECK(x) do { if(!(x)) { fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while(0)

typedef struct record {
	struct record *next;
	size_t len;
	uint8_t bytes[];
} record;

typedef struct peer {
	sptps_t session;
	struct peer *other;
	record *head, *tail;
	unsigned applications, handshakes, sends, sent_handshakes;
	bool fail_send, stop_on_handshake;
} peer;

typedef struct pair {
	peer a, b;
	ecdsa_t *ka, *kb;
} pair;

static bool send_record(void *handle, uint8_t type, const void *data, size_t len) {
	peer *p = handle;
	p->sends++;

	if(type == SPTPS_HANDSHAKE) {
		p->sent_handshakes++;
	}

	if(p->stop_on_handshake && type == SPTPS_HANDSHAKE) {
		sptps_stop(&p->session);
		return true;
	}

	if(p->fail_send) {
		return false;
	}

	record *r = malloc(sizeof(*r) + len);
	CHECK(r);
	r->next = NULL;
	r->len = len;
	memcpy(r->bytes, data, len);

	if(p->other->tail) {
		p->other->tail->next = r;
	} else {
		p->other->head = r;
	}

	p->other->tail = r;
	return true;
}

static bool receive_record(void *handle, uint8_t type, const void *data, uint16_t len) {
	peer *p = handle;

	if(type == SPTPS_HANDSHAKE) {
		p->handshakes++;
	} else {
		CHECK(type == 0 && len == 4 && !memcmp(data, "test", 4));
		p->applications++;
	}

	return true;
}

static bool deliver_one(peer *p) {
	if(!p->head) {
		return false;
	}

	record *r = p->head;
	p->head = r->next;

	if(!p->head) {
		p->tail = NULL;
	}

	CHECK(sptps_receive_data(&p->session, r->bytes, r->len) == r->len);
	free(r);
	return true;
}

static void pump(pair *p) {
	unsigned guard = 0;

	while(p->a.head || p->b.head) {
		CHECK(++guard < 100);
		deliver_one(&p->a);
		deliver_one(&p->b);
	}
}

static void init_pair(pair *p, bool datagram) {
	memset(p, 0, sizeof(*p));
	p->a.other = &p->b;
	p->b.other = &p->a;
	p->ka = ecdsa_generate();
	p->kb = ecdsa_generate();
	CHECK(p->ka && p->kb);
	CHECK(sptps_start(&p->a.session, &p->a, true, datagram, p->ka, p->kb, "limits", 6, send_record, receive_record));
	CHECK(sptps_start(&p->b.session, &p->b, false, datagram, p->kb, p->ka, "limits", 6, send_record, receive_record));
	pump(p);
	CHECK(p->a.session.state == SPTPS_SECONDARY_KEX && p->b.session.state == SPTPS_SECONDARY_KEX);
	CHECK(p->a.handshakes == 1 && p->b.handshakes == 1);
	CHECK(!p->a.session.outrecords && !p->b.session.outrecords);
}

static void free_pair(pair *p) {
	sptps_stop(&p->a.session);
	sptps_stop(&p->b.session);

	for(unsigned side = 0; side < 2; side++) {
		peer *peer = side ? &p->b : &p->a;

		while(peer->head) {
			record *next = peer->head->next;
			free(peer->head);
			peer->head = next;
		}
	}

	ecdsa_free(p->ka);
	ecdsa_free(p->kb);
}

static void test_send_rekey(bool datagram) {
	pair p;
	init_pair(&p, datagram);
	p.a.session.outrecords = SPTPS_REKEY_RECORDS;
	unsigned kex = p.a.sent_handshakes;
	CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
	CHECK(p.a.session.state == SPTPS_KEX && p.a.sent_handshakes == kex + 1);

	/* An unresponsive peer must not cause a recursive storm of KEX records. */
	for(unsigned i = 0; i < 4; i++) {
		CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
	}

	CHECK(p.a.sent_handshakes == kex + 1);
	pump(&p);
	CHECK(p.a.handshakes == 2 && p.b.handshakes == 2 && p.b.applications == 5);
	CHECK(!p.a.session.outrecords && !p.b.session.outrecords);
	CHECK(!p.a.session.inrecords && !p.b.session.inrecords);
	CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
	pump(&p);
	CHECK(p.b.applications == 6);
	free_pair(&p);
}

static void test_receive_rekey(bool datagram) {
	pair p;
	init_pair(&p, datagram);
	/* Emulate a heavy old peer that lacks outgoing-key accounting. */
	p.a.session.outseqno = p.b.session.inkeyseqno + SPTPS_REKEY_RECORDS;
	p.b.session.inseqno = p.a.session.outseqno;
	CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
	CHECK(deliver_one(&p.b));
	CHECK(p.b.session.state == SPTPS_KEX);
	pump(&p);
	CHECK(p.a.handshakes == 2 && p.b.handshakes == 2 && p.b.applications == 1);
	CHECK(!p.b.session.inrecords);
	CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
	pump(&p);
	CHECK(p.b.applications == 2);
	free_pair(&p);
}

static void test_hard_stop(bool datagram) {
	pair p;
	init_pair(&p, datagram);
	p.a.session.state = SPTPS_KEX; /* no peer response: replacement is pending */
	p.a.session.outrecords = SPTPS_KEY_RECORDS_LIMIT - 1;
	p.a.fail_send = true;
	uint32_t seqno = p.a.session.outseqno;
	unsigned sent = p.a.sends;
	CHECK(!sptps_send_record(&p.a.session, 0, "test", 4));
	CHECK(p.a.session.outseqno == seqno + 1 && p.a.session.outrecords == SPTPS_KEY_RECORDS_LIMIT);
	CHECK(p.a.sends == sent + 1);
	CHECK(!sptps_send_record(&p.a.session, 0, "test", 4) && errno == EOVERFLOW);
	CHECK(p.a.session.outseqno == seqno + 1 && p.a.sends == sent + 1);
	p.a.session.state = SPTPS_SECONDARY_KEX;
	CHECK(!sptps_force_kex(&p.a.session) && errno == EOVERFLOW); /* handshake records too */
	CHECK(p.a.sends == sent + 1);
	free_pair(&p);
}

static void test_receive_hard_stop(bool datagram) {
	pair p;
	init_pair(&p, datagram);
	p.a.session.outseqno = p.b.session.inkeyseqno + SPTPS_KEY_RECORDS_LIMIT;
	p.b.session.inseqno = p.a.session.outseqno;
	CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
	record *r = p.b.head;
	CHECK(r);
	r->bytes[r->len - 1] ^= 1;
	CHECK(!sptps_receive_data(&p.b.session, r->bytes, r->len));
	CHECK(!p.b.session.inrecords && p.b.session.state == SPTPS_SECONDARY_KEX);

	if(!datagram) {
		p.b.session.buflen = 0;
		p.b.session.inseqno = p.a.session.outseqno - 1;
	}

	r->bytes[r->len - 1] ^= 1;
	CHECK(!sptps_receive_data(&p.b.session, r->bytes, r->len) && errno == EOVERFLOW);
	CHECK(!p.b.applications && !p.b.session.inrecords && p.b.session.state == SPTPS_SECONDARY_KEX);
	free_pair(&p);
}

static void test_wrap_with_new_key(bool datagram) {
	pair p;
	init_pair(&p, datagram);
	p.a.session.outseqno = UINT32_MAX - 4;
	p.b.session.inseqno = p.a.session.outseqno;
	p.b.session.inkeyseqno = p.a.session.outseqno;
	CHECK(sptps_force_kex(&p.a.session));
	pump(&p);
	CHECK(p.a.session.outseqno == UINT32_MAX - 1);
	CHECK(p.b.session.inkeyseqno == UINT32_MAX - 1);
	CHECK(!p.a.session.outrecords);

	for(unsigned i = 0; i < 4; i++) {
		CHECK(sptps_send_record(&p.a.session, 0, "test", 4));
		pump(&p);
	}

	CHECK(p.a.session.outseqno == 2 && p.b.applications == 4);
	CHECK(p.a.session.outrecords == 4 && p.b.session.inrecords == 4);
	free_pair(&p);
}

static void test_reentrant_stop(bool datagram) {
	pair p;
	init_pair(&p, datagram);
	p.a.session.outrecords = SPTPS_REKEY_RECORDS;
	p.a.stop_on_handshake = true;
	unsigned sent = p.a.sends;
	CHECK(!sptps_send_record(&p.a.session, 0, "test", 4));
	CHECK(!p.a.session.outstate && p.a.sends == sent + 1 && !p.b.head);
	free_pair(&p);
}

int main(void) {
	random_init();
	crypto_init();
	sptps_log = sptps_log_quiet;

	for(unsigned datagram = 0; datagram < 2; datagram++) {
		test_send_rekey(datagram);
		test_receive_rekey(datagram);
		test_hard_stop(datagram);
		test_receive_hard_stop(datagram);
		test_wrap_with_new_key(datagram);
		test_reentrant_stop(datagram);
	}

	random_exit();
	puts("SPTPS per-key budgets, rekey, exhaustion, authentication and wrap: PASS");
	return 0;
}
