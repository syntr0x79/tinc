/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/connection.h"
#include "../../src/crypto.h"
#include "../../src/ecdsagen.h"
#include "../../src/event.h"
#include "../../src/net.h"
#include "../../src/node.h"
#include "../../src/protocol.h"
#include "../../src/random.h"
#include "../../src/route.h"

/* Keep the real request parser, session state machine, signatures and packet
   receive callback. Only transport and final packet routing are substituted.
   Queuing both initial requests before delivery forces a crossed startup
   without relying on process scheduling or adding hooks to the daemon. */
typedef struct message {
	struct message *next;
	node_t *from, *to;
	bool request;
	size_t len;
	uint8_t bytes[];
} message;

static node_t *a, *b;
static message *head, *tail;
static unsigned routed[2];
static const uint8_t payload[] = {
	0x45, 0, 0, 24, 0, 1, 0, 0, 64, 17, 0, 0,
	10, 0, 0, 1, 10, 0, 0, 2, 'd', 'a', 't', 'a',
};

static void enqueue(node_t *from, node_t *to, bool request, const void *data, size_t len) {
	message *m = malloc(sizeof(*m) + len + (request ? 1 : 0));
	assert_non_null(m);
	*m = (message) {.from = from, .to = to, .request = request, .len = len};
	memcpy(m->bytes, data, len);

	if(request) {
		m->bytes[len] = 0;
	}

	if(tail) {
		tail->next = m;
	} else {
		head = m;
	}

	tail = m;
}

bool __wrap_send_request(connection_t *c, const char *format, ...);
bool __wrap_send_sptps_data(node_t *to, node_t *from, int type, const void *data, size_t len);
bool __wrap_send_udp_info(node_t *from, node_t *to);
bool __wrap_send_mtu_info(node_t *from, node_t *to, int mtu);
void __wrap_route(node_t *source, vpn_packet_t *packet);

bool __wrap_send_request(connection_t *c, const char *format, ...) {
	char text[4096];
	va_list args;
	va_start(args, format);
	int len = vsnprintf(text, sizeof(text), format, args);
	va_end(args);
	assert_true(len > 0 && (size_t)len < sizeof(text));
	enqueue(myself, c->node, true, text, (size_t)len);
	return true;
}

bool __wrap_send_sptps_data(node_t *to, node_t *from, int type, const void *data, size_t len) {
	(void)type;
	enqueue(from, to, false, data, len);
	return true;
}

bool __wrap_send_udp_info(node_t *from, node_t *to) {
	(void)from;
	(void)to;
	return true;
}

bool __wrap_send_mtu_info(node_t *from, node_t *to, int mtu) {
	(void)from;
	(void)to;
	(void)mtu;
	return true;
}

void __wrap_route(node_t *source, vpn_packet_t *packet) {
	assert_ptr_equal(source, myself == a ? b : a);
	assert_int_equal(packet->len, 14 + sizeof(payload));
	assert_memory_equal(DATA(packet) + 14, payload, sizeof(payload));
	routed[myself == a ? 0 : 1]++;
}

static bool deliver_one(void) {
	assert_non_null(head);
	message *m = head;
	head = m->next;

	if(!head) {
		tail = NULL;
	}

	myself = m->to;
	bool accepted;

	if(m->request) {
		accepted = req_key_h(myself->connection, (const char *)m->bytes);
	} else {
		accepted = sptps_receive_data(&m->from->sptps, m->bytes, m->len) == m->len;
	}

	free(m);
	return accepted;
}

static void pump(void) {
	unsigned count = 0;

	while(head) {
		assert_true(++count < 100);
		assert_true(deliver_one());
	}
}

static void assert_ready_and_deliver(void) {
	assert_true(a->status.validkey && b->status.validkey);
	assert_false(a->status.waitingforkey || b->status.waitingforkey);
	assert_int_equal(a->sptps.state, SPTPS_SECONDARY_KEX);
	assert_int_equal(b->sptps.state, SPTPS_SECONDARY_KEX);
	assert_true(a->sptps.instate && a->sptps.outstate);
	assert_true(b->sptps.instate && b->sptps.outstate);
	unsigned before_a = routed[0], before_b = routed[1];
	myself = a;
	assert_true(sptps_send_record(&b->sptps, 0, payload, sizeof(payload)));
	myself = b;
	assert_true(sptps_send_record(&a->sptps, 0, payload, sizeof(payload)));
	pump();
	assert_int_equal(routed[0], before_a + 1);
	assert_int_equal(routed[1], before_b + 1);
}

static void start(node_t *initiator, node_t *peer) {
	myself = initiator;
	assert_true(send_req_key(peer));
}

static void crossed_start(bool reverse_delivery) {
	start(a, b);
	start(b, a);
	assert_true(a->sptps.initiator && b->sptps.initiator);
	assert_int_equal(a->sptps.state, SPTPS_KEX);
	assert_int_equal(b->sptps.state, SPTPS_KEX);
	assert_non_null(head);
	assert_ptr_equal(head->next, tail);

	if(reverse_delivery) {
		message *first = head;
		head = tail;
		head->next = first;
		first->next = NULL;
		tail = first;
	}

	pump();
	assert_ready_and_deliver();
	/* The smaller node's outgoing session is stored on its peer node. */
	assert_true(b->sptps.initiator);
	assert_false(a->sptps.initiator);
}

static void test_crossed_forward(void **state) {
	(void)state;
	crossed_start(false);
}

static void test_crossed_reverse(void **state) {
	(void)state;
	crossed_start(true);
}

static void test_smaller_only(void **state) {
	(void)state;
	start(a, b);
	pump();
	assert_ready_and_deliver();
}

static void test_larger_only(void **state) {
	(void)state;
	start(b, a);
	pump();
	assert_ready_and_deliver();
}

static void test_established_initiator_accepts_peer_restart(void **state) {
	(void)state;
	start(a, b);
	pump();
	assert_ready_and_deliver();
	assert_true(b->sptps.initiator);
	/* A fresh request from the larger peer must replace the established
	   initiator's session; arbitration applies only to initial crossings. */
	start(b, a);
	pump();
	assert_ready_and_deliver();
	assert_false(b->sptps.initiator);
	assert_true(a->sptps.initiator);
}

static void test_sig_initiator_accepts_peer_restart(void **state) {
	(void)state;
	start(a, b);
	assert_true(deliver_one()); /* A's initial request makes B a responder. */
	assert_true(deliver_one()); /* B's reply advances A to SIG. */
	assert_int_equal(b->sptps.state, SPTPS_SIG);
	assert_false(b->sptps.instate || b->sptps.outstate);
	start(b, a); /* B loses its first context and starts a fresh session. */
	/* A's queued signature belongs to the discarded session. The real
	   record parser rejects its sequence number without advancing B. */
	assert_false(deliver_one());
	pump();
	assert_ready_and_deliver();
	assert_false(b->sptps.initiator);
	assert_true(a->sptps.initiator);
}

static int setup(void **state) {
	(void)state;
	experimental = true;
	routing_mode = RMODE_ROUTER;
	now.tv_sec = 100;
	routed[0] = routed[1] = 0;
	a = new_node("start_a");
	b = new_node("start_b");
	node_t *nodes[] = {a, b};

	for(unsigned i = 0; i < 2; i++) {
		node_t *n = nodes[i];
		n->ecdsa = ecdsa_generate();
		assert_non_null(n->ecdsa);
		n->connection = calloc(1, sizeof(*n->connection));
		assert_non_null(n->connection);
		n->connection->ecdsa = n->ecdsa;
		n->connection->node = n;
		n->nexthop = n;
		n->status.reachable = true;
		n->status.sptps = true;
		/* Real receive_sptps_record() still sets validkey/waitingforkey;
		   socket discovery is outside this request-arbitration fixture. */
		n->options = OPTION_TCPONLY;
		node_add(n);
	}

	return 0;
}

static int teardown(void **state) {
	(void)state;

	while(head) {
		message *next = head->next;
		free(head);
		head = next;
	}

	tail = NULL;
	free(a->connection);
	free(b->connection);
	a->connection = b->connection = NULL;
	exit_nodes();
	myself = a = b = NULL;
	return 0;
}

int main(void) {
	random_init();
	crypto_init();
	sptps_log = sptps_log_quiet;
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_crossed_forward, setup, teardown),
		cmocka_unit_test_setup_teardown(test_crossed_reverse, setup, teardown),
		cmocka_unit_test_setup_teardown(test_smaller_only, setup, teardown),
		cmocka_unit_test_setup_teardown(test_larger_only, setup, teardown),
		cmocka_unit_test_setup_teardown(test_established_initiator_accepts_peer_restart, setup, teardown),
		cmocka_unit_test_setup_teardown(test_sig_initiator_accepts_peer_restart, setup, teardown),
	};
	int result = cmocka_run_group_tests(tests, NULL, NULL);
	random_exit();
	return result;
}
