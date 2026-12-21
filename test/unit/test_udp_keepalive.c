/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/conf.h"
#include "../../src/edge.h"
#include "../../src/net.h"
#include "../../src/node.h"
#include "../../src/random.h"

int __wrap_gettimeofday(struct timeval *tv, void *unused_timezone);
bool __wrap_sptps_send_record(sptps_t *session, uint8_t type, const void *data, uint16_t length);
void __wrap_randomize(void *bytes, size_t length);

static node_t *peer, *other, *saved_myself;
static struct timeval clock_value, saved_now, sent_at[16];
static unsigned sent, peer_sent, other_sent;
static int saved_interval, saved_pinginterval, saved_pingtimeout;
static bool saved_discovery;
static char *saved_extension, *saved_interpreter;

int __wrap_gettimeofday(struct timeval *tv, void *unused_timezone) {
	(void)unused_timezone;
	*tv = clock_value;
	return 0;
}

void __wrap_randomize(void *bytes, size_t length) {
	memset(bytes, 0x42, length);
}

bool __wrap_sptps_send_record(sptps_t *session, uint8_t type, const void *data, uint16_t length) {
	assert_int_equal(type, PKT_PROBE);
	assert_int_equal(length, 18);
	const uint8_t header[14] = {0};
	assert_memory_equal(data, header, sizeof(header));
	assert_true(sent < sizeof(sent_at) / sizeof(*sent_at));
	sent_at[sent++] = now;

	if(peer && session == &peer->sptps) {
		peer_sent++;
	} else {
		assert_non_null(other);
		assert_ptr_equal(session, &other->sptps);
		other_sent++;
	}

	return true;
}

static void configure_peer(node_t *n) {
	n->status = (node_status_t) {0};
	n->status.reachable = true;
	n->status.udp_confirmed = true;
	n->status.validkey = true;
	n->status.sptps = true;
	n->sptps.outstate = true;
	n->options = 7U << 24;
	n->via = n->nexthop = n;
	n->address.in.sin_family = AF_INET;
	n->address.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	n->address.in.sin_port = htons(16550);
	n->udp_ping_sent = n->udp_reply_sent = clock_value;
}

static void dispatch_at(time_t seconds, suseconds_t microseconds) {
	clock_value = (struct timeval) {seconds, microseconds};
	struct timeval diff;
	(void)timeout_execute(&diff);
}

static void expect_deadline(time_t seconds, suseconds_t microseconds) {
	assert_non_null(timeout_tree.head);
	timeout_t *timer = timeout_tree.head->data;
	assert_int_equal(timer->tv.tv_sec, seconds);
	assert_int_equal(timer->tv.tv_usec, microseconds);
}

static int setup(void **state) {
	(void)state;
	assert_null(node_tree.head);
	assert_null(timeout_tree.head);
	assert_null(config_tree.head);
	saved_myself = myself;
	saved_now = now;
	saved_interval = udp_discovery_keepalive_interval;
	saved_discovery = udp_discovery;
	saved_pinginterval = pinginterval;
	saved_pingtimeout = pingtimeout;
	saved_extension = scriptextension;
	saved_interpreter = scriptinterpreter;
	scriptextension = scriptinterpreter = NULL;
	udp_discovery_keepalive_interval = 6;
	udp_discovery = true;
	pinginterval = 3600;
	pingtimeout = 1800;
	clock_value = now = (struct timeval) {100, 250000};
	sent = peer_sent = other_sent = 0;
	other = NULL;
	myself = new_node("self");
	node_add(myself);
	peer = new_node("idle_peer");
	configure_peer(peer);
	node_add(peer);
	return 0;
}

static int teardown(void **state) {
	(void)state;
	udp_keepalive_stop();
	exit_nodes();
	splay_empty_tree(&config_tree);
	assert_null(timeout_tree.head);
	myself = saved_myself;
	now = saved_now;
	udp_discovery_keepalive_interval = saved_interval;
	udp_discovery = saved_discovery;
	pinginterval = saved_pinginterval;
	pingtimeout = saved_pingtimeout;
	free(scriptextension);
	free(scriptinterpreter);
	scriptextension = saved_extension;
	scriptinterpreter = saved_interpreter;
	return 0;
}

static void test_idle_peer_without_metadata_is_probed_every_six_seconds(void **state) {
	(void)state;
	assert_null(peer->connection);
	udp_keepalive_start();
	dispatch_at(100, 250001);
	expect_deadline(106, 250000);
	dispatch_at(106, 249999);
	assert_int_equal(sent, 0);
	dispatch_at(106, 250001);
	assert_int_equal(peer_sent, 1);
	expect_deadline(112, 250001);
	dispatch_at(112, 250002);
	dispatch_at(118, 250003);
	assert_int_equal(peer_sent, 3);
	assert_int_equal(sent_at[1].tv_sec - sent_at[0].tv_sec, 6);
	assert_int_equal(sent_at[2].tv_sec - sent_at[1].tv_sec, 6);
	assert_int_equal(peer->in_packets, 0);
	assert_int_equal(peer->out_packets, 0);
}

static void test_ineligible_peers_are_not_started_or_maintained(void **state) {
	(void)state;

	for(unsigned variant = 0; variant < 12; variant++) {
		udp_keepalive_stop();
		clock_value = now = (struct timeval) {100, 250000};
		configure_peer(peer);
		myself->options = 0;
		udp_discovery = true;
		peer->udp_ping_sent.tv_sec -= 10;

		switch(variant) {
		case 0: udp_discovery = false; break;
		case 1: peer->status.reachable = false; break;
		case 2: peer->status.udp_confirmed = false; break;
		case 3: peer->status.validkey = false; break;
		case 4: peer->sptps.outstate = false; break;
		case 5: myself->options |= OPTION_TCPONLY; break;
		case 6: peer->options |= OPTION_TCPONLY; break;
		case 7: myself->options |= OPTION_INDIRECT; break;
		case 8: peer->options |= OPTION_INDIRECT; break;
		case 9: peer->via = peer->nexthop = myself; break;
		case 10: peer->via = NULL; break;
		case 11: peer->address.sa.sa_family = AF_UNSPEC; break;
		}

		udp_keepalive_start();
		dispatch_at(100, 250001);
		assert_int_equal(sent, 0);
		assert_null(timeout_tree.head);
	}

	/* Even a fully eligible-looking local node is never its own peer. */
	configure_peer(myself);
	peer->status.reachable = false;
	myself->udp_ping_sent.tv_sec -= 10;
	udp_keepalive_refresh();
	dispatch_at(100, 250002);
	assert_int_equal(sent, 0);
	assert_null(timeout_tree.head);
}

static void test_indirect_data_still_allows_existing_direct_metadata_neighbor(void **state) {
	(void)state;
	connection_t connection = {0};
	edge_t edge = {0};
	connection.edge = &edge;
	peer->connection = &connection;
	peer->options |= OPTION_INDIRECT;
	myself->options |= OPTION_INDIRECT;
	peer->udp_ping_sent.tv_sec -= 6;
	udp_keepalive_start();
	dispatch_at(100, 250001);
	assert_int_equal(peer_sent, 1);
	peer->connection = NULL;
}

static void test_earliest_peer_deadline_is_not_delayed_by_a_periodic_tick(void **state) {
	(void)state;
	other = new_node("other_idle_peer");
	configure_peer(other);
	node_add(other);
	peer->udp_ping_sent.tv_sec -= 2;
	udp_keepalive_start();
	dispatch_at(100, 250001);
	expect_deadline(104, 250000);
	dispatch_at(104, 250001);
	assert_int_equal(peer_sent, 1);
	assert_int_equal(other_sent, 0);
	expect_deadline(106, 250000);
	dispatch_at(106, 250001);
	assert_int_equal(peer_sent, 1);
	assert_int_equal(other_sent, 1);
	expect_deadline(110, 250001);
}

static void test_eight_second_override_and_reload_to_six(void **state) {
	(void)state;
	udp_discovery_keepalive_interval = 8;
	udp_keepalive_start();
	dispatch_at(100, 250001);
	expect_deadline(108, 250000);
	dispatch_at(107, 999999);
	assert_int_equal(sent, 0);
	dispatch_at(108, 250001);
	assert_int_equal(peer_sent, 1);
	assert_int_equal(sent_at[0].tv_sec, 108);
	expect_deadline(116, 250001);
	udp_discovery_keepalive_interval = 6;
	udp_keepalive_refresh();
	dispatch_at(110, 250001);
	expect_deadline(114, 250001);
	dispatch_at(114, 250002);
	assert_int_equal(peer_sent, 2);
}

static void test_topology_and_discovery_refresh_and_stop(void **state) {
	(void)state;
	peer->via = peer->nexthop = myself;
	udp_keepalive_start();
	dispatch_at(100, 250001);
	assert_null(timeout_tree.head);
	peer->via = peer->nexthop = peer;
	udp_keepalive_refresh();
	dispatch_at(100, 250002);
	expect_deadline(106, 250000);
	dispatch_at(106, 250001);
	assert_int_equal(peer_sent, 1);
	udp_discovery = false;
	dispatch_at(112, 250002);
	assert_int_equal(peer_sent, 1);
	assert_null(timeout_tree.head);
	udp_discovery = true;
	udp_keepalive_refresh();
	dispatch_at(112, 250003);
	assert_int_equal(peer_sent, 2);
	udp_keepalive_stop();
	assert_null(timeout_tree.head);
}

static void test_peer_removal_does_not_leave_a_dangling_timer(void **state) {
	(void)state;
	udp_keepalive_start();
	dispatch_at(100, 250001);
	node_del(peer);
	peer = NULL;
	dispatch_at(106, 250001);
	assert_int_equal(sent, 0);
	assert_null(timeout_tree.head);
}

static void test_restored_key_state_rearms_an_already_confirmed_peer(void **state) {
	(void)state;
	udp_keepalive_start();
	dispatch_at(100, 250001);
	peer->sptps.outstate = false;
	peer->status.validkey = false;
	dispatch_at(106, 250001);
	assert_null(timeout_tree.head);
	assert_true(peer->status.udp_confirmed);
	peer->sptps.outstate = true;
	peer->status.validkey = true;
	assert_true(receive_sptps_record(peer, SPTPS_HANDSHAKE, NULL, 0));
	dispatch_at(106, 250002);
	assert_int_equal(peer_sent, 1);

	peer->sptps.outstate = false;
	dispatch_at(112, 250003);
	assert_null(timeout_tree.head);
	peer->sptps.outstate = true;
	peer->status.udppacket = true;
	const uint8_t reply[18] = {2, 0, 18};
	assert_true(receive_sptps_record(peer, PKT_PROBE, reply, sizeof(reply)));
	peer->maxrecentlen = 0;
	dispatch_at(112, 250004);
	assert_int_equal(peer_sent, 2);
	assert_true(peer->status.udp_confirmed);
}

static void test_keepalive_interval_must_be_positive(void **state) {
	(void)state;
	const char *values[] = {"0", "-1", "not_an_integer"};
	udp_discovery_keepalive_interval = 8;

	for(unsigned i = 0; i < sizeof(values) / sizeof(*values); i++) {
		char line[128];
		snprintf(line, sizeof(line), "UDPDiscoveryKeepaliveInterval = %s", values[i]);
		config_t *config = parse_config_line(line, "unit", 1);
		assert_non_null(config);
		config_add(&config_tree, config);
		assert_false(setup_myself_reloadable());
		assert_int_equal(udp_discovery_keepalive_interval, 8);
		splay_empty_tree(&config_tree);
	}
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_idle_peer_without_metadata_is_probed_every_six_seconds, setup, teardown),
		cmocka_unit_test_setup_teardown(test_ineligible_peers_are_not_started_or_maintained, setup, teardown),
		cmocka_unit_test_setup_teardown(test_indirect_data_still_allows_existing_direct_metadata_neighbor, setup, teardown),
		cmocka_unit_test_setup_teardown(test_earliest_peer_deadline_is_not_delayed_by_a_periodic_tick, setup, teardown),
		cmocka_unit_test_setup_teardown(test_eight_second_override_and_reload_to_six, setup, teardown),
		cmocka_unit_test_setup_teardown(test_topology_and_discovery_refresh_and_stop, setup, teardown),
		cmocka_unit_test_setup_teardown(test_peer_removal_does_not_leave_a_dangling_timer, setup, teardown),
		cmocka_unit_test_setup_teardown(test_restored_key_state_rearms_an_already_confirmed_peer, setup, teardown),
		cmocka_unit_test_setup_teardown(test_keepalive_interval_must_be_positive, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
