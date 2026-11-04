/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "unittest.h"
#include "../../src/subnet.h"

static subnet_t *new_host(unsigned index) {
	subnet_t *subnet = new_subnet();
	subnet->type = SUBNET_IPV4;
	subnet->net.ipv4.prefixlength = 32;
	uint32_t address = htonl(UINT32_C(0x0a000000) + index);
	memcpy(&subnet->net.ipv4.address, &address, sizeof(address));
	subnet_add(NULL, subnet);
	return subnet;
}

static void test_many_destinations_remain_correct_after_eviction(void **state) {
	(void)state;
	assert_true(SUBNET_HASH_SIZE >= 256 && SUBNET_HASH_SIZE <= 1048576);
	assert_int_equal(SUBNET_HASH_SIZE & (SUBNET_HASH_SIZE - 1), 0);
	const unsigned count = SUBNET_HASH_SIZE < 8192 ? 2 * SUBNET_HASH_SIZE + 17 : 16384;
	subnet_t **routes = calloc(count, sizeof(*routes));
	assert_non_null(routes);

	for(unsigned i = 0; i < count; i++) {
		routes[i] = new_host(i);
	}

	for(unsigned i = 0; i < count; i++) {
		assert_ptr_equal(lookup_subnet_ipv4(&routes[i]->net.ipv4.address), routes[i]);
	}

	/* Look up a different order after warming more destinations than the
	   default cache can hold. Misses/evictions must not alter route choice. */
	uint32_t next = UINT32_C(0x12345678);

	for(unsigned i = 0; i < 4096; i++) {
		next = next * UINT32_C(1664525) + UINT32_C(1013904223);
		unsigned index = next % count;
		assert_ptr_equal(lookup_subnet_ipv4(&routes[index]->net.ipv4.address), routes[index]);
	}

	exit_subnets();
	free(routes);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_many_destinations_remain_correct_after_eviction),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
