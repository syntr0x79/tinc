/* SPDX-License-Identifier: GPL-2.0-or-later
 * Deterministic many-destination cache benchmark; no network traffic. */
#include "../../src/system.h"
#include "../../src/subnet.h"

static bool parse_count(const char *text, unsigned maximum, unsigned *result) {
	if(!text || !*text || *text == '-') {
		return false;
	}

	char *end;
	errno = 0;
	unsigned long value = strtoul(text, &end, 10);

	if(errno || *end || !value || value > maximum) {
		return false;
	}

	*result = (unsigned)value;
	return true;
}

int main(int argc, char **argv) {
	unsigned count = 16384, lookups = 10000;

	if(argc > 3 || (argc > 1 && !parse_count(argv[1], 65536, &count)) ||
	                (argc > 2 && !parse_count(argv[2], 10000000, &lookups))) {
		return 1;
	}

	subnet_t **routes = calloc(count, sizeof(*routes));

	if(!routes) {
		return 1;
	}

	for(unsigned i = 0; i < count; i++) {
		subnet_t *route = new_subnet();
		route->type = SUBNET_IPV4;
		route->net.ipv4.prefixlength = 32;
		uint32_t address = htonl(UINT32_C(0x0a000000) + i);
		memcpy(&route->net.ipv4.address, &address, sizeof(address));
		subnet_add(NULL, route);
		routes[i] = route;
	}

	/* Warm every route. hash_seed remains the same deterministic zero seed in
	   both builds, keeping cache-size comparisons independent of random input. */
	for(unsigned i = 0; i < count; i++) {
		if(lookup_subnet_ipv4(&routes[i]->net.ipv4.address) != routes[i]) {
			abort();
		}
	}

	uint32_t next = UINT32_C(0x12345678);
	clock_t started = clock();

	for(unsigned i = 0; i < lookups; i++) {
		next = next * UINT32_C(1664525) + UINT32_C(1013904223);
		unsigned index = next % count;

		if(lookup_subnet_ipv4(&routes[index]->net.ipv4.address) != routes[index]) {
			abort();
		}
	}

	double lookup_seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
	started = clock();

	for(unsigned i = 0; i < 100; i++) {
		subnet_cache_flush_tables();
	}

	double flush_seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
	printf("{\"cache_entries\":%u,\"destinations\":%u,\"lookups\":%u,\"lookup_cpu_seconds\":%.6f,\"hundred_flush_cpu_seconds\":%.6f}\n",
	       (unsigned)SUBNET_HASH_SIZE, count, lookups, lookup_seconds, flush_seconds);
	exit_subnets();
	free(routes);
	return 0;
}
