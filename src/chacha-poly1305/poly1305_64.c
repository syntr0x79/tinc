/*
 * Public domain, derived from Andrew Moon's poly1305-donna-64.h:
 * https://github.com/floodyberry/poly1305-donna
 * One-shot 44/44/42-bit limbs for compilers with unsigned __int128.
 */
#include "../system.h"
#include "poly1305.h"

__extension__ typedef unsigned __int128 poly1305_uint128;

static uint64_t load64_le(const unsigned char *p) {
	return (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 |
	       (uint64_t)p[3] << 24 | (uint64_t)p[4] << 32 | (uint64_t)p[5] << 40 |
	       (uint64_t)p[6] << 48 | (uint64_t)p[7] << 56;
}

static void store64_le(unsigned char *p, uint64_t value) {
	for(unsigned i = 0; i < 8; i++) {
		p[i] = (unsigned char)(value >> (i * 8));
	}
}

void poly1305_auth(unsigned char out[POLY1305_TAGLEN], const unsigned char *m, size_t inlen, const unsigned char key[POLY1305_KEYLEN]) {
	const uint64_t mask44 = UINT64_C(0xfffffffffff);
	const uint64_t mask42 = UINT64_C(0x3ffffffffff);
	uint64_t t0 = load64_le(key), t1 = load64_le(key + 8);
	const uint64_t r0 = t0 & UINT64_C(0xffc0fffffff);
	const uint64_t r1 = ((t0 >> 44) | (t1 << 20)) & UINT64_C(0xfffffc0ffff);
	const uint64_t r2 = (t1 >> 24) & UINT64_C(0x00ffffffc0f);
	const uint64_t s1 = r1 * 20, s2 = r2 * 20;
	uint64_t h0 = 0, h1 = 0, h2 = 0, c;

	while(inlen) {
		unsigned char tail[16];
		const unsigned char *block = m;
		uint64_t hibit = UINT64_C(1) << 40;
		size_t used = inlen < 16 ? inlen : 16;

		if(used < 16) {
			memset(tail, 0, sizeof(tail));
			memcpy(tail, m, used);
			tail[used] = 1;
			block = tail;
			hibit = 0;
		}

		t0 = load64_le(block);
		t1 = load64_le(block + 8);
		h0 += t0 & mask44;
		h1 += ((t0 >> 44) | (t1 << 20)) & mask44;
		h2 += ((t1 >> 24) & mask42) | hibit;

		poly1305_uint128 d0 = (poly1305_uint128)h0 * r0 + (poly1305_uint128)h1 * s2 + (poly1305_uint128)h2 * s1;
		poly1305_uint128 d1 = (poly1305_uint128)h0 * r1 + (poly1305_uint128)h1 * r0 + (poly1305_uint128)h2 * s2;
		poly1305_uint128 d2 = (poly1305_uint128)h0 * r2 + (poly1305_uint128)h1 * r1 + (poly1305_uint128)h2 * r0;
		c = (uint64_t)(d0 >> 44);
		h0 = (uint64_t)d0 & mask44;
		d1 += c;
		c = (uint64_t)(d1 >> 44);
		h1 = (uint64_t)d1 & mask44;
		d2 += c;
		c = (uint64_t)(d2 >> 42);
		h2 = (uint64_t)d2 & mask42;
		h0 += c * 5;
		c = h0 >> 44;
		h0 &= mask44;
		h1 += c;
		m += used;
		inlen -= used;
	}

	/* Fully carry, then conditionally subtract 2^130 - 5 without a branch. */
	c = h1 >> 44;
	h1 &= mask44;
	h2 += c;
	c = h2 >> 42;
	h2 &= mask42;
	h0 += c * 5;
	c = h0 >> 44;
	h0 &= mask44;
	h1 += c;
	c = h1 >> 44;
	h1 &= mask44;
	h2 += c;
	c = h2 >> 42;
	h2 &= mask42;
	h0 += c * 5;
	c = h0 >> 44;
	h0 &= mask44;
	h1 += c;

	uint64_t g0 = h0 + 5;
	c = g0 >> 44;
	g0 &= mask44;
	uint64_t g1 = h1 + c;
	c = g1 >> 44;
	g1 &= mask44;
	uint64_t g2 = h2 + c - (UINT64_C(1) << 42);
	uint64_t select = (g2 >> 63) - 1;
	h0 = (h0 & ~select) | (g0 & select);
	h1 = (h1 & ~select) | (g1 & select);
	h2 = (h2 & ~select) | (g2 & select);

	/* Add the pad modulo 2^128, then serialize. */
	t0 = load64_le(key + 16);
	t1 = load64_le(key + 24);
	h0 += t0 & mask44;
	c = h0 >> 44;
	h0 &= mask44;
	h1 += ((t0 >> 44) | (t1 << 20)) & mask44;
	h1 += c;
	c = h1 >> 44;
	h1 &= mask44;
	h2 += ((t1 >> 24) & mask42) + c;
	h2 &= mask42;
	store64_le(out, h0 | (h1 << 44));
	store64_le(out + 8, (h1 >> 20) | (h2 << 24));
}
