/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/system.h"
#include "../../src/chacha-poly1305/poly1305.h"
#include "../../src/chacha-poly1305/chacha-poly1305.h"

void reference_poly1305_auth(unsigned char out[16], const unsigned char *, size_t, const unsigned char key[32]);
chacha_poly1305_ctx_t *reference_aead_init(void);
void reference_aead_exit(chacha_poly1305_ctx_t *);
bool reference_aead_set_key(chacha_poly1305_ctx_t *, const uint8_t *);
bool reference_aead_encrypt(chacha_poly1305_ctx_t *, uint64_t, const void *, size_t, void *, size_t *);
bool reference_aead_decrypt(chacha_poly1305_ctx_t *, uint64_t, const void *, size_t, void *, size_t *);

#define CHECK(x) do { if(!(x)) { fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while(0)

static uint32_t random_state = 1;
static uint8_t next_byte(void) {
	random_state ^= random_state << 13;
	random_state ^= random_state >> 17;
	random_state ^= random_state << 5;
	return (uint8_t)random_state;
}

static void test_differential(void) {
	uint8_t key_storage[40], message_storage[4104], expected[16], actual[32];

	for(unsigned seed = 0; seed < 16; seed++) {
		unsigned char *key = key_storage + seed % 8;
		unsigned char *message = message_storage + seed % 8;

		for(unsigned i = 0; i < 32; i++) {
			key[i] = seed == 0 ? 0 : seed == 1 ? 255 : next_byte();
		}

		for(unsigned i = 0; i < 4096; i++) {
			message[i] = seed == 0 ? 0 : seed == 1 ? 255 : next_byte();
		}

		for(size_t len = 0; len <= 4096; len++) {
			memset(actual, 0x5a, sizeof(actual));
			reference_poly1305_auth(expected, message, len, key);
			poly1305_auth(actual + 8, message, len, key);
			CHECK(!memcmp(expected, actual + 8, sizeof(expected)));

			for(unsigned i = 0; i < 8; i++) {
				CHECK(actual[i] == 0x5a && actual[i + 24] == 0x5a);
			}
		}
	}
}

static void test_known_vector(void) {
	/* RFC 8439 section 2.5.2; this tests standalone Poly1305, not IETF AEAD. */
	static const uint8_t key[32] = {
		0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
		0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b,
	};
	static const uint8_t message[] = "Cryptographic Forum Research Group";
	static const uint8_t expected[16] = {0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9};
	uint8_t tag[16], changed[32];
	poly1305_auth(tag, message, sizeof(message) - 1, key);
	CHECK(!memcmp(tag, expected, sizeof(tag)));
	poly1305_auth(tag, message, 0, key);
	CHECK(!memcmp(tag, key + 16, sizeof(tag)));
	memcpy(changed, key, sizeof(changed));
	changed[3] ^= 0xf0;
	changed[7] ^= 0xf0;
	changed[11] ^= 0xf0;
	changed[15] ^= 0xf0;
	changed[4] ^= 3;
	changed[8] ^= 3;
	changed[12] ^= 3;
	poly1305_auth(tag, message, sizeof(message) - 1, changed);
	CHECK(!memcmp(tag, expected, sizeof(tag)));
}

static void test_aead(void) {
	uint8_t key[64], input[4096], expected[4112], actual[4112], decoded[4096];
	chacha_poly1305_ctx_t *reference = reference_aead_init();
	chacha_poly1305_ctx_t *selected = chacha_poly1305_init();

	for(unsigned seed = 0; seed < 4; seed++) {
		for(unsigned i = 0; i < sizeof(key); i++) {
			key[i] = next_byte();
		}

		for(unsigned i = 0; i < sizeof(input); i++) {
			input[i] = next_byte();
		}

		CHECK(reference_aead_set_key(reference, key));
		CHECK(chacha_poly1305_set_key(selected, key));

		for(size_t len = 0; len <= sizeof(input); len++) {
			uint64_t seqno = ((uint64_t)seed << 32) + len;
			size_t outlen = 0;
			CHECK(reference_aead_encrypt(reference, seqno, input, len, expected, NULL));
			CHECK(chacha_poly1305_encrypt(selected, seqno, input, len, actual, &outlen));
			CHECK(outlen == len + 16 && !memcmp(expected, actual, outlen));
			CHECK(chacha_poly1305_decrypt(selected, seqno, actual, outlen, decoded, NULL));
			CHECK(!memcmp(input, decoded, len));
			CHECK(reference_aead_decrypt(reference, seqno, actual, outlen, decoded, NULL));
			CHECK(chacha_poly1305_decrypt(selected, seqno, actual, outlen, NULL, NULL));
			actual[len] ^= 1;
			memset(decoded, 0x5a, sizeof(decoded));
			CHECK(!chacha_poly1305_decrypt(selected, seqno, actual, outlen, decoded, NULL));

			for(size_t i = 0; i < sizeof(decoded); i++) {
				CHECK(decoded[i] == 0x5a);
			}
		}
	}

	reference_aead_exit(reference);
	chacha_poly1305_exit(selected);
}

static void benchmark(void) {
	uint8_t key[64], input[1401], packet[1417], output[1401], tag[16];

	for(unsigned i = 0; i < sizeof(key); i++) {
		key[i] = next_byte();
	}

	for(unsigned i = 0; i < sizeof(input); i++) {
		input[i] = next_byte();
	}

	const unsigned iterations = 200000;

	for(unsigned mode = 0; mode < 2; mode++) {
		clock_t start = clock();

		for(unsigned i = 0; i < iterations; i++) {
			if(mode) {
				poly1305_auth(tag, input, sizeof(input), key);
			} else {
				reference_poly1305_auth(tag, input, sizeof(input), key);
			}
		}

		double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
		printf("%s Poly1305 %.2f MiB/s (1401 byte payload, %u records, tag %u)\n",
		       mode ? "selected" : "poly1305-32-reference", iterations * (double)sizeof(input) / seconds / 1048576, iterations, tag[0]);
	}

	chacha_poly1305_ctx_t *reference = reference_aead_init();
	chacha_poly1305_ctx_t *selected = chacha_poly1305_init();
	CHECK(reference_aead_set_key(reference, key));
	CHECK(chacha_poly1305_set_key(selected, key));

	for(unsigned mode = 0; mode < 2; mode++) {
		clock_t start = clock();

		for(unsigned i = 0; i < iterations; i++) {
			if(mode) {
				CHECK(chacha_poly1305_encrypt(selected, i, input, sizeof(input), packet, NULL));
				CHECK(chacha_poly1305_decrypt(selected, i, packet, sizeof(packet), output, NULL));
			} else {
				CHECK(reference_aead_encrypt(reference, i, input, sizeof(input), packet, NULL));
				CHECK(reference_aead_decrypt(reference, i, packet, sizeof(packet), output, NULL));
			}
		}

		double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
		printf("%s full AEAD encrypt+authenticate+verify+decrypt %.2f MiB/s (1401 byte payload, %u records, checksum %u)\n",
		       mode ? "selected" : "poly1305-32-reference", iterations * 2.0 * sizeof(input) / seconds / 1048576, iterations, output[0]);
	}

	reference_aead_exit(reference);
	chacha_poly1305_exit(selected);
}

int main(int argc, char **argv) {
	(void)argv;

	if(argc > 1) {
		benchmark();
	} else {
		test_differential();
		test_known_vector();
		test_aead();
		puts("Poly1305 reference, unaligned input, clamp bits, known vector, full AEAD and tamper rejection: PASS");
	}

	return 0;
}
