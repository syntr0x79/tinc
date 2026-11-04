/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/system.h"
#include "../../src/chacha-poly1305/chacha.h"
#include "../../src/chacha-poly1305/chacha-poly1305.h"
#include "../../src/sptps.h"
#include <assert.h>

void reference_keysetup(struct chacha_ctx *, const uint8_t *, uint32_t);
void reference_ivsetup(struct chacha_ctx *, const uint8_t *, const uint8_t *);
void reference_encrypt(struct chacha_ctx *, const uint8_t *, uint8_t *, uint32_t);

/* Keep checks enabled in release builds too. */
#define CHECK(x) do { if(!(x)) { fprintf(stderr, "check failed: %s:%d: %s\n", __FILE__, __LINE__, #x); abort(); } } while(0)

static void test_chacha(void) {
	uint8_t key[32], iv[8], counter[8], input[4096], expected[4096], actual[4096];

	for(unsigned seed = 0; seed < 8; seed++) {
		memset(key, (int)seed, sizeof(key));
		memset(iv, (int)(seed * 31), sizeof(iv));
		memset(counter, 255, sizeof(counter));
		counter[0] = (uint8_t)(250 + seed); /* exercise carry into high counter */

		for(unsigned i = 0; i < sizeof(input); i++) {
			input[i] = (uint8_t)(i * 37 + seed);
		}

		for(unsigned len = 0; len <= sizeof(input); len++) {
			struct chacha_ctx ref, fast;
			reference_keysetup(&ref, key, seed % 2 ? 128 : 256);
			reference_ivsetup(&ref, iv, counter);
			chacha_keysetup(&fast, key, seed % 2 ? 128 : 256);
			chacha_ivsetup(&fast, iv, counter);
			reference_encrypt(&ref, input, expected, len);
			memcpy(actual, input, sizeof(actual));
			chacha_encrypt_bytes(&fast, actual, actual, len);
			CHECK(!memcmp(actual, expected, len));
			CHECK(!memcmp(&ref, &fast, sizeof(ref)));
			CHECK(!memcmp(actual + len, input + len, sizeof(actual) - len));
		}
	}

	/* Original ChaCha20, zero key/nonce/counter, published first block. */
	static const uint8_t known[16] = {0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86, 0xbd, 0x28};
	struct chacha_ctx ctx;
	memset(key, 0, sizeof(key));
	memset(iv, 0, sizeof(iv));
	memset(input, 0, sizeof(input));
	chacha_keysetup(&ctx, key, 256);
	chacha_ivsetup(&ctx, iv, NULL);
	chacha_encrypt_bytes(&ctx, input, actual, 256);
	CHECK(!memcmp(actual, known, sizeof(known)));
}

static bool receive_record(void *handle, uint8_t type, const void *data, uint16_t len) {
	(void)handle;
	(void)data;
	CHECK(type == 0 && len == 31);
	return true;
}

static void test_recovery(void) {
	uint8_t key[64] = {0}, plaintext[32] = {0}, packet[52], decoded[32];
	chacha_poly1305_ctx_t *cipher = chacha_poly1305_init();
	CHECK(chacha_poly1305_set_key(cipher, key));
	uint32_t seqno = htonl(2000);
	memcpy(packet, &seqno, 4);
	size_t len = 0;
	CHECK(chacha_poly1305_encrypt(cipher, 2000, plaintext, sizeof(plaintext), packet + 4, &len));
	CHECK(len == 48);
	CHECK(chacha_poly1305_decrypt(cipher, 2000, packet + 4, len, NULL, NULL));
	CHECK(chacha_poly1305_decrypt(cipher, 2000, packet + 4, len, decoded, NULL));
	CHECK(!memcmp(decoded, plaintext, sizeof(decoded)));

	for(size_t shortlen = 0; shortlen < 16; shortlen++) {
		CHECK(!chacha_poly1305_decrypt(cipher, 2000, packet + 4, shortlen, decoded, NULL));
	}

	uint8_t late[16] = {0};
	sptps_t s = {.state = SPTPS_SECONDARY_KEX, .datagram = true, .instate = true, .incipher = cipher, .inseqno = 100,
	             .replaywin = sizeof(late), .late = late, .receive_record = receive_record
	            };
	sptps_log = sptps_log_quiet;

	for(unsigned i = 0; i < 8; i++) {
		CHECK(sptps_verify_datagram(&s, packet, sizeof(packet)));
	}

	CHECK(s.inseqno == 100 && s.farfuture == 0);
	packet[20] ^= 1;
	CHECK(!sptps_verify_datagram(&s, packet, sizeof(packet)));
	CHECK(s.inseqno == 100 && s.farfuture == 0);
	packet[20] ^= 1;

	CHECK(sptps_receive_data(&s, packet, sizeof(packet)));
	CHECK(s.inseqno == 2001);
	CHECK(!sptps_verify_datagram(&s, packet, sizeof(packet))); /* replay */
	CHECK(!sptps_receive_data(&s, packet, sizeof(packet)));
	chacha_poly1305_exit(cipher);
}

static void benchmark_chacha(void) {
	uint8_t key[32] = {0}, iv[8] = {0}, input[1451] = {0}, output[1451];
	const unsigned iterations = 200000;

	for(unsigned mode = 0; mode < 2; mode++) {
		struct chacha_ctx ctx;
		chacha_keysetup(&ctx, key, 256);
		chacha_ivsetup(&ctx, iv, NULL);
		clock_t start = clock();

		for(unsigned i = 0; i < iterations; i++) {
			if(mode) {
				chacha_encrypt_bytes(&ctx, input, output, sizeof(input));
			} else {
				reference_encrypt(&ctx, input, output, sizeof(input));
			}
		}

		double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
		printf("%s %.2f MiB/s (1451 byte payload, %u iterations, checksum %u)\n",
		       mode ? "selected" : "scalar", iterations * (double)sizeof(input) / seconds / 1048576, iterations, output[0]);
	}
}

int main(int argc, char **argv) {
	(void)argv;

	if(argc > 1) {
		benchmark_chacha();
	} else {
		test_chacha();
		test_recovery();
		puts("ChaCha reference, known vector, authentication and UDP recovery: PASS");
	}

	return 0;
}
