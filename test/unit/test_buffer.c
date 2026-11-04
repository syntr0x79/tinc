#include "unittest.h"
#include "../../src/buffer.h"

static void test_empty_buffer(void **state) {
	(void)state;
	buffer_t buffer = {0};
	assert_null(buffer_readline(&buffer));
	assert_null(buffer_read(&buffer, 1));
	assert_null(buffer_read(&buffer, 0));
	buffer_compact(&buffer, 0);
	assert_null(buffer.data);

	assert_non_null(buffer_prepare(&buffer, 0));
	assert_int_equal(buffer.len, 0);
	buffer_clear(&buffer);
}

static void test_growth_preserves_data(void **state) {
	(void)state;
	buffer_t buffer = {0};
	uint32_t previous_capacity = 0;
	unsigned growths = 0;

	for(unsigned i = 0; i < 4096; i++) {
		char *next = buffer_prepare(&buffer, 1);
		*next = (char)(i % 127);

		if(buffer.maxlen != previous_capacity) {
			growths++;
			previous_capacity = buffer.maxlen;
		}

		assert_true(buffer.maxlen >= buffer.len);
	}

	/* Incremental enqueue should not allocate for every appended record. */
	assert_true(growths < 16);
	assert_int_equal(buffer.len, 4096);
	const char *result = buffer_read(&buffer, 4096);
	assert_non_null(result);

	for(unsigned i = 0; i < 4096; i++) {
		assert_int_equal((unsigned char)result[i], i % 127);
	}

	assert_int_equal(buffer.len, 0);
	assert_int_equal(buffer.offset, 0);
	buffer_clear(&buffer);
}

static void test_compact_reuses_consumed_capacity(void **state) {
	(void)state;
	buffer_t buffer = {0};
	char data[256];

	for(unsigned i = 0; i < sizeof(data); i++) {
		data[i] = (char)(i % 127);
	}

	buffer_add(&buffer, data, sizeof(data));
	const uint32_t capacity = buffer.maxlen;
	char *storage = buffer.data;
	assert_memory_equal(buffer_read(&buffer, 128), data, 128);

	buffer_add(&buffer, "tail", 4);
	assert_ptr_equal(buffer.data, storage);
	assert_int_equal(buffer.maxlen, capacity);
	assert_int_equal(buffer.offset, 0);
	assert_int_equal(buffer.len, 132);
	assert_memory_equal(buffer_read(&buffer, 128), data + 128, 128);
	assert_memory_equal(buffer_read(&buffer, 4), "tail", 4);
	buffer_clear(&buffer);
}

static void test_growth_avoids_unneeded_compaction(void **state) {
	(void)state;
	buffer_t buffer = {0};
	char data[256];
	memset(data, 'a', sizeof(data));
	buffer_add(&buffer, data, sizeof(data));
	assert_non_null(buffer_read(&buffer, 16));
	buffer_add(&buffer, "tail", 4);
	/* This append reclaims the prefix and fills 244 bytes of a 256-byte block. */
	assert_int_equal(buffer.offset, 0);
	assert_non_null(buffer_read(&buffer, 16));
	const uint32_t offset = buffer.offset;
	const uint32_t old_capacity = buffer.maxlen;
	char tail[64];
	memset(tail, 'b', sizeof(tail));
	buffer_add(&buffer, tail, sizeof(tail));
	assert_true(buffer.maxlen > old_capacity);
	assert_int_equal(buffer.offset, offset);
	assert_memory_equal(buffer_read(&buffer, 224), data + 32, 224);
	assert_memory_equal(buffer_read(&buffer, 4), "tail", 4);
	assert_memory_equal(buffer_read(&buffer, sizeof(tail)), tail, sizeof(tail));
	buffer_clear(&buffer);
}

static void test_prepare_compacts_when_growth_still_needs_prefix(void **state) {
	(void)state;
	buffer_t buffer = {0};
	char data[256], tail[400];
	memset(data, 'a', sizeof(data));
	memset(tail, 'b', sizeof(tail));
	buffer_add(&buffer, data, sizeof(data));
	assert_non_null(buffer_read(&buffer, 240));
	buffer_add(&buffer, tail, sizeof(tail));
	assert_int_equal(buffer.offset, 0);
	assert_int_equal(buffer.len, 416);
	assert_memory_equal(buffer_read(&buffer, 16), data + 240, 16);
	assert_memory_equal(buffer_read(&buffer, sizeof(tail)), tail, sizeof(tail));
	buffer_clear(&buffer);
}

static void test_readline_and_storage_reuse(void **state) {
	(void)state;
	buffer_t buffer = {0};
	buffer_add(&buffer, "one\ntwo\npartial", 15);
	char *first = buffer_readline(&buffer);
	char *second = buffer_readline(&buffer);
	assert_string_equal(first, "one");
	assert_string_equal(second, "two");
	assert_string_equal(first, "one");
	assert_null(buffer_readline(&buffer));
	assert_null(buffer_read(&buffer, 8));
	assert_memory_equal(buffer_read(&buffer, 7), "partial", 7);

	const uint32_t capacity = buffer.maxlen;
	char *storage = buffer.data;
	buffer_add(&buffer, "new", 3);
	assert_ptr_equal(buffer.data, storage);
	assert_int_equal(buffer.maxlen, capacity);
	assert_memory_equal(buffer_read(&buffer, 3), "new", 3);
	buffer_clear(&buffer);
	assert_null(buffer.data);
	assert_int_equal(buffer.maxlen, 0);
	assert_int_equal(buffer.len, 0);
	assert_int_equal(buffer.offset, 0);
}

static void test_explicit_compaction(void **state) {
	(void)state;
	buffer_t buffer = {0};
	char data[1024];
	memset(data, 'x', sizeof(data));
	buffer_add(&buffer, data, sizeof(data));
	assert_non_null(buffer_read(&buffer, 100));
	buffer_compact(&buffer, 2048);
	assert_int_equal(buffer.offset, 100);
	buffer_compact(&buffer, 512);
	assert_int_equal(buffer.offset, 0);
	assert_int_equal(buffer.len, 924);
	assert_memory_equal(buffer_read(&buffer, 924), data + 100, 924);
	buffer_clear(&buffer);
}

#ifdef HAVE_FORK
static void test_length_overflow_aborts_before_allocation(void **state) {
	(void)state;
	pid_t child = fork();
	assert_true(child >= 0);

	if(child == 0) {
		char sentinel = 0;
		/* The overflow must be rejected before touching or allocating data. */
		buffer_t buffer = {.data = &sentinel, .len = UINT32_MAX - 1, .maxlen = UINT32_MAX};
		buffer_prepare(&buffer, 2);
		_exit(0);
	}

	int status;
	assert_int_equal(waitpid(child, &status, 0), child);
	assert_true(WIFSIGNALED(status));
	assert_int_equal(WTERMSIG(status), SIGABRT);
}
#endif

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_empty_buffer),
		cmocka_unit_test(test_growth_preserves_data),
		cmocka_unit_test(test_compact_reuses_consumed_capacity),
		cmocka_unit_test(test_growth_avoids_unneeded_compaction),
		cmocka_unit_test(test_prepare_compacts_when_growth_still_needs_prefix),
		cmocka_unit_test(test_readline_and_storage_reuse),
		cmocka_unit_test(test_explicit_compaction),
#ifdef HAVE_FORK
		cmocka_unit_test(test_length_overflow_aborts_before_allocation),
#endif
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
