/* Standalone injected-syscall tests: no real sockets, clocks or privileges. */
#include "../../src/linux/udp_adaptive_state.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

enum operation { READ_BUFFER, FORCE_BUFFER, NORMAL_BUFFER };
typedef struct { enum operation operation; int value, error; } step_t;
typedef struct {
 step_t steps[32]; size_t count, cursor; int fd; unsigned notifications;
 udp_adaptive_state_t notified;
} fixture_t;
static void step(fixture_t *f, enum operation operation, int value, int error) {
 assert(f->count < sizeof(f->steps) / sizeof(f->steps[0]));
 f->steps[f->count++] = (step_t){operation, value, error};
}
static step_t next(fixture_t *f, enum operation operation, int fd) {
 assert(fd == f->fd); assert(f->cursor < f->count);
 step_t s = f->steps[f->cursor++]; assert(s.operation == operation); return s;
}
static int setting(int fd, bool force, int requested, void *data) {
 fixture_t *f = data; step_t s = next(f, force ? FORCE_BUFFER : NORMAL_BUFFER, fd);
 assert(requested == s.value); return s.error;
}
static int reading(int fd, int *actual, void *data) {
 step_t s = next(data, READ_BUFFER, fd); if(!s.error) { *actual = s.value; } return s.error;
}
static void notified(const udp_adaptive_state_t *state, void *data) {
 fixture_t *f = data; f->notifications++; f->notified = *state;
}
static udp_adaptive_ops_t ops(fixture_t *f) {
 return (udp_adaptive_ops_t){setting, reading, notified, f};
}
static void done(const fixture_t *f) { assert(f->cursor == f->count); }
static void baseline(udp_adaptive_state_t *state, fixture_t *f, udp_adaptive_ops_t *o) {
 memset(f, 0, sizeof(*f)); f->fd = 0; *o = ops(f);
 step(f, READ_BUFFER, 2097152, 0); udp_adaptive_state_init(state, f->fd, true, o);
 assert(state->enabled && state->actual_known && state->actual == 2097152);
 assert(state->baseline_actual == 2097152 && state->mode == UDP_ADAPTIVE_BASELINE);
 assert(!state->no_growth && f->notifications == 0); done(f);
}
static void high(udp_adaptive_state_t *state, fixture_t *f, udp_adaptive_ops_t *o) {
 baseline(state, f, o); step(f, FORCE_BUFFER, UDP_ADAPTIVE_HIGH_REQUEST, 0);
 step(f, READ_BUFFER, 16777216, 0); udp_adaptive_state_apply(state, UDP_RX_HIGH, 100, o);
 assert(state->mode == UDP_ADAPTIVE_HIGH && state->actual_known && state->actual == 16777216);
 assert(state->stats.growth_attempts == 1 && state->stats.growth == 1);
 assert(f->notifications == 1); done(f);
}
static void test_ineligible_never_touches_socket(void) {
 fixture_t f = {.fd = 0}; udp_adaptive_ops_t o = ops(&f); udp_adaptive_state_t s;
 udp_adaptive_state_init(&s, 0, false, &o);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 10, &o);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 20, &o);
 assert(!s.enabled && s.mode == UDP_ADAPTIVE_INACTIVE && s.actual == -1);
 assert(!s.actual_known && f.notifications == 0); done(&f);
 udp_adaptive_state_init(&s, 0, false, NULL);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 10, NULL);
}
static void test_missing_ops_disable_without_syscalls(void) {
 udp_adaptive_state_t s; fixture_t f = {.fd = 0}; udp_adaptive_ops_t o = ops(&f);
 udp_adaptive_state_init(&s, 0, true, NULL); assert(!s.enabled && s.last_error == EINVAL);
 o.read = NULL; udp_adaptive_state_init(&s, 0, true, &o);
 assert(!s.enabled && s.last_error == EINVAL && f.notifications == 1); done(&f);
 o = ops(&f); o.set = NULL; udp_adaptive_state_init(&s, 0, true, &o);
 assert(!s.enabled && s.last_error == EINVAL && f.notifications == 2); done(&f);
}
static void test_init_bad_readbacks_are_unknown_and_disabled(void) {
 const int values[] = {0, -1, 0}; const int errors[] = {0, 0, EPERM};
 for(size_t i = 0; i < 3; i++) {
  fixture_t f = {.fd = 0}; udp_adaptive_ops_t o = ops(&f); udp_adaptive_state_t s;
  step(&f, READ_BUFFER, values[i], errors[i]); udp_adaptive_state_init(&s, 0, true, &o);
  assert(!s.enabled && !s.actual_known && s.actual == -1);
  assert(s.stats.readback_failures == 1 && s.last_error == (errors[i] ? errors[i] : EIO));
  assert(f.notifications == 1); udp_adaptive_state_apply(&s, UDP_RX_HIGH, 20, &o); done(&f);
 }
}
static void test_exact_round_trip_and_stable_targets_do_no_extra_work(void) {
 fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; high(&s, &f, &o);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 150, &o);
 udp_adaptive_state_apply(&s, UDP_RX_KEEP, 175, &o); done(&f);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 2097152, 0);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 200, &o);
 assert(s.mode == UDP_ADAPTIVE_BASELINE && s.actual_known && s.actual == 2097152);
 assert(s.stats.shrink_attempts == 1 && s.stats.shrink == 1 && !s.no_growth);
 assert(f.notifications == 2 && f.notified.mode == UDP_ADAPTIVE_BASELINE);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 250, &o); done(&f);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_HIGH_REQUEST, 0); step(&f, READ_BUFFER, 16777216, 0);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 300, &o);
 assert(s.mode == UDP_ADAPTIVE_HIGH && s.stats.growth == 2 && f.notifications == 3); done(&f);
}
static void test_failed_first_force_never_uses_normal_growth_or_retries(void) {
 fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; baseline(&s, &f, &o);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_HIGH_REQUEST, EPERM);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 100, &o);
 assert(s.mode == UDP_ADAPTIVE_BASELINE && s.no_growth && s.actual_known && s.actual == 2097152);
 assert(s.stats.growth_failures == 1 && s.stats.force_failures == 1 && s.last_error == EPERM);
 assert(s.stats.readback_failures == 0 && f.notifications == 1);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 10000000, &o);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 10000001, &o); done(&f);
}
static void test_unconfirmed_growth_never_claims_high_and_retries_low_only(void) {
 const int values[] = {8388608, 2097152, 0, -1, 0};
 const int errors[] = {0, 0, 0, 0, EIO};
 for(size_t i = 0; i < sizeof(values) / sizeof(*values); i++) {
  fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; baseline(&s, &f, &o);
  step(&f, FORCE_BUFFER, UDP_ADAPTIVE_HIGH_REQUEST, 0); step(&f, READ_BUFFER, values[i], errors[i]);
  udp_adaptive_state_apply(&s, UDP_RX_HIGH, 0, &o);
  assert(s.mode == UDP_ADAPTIVE_UNRESTORED && s.no_growth && s.stats.growth == 0);
  assert(s.stats.growth_failures == 1 && s.actual_known == (values[i] > 0 && !errors[i]));
  udp_adaptive_state_apply(&s, UDP_RX_HIGH, 999999, &o); done(&f);
  step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 2097152, 0);
  udp_adaptive_state_apply(&s, UDP_RX_HIGH, 1000000, &o);
  assert(s.mode == UDP_ADAPTIVE_BASELINE && s.no_growth && s.actual_known && s.actual == 2097152);
  assert(s.stats.retries == 1 && s.stats.shrink == 1);
  udp_adaptive_state_apply(&s, UDP_RX_HIGH, 2000000, &o); done(&f);
 }
}
static void test_fallback_below_or_equal_baseline_is_terminal_degraded(void) {
 const int values[] = {425984, 1048576, 2097152};
 for(size_t i = 0; i < sizeof(values) / sizeof(*values); i++) {
  fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; high(&s, &f, &o);
  step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EPERM);
  step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, values[i], 0);
  udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 200, &o);
  assert(s.mode == UDP_ADAPTIVE_DEGRADED && s.no_growth && s.actual_known && s.actual == values[i]);
  assert(s.stats.degraded == 1 && s.stats.shrink == 0 && s.stats.force_failures == 1);
  assert(f.notifications == 2 && f.notified.mode == UDP_ADAPTIVE_DEGRADED);
  udp_adaptive_state_apply(&s, UDP_RX_HIGH, 1000200, &o);
  udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 1000300, &o); done(&f);
 }
}
static void test_force_readback_mismatch_uses_verified_normal_fallback(void) {
 fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; high(&s, &f, &o);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 16777216, 0);
 step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 2097152, 0);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 200, &o);
 assert(s.mode == UDP_ADAPTIVE_DEGRADED && s.no_growth && s.actual_known && s.actual == 2097152);
 assert(s.stats.shrink == 0 && s.stats.degraded == 1 && s.stats.readback_failures == 0); done(&f);
}
static void test_force_read_error_and_normal_error_preserve_unknown(void) {
 fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; high(&s, &f, &o);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 0, EIO);
 step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EPERM);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 200, &o);
 assert(s.mode == UDP_ADAPTIVE_UNRESTORED && s.no_growth && !s.actual_known);
 assert(s.stats.readback_failures == 1 && s.stats.normal_failures == 1 && s.last_error == EPERM);
 assert(s.actual == 16777216); /* Cached value is never presented as confirmed. */
 udp_adaptive_state_apply(&s, UDP_RX_KEEP, 1000199, &o); done(&f);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 2097152, 0);
 udp_adaptive_state_apply(&s, UDP_RX_KEEP, 1000200, &o);
 assert(s.mode == UDP_ADAPTIVE_BASELINE && s.no_growth && s.actual_known && s.actual == 2097152);
 assert(s.stats.retries == 1); done(&f);
}
static void test_both_setters_fail_keeps_known_high_and_throttles_baseline_only(void) {
 fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; high(&s, &f, &o);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EPERM);
 step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EACCES);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 200, &o);
 assert(s.mode == UDP_ADAPTIVE_UNRESTORED && s.no_growth && s.actual_known && s.actual == 16777216);
 assert(s.stats.force_failures == 1 && s.stats.normal_failures == 1 && s.last_error == EACCES);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 100, &o); /* Backwards clock does not spin. */
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 1000199, &o); done(&f);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EPERM);
 step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EACCES);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 1000200, &o);
 assert(s.stats.retries == 1 && s.stats.growth_attempts == 1 && s.mode == UDP_ADAPTIVE_UNRESTORED);
 assert(s.last_try_us == 1000200 && f.notifications == 3);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 2000199, &o); done(&f);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 2097152, 0);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 2000200, &o);
 assert(s.mode == UDP_ADAPTIVE_BASELINE && s.no_growth && s.actual_known && s.actual == 2097152);
 assert(s.stats.retries == 2 && s.stats.shrink == 1); done(&f);
}
static void test_above_baseline_or_unknown_fallback_is_not_restored(void) {
 const int values[] = {16777216, 4194304, 0, -1, 0};
 const int errors[] = {0, 0, 0, 0, EIO};
 for(size_t i = 0; i < sizeof(values) / sizeof(*values); i++) {
  fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; high(&s, &f, &o);
  step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EPERM);
  step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, values[i], errors[i]);
  udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 200, &o);
  assert(s.mode == UDP_ADAPTIVE_UNRESTORED && s.no_growth && s.stats.shrink == 0);
  assert(s.actual_known == (values[i] > 0 && !errors[i]));
  udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 1000199, &o); done(&f);
  step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, EPERM);
  step(&f, NORMAL_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 425984, 0);
  udp_adaptive_state_apply(&s, UDP_RX_KEEP, 1000200, &o);
  assert(s.mode == UDP_ADAPTIVE_DEGRADED && s.actual_known && s.actual == 425984 && s.stats.retries == 1); done(&f);
 }
}
static void test_optional_notify_and_zero_fd(void) {
 fixture_t f; udp_adaptive_ops_t o; udp_adaptive_state_t s; baseline(&s, &f, &o); o.notify = NULL; s.generation = 12345;
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_HIGH_REQUEST, 0); step(&f, READ_BUFFER, 16777216, 0);
 udp_adaptive_state_apply(&s, UDP_RX_HIGH, 1, &o);
 step(&f, FORCE_BUFFER, UDP_ADAPTIVE_LOW_REQUEST, 0); step(&f, READ_BUFFER, 2097152, 0);
 udp_adaptive_state_apply(&s, UDP_RX_BASELINE, 2, &o);
 assert(s.fd == 0 && s.mode == UDP_ADAPTIVE_BASELINE && f.notifications == 0 && s.generation == 12345); done(&f);
}
int main(void) {
 puts("1..12");
 test_ineligible_never_touches_socket();
 puts("ok 1 - ineligible never touches socket");
 test_missing_ops_disable_without_syscalls();
 puts("ok 2 - missing ops disable without syscalls");
 test_init_bad_readbacks_are_unknown_and_disabled();
 puts("ok 3 - init bad readbacks are unknown and disabled");
 test_exact_round_trip_and_stable_targets_do_no_extra_work();
 puts("ok 4 - exact round trip and stable targets do no extra work");
 test_failed_first_force_never_uses_normal_growth_or_retries();
 puts("ok 5 - failed first force never uses normal growth or retries");
 test_unconfirmed_growth_never_claims_high_and_retries_low_only();
 puts("ok 6 - unconfirmed growth never claims high and retries low only");
 test_fallback_below_or_equal_baseline_is_terminal_degraded();
 puts("ok 7 - fallback below or equal baseline is terminal degraded");
 test_force_readback_mismatch_uses_verified_normal_fallback();
 puts("ok 8 - force readback mismatch uses verified normal fallback");
 test_force_read_error_and_normal_error_preserve_unknown();
 puts("ok 9 - force read error and normal error preserve unknown");
 test_both_setters_fail_keeps_known_high_and_throttles_baseline_only();
 puts("ok 10 - both setters fail keeps known high and throttles baseline only");
 test_above_baseline_or_unknown_fallback_is_not_restored();
 puts("ok 11 - above baseline or unknown fallback is not restored");
 test_optional_notify_and_zero_fd();
 puts("ok 12 - optional notify and zero fd");
 return 0;
}
