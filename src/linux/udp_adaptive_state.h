/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TINC_UDP_ADAPTIVE_STATE_H
#define TINC_UDP_ADAPTIVE_STATE_H
#include "udp_rx_policy.h"

#define UDP_ADAPTIVE_LOW_REQUEST (1024 * 1024)
#define UDP_ADAPTIVE_HIGH_REQUEST (8 * 1024 * 1024)

typedef enum {
	UDP_ADAPTIVE_INACTIVE,
	UDP_ADAPTIVE_BASELINE,
	UDP_ADAPTIVE_HIGH,
	UDP_ADAPTIVE_DEGRADED,
	UDP_ADAPTIVE_UNRESTORED,
} udp_adaptive_mode_t;

typedef struct {
	uint64_t growth_attempts, growth, growth_failures;
	uint64_t shrink_attempts, shrink, force_failures, normal_failures;
	uint64_t readback_failures, degraded, unrestored, retries;
} udp_adaptive_stats_t;

typedef struct {
	int fd;
	bool enabled, no_growth, actual_known, tried;
	int baseline_actual, actual, last_error;
	udp_adaptive_mode_t mode;
	uint64_t last_try_us;
	uint64_t generation; /* Listener ownership token; assigned by the integration. */
	udp_adaptive_stats_t stats;
} udp_adaptive_state_t;

typedef struct {
	/* Return0 on success, otherwise a positive errno. No implicit fallback. */
	int (*set)(int fd, bool force, int requested, void *data);
	int (*read)(int fd, int *actual, void *data);
	void (*notify)(const udp_adaptive_state_t *state, void *data);
	void *data;
} udp_adaptive_ops_t;

/* Ineligible means zero socket calls, preserving explicit/default-other-profile values. */
void udp_adaptive_state_init(udp_adaptive_state_t *state, int fd, bool eligible, const udp_adaptive_ops_t *ops);
/* At most one requested budget transition per invocation; downgrade fallback is
 * part of the same transition. Unrestored retries are baseline-only, <=1/second. */
void udp_adaptive_state_apply(udp_adaptive_state_t *state, udp_rx_target_t target, uint64_t now_us, const udp_adaptive_ops_t *ops);

#endif
