/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "udp_adaptive_state.h"
#include <errno.h>
#include <string.h>

static bool read_actual(udp_adaptive_state_t *state, const udp_adaptive_ops_t *ops) {
	int actual = -1;
	int error = ops->read(state->fd, &actual, ops->data);
	if(error || actual <= 0) {
		state->actual_known = false;
		state->last_error = error ? error : EIO;
		state->stats.readback_failures++;
		return false;
	}
	state->actual = actual;
	state->actual_known = true;
	return true;
}

static void notify(const udp_adaptive_state_t *state, const udp_adaptive_ops_t *ops) {
	if(ops && ops->notify) {
		ops->notify(state, ops->data);
	}
}

void udp_adaptive_state_init(udp_adaptive_state_t *state, int fd, bool eligible, const udp_adaptive_ops_t *ops) {
	memset(state, 0, sizeof(*state));
	state->fd = fd;
	state->actual = -1;
	if(!eligible) {
		return;
	}
	if(!ops || !ops->read || !ops->set) {
		state->last_error = EINVAL;
		notify(state, ops);
		return;
	}
	if(!read_actual(state, ops)) {
		notify(state, ops);
		return;
	}
	state->baseline_actual = state->actual;
	state->enabled = true;
	state->mode = UDP_ADAPTIVE_BASELINE;
}

static void unrestored(udp_adaptive_state_t *state) {
	state->mode = UDP_ADAPTIVE_UNRESTORED;
	state->no_growth = true;
	state->stats.unrestored++;
}

void udp_adaptive_state_apply(udp_adaptive_state_t *state, udp_rx_target_t target, uint64_t now_us, const udp_adaptive_ops_t *ops) {
	if(!state->enabled) {
		return;
	}
	if(state->mode == UDP_ADAPTIVE_UNRESTORED) {
		/* Never reopen a large budget after an unconfirmed transition. */
		if(state->tried && (now_us < state->last_try_us || now_us - state->last_try_us < UINT64_C(1000000))) {
			return;
		}
		state->stats.retries++;
		target = UDP_RX_BASELINE;
	}
	if(target == UDP_RX_KEEP) {
		return;
	}
	if(target == UDP_RX_HIGH && state->no_growth) {
		return;
	}
	if((target == UDP_RX_HIGH && state->mode == UDP_ADAPTIVE_HIGH) ||
	                (target == UDP_RX_BASELINE && (state->mode == UDP_ADAPTIVE_BASELINE || state->mode == UDP_ADAPTIVE_DEGRADED))) {
		return;
	}
	state->tried = true;
	state->last_try_us = now_us;
	state->last_error = 0;
	if(target == UDP_RX_HIGH) {
		state->stats.growth_attempts++;
		int error = ops->set(state->fd, true, UDP_ADAPTIVE_HIGH_REQUEST, ops->data);
		if(error) {
			/* Failed FORCE leaves the old value intact. Never try a normal growth,
			 * which could instead clamp below the existing baseline after privdrop. */
			state->last_error = error;
			state->stats.force_failures++;
			state->stats.growth_failures++;
			state->no_growth = true;
		} else if(read_actual(state, ops) && state->actual == UDP_ADAPTIVE_HIGH_REQUEST * 2) {
			state->mode = UDP_ADAPTIVE_HIGH;
			state->stats.growth++;
		} else {
			state->stats.growth_failures++;
			if(!state->last_error) {
				state->last_error = EIO;
			}
			unrestored(state);
		}
		notify(state, ops);
		return;
	}

	state->stats.shrink_attempts++;
	int error = ops->set(state->fd, true, UDP_ADAPTIVE_LOW_REQUEST, ops->data);
	if(!error && read_actual(state, ops) && state->actual == state->baseline_actual) {
		state->mode = UDP_ADAPTIVE_BASELINE;
		state->stats.shrink++;
		notify(state, ops);
		return;
	}
	if(error) {
		state->last_error = error;
		state->stats.force_failures++;
	}
	/* A fallback is deliberately terminal for growth, even when its readback
	 * happens to equal baseline. It must be reported as DEGRADED, not restored. */
	state->no_growth = true;
	error = ops->set(state->fd, false, UDP_ADAPTIVE_LOW_REQUEST, ops->data);
	if(!error && read_actual(state, ops) && state->actual <= state->baseline_actual) {
		state->mode = UDP_ADAPTIVE_DEGRADED;
		state->stats.degraded++;
	} else {
		if(error) {
			state->last_error = error;
			state->stats.normal_failures++;
		}
		if(!state->last_error) {
			state->last_error = EIO;
		}
		unrestored(state);
	}
	notify(state, ops);
}
