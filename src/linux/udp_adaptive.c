/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../system.h"
#include "udp_adaptive.h"
#include "../logger.h"

#ifdef HAVE_LINUX

bool udp_adaptive_active;
static unsigned active_sockets;
static uint64_t generation, clock_failures;
static bool started;
static uint64_t started_us;
static udp_rx_policy_t shared;
static udp_adaptive_context_t *current;

static int set_buffer(int fd, bool force, int requested, void *data) {
	(void)data;
#ifdef SO_RCVBUFFORCE
	int option = force ? SO_RCVBUFFORCE : SO_RCVBUF;
#else
	if(force) {
		return ENOPROTOOPT;
	}
	int option = SO_RCVBUF;
#endif
	return setsockopt(fd, SOL_SOCKET, option, &requested, sizeof(requested)) ? errno : 0;
}

static int read_buffer(int fd, int *actual, void *data) {
	(void)data;
	socklen_t length = sizeof(*actual);
	if(getsockopt(fd, SOL_SOCKET, SO_RCVBUF, actual, &length)) {
		return errno;
	}
	return length == sizeof(*actual) && *actual > 0 ? 0 : EIO;
}

static const char *mode_name(udp_adaptive_mode_t mode) {
	static const char *names[] = {"INACTIVE", "BASELINE", "HIGH", "DEGRADED", "UNRESTORED"};
	return mode <= UDP_ADAPTIVE_UNRESTORED ? names[mode] : "INVALID";
}

static void transition_log(const udp_adaptive_state_t *state, void *data) {
	(void)data;
	bool warning = state->last_error || state->mode == UDP_ADAPTIVE_DEGRADED || state->mode == UDP_ADAPTIVE_UNRESTORED;
	logger(warning ? DEBUG_ALWAYS : DEBUG_STATUS, warning ? LOG_WARNING : LOG_INFO,
	       "UDP adaptive transition: fd=%d mode=%s cached_actual=%d actual_known=%d baseline_actual=%d no_growth=%d error=%d",
	       state->fd, mode_name(state->mode), state->actual, state->actual_known,
	       state->baseline_actual, state->no_growth, state->last_error);
}

static const udp_adaptive_ops_t ops = {set_buffer, read_buffer, transition_log, NULL};

void udp_adaptive_socket_init(listen_socket_t *listener) {
	if(listener->udp_adaptive.enabled) {
		udp_adaptive_socket_close(listener);
	}
	udp_adaptive_state_init(&listener->udp_adaptive, listener->udp.fd,
	                        udp_adaptive_requested && udp_adaptive_device_ready, &ops);
	listener->udp_adaptive.generation = ++generation;
	if(listener->udp_adaptive.enabled) {
		if(!active_sockets++) {
			udp_rx_policy_init(&shared, true);
			started = false;
		}
		udp_adaptive_active = true;
	}
}

void udp_adaptive_socket_close(listen_socket_t *listener) {
	if(listener->udp_adaptive.enabled && active_sockets) {
		active_sockets--;
	}
	memset(&listener->udp_adaptive, 0, sizeof(listener->udp_adaptive));
	listener->udp_adaptive.fd = -1;
	listener->udp_adaptive.generation = ++generation;
	udp_adaptive_active = active_sockets != 0;
}

void udp_adaptive_begin(udp_adaptive_context_t *context, listen_socket_t *listener, bool outbound) {
	memset(context, 0, sizeof(*context));
	context->previous = current;
	context->root = current ? current->root : context;
	context->listener = listener;
	context->listener_index = -1;
	for(int i = 0; i < listen_sockets; i++) {
		if(listener == &listen_socket[i]) {
			context->listener_index = i;
			break;
		}
	}
	context->outbound = outbound;
	context->active = udp_adaptive_active;
	if(!context->active) {
		return;
	}
	current = context;
	if(context->previous) {
		return; /* Nested callbacks share one clock snapshot and one final apply. */
	}
	struct timespec time;
	if(clock_gettime(CLOCK_MONOTONIC, &time) || time.tv_sec < 0 || time.tv_nsec < 0 || time.tv_nsec >= 1000000000 ||
	                (uint64_t)time.tv_sec > UINT64_MAX / UINT64_C(1000000)) {
		clock_failures++;
		shared.disabled = true;
		context->now_us = shared.now_us;
	} else {
		context->now_us = (uint64_t)time.tv_sec * UINT64_C(1000000) + (uint64_t)time.tv_nsec / 1000;
	}
	if(!started) {
		started = true;
		started_us = context->now_us;
	}
	udp_rx_policy_begin(&shared, context->now_us);
	for(int i = 0; i < listen_sockets; i++) {
		context->generations[i] = listen_socket[i].udp_adaptive.generation;
	}
}

static bool inbound_owned(void) {
	if(!current || !current->active || current->outbound || current->listener_index < 0) {
		return false;
	}
	const listen_socket_t *listener = current->listener;
	const udp_adaptive_state_t *state = &listener->udp_adaptive;
	return state->enabled && listener->udp.cb && state->fd == listener->udp.fd &&
	       current->root->generations[current->listener_index] == state->generation;
}

static void observe(const vpn_packet_t *packet, bool outbound) {
	if(!current || !current->active || current->outbound != outbound) {
		return;
	}
	if(!outbound && !inbound_owned()) {
		return;
	}
	udp_rx_classification_t classification = udp_rx_classify(DATA(packet), packet->len);
	udp_rx_policy_note(&shared, classification);
	if(classification.kind == UDP_RX_UDP) {
		if(outbound) {
			current->root->grow_all = true;
		} else if(current->listener_index >= 0) {
			current->root->grow_mask |= UINT64_C(1) << current->listener_index;
		}
	}
}

const node_t *udp_adaptive_record_begin(const node_t *node) {
	const node_t *previous = current ? current->authenticated_node : NULL;
	if(current) {
		current->authenticated_node = node;
	}
	return previous;
}

void udp_adaptive_record_end(const node_t *previous) {
	if(current) {
		current->authenticated_node = previous;
	}
}

void udp_adaptive_inbound(const node_t *source, const vpn_packet_t *packet) {
	if(current && !current->outbound && source && current->authenticated_node == source) {
		observe(packet, false);
	}
}

void udp_adaptive_outbound(const vpn_packet_t *packet) {
	observe(packet, true);
}

void udp_adaptive_opaque(void) {
	if(inbound_owned()) {
		udp_rx_policy_note(&shared, (udp_rx_classification_t) {UDP_RX_UNKNOWN, 0});
	}
}

void udp_adaptive_end(udp_adaptive_context_t *context) {
	if(!context->active || current != context) {
		return;
	}
	current = context->previous;
	if(context->previous) {
		return;
	}
	bool blocked = udp_rx_policy_blocks_growth(&shared) || context->now_us < started_us ||
	               context->now_us - started_us < UDP_RX_QUIET_US;
	for(int i = 0; i < listen_sockets; i++) {
		listen_socket_t *listener = &listen_socket[i];
		udp_adaptive_state_t *state = &listener->udp_adaptive;
		if(!state->enabled || !listener->udp.cb || state->fd != listener->udp.fd ||
		                context->generations[i] != state->generation) {
			continue; /* Closed/reused ownership never inherits an old callback action. */
		}
		udp_rx_target_t target = blocked ? UDP_RX_BASELINE :
		                         (context->grow_all || (context->grow_mask & (UINT64_C(1) << i))) ? UDP_RX_HIGH : UDP_RX_KEEP;
		udp_adaptive_state_apply(state, target, context->now_us, &ops);
	}
}

void udp_adaptive_log_stats(void) {
	if(!udp_adaptive_requested) {
		return;
	}
	logger(DEBUG_STATUS, LOG_INFO, "UDP adaptive: requested=1 device_ready=%d active_sockets=%u clock_failures=%"PRIu64,
	       udp_adaptive_device_ready, active_sockets, clock_failures);
	for(int i = 0; i < listen_sockets; i++) {
		const udp_adaptive_state_t *state = &listen_socket[i].udp_adaptive;
		const udp_adaptive_stats_t *s = &state->stats;
		logger(DEBUG_STATUS, LOG_INFO,
		       "UDP adaptive socket: fd=%d mode=%s cached_actual=%d actual_known=%d baseline_actual=%d no_growth=%d"
		       " growth_attempts=%"PRIu64" growth=%"PRIu64" growth_failures=%"PRIu64
		       " shrink_attempts=%"PRIu64" shrink=%"PRIu64" force_failures=%"PRIu64" normal_failures=%"PRIu64
		       " readback_failures=%"PRIu64" degraded=%"PRIu64" unrestored=%"PRIu64" retries=%"PRIu64,
		       state->fd, mode_name(state->mode), state->actual, state->actual_known, state->baseline_actual, state->no_growth,
		       s->growth_attempts, s->growth, s->growth_failures, s->shrink_attempts, s->shrink,
		       s->force_failures, s->normal_failures, s->readback_failures, s->degraded, s->unrestored, s->retries);
	}
}
#endif
