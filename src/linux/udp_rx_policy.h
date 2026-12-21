/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Pure receive-budget policy/classifier; no socket or packet mutations. */
#ifndef UDP_RX_POLICY_PROTOTYPE_H
#define UDP_RX_POLICY_PROTOTYPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define UDP_RX_BULK_BYTES UINT32_C(65536)
#define UDP_RX_QUIET_US UINT64_C(100000)

typedef enum {
	UDP_RX_UNKNOWN,
	UDP_RX_IP_CONTROL,
	UDP_RX_TCP_CONTROL,
	UDP_RX_TCP_PAYLOAD,
	UDP_RX_UDP,
	UDP_RX_PROBE /* Caller supplies only after accepting a validated probe. */
} udp_rx_kind_t;

typedef struct {
	udp_rx_kind_t kind;
	uint32_t tcp_payload_bytes;
} udp_rx_classification_t;

/* KEEP does not request a setsockopt. BASELINE/HIGH are desired budgets;
 * the integration must compare against the last successfully read-back value. */
typedef enum {
	UDP_RX_KEEP,
	UDP_RX_BASELINE,
	UDP_RX_HIGH
} udp_rx_target_t;

typedef struct {
	bool eligible;
	bool disabled;
	bool have_time;
	bool tcp_window_valid;
	bool bulk;
	bool uncertain;
	bool growth_signal;
	uint64_t now_us;
	uint64_t window_start_us;
	uint64_t last_bulk_payload_us;
	uint64_t last_uncertain_us;
	uint32_t window_tcp_bytes;
} udp_rx_policy_t;

/* All packets have the existing internal Ethernet header (real or synthetic).
 * Uncertain formats return UNKNOWN. This is classification, not IP validation. */
udp_rx_classification_t udp_rx_classify(const uint8_t *packet, size_t length);
void udp_rx_policy_init(udp_rx_policy_t *policy, bool eligible);
/* Caller supplies one CLOCK_MONOTONIC reading per outer callback, not per packet. */
void udp_rx_policy_begin(udp_rx_policy_t *policy, uint64_t now_us);
/* UDP/TCP observations come from accepted inbound local plaintext or from
 * packets read from the owned local device; PROBE requires a validated probe.
 * UNKNOWN may also be a conservative opaque-
 * relay signal, never a positive growth signal. Unauthenticated input is ignored. */
void udp_rx_policy_note(udp_rx_policy_t *policy, udp_rx_classification_t packet);
udp_rx_target_t udp_rx_policy_finish(const udp_rx_policy_t *policy);
/* A shared detector can consume both inbound and outbound TCP observations.
 * Pass its block result to eligible listener policies at callback end; do not
 * walk all listeners for every packet. Ineligible/explicit profiles stay KEEP. */
bool udp_rx_policy_blocks_growth(const udp_rx_policy_t *policy);
udp_rx_target_t udp_rx_policy_finish_with_global(const udp_rx_policy_t *policy, bool shared_block);
void udp_rx_policy_growth_failed(udp_rx_policy_t *policy);

#endif
