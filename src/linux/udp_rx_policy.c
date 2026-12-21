/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "udp_rx_policy.h"
#include <string.h>

static uint16_t get16(const uint8_t *p) {
	return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

udp_rx_classification_t udp_rx_classify(const uint8_t *packet, size_t length) {
	const udp_rx_classification_t unknown = {UDP_RX_UNKNOWN, 0};
	if(!packet || length < 14) {
		return unknown;
	}

	uint16_t ether_type = get16(packet + 12);
	const uint8_t *ip = packet + 14;
	size_t available = length - 14, offset, end;
	uint8_t protocol;
	bool ipv6 = false;
	if(ether_type == 0x0800) {
		if(available < 20 || ip[0] >> 4 != 4) {
			return unknown;
		}
		offset = (size_t)(ip[0] & 15) * 4;
		end = get16(ip + 2);
		/* Permit DF; fragmented or reserved-bit packets stay conservative. */
		if(offset < 20 || offset > available || end < offset || end > available ||
		                (get16(ip + 6) & 0xbfff)) {
			return unknown;
		}
		protocol = ip[9];
	} else if(ether_type == 0x86dd) {
		ipv6 = true;
		if(available < 40 || ip[0] >> 4 != 6 || !get16(ip + 4)) {
			return unknown; /* No jumbogram interpretation. */
		}
		end = 40 + (size_t)get16(ip + 4);
		if(end > available) {
			return unknown;
		}
		offset = 40;
		protocol = ip[6];
		unsigned extensions = 0;
		size_t extension_bytes = 0;
		while(protocol == 0 || protocol == 43 || protocol == 60) {
			if(++extensions > 8 || end - offset < 8) {
				return unknown;
			}
			size_t width = ((size_t)ip[offset + 1] + 1) * 8;
			if(width > end - offset || width > 256 - extension_bytes) {
				return unknown;
			}
			protocol = ip[offset];
			offset += width;
			extension_bytes += width;
		}
		/* Includes every fragment, AH/ESP, nested IP and unknown extension. */
	} else {
		return unknown; /* Includes VLAN and non-IP Ethernet frames. */
	}

	size_t transport_length = end - offset;
	const uint8_t *transport = ip + offset;
	if((!ipv6 && protocol == 1) || (ipv6 && protocol == 58)) {
		return transport_length >= 8 ? (udp_rx_classification_t) {UDP_RX_IP_CONTROL, 0} : unknown;
	}
	if(protocol == 17) {
		if(transport_length < 8 || get16(transport + 4) < 8 ||
		                get16(transport + 4) > transport_length) {
			return unknown;
		}
		return (udp_rx_classification_t) {UDP_RX_UDP, 0};
	}
	if(protocol != 6 || transport_length < 20) {
		return unknown;
	}
	size_t tcp_header = (size_t)(transport[12] >> 4) * 4;
	if(tcp_header < 20 || tcp_header > transport_length || (transport[12] & 15)) {
		return unknown;
	}
	uint32_t payload = (uint32_t)(transport_length - tcp_header);
	/* ACK+payload is data. SYN/FIN/RST/URG, including any accompanying data,
	 * do not count toward the heuristic. Nothing is dropped or rewritten. */
	if(!payload || (transport[13] & 0x27)) {
		return (udp_rx_classification_t) {UDP_RX_TCP_CONTROL, 0};
	}
	return (udp_rx_classification_t) {UDP_RX_TCP_PAYLOAD, payload};
}

void udp_rx_policy_init(udp_rx_policy_t *policy, bool eligible) {
	memset(policy, 0, sizeof(*policy));
	policy->eligible = eligible;
}

void udp_rx_policy_begin(udp_rx_policy_t *policy, uint64_t now_us) {
	if(policy->have_time && now_us < policy->now_us) {
		policy->disabled = true; /* Bad clock input cannot reopen a large budget. */
	}
	policy->have_time = true;
	policy->now_us = now_us;
	policy->growth_signal = false;
	if(policy->bulk && now_us >= policy->last_bulk_payload_us &&
	                now_us - policy->last_bulk_payload_us >= UDP_RX_QUIET_US) {
		policy->bulk = false;
		policy->tcp_window_valid = false;
		policy->window_tcp_bytes = 0;
	}
	if(policy->uncertain && now_us >= policy->last_uncertain_us &&
	                now_us - policy->last_uncertain_us >= UDP_RX_QUIET_US) {
		policy->uncertain = false;
	}
}

void udp_rx_policy_note(udp_rx_policy_t *policy, udp_rx_classification_t packet) {
	if(!policy->eligible || policy->disabled || !policy->have_time) {
		return;
	}
	if(packet.kind != UDP_RX_IP_CONTROL && packet.kind != UDP_RX_TCP_CONTROL && packet.kind != UDP_RX_TCP_PAYLOAD &&
	                packet.kind != UDP_RX_UDP && packet.kind != UDP_RX_PROBE) {
		policy->uncertain = true;
		policy->last_uncertain_us = policy->now_us;
		return;
	}
	if(packet.kind == UDP_RX_UDP || packet.kind == UDP_RX_PROBE) {
		policy->growth_signal = true;
		return;
	}
	if(packet.kind != UDP_RX_TCP_PAYLOAD || !packet.tcp_payload_bytes) {
		return;
	}
	if(!policy->tcp_window_valid || policy->now_us - policy->window_start_us >= UDP_RX_QUIET_US) {
		policy->tcp_window_valid = true;
		policy->window_start_us = policy->now_us;
		policy->window_tcp_bytes = 0;
	}
	uint32_t remaining = UDP_RX_BULK_BYTES - policy->window_tcp_bytes;
	policy->window_tcp_bytes += packet.tcp_payload_bytes < remaining ? packet.tcp_payload_bytes : remaining;
	if(policy->bulk || policy->window_tcp_bytes == UDP_RX_BULK_BYTES) {
		policy->bulk = true;
		policy->last_bulk_payload_us = policy->now_us;
	}
}

bool udp_rx_policy_blocks_growth(const udp_rx_policy_t *policy) {
	return policy->eligible && (policy->disabled || policy->bulk || policy->uncertain);
}

udp_rx_target_t udp_rx_policy_finish_with_global(const udp_rx_policy_t *policy, bool shared_block) {
	if(!policy->eligible) {
		return UDP_RX_KEEP; /* Explicit options and other profiles stay untouched. */
	}
	if(shared_block || udp_rx_policy_blocks_growth(policy)) {
		return UDP_RX_BASELINE;
	}
	return policy->growth_signal ? UDP_RX_HIGH : UDP_RX_KEEP;
}

udp_rx_target_t udp_rx_policy_finish(const udp_rx_policy_t *policy) {
	return udp_rx_policy_finish_with_global(policy, false);
}

void udp_rx_policy_growth_failed(udp_rx_policy_t *policy) {
	policy->disabled = true;
}
