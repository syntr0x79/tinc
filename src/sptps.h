#ifndef TINC_SPTPS_H
#define TINC_SPTPS_H

/*
    sptps.h -- Simple Peer-to-Peer Security
    Copyright (C) 2011-2014 Guus Sliepen <guus@tinc-vpn.org>

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
*/

#include "system.h"

#include "chacha-poly1305/chacha-poly1305.h"
#include "ecdh.h"
#include "ecdsa.h"

#define SPTPS_VERSION 0

// Record types
#define SPTPS_HANDSHAKE 128   // Key exchange and authentication
#define SPTPS_ALERT 129       // Warning or error messages
#define SPTPS_CLOSE 130       // Application closed the connection

// Overhead for datagrams
#define SPTPS_DATAGRAM_OVERHEAD 21

/* Keep each key well inside the 32-bit nonce space, including records used
   to negotiate its replacement. Wire sequence numbers remain continuous. */
#define SPTPS_REKEY_RECORDS UINT32_C(1073741824)
#define SPTPS_KEY_RECORDS_LIMIT UINT32_C(2147483648)
/* Keep the replay bitmap narrower than the half-range used for serial order. */
#define SPTPS_MAX_REPLAY_WINDOW (SPTPS_KEY_RECORDS_LIMIT / 8 - 1)

typedef enum sptps_receive_error_t {
	SPTPS_RECEIVE_NONE = 0,
	SPTPS_RECEIVE_UNAUTHENTICATED,
	SPTPS_RECEIVE_REPLAY,
	SPTPS_RECEIVE_AUTHENTICATED_FUTURE, /* Reserved; authenticated gaps now advance the window. */
	SPTPS_RECEIVE_KEY_EXHAUSTED,
	SPTPS_RECEIVE_OTHER,
} sptps_receive_error_t;

typedef bool (*send_data_t)(void *handle, uint8_t type, const void *data, size_t len);
typedef bool (*receive_record_t)(void *handle, uint8_t type, const void *data, uint16_t len);

// Key exchange states
typedef enum sptps_state_t {
	SPTPS_KEX = 1,           // Waiting for the first Key EXchange record
	SPTPS_SECONDARY_KEX = 2, // Ready to receive a secondary Key EXchange record
	SPTPS_SIG = 3,           // Waiting for a SIGnature record
	SPTPS_ACK = 4,           // Waiting for an ACKnowledgement record
} sptps_state_t;

PACKED(struct sptps_kex_t {
	uint8_t version;
	uint8_t nonce[ECDH_SIZE];
	uint8_t pubkey[ECDH_SIZE];
});

typedef struct sptps_kex_t sptps_kex_t;

STATIC_ASSERT(sizeof(sptps_kex_t) == 65, "sptps_kex_t has invalid size");

typedef union sptps_key_t {
	struct {
		uint8_t key0[CHACHA_POLY1305_KEYLEN];
		uint8_t key1[CHACHA_POLY1305_KEYLEN];
	};
	uint8_t both[CHACHA_POLY1305_KEYLEN * 2];
} sptps_key_t;

STATIC_ASSERT(sizeof(sptps_key_t) == 128, "sptps_key_t has invalid size");

typedef struct sptps {
	bool initiator;
	bool datagram;
	sptps_state_t state;

	uint8_t *inbuf;
	size_t buflen;
	uint16_t reclen;

	bool instate;
	chacha_poly1305_ctx_t *incipher;
	uint32_t inseqno;
	uint32_t received;
	uint32_t inkeyseqno;
	uint32_t inrecords;
	sptps_receive_error_t receive_error;
	uint32_t replayhead; /* bitmap position of the next expected sequence */
	unsigned int replaywin;
	unsigned int farfuture;
	uint8_t *late;

	bool outstate;
	chacha_poly1305_ctx_t *outcipher;
	uint32_t outseqno;
	uint32_t outrecords;

	ecdsa_t *mykey;
	ecdsa_t *hiskey;
	ecdh_t *ecdh;

	sptps_kex_t *mykex;
	sptps_kex_t *hiskex;
	sptps_key_t *key;
	uint8_t *label;
	size_t labellen;

	void *handle;
	send_data_t send_data;
	receive_record_t receive_record;
} sptps_t;

extern unsigned int sptps_replaywin;
extern void sptps_log_quiet(sptps_t *s, int s_errno, const char *format, va_list ap) ATTR_FORMAT(printf, 3, 0);
extern void sptps_log_stderr(sptps_t *s, int s_errno, const char *format, va_list ap) ATTR_FORMAT(printf, 3, 0);
extern void (*sptps_log)(sptps_t *s, int s_errno, const char *format, va_list ap) ATTR_FORMAT(printf, 3, 0);
extern bool sptps_start(sptps_t *s, void *handle, bool initiator, bool datagram, ecdsa_t *mykey, ecdsa_t *hiskey, const void *label, size_t labellen, send_data_t send_data, receive_record_t receive_record);
extern bool sptps_stop(sptps_t *s);
extern bool sptps_send_record(sptps_t *s, uint8_t type, const void *data, uint16_t len);
/* A failed receive sets receive_error; successful/partial input clears it.
   Only authenticated future records or key exhaustion justify key recovery. */
extern size_t sptps_receive_data(sptps_t *s, const void *data, size_t len);
extern bool sptps_force_kex(sptps_t *s);
extern bool sptps_verify_datagram(sptps_t *s, const void *data, size_t len);

#endif
