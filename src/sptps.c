/*
    sptps.c -- Simple Peer-to-Peer Security
    Copyright (C) 2011-2015 Guus Sliepen <guus@tinc-vpn.org>,
                  2010      Brandon L. Black <blblack@gmail.com>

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
#include "prf.h"
#include "sptps.h"
#include "random.h"
#include "xalloc.h"

unsigned int sptps_replaywin = 16;

/*
   Nonce MUST be exchanged first (done)
   Signatures MUST be done over both nonces, to guarantee the signature is fresh
   Otherwise: if ECDHE key of one side is compromised, it can be reused!

   Add explicit tag to beginning of structure to distinguish the client and server when signing. (done)

   Sign all handshake messages up to ECDHE kex with long-term public keys. (done)

   HMACed KEX finished message to prevent downgrade attacks and prove you have the right key material (done by virtue of Ed25519 over the whole ECDHE exchange?)

   Explicit close message needs to be added.

   Maybe do add some alert messages to give helpful error messages? Not more than TLS sends.

   Use counter mode instead of OFB. (done)

   Make sure ECC operations are fixed time (aka prevent side-channel attacks).
*/

void sptps_log_quiet(sptps_t *s, int s_errno, const char *format, va_list ap) {
	(void)s;
	(void)s_errno;
	(void)format;
	(void)ap;
}

void sptps_log_stderr(sptps_t *s, int s_errno, const char *format, va_list ap) {
	(void)s;
	(void)s_errno;

	vfprintf(stderr, format, ap);
	fputc('\n', stderr);
}

void (*sptps_log)(sptps_t *s, int s_errno, const char *format, va_list ap) = sptps_log_stderr;

// Log an error message.
static bool error(sptps_t *s, int s_errno, const char *format, ...) ATTR_FORMAT(printf, 3, 4);
static bool error(sptps_t *s, int s_errno, const char *format, ...) {
	(void)s;
	(void)s_errno;

	if(format) {
		va_list ap;
		va_start(ap, format);
		sptps_log(s, s_errno, format, ap);
		va_end(ap);
	}

	errno = s_errno;
	return false;
}

static bool receive_failure(sptps_t *s, sptps_receive_error_t cause, int s_errno, const char *message) {
	s->receive_error = cause;
	return error(s, s_errno, "%s", message);
}

static void warning(sptps_t *s, const char *format, ...) ATTR_FORMAT(printf, 2, 3);
static void warning(sptps_t *s, const char *format, ...) {
	va_list ap;
	va_start(ap, format);
	sptps_log(s, 0, format, ap);
	va_end(ap);
}

static sptps_kex_t *new_sptps_kex(void) {
	return xzalloc(sizeof(sptps_kex_t));
}

static void free_sptps_kex(sptps_kex_t *kex) {
	xzfree(kex, sizeof(sptps_kex_t));
}

static sptps_key_t *new_sptps_key(void) {
	return xzalloc(sizeof(sptps_key_t));
}

static void free_sptps_key(sptps_key_t *key) {
	xzfree(key, sizeof(sptps_key_t));
}

// Send a record (datagram version, accepts all record types, handles encryption and authentication).
static bool send_record_priv_datagram(sptps_t *s, uint8_t type, const void *data, uint16_t len) {
	uint8_t *buffer = alloca(len + 21UL);

	// Create header with sequence number, length and record type
	uint32_t seqno = s->outseqno++;
	uint32_t netseqno = ntohl(seqno);

	memcpy(buffer, &netseqno, 4);
	buffer[4] = type;
	memcpy(buffer + 5, data, len);

	if(s->outstate) {
		// If first handshake has finished, encrypt and HMAC
		chacha_poly1305_encrypt(s->outcipher, seqno, buffer + 4, len + 1, buffer + 4, NULL);
		return s->send_data(s->handle, type, buffer, len + 21UL);
	} else {
		// Otherwise send as plaintext
		return s->send_data(s->handle, type, buffer, len + 5UL);
	}
}
// Send a record (private version, accepts all record types, handles encryption and authentication).
static bool send_record_priv(sptps_t *s, uint8_t type, const void *data, uint16_t len) {
	/* Every encrypted record consumes a nonce, including KEX/SIG/ACK records
	   and records whose send callback fails. Never retry a consumed nonce. */
	if(s->outstate) {
		if(s->outrecords >= SPTPS_KEY_RECORDS_LIMIT) {
			return error(s, EOVERFLOW, "Outgoing SPTPS key record limit reached");
		}

		s->outrecords++;
	}

	if(s->datagram) {
		return send_record_priv_datagram(s, type, data, len);
	}

	uint8_t *buffer = alloca(len + 19UL);

	// Create header with sequence number, length and record type
	uint32_t seqno = s->outseqno++;
	uint16_t netlen = htons(len);

	memcpy(buffer, &netlen, 2);
	buffer[2] = type;
	memcpy(buffer + 3, data, len);

	if(s->outstate) {
		// If first handshake has finished, encrypt and HMAC
		chacha_poly1305_encrypt(s->outcipher, seqno, buffer + 2, len + 1, buffer + 2, NULL);
		return s->send_data(s->handle, type, buffer, len + 19UL);
	} else {
		// Otherwise send as plaintext
		return s->send_data(s->handle, type, buffer, len + 3UL);
	}
}

static bool maybe_rekey(sptps_t *s) {
	if(s->outstate && s->state == SPTPS_SECONDARY_KEX &&
	                (s->outrecords >= SPTPS_REKEY_RECORDS || s->inrecords >= SPTPS_REKEY_RECORDS)) {
		return sptps_force_kex(s);
	}

	return true;
}

static bool receive_key_budget(sptps_t *s, uint32_t seqno) {
	/* Account for lost records as well as delivered ones. The unsigned
	   distance remains valid when wire sequence numbers wrap across keys. */
	uint32_t offset = seqno - s->inkeyseqno;

	if(offset >= SPTPS_KEY_RECORDS_LIMIT) {
		return receive_failure(s, SPTPS_RECEIVE_KEY_EXHAUSTED, EOVERFLOW, "Incoming SPTPS key record limit reached");
	}

	uint32_t used = offset + 1;

	if(used > s->inrecords) {
		s->inrecords = used;
	}

	return true;
}

// Send an application record.
bool sptps_send_record(sptps_t *s, uint8_t type, const void *data, uint16_t len) {
	// Sanity checks: application cannot send data before handshake is finished,
	// and only record types 0..127 are allowed.
	if(!s->outstate) {
		return error(s, EINVAL, "Handshake phase not finished yet");
	}

	if(type >= SPTPS_HANDSHAKE) {
		return error(s, EINVAL, "Invalid application record type");
	}

	if(!maybe_rekey(s)) {
		return false;
	}

	/* The send callback used by rekeying may re-enter or stop the session. */
	if(!s->outstate) {
		return error(s, EINVAL, "Session stopped while replacing its key");
	}

	return send_record_priv(s, type, data, len);
}

// Send a Key EXchange record, containing a random nonce and an ECDHE public key.
static bool send_kex(sptps_t *s) {
	// Make room for our KEX message, which we will keep around since send_sig() needs it.
	if(s->mykex) {
		return false;
	}

	s->mykex = new_sptps_kex();

	// Set version byte to zero.
	s->mykex->version = SPTPS_VERSION;

	// Create a random nonce.
	randomize(s->mykex->nonce, ECDH_SIZE);

	// Create a new ECDH public key.
	s->ecdh = ecdh_generate_public(s->mykex->pubkey);

	if(!s) {
		return error(s, EINVAL, "Failed to generate ECDH public key");
	}

	return send_record_priv(s, SPTPS_HANDSHAKE, s->mykex, sizeof(sptps_kex_t));
}

static size_t sigmsg_len(size_t labellen) {
	return 1 + 2 * sizeof(sptps_kex_t) + labellen;
}

static void fill_msg(uint8_t *msg, bool initiator, const sptps_kex_t *kex0, const sptps_kex_t *kex1, const sptps_t *s) {
	*msg = initiator, msg++;
	memcpy(msg, kex0, sizeof(*kex0)), msg += sizeof(*kex0);
	memcpy(msg, kex1, sizeof(*kex1)), msg += sizeof(*kex1);
	memcpy(msg, s->label, s->labellen);
}

// Send a SIGnature record, containing an Ed25519 signature over both KEX records.
static bool send_sig(sptps_t *s) {
	// Concatenate both KEX messages, plus tag indicating if it is from the connection originator, plus label
	size_t msglen = sigmsg_len(s->labellen);
	uint8_t *msg = alloca(msglen);
	fill_msg(msg, s->initiator, s->mykex, s->hiskex, s);

	// Sign the result.
	size_t siglen = ecdsa_size(s->mykey);
	uint8_t *sig = alloca(siglen);

	if(!ecdsa_sign(s->mykey, msg, msglen, sig)) {
		return error(s, EINVAL, "Failed to sign SIG record");
	}

	// Send the SIG exchange record.
	return send_record_priv(s, SPTPS_HANDSHAKE, sig, siglen);
}

// Generate key material from the shared secret created from the ECDHE key exchange.
static bool generate_key_material(sptps_t *s, const uint8_t *shared, size_t len) {
	// Initialise cipher and digest structures if necessary
	if(!s->outstate) {
		s->incipher = chacha_poly1305_init();
		s->outcipher = chacha_poly1305_init();

		if(!s->incipher || !s->outcipher) {
			return error(s, EINVAL, "Failed to open cipher");
		}
	}

	// Allocate memory for key material
	s->key = new_sptps_key();

	// Create the HMAC seed, which is "key expansion" + session label + server nonce + client nonce
	const size_t msglen = sizeof("key expansion") - 1;
	const size_t seedlen = msglen + s->labellen + ECDH_SIZE * 2;
	uint8_t *seed = alloca(seedlen);

	uint8_t *ptr = seed;
	memcpy(ptr, "key expansion", msglen);
	ptr += msglen;

	memcpy(ptr, (s->initiator ? s->mykex : s->hiskex)->nonce, ECDH_SIZE);
	ptr += ECDH_SIZE;

	memcpy(ptr, (s->initiator ? s->hiskex : s->mykex)->nonce, ECDH_SIZE);
	ptr += ECDH_SIZE;

	memcpy(ptr, s->label, s->labellen);

	// Use PRF to generate the key material
	if(!prf(shared, len, seed, seedlen, s->key->both, sizeof(sptps_key_t))) {
		return error(s, EINVAL, "Failed to generate key material");
	}

	return true;
}

// Send an ACKnowledgement record.
static bool send_ack(sptps_t *s) {
	return send_record_priv(s, SPTPS_HANDSHAKE, "", 0);
}

// Receive an ACKnowledgement record.
static bool receive_ack(sptps_t *s, const uint8_t *data, uint16_t len) {
	(void)data;

	if(len) {
		return error(s, EIO, "Invalid ACK record length");
	}

	uint8_t *key = s->initiator ? s->key->key0 : s->key->key1;

	if(!chacha_poly1305_set_key(s->incipher, key)) {
		return error(s, EINVAL, "Failed to set counter");
	}

	free_sptps_key(s->key);
	s->key = NULL;
	s->instate = true;
	s->inkeyseqno = s->inseqno;
	s->inrecords = 0;

	return true;
}

// Receive a Key EXchange record, respond by sending a SIG record.
static bool receive_kex(sptps_t *s, const uint8_t *data, uint16_t len) {
	// Verify length of the HELLO record
	if(len != sizeof(sptps_kex_t)) {
		return error(s, EIO, "Invalid KEX record length");
	}

	if(*data != SPTPS_VERSION) {
		return error(s, EINVAL, "Received incorrect version %d", *data);
	}

	// Make a copy of the KEX message, send_sig() and receive_sig() need it
	if(s->hiskex) {
		return error(s, EINVAL, "Received a second KEX message before first has been processed");
	}

	s->hiskex = new_sptps_kex();
	memcpy(s->hiskex, data, sizeof(sptps_kex_t));

	if(s->initiator) {
		return send_sig(s);
	} else {
		return true;
	}
}

// Receive a SIGnature record, verify it, if it passed, compute the shared secret and calculate the session keys.
static bool receive_sig(sptps_t *s, const uint8_t *data, uint16_t len) {
	// Verify length of KEX record.
	if(len != ecdsa_size(s->hiskey)) {
		return error(s, EIO, "Invalid KEX record length");
	}

	// Concatenate both KEX messages, plus tag indicating if it is from the connection originator
	const size_t msglen = sigmsg_len(s->labellen);
	uint8_t *msg = alloca(msglen);
	fill_msg(msg, !s->initiator, s->hiskex, s->mykex, s);

	// Verify signature.
	if(!ecdsa_verify(s->hiskey, msg, msglen, data)) {
		return error(s, EIO, "Failed to verify SIG record");
	}

	// Compute shared secret.
	uint8_t shared[ECDH_SHARED_SIZE];

	if(!ecdh_compute_shared(s->ecdh, s->hiskex->pubkey, shared)) {
		memzero(shared, sizeof(shared));
		return error(s, EINVAL, "Failed to compute ECDH shared secret");
	}

	s->ecdh = NULL;

	// Generate key material from shared secret.
	bool generated = generate_key_material(s, shared, sizeof(shared));
	memzero(shared, sizeof(shared));

	if(!generated) {
		return false;
	}

	if(!s->initiator && !send_sig(s)) {
		return false;
	}

	free_sptps_kex(s->mykex);
	s->mykex = NULL;

	free_sptps_kex(s->hiskex);
	s->hiskex = NULL;

	// Send cipher change record
	if(s->outstate && !send_ack(s)) {
		return false;
	}

	// TODO: only set new keys after ACK has been set/received
	uint8_t *key = s->initiator ? s->key->key1 : s->key->key0;

	if(!chacha_poly1305_set_key(s->outcipher, key)) {
		return error(s, EINVAL, "Failed to set key");
	}

	s->outrecords = 0;

	return true;
}

// Force another Key EXchange (for testing purposes).
bool sptps_force_kex(sptps_t *s) {
	if(!s->outstate || s->state != SPTPS_SECONDARY_KEX) {
		return error(s, EINVAL, "Cannot force KEX in current state");
	}

	s->state = SPTPS_KEX;
	return send_kex(s);
}

// Receive a handshake record.
static bool receive_handshake(sptps_t *s, const uint8_t *data, uint16_t len) {
	// Only a few states to deal with handshaking.
	switch(s->state) {
	case SPTPS_SECONDARY_KEX:

		// We receive a secondary KEX request, first respond by sending our own.
		if(!send_kex(s)) {
			return false;
		}

	// Fall through
	case SPTPS_KEX:

		// We have sent our KEX request, we expect our peer to sent one as well.
		if(!receive_kex(s, data, len)) {
			return false;
		}

		s->state = SPTPS_SIG;
		return true;

	case SPTPS_SIG:

		// If we already sent our secondary public ECDH key, we expect the peer to send his.
		if(!receive_sig(s, data, len)) {
			return false;
		}

		if(s->outstate) {
			s->state = SPTPS_ACK;
		} else {
			s->outstate = true;

			if(!receive_ack(s, NULL, 0)) {
				return false;
			}

			s->receive_record(s->handle, SPTPS_HANDSHAKE, NULL, 0);
			s->state = SPTPS_SECONDARY_KEX;
		}

		return true;

	case SPTPS_ACK:

		// We expect a handshake message to indicate transition to the new keys.
		if(!receive_ack(s, data, len)) {
			return false;
		}

		s->receive_record(s->handle, SPTPS_HANDSHAKE, NULL, 0);
		s->state = SPTPS_SECONDARY_KEX;
		return true;

	// TODO: split ACK into a VERify and ACK?
	default:
		return error(s, EIO, "Invalid session state %d", s->state);
	}
}

static bool sptps_check_seqno(sptps_t *s, uint32_t seqno, bool update_state) {
	/* Serial-number order is modular. Differences below half the wire range
	   are forward, including UINT32_MAX -> 0. The bitmap head follows logical
	   progress, not seqno % window, which aliases at wrap for non-power sizes. */
	uint32_t forward = seqno - s->inseqno;
	bool ahead = forward < SPTPS_KEY_RECORDS_LIMIT;
	uint32_t slot = s->replayhead;

	if(s->replaywin) {
		uint32_t width = s->replaywin * 8;

		if(ahead) {
			if(forward >= width) {
				if(update_state) {
					/* The caller has verified the MAC and per-key budget. The
					   new window contains only missing records, so advance on
					   this first authentic record without discarding traffic or
					   forcing the application to replace a healthy session. */
					warning(s, "Lost %u packets", forward);
					memset(s->late, 255, s->replaywin);
				}
			} else if(update_state) {
				uint32_t pending = s->replayhead;

				for(uint32_t i = 0; i < forward; i++) {
					s->late[pending / 8] |= (uint8_t)(1U << (pending % 8));

					if(++pending == width) {
						pending = 0;
					}
				}
			}

			if(forward >= width) {
				slot = (s->replayhead + forward) % width;
			} else {
				slot = s->replayhead + forward;

				if(slot >= width) {
					slot -= width;
				}
			}
		} else {
			uint32_t behind = s->inseqno - seqno;

			if(behind > width) {
				if(!update_state) {
					return false;
				}

				s->receive_error = SPTPS_RECEIVE_REPLAY;
				return error(s, EIO, "Received too-old packet, seqno %u, expected %u", seqno, s->inseqno);
			}

			slot = s->replayhead + width - behind;

			if(slot >= width) {
				slot -= width;
			}

			if(!(s->late[slot / 8] & (uint8_t)(1U << (slot % 8)))) {
				if(!update_state) {
					return false;
				}

				s->receive_error = SPTPS_RECEIVE_REPLAY;
				return error(s, EIO, "Received replayed packet, seqno %u, expected %u", seqno, s->inseqno);
			}
		}

		if(update_state) {
			s->late[slot / 8] &= (uint8_t)~(1U << (slot % 8));
			s->farfuture = 0;

			if(ahead) {
				s->replayhead = slot + 1 == width ? 0 : slot + 1;
			}
		}
	}

	if(update_state) {
		if(ahead) {
			s->inseqno = seqno + 1;
		}

		if(!s->inseqno) {
			s->received = 0;
		} else {
			s->received++;
		}
	}

	return true;
}

// Check datagram for valid HMAC
bool sptps_verify_datagram(sptps_t *s, const void *vdata, size_t len) {
	if(!s->instate || len < 21) {
		return error(s, EIO, "Received short packet");
	}

	const uint8_t *data = vdata;
	uint32_t seqno;
	memcpy(&seqno, data, 4);
	seqno = ntohl(seqno);

	/* This is source identification, not record acceptance. An authenticated
	   future packet must reach the receive path to advance its replay window
	   after a UDP outage. Keep rejecting old/replayed
	   records here, and never mutate replay state before authentication. */
	if((uint32_t)(seqno - s->inseqno) >= SPTPS_KEY_RECORDS_LIMIT && !sptps_check_seqno(s, seqno, false)) {
		return false;
	}

	return chacha_poly1305_decrypt(s->incipher, seqno, data + 4, len - 4, NULL, NULL);
}

// Receive incoming data, datagram version.
static bool sptps_receive_data_datagram(sptps_t *s, const uint8_t *data, size_t len) {
	if(len < (s->instate ? 21 : 5)) {
		return receive_failure(s, SPTPS_RECEIVE_UNAUTHENTICATED, EIO, "Received short packet");
	}

	uint32_t seqno;
	memcpy(&seqno, data, 4);
	seqno = ntohl(seqno);
	data += 4;
	len -= 4;

	if(!s->instate) {
		if(seqno != s->inseqno) {
			return error(s, EIO, "Invalid packet seqno: %d != %d", seqno, s->inseqno);
		}

		s->inseqno = seqno + 1;

		uint8_t type = *(data++);
		len--;

		if(type != SPTPS_HANDSHAKE) {
			return error(s, EIO, "Application record received before handshake finished");
		}

		bool success = receive_handshake(s, data, len);

		if(!success) {
			s->receive_error = SPTPS_RECEIVE_OTHER;
		}

		return success;
	}

	// Decrypt

	uint8_t *buffer = alloca(len);
	size_t outlen;

	if(!chacha_poly1305_decrypt(s->incipher, seqno, data, len, buffer, &outlen)) {
		return receive_failure(s, SPTPS_RECEIVE_UNAUTHENTICATED, EIO, "Failed to decrypt and verify packet");
	}

	if(!receive_key_budget(s, seqno)) {
		return false;
	}

	if(!sptps_check_seqno(s, seqno, true)) {
		return false;
	}

	// Append a NULL byte for safety.
	buffer[outlen] = 0;

	data = buffer;
	len = outlen;

	uint8_t type = *(data++);
	len--;

	if(type < SPTPS_HANDSHAKE) {
		if(!s->instate) {
			return error(s, EIO, "Application record received before handshake finished");
		}

		if(!s->receive_record(s->handle, type, data, len)) {
			s->receive_error = SPTPS_RECEIVE_OTHER;
			return false;
		}
	} else if(type == SPTPS_HANDSHAKE) {
		if(!receive_handshake(s, data, len)) {
			s->receive_error = SPTPS_RECEIVE_OTHER;
			return false;
		}
	} else {
		return error(s, EIO, "Invalid record type %d", type);
	}

	if(!maybe_rekey(s)) {
		s->receive_error = SPTPS_RECEIVE_OTHER;
		return false;
	}

	return true;
}

// Receive incoming data. Check if it contains a complete record, if so, handle it.
static size_t sptps_receive_data_stream(sptps_t *s, const void *vdata, size_t len) {
	const uint8_t *data = vdata;
	size_t total_read = 0;

	// First read the 2 length bytes.
	if(s->buflen < 2) {
		size_t toread = 2 - s->buflen;

		if(toread > len) {
			toread = len;
		}

		memcpy(s->inbuf + s->buflen, data, toread);

		total_read += toread;
		s->buflen += toread;
		len -= toread;
		data += toread;

		// Exit early if we don't have the full length.
		if(s->buflen < 2) {
			return total_read;
		}

		// Get the length bytes

		memcpy(&s->reclen, s->inbuf, 2);
		s->reclen = ntohs(s->reclen);

		// If we have the length bytes, ensure our buffer can hold the whole request.
		uint8_t *new_inbuf = realloc(s->inbuf, s->reclen + 19UL);

		if(!new_inbuf) {
			return error(s, errno, "%s", strerror(errno));
		}

		s->inbuf = new_inbuf;

		// Exit early if we have no more data to process.
		if(!len) {
			return total_read;
		}
	}

	// Read up to the end of the record.
	size_t toread = s->reclen + (s->instate ? 19UL : 3UL) - s->buflen;

	if(toread > len) {
		toread = len;
	}

	memcpy(s->inbuf + s->buflen, data, toread);
	total_read += toread;
	s->buflen += toread;

	// If we don't have a whole record, exit.
	if(s->buflen < s->reclen + (s->instate ? 19UL : 3UL)) {
		return total_read;
	}

	// Update sequence number.

	uint32_t seqno = s->inseqno;

	// Check HMAC and decrypt.
	if(s->instate) {
		if(!chacha_poly1305_decrypt(s->incipher, seqno, s->inbuf + 2UL, s->reclen + 17UL, s->inbuf + 2UL, NULL)) {
			return receive_failure(s, SPTPS_RECEIVE_UNAUTHENTICATED, EINVAL, "Failed to decrypt and verify record");
		}

		if(!receive_key_budget(s, seqno)) {
			return false;
		}
	}

	s->inseqno = seqno + 1;

	// Append a NULL byte for safety.
	s->inbuf[s->reclen + 3UL] = 0;

	uint8_t type = s->inbuf[2];

	if(type < SPTPS_HANDSHAKE) {
		if(!s->instate) {
			return error(s, EIO, "Application record received before handshake finished");
		}

		if(!s->receive_record(s->handle, type, s->inbuf + 3, s->reclen)) {
			s->receive_error = SPTPS_RECEIVE_OTHER;
			return false;
		}
	} else if(type == SPTPS_HANDSHAKE) {
		if(!receive_handshake(s, s->inbuf + 3, s->reclen)) {
			s->receive_error = SPTPS_RECEIVE_OTHER;
			return false;
		}
	} else {
		return error(s, EIO, "Invalid record type %d", type);
	}

	s->buflen = 0;

	/* Rekey sends must happen after the completed stream record is released;
	   a synchronous callback may immediately feed another record back. */
	if(!maybe_rekey(s)) {
		s->receive_error = SPTPS_RECEIVE_OTHER;
		return false;
	}

	return total_read;
}

size_t sptps_receive_data(sptps_t *s, const void *data, size_t len) {
	s->receive_error = SPTPS_RECEIVE_NONE;

	if(!s->state) {
		return receive_failure(s, SPTPS_RECEIVE_OTHER, EIO, "Invalid session state zero");
	}

	size_t received = s->datagram ? (sptps_receive_data_datagram(s, data, len) ? len : 0) : sptps_receive_data_stream(s, data, len);

	if(received) {
		s->receive_error = SPTPS_RECEIVE_NONE;
	} else if(len && s->receive_error == SPTPS_RECEIVE_NONE) {
		s->receive_error = SPTPS_RECEIVE_OTHER;
	}

	return received;
}

// Start a SPTPS session.
bool sptps_start(sptps_t *s, void *handle, bool initiator, bool datagram, ecdsa_t *mykey, ecdsa_t *hiskey, const void *label, size_t labellen, send_data_t send_data, receive_record_t receive_record) {
	// Initialise struct sptps
	memset(s, 0, sizeof(*s));

	s->handle = handle;
	s->initiator = initiator;
	s->datagram = datagram;
	s->mykey = mykey;
	s->hiskey = hiskey;
	s->replaywin = sptps_replaywin;

	if(s->replaywin > SPTPS_MAX_REPLAY_WINDOW) {
		return error(s, EINVAL, "Replay window exceeds serial-number half range");
	}

	if(s->replaywin) {
		s->late = malloc(s->replaywin);

		if(!s->late) {
			return error(s, errno, "%s", strerror(errno));
		}

		memset(s->late, 0, s->replaywin);
	}

	s->label = malloc(labellen);

	if(!s->label) {
		return error(s, errno, "%s", strerror(errno));
	}

	if(!datagram) {
		s->inbuf = malloc(7);

		if(!s->inbuf) {
			return error(s, errno, "%s", strerror(errno));
		}

		s->buflen = 0;
	}

	memcpy(s->label, label, labellen);
	s->labellen = labellen;

	s->send_data = send_data;
	s->receive_record = receive_record;

	// Do first KEX immediately
	s->state = SPTPS_KEX;
	return send_kex(s);
}

// Stop a SPTPS session.
bool sptps_stop(sptps_t *s) {
	// Clean up any resources.
	chacha_poly1305_exit(s->incipher);
	chacha_poly1305_exit(s->outcipher);
	ecdh_free(s->ecdh);
	free(s->inbuf);
	free_sptps_kex(s->mykex);
	free_sptps_kex(s->hiskex);
	free_sptps_key(s->key);
	free(s->label);
	free(s->late);
	memset(s, 0, sizeof(*s));
	return true;
}
