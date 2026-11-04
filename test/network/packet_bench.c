/* SPDX-License-Identifier: GPL-2.0-or-later
 * Rootless packet-FD load generator. This is not a TCP application benchmark. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* IPv4/UDP header, per-run marker, and a trailing sequence number. */
#define PAYLOAD_OFFSET 28
#define MARKER_LENGTH 16
#define SEQUENCE_LENGTH 8

static int would_block(int error) {
	if(error == EAGAIN) {
		return 1;
	}

#if EWOULDBLOCK != EAGAIN

	if(error == EWOULDBLOCK) {
		return 1;
	}

#endif
	return 0;
}

static double monotonic(void) {
	struct timespec now;

	if(clock_gettime(CLOCK_MONOTONIC, &now)) {
		perror("clock_gettime");
		exit(1);
	}

	return now.tv_sec + now.tv_nsec / 1e9;
}

static int parse_fd(const char *text) {
	char *end;
	errno = 0;
	long value = strtol(text, &end, 10);

	if(errno || end == text || *end || value < 0 || value > INT_MAX) {
		fprintf(stderr, "invalid file descriptor\n");
		exit(1);
	}

	return (int)value;
}

static double parse_number(const char *text) {
	char *end;
	errno = 0;
	double value = strtod(text, &end);

	if(errno || end == text || *end || !isfinite(value)) {
		fprintf(stderr, "invalid finite duration/rate\n");
		exit(1);
	}

	return value;
}

static void put_sequence(uint8_t *target, uint64_t sequence) {
	for(unsigned i = 0; i < SEQUENCE_LENGTH; i++) {
		target[i] = (uint8_t)(sequence >> (56 - i * 8));
	}
}

static uint64_t get_sequence(const uint8_t *source) {
	uint64_t sequence = 0;

	for(unsigned i = 0; i < SEQUENCE_LENGTH; i++) {
		sequence = sequence << 8 | source[i];
	}

	return sequence;
}

/* Return whether a sequence was already observed. Only sent sequence numbers
 * are accepted, so arbitrary/stale input cannot cause an unbounded allocation. */
static int mark_seen(uint8_t **bitmap, size_t *allocated, uint64_t sequence) {
	if(sequence / 8 >= SIZE_MAX) {
		fprintf(stderr, "sequence bitmap exceeds addressable memory\n");
		exit(1);
	}

	size_t index = (size_t)(sequence / 8);

	if(index >= *allocated) {
		size_t size = *allocated ? *allocated : 65536;

		while(size <= index) {
			if(size > SIZE_MAX / 2) {
				size = index + 1;
				break;
			}

			size *= 2;
		}

		uint8_t *larger = realloc(*bitmap, size);

		if(!larger) {
			perror("sequence bitmap");
			exit(1);
		}

		memset(larger + *allocated, 0, size - *allocated);
		*bitmap = larger;
		*allocated = size;
	}

	uint8_t mask = (uint8_t)(1U << sequence % 8);
	int duplicate = !!((*bitmap)[index] & mask);
	(*bitmap)[index] |= mask;
	return duplicate;
}

int main(int argc, char **argv) {
	if(argc != 6) {
		fprintf(stderr, "usage: packet_bench SEND_FD RECEIVE_FD PACKET SECONDS RATE_MBPS\n");
		return 1;
	}

	int tx = parse_fd(argv[1]), rx = parse_fd(argv[2]);
	double duration = parse_number(argv[4]), rate = parse_number(argv[5]);

	if(duration <= 0 || rate < 0) {
		return 1;
	}

	uint8_t packet[9000], buffer[9000];
	FILE *file = fopen(argv[3], "rb");

	if(!file) {
		perror("packet");
		return 1;
	}

	size_t length = fread(packet, 1, sizeof(packet), file);
	int read_error = ferror(file);
	fclose(file);

	if(read_error || length < PAYLOAD_OFFSET + MARKER_LENGTH + SEQUENCE_LENGTH || length == sizeof(packet)) {
		fprintf(stderr, "packet must contain an IPv4/UDP header and at least 24 payload bytes\n");
		return 1;
	}

	uint64_t sent = 0, received = 0, active_received = 0, duplicates = 0, foreign = 0;
	uint8_t *seen = NULL;
	size_t seen_size = 0;
	double start = monotonic(), deadline = start + duration, now;

	for(;;) {
		now = monotonic();
		double elapsed = now - start;

		if(now > deadline + .5 || (now >= deadline && received == sent)) {
			break;
		}

		int sending = now < deadline && (!rate || sent < elapsed * rate * 1e6 / (8 * length));
		struct pollfd descriptors[2] = {{rx, POLLIN, 0}, {tx, sending ? POLLOUT : 0, 0}};
		int ready = poll(descriptors, 2, 1);

		if(ready < 0) {
			if(errno == EINTR) {
				continue;
			}

			perror("poll");
			return 1;
		}

		for(unsigned i = 0; i < 256; i++) {
			ssize_t got = recv(rx, buffer, sizeof(buffer), MSG_DONTWAIT);

			if(got < 0) {
				if(would_block(errno)) {
					break;
				}

				perror("recv");
				return 1;
			}

			/* Warm-up packets have a different marker. Ignore them even if
			 * still queued; they never count as delivered benchmark traffic. */
			if(got < PAYLOAD_OFFSET + MARKER_LENGTH || memcmp(buffer + PAYLOAD_OFFSET, packet + PAYLOAD_OFFSET, MARKER_LENGTH)) {
				foreign++;
				continue;
			}

			if((size_t)got != length || memcmp(buffer + PAYLOAD_OFFSET + MARKER_LENGTH, packet + PAYLOAD_OFFSET + MARKER_LENGTH, length - PAYLOAD_OFFSET - MARKER_LENGTH - SEQUENCE_LENGTH)) {
				fprintf(stderr, "corrupted benchmark packet content/length\n");
				return 1;
			}

			uint64_t sequence = get_sequence(buffer + length - SEQUENCE_LENGTH);

			if(sequence >= sent) {
				fprintf(stderr, "received an unsent benchmark sequence\n");
				return 1;
			}

			if(mark_seen(&seen, &seen_size, sequence)) {
				duplicates++;
				continue;
			}

			received++;

			if(monotonic() < deadline) {
				active_received++;
			}
		}

		if(!sending) {
			continue;
		}

		for(unsigned i = 0; i < 64; i++) {
			double sending_at = monotonic();

			if(sending_at >= deadline || (rate && sent >= (sending_at - start) * rate * 1e6 / (8 * length))) {
				break;
			}

			put_sequence(packet + length - SEQUENCE_LENGTH, sent);
			ssize_t result = send(tx, packet, length, MSG_DONTWAIT);

			if(result < 0) {
				if(would_block(errno)) {
					break;
				}

				perror("send");
				return 1;
			}

			if((size_t)result != length || sent == UINT64_MAX) {
				return 1;
			}

			sent++;
		}
	}

	uint64_t lost = sent > received ? sent - received : 0;
	double elapsed = now - start;
	printf("{\"sent\":%" PRIu64 ",\"received\":%" PRIu64 ",\"received_during_active\":%" PRIu64 ",\"received_during_drain\":%" PRIu64 ",\"duplicates\":%" PRIu64 ",\"foreign_packets\":%" PRIu64 ",\"packet_bytes\":%zu,\"seconds\":%.6f,\"active_seconds\":%.6f,\"drain_seconds\":%.6f,\"elapsed_seconds\":%.6f,\"delivered_mbps\":%.2f,\"loss_percent\":%.3f}\n",
	       sent, received, active_received, received - active_received, duplicates, foreign, length,
	       duration, duration, elapsed > duration ? elapsed - duration : 0, elapsed,
	       active_received * length * 8 / duration / 1e6, sent ? 100.0 * lost / sent : 0);
	free(seen);
	return received ? 0 : 1;
}
