/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../system.h"
#include "tun_napi.h"
#include "tun_pacing.h"
#include "../logger.h"

#include <linux/if_tun.h>
#include <sys/statvfs.h>

#define TUN_GRO_FLUSH_NS 20000UL
#define TUN_TX_RING_FLOOR 4096UL

#if defined(IFF_NAPI) && defined(IFF_TUN_EXCL) && defined(TUNGETFEATURES)
static bool read_number_at(int directory, const char *name, unsigned long *value) {
	int fd = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

	if(fd < 0) {
		return false;
	}

	char text[32];
	ssize_t length = read(fd, text, sizeof(text) - 1);
	close(fd);

	if(length <= 0 || (size_t)length >= sizeof(text) - 1 || text[0] == '-') {
		return false;
	}

	text[length] = 0;
	char *end;
	errno = 0;
	unsigned long number = strtoul(text, &end, 10);

	if(end == text || errno) {
		return false;
	}

	while(isspace((unsigned char)*end)) {
		end++;
	}

	if(*end) {
		return false;
	}

	*value = number;
	return true;
}

/* Only called for our exclusive new TUN, through its held sysfs directory.
 * Linux resizes the reader ring when tx_queue_len changes. Larger existing
 * defaults are preserved; any failure uses the fresh-device fallback. */
static bool configure_ring_floor(int directory) {
	unsigned long length;

	if(!read_number_at(directory, "tx_queue_len", &length)) {
		return false;
	}

	if(length >= TUN_TX_RING_FLOOR) {
		return true;
	}

	int attribute = openat(directory, "tx_queue_len", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);

	if(attribute < 0) {
		return false;
	}

	static const char setting[] = "4096\n";
	bool success = write(attribute, setting, sizeof(setting) - 1) == (ssize_t)(sizeof(setting) - 1);
	close(attribute);
	return success && read_number_at(directory, "tx_queue_len", &length) && length == TUN_TX_RING_FLOOR;
}

static bool configure_timeout(int root, int fd, const struct ifreq *request) {
	struct ifreq actual = {0};

	if(ioctl(fd, TUNGETIFF, &actual) || !(actual.ifr_flags & IFF_NAPI) ||
	                strncmp(actual.ifr_name, request->ifr_name, IFNAMSIZ)) {
		return false;
	}

	/* Hold the directory inode through every attribute access: deletion/name
	 * reuse cannot redirect a later write to a different interface. */
	int directory = openat(root, request->ifr_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	if(directory < 0) {
		return false;
	}

	unsigned index = if_nametoindex(request->ifr_name);
	unsigned long visible;
	bool success = index && read_number_at(directory, "ifindex", &visible) && visible == index;

	if(success) {
		int timeout = openat(directory, "gro_flush_timeout", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);

		if(timeout < 0) {
			success = false;
		} else {
			static const char setting[] = "20000\n";
			success = write(timeout, setting, sizeof(setting) - 1) == (ssize_t)(sizeof(setting) - 1);
			close(timeout);
		}
	}

	if(success) {
		success = read_number_at(directory, "gro_flush_timeout", &visible) && visible == TUN_GRO_FLUSH_NS;
	}

	if(success) {
		success = configure_ring_floor(directory);
	}

	if(success && !tun_pacing_setup(index)) {
		/* Pacing is optional: a missing scheduler or existing custom qdisc
		 * leaves this otherwise complete NAPI configuration in place. */
		logger(DEBUG_STATUS, LOG_INFO, "Could not enable TUN flow pacing for %s: %s",
		       request->ifr_name, strerror(errno));
	}

	close(directory);
	return success;
}
#endif

int tun_napi_setup(const char *device, int *fd, struct ifreq *request, bool *enabled) {
	*enabled = false;
#if defined(IFF_NAPI) && defined(IFF_TUN_EXCL) && defined(TUNGETFEATURES)
	request->ifr_flags &= ~(IFF_NAPI | IFF_TUN_EXCL);
	/* Restrict this optional optimization to a fresh fixed-name TUN, root and
	 * writable sysfs. Existing/persistent interfaces keep the original attach
	 * behavior, without attribute writes or a destructive rollback. */
	size_t name_length = strnlen(request->ifr_name, IFNAMSIZ);

	if((request->ifr_flags & TUN_TYPE_MASK) != IFF_TUN || !name_length || name_length == IFNAMSIZ ||
	                strchr(request->ifr_name, '%') || geteuid() != 0) {
		return ioctl(*fd, TUNSETIFF, request);
	}

	int root = open("/sys/class/net", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct statvfs filesystem;

	if(root < 0) {
		return ioctl(*fd, TUNSETIFF, request);
	}

	bool available = !fstatvfs(root, &filesystem) && !(filesystem.f_flag & ST_RDONLY);
	int existing = available ? openat(root, request->ifr_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC) : -1;

	if(existing >= 0) {
		close(existing);
		available = false;
	} else if(available && errno != ENOENT) {
		available = false;
	}

	unsigned features;
	available = available && !ioctl(*fd, TUNGETFEATURES, &features) && (features & IFF_NAPI);

	if(!available) {
		close(root);
		return ioctl(*fd, TUNSETIFF, request);
	}

	const struct ifreq original = *request;
	request->ifr_flags |= IFF_NAPI | IFF_TUN_EXCL;
	int status = ioctl(*fd, TUNSETIFF, request);

	if(status < 0) {
		/* No exclusive device was created: reuse the still-unattached fd. */
		close(root);
		*request = original;
		return ioctl(*fd, TUNSETIFF, request);
	}

	bool configured = configure_timeout(root, *fd, request);
	close(root);

	if(configured) {
		*enabled = true;
		return 0;
	}

	/* NAPI alone measured slower. Closing our new nonpersistent interface is
	 * required; TUNSETIFF on an already attached fd cannot undo its NAPI setup. */
	close(*fd);
	*fd = open(device, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	*request = original;

	if(*fd < 0) {
		return -1;
	}

#else
	(void)device;
#endif
	return ioctl(*fd, TUNSETIFF, request);
}
