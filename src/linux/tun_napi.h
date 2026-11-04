/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TINC_LINUX_TUN_NAPI_H
#define TINC_LINUX_TUN_NAPI_H

#include "../system.h"

struct ifreq;
/* Try NAPI only on a freshly-created, explicitly named TUN. Always performs
 * TUNSETIFF, falling back to normal TUN setup if the optimization is unavailable.
 * A post-creation configuration failure closes only our exclusive new device
 * and replaces *fd with a normal NONBLOCK/CLOEXEC descriptor. A verified NAPI
 * device additionally attempts fq pacing with a bounded per-flow queue;
 * pacing failure is nonfatal. */
extern int tun_napi_setup(const char *device, int *fd, struct ifreq *request, bool *enabled);

#endif
