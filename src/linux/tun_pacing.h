/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TINC_LINUX_TUN_PACING_H
#define TINC_LINUX_TUN_PACING_H

#include "../system.h"

/* Install fq with flow limit six and scheduler limit eight on a verified,
 * exclusively created TUN. Never replaces an explicit qdisc or sets a maximum
 * rate. Failure sets errno and is nonfatal to the caller's existing TUN/NAPI
 * configuration. These limits count scheduler entries, which may be GSO skbs. */
extern bool tun_pacing_setup(unsigned ifindex);

#endif
