check_headers += [
  'linux/if_tun.h',
  'netpacket/packet.h',
]

check_functions += ['recvmmsg', 'sendmmsg']

src_tincd += files(
  'device.c',
  'event.c',
  'udp_queue.c',
  'udp_gro.c',
  'udp_rx_policy.c',
  'udp_adaptive_state.c',
  'udp_adaptive.c',
  'tun_napi.c',
  'tun_pacing.c',
)

dep_libsystemd = dependency('libsystemd', required: opt_systemd)
if dep_libsystemd.found()
  src_tincd += files('watchdog.c')
  deps_tincd += dep_libsystemd
  cdata.set('HAVE_WATCHDOG', 1)
endif

if opt_uml
  src_tincd += files('uml_device.c')
  cdata.set('ENABLE_UML', 1)
endif

