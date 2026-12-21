dep_cmocka = dependency('cmocka', required: opt_tests)
if not dep_cmocka.found()
  subdir_done()
endif

can_wrap = cc.has_link_argument('-Wl,--wrap=func')
if not can_wrap
  message('linker has no support for function wrapping, mocked tests will not run')
endif

link_tinc = { 'lib': lib_tinc, 'dep': deps_tinc }
link_tincd = { 'lib': lib_tincd, 'dep': deps_tincd }

# Test definition format:
#
# 'free-form test name': {
#   'code': 'test1.c',      // or ['test1.c', 'test1_util.c']
#   'mock': ['foo', 'bar'], // list of functions to mock (default: empty)
#   'link': link_tinc,      // which binary to link with (default: tincd)
#   'fail': true,           // whether the test should fail (default: false)
# }

tests = {
  'buffer': {
    'code': 'test_buffer.c',
  },
  'dropin': {
    'code': 'test_dropin.c',
  },
  'random': {
    'code': 'test_random.c',
  },
  'random_noinit': {
    'code': 'test_random_noinit.c',
    'fail': true,
  },
  'graph': {
    'code': 'test_graph.c',
  },
  'netutl': {
    'code': 'test_netutl.c',
  },
  'net': {
    'code': 'test_net.c',
    'mock': ['execute_script', 'environment_init', 'environment_exit'],
  },
  'subnet': {
    'code': 'test_subnet.c',
  },
  'subnet_cache': {
    'code': 'test_subnet_cache.c',
  },
  'protocol': {
    'code': 'test_protocol.c',
  },
  'proxy': {
    'code': 'test_proxy.c',
  },
  'utils': {
    'code': 'test_utils.c',
  },
  'fs': {
    'code': 'test_fs.c',
  },
  'xalloc': {
    'code': 'test_xalloc.c',
  },
  'memzero_null': {
    'code': 'test_memzero_null.c',
    'fail': true,
  },
  'splay_tree': {
    'code': 'test_splay_tree.c',
    'link': link_tinc,
  },
}

if os_name == 'linux' and can_wrap
  tests += {'udp_adaptive_context': {
    'code': 'test_udp_adaptive_context.c',
    'mock': ['setsockopt', 'getsockopt', 'clock_gettime', 'logger'],
  }}
  tests += {'udp_keepalive': {
    'code': 'test_udp_keepalive.c',
    'mock': ['gettimeofday', 'sptps_send_record', 'randomize'],
  }}
  tests += {'sptps_start': {
    'code': 'test_sptps_start.c',
    'mock': ['send_request', 'send_sptps_data', 'send_udp_info', 'send_mtu_info', 'route'],
  }}
  tests += {'udp_buffer': {
    'code': 'test_udp_buffer.c',
    'mock': ['setsockopt', 'getsockopt', 'logger'],
  }}
  tests += {'tun_napi': {
    'code': 'test_tun_napi.c',
    'mock': ['geteuid', 'fstatvfs', 'open', 'openat', 'ioctl', 'if_nametoindex',
             'read', '__read_chk', 'write', 'close', 'open64', 'openat64', 'fstatvfs64',
             'tun_pacing_setup', 'logger'],
  }}
  tests += {'tun_pacing': {
    'code': 'test_tun_pacing.c',
    'mock': ['socket', 'sendto', 'recvmsg', 'poll', '__poll_chk', 'clock_gettime', 'close'],
  }}
  tcp_output_mocks = ['send_request', 'send_meta', 'send_meta_raw']
  if cdata.has('HAVE_SENDMMSG') and get_option('udp_batch_size') > 1
    tcp_output_mocks += ['sendmmsg']
  endif
  tests += {'tcp_output': {
    'code': 'test_tcp_output.c',
    'mock': tcp_output_mocks,
  }}
  tests += {'linux_event': {
    'code': 'test_linux_event.c',
    'mock': ['epoll_create', 'epoll_ctl', 'epoll_wait', 'close', 'timeout_execute'],
  }}
  tests += {'device_drain': {
    'code': 'test_device_drain.c',
    'mock': ['route', 'sleep_millis', 'event_exit'],
  }}
endif

if os_name == 'linux'
  tests += {'udp_rx_policy': {'code': 'test_udp_rx_policy.c'}}
  tests += {'udp_adaptive_state': {'code': 'test_udp_adaptive_state.c'}}
  tests += {'fd_drain': {'code': 'test_fd_drain.c'}}
endif

if cdata.has('HAVE_SENDMMSG') and can_wrap and get_option('udp_batch_size') > 1
  tests += {'udp_queue': {
    'code': 'test_udp_queue.c',
    'mock': ['sendmmsg', 'getsockopt'],
  }}
  if get_option('udp_offload')
    tests += {'udp_offload': {
      'code': 'test_udp_offload.c',
      'mock': ['getsockopt', 'setsockopt', 'sendmsg', 'sendmmsg', 'sendto',
               'recvmsg', 'recvmmsg'],
    }}
  endif
endif

env = ['CMOCKA_MESSAGE_OUTPUT=TAP']

foreach test, data : tests
  args = ld_flags

  if can_wrap
    mocks = data.get('mock', [])
    if mocks.length() > 0
      args += ',--wrap='.join(['-Wl'] + mocks)
    endif
  endif

  libs = data.get('link', link_tincd)

  exe = executable(test,
                   sources: data['code'],
                   link_args: args,
                   dependencies: [libs['dep'], dep_cmocka],
                   link_with: libs['lib'],
                   implicit_include_directories: false,
                   include_directories: inc_conf,
                   build_by_default: false)

  must_fail = data.get('fail', false)

  test(test,
       exe,
       suite: 'unit',
       timeout: 60,
       protocol: must_fail ? 'exitcode' : 'tap',
       env: env,
       should_fail: must_fail)
endforeach

