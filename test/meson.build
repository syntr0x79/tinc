if python.found()
  test('benchmark_clock_guard', python,
    args: files('benchmark/clock_guard.py'), suite: 'fork', timeout: 10)
  test('benchmark_clock_integration', python,
    args: files('benchmark/clock_integration.py'), suite: 'fork', timeout: 10)
  test('tun_environment', python,
    args: files('benchmark/tun_environment.py'), suite: 'fork', timeout: 10)
  test('gateway_environment', python,
    args: files('benchmark/gateway_environment.py'), suite: 'fork', timeout: 10)
  test('nat_keepalive_environment', python,
    args: files('benchmark/nat_keepalive_environment.py'), suite: 'fork', timeout: 10)
  if not get_option('socket_guard') and get_option('client_hooks')
    subdir('integration')
  endif
  if os_name in ['linux', 'darwin']
    test('socket_guard', python, args: files('client/test_socket_guard.py'), suite: 'client', timeout: 30)
    test('private_directories', python,
      args: [files('client/test_private_directories.py'), '--tinc', exe_tinc.full_path(),
             '--tincd', exe_tincd.full_path()],
      depends: [exe_tinc, exe_tincd], suite: 'client', timeout: 30)
    if not get_option('socket_guard')
      foreach mode : ['udp', 'tcp-relay']
        test('fork_network_' + mode, python,
          args: [files('network/fork_network.py'), '--tinc', exe_tinc.full_path(),
                 '--tincd', exe_tincd.full_path(), '--mode', mode],
          depends: [exe_tinc, exe_tincd], suite: 'fork', timeout: 45)
      endforeach
      test('fork_idle_setup', python,
        args: [files('network/fork_network.py'), '--tinc', exe_tinc.full_path(),
               '--tincd', exe_tincd.full_path(), '--mode', 'udp', '--idle-setup'],
        depends: [exe_tinc, exe_tincd], suite: 'fork', timeout: 45)
      test('keyexpire_timer', python,
        args: [files('network/keyexpire_timer.py'), '--tinc', exe_tinc.full_path(),
               '--tincd', exe_tincd.full_path()],
        depends: [exe_tinc, exe_tincd], suite: 'fork', timeout: 30)
      test('mss_clamp', python,
        args: [files('network/mss_clamp.py'), '--tinc', exe_tinc.full_path(),
               '--tincd', exe_tincd.full_path()],
        depends: [exe_tinc, exe_tincd], suite: 'fork', timeout: 45)
      if os_name == 'linux'
        test('udp_gap', python,
          args: [files('network/udp_gap.py'), '--tinc', exe_tinc.full_path(),
                 '--tincd', exe_tincd.full_path()],
          depends: [exe_tinc, exe_tincd], suite: 'fork', timeout: 60)
      endif
    endif
  endif
endif

subdir('crypto')

exe_subnet_lookup = executable('subnet_lookup', 'benchmark/subnet_lookup.c',
  link_with: lib_tincd, dependencies: deps_tincd,
  include_directories: inc_conf, build_by_default: false)
benchmark('subnet_lookup', exe_subnet_lookup, args: ['16384', '10000'], timeout: 60)

if os_name == 'linux'
  exe_packet_bench = executable('packet_bench', 'network/packet_bench.c', build_by_default: false)
  if python.found()
    test('packet_bench_counters', python,
      args: [files('network/test_packet_bench.py'), '--helper', exe_packet_bench.full_path()],
      depends: exe_packet_bench, suite: 'fork', timeout: 30)
  endif
endif

if not get_option('socket_guard')
  subdir('unit')
endif

