scalar_chacha = static_library('chacha_reference',
  sources: '../../src/chacha-poly1305/chacha.c',
  c_args: ['-DCHACHA_SCALAR_ONLY', '-Dchacha_encrypt_bytes=reference_encrypt',
           '-Dchacha_keysetup=reference_keysetup', '-Dchacha_ivsetup=reference_ivsetup'],
  include_directories: inc_conf,
  build_by_default: false)
crypto_test = executable('crypto_regression', 'crypto_regression.c',
  link_with: [lib_tincd, scalar_chacha], dependencies: deps_tincd,
  include_directories: inc_conf, build_by_default: false)
test('crypto_regression', crypto_test, suite: 'crypto', timeout: 60)
benchmark('chacha_compare', crypto_test, args: '--benchmark', timeout: 60)

poly1305_reference = static_library('poly1305_reference',
  sources: '../../src/chacha-poly1305/poly1305.c',
  c_args: ['-Dpoly1305_auth=reference_poly1305_auth'],
  include_directories: inc_conf,
  build_by_default: false)
aead_reference = static_library('aead_reference',
  sources: '../../src/chacha-poly1305/chacha-poly1305.c',
  c_args: ['-Dpoly1305_auth=reference_poly1305_auth',
           '-Dchacha_poly1305_init=reference_aead_init',
           '-Dchacha_poly1305_exit=reference_aead_exit',
           '-Dchacha_poly1305_set_key=reference_aead_set_key',
           '-Dchacha_poly1305_encrypt=reference_aead_encrypt',
           '-Dchacha_poly1305_decrypt=reference_aead_decrypt'],
  include_directories: inc_conf,
  build_by_default: false)
poly1305_test = executable('poly1305_regression', 'poly1305_regression.c',
  link_with: [lib_tincd, aead_reference, poly1305_reference], dependencies: deps_tincd,
  include_directories: inc_conf, build_by_default: false)
test('poly1305_regression', poly1305_test, suite: 'crypto', timeout: 90)
benchmark('aead_compare', poly1305_test, args: '--benchmark', timeout: 60)

sptps_limits = executable('sptps_limits', 'sptps_limits.c',
  link_with: lib_tincd, dependencies: deps_tincd,
  include_directories: inc_conf, build_by_default: false)
test('sptps_limits', sptps_limits, suite: 'crypto', timeout: 60)

sptps_replay = executable('sptps_replay', 'sptps_replay.c',
  link_with: lib_tincd, dependencies: deps_tincd,
  include_directories: inc_conf, build_by_default: false)
test('sptps_replay', sptps_replay, suite: 'crypto', timeout: 60)
