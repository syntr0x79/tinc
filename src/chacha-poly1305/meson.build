if get_option('chacha_simd') and cpu_family in ['aarch64', 'x86_64'] and cc.compiles('''
  typedef unsigned int v4u __attribute__((vector_size(16)));
  int main(void) { v4u x = {1, 2, 3, 4}; x = (x << 7) | (x >> 25); return x[0] != 128; }
''')
  cdata.set('HAVE_CHACHA_SIMD', 1)
endif

poly1305_source = 'poly1305.c'
if get_option('poly1305_64') and cc.sizeof('void *') == 8 and cc.compiles('''
  __extension__ typedef unsigned __int128 u128;
  int main(void) { u128 value = (u128)0xffffffffffffffffULL * 20; return (value >> 64) != 19; }
''')
  poly1305_source = 'poly1305_64.c'
  cdata.set('HAVE_POLY1305_64', 1)
endif

src_chacha_poly = files(
  'chacha-poly1305.c',
  'chacha.c',
  poly1305_source,
)

lib_chacha_poly = static_library(
  'chacha_poly',
  sources: src_chacha_poly,
  implicit_include_directories: false,
  include_directories: inc_conf,
  build_by_default: false,
)

