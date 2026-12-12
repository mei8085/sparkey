# Two diagnostics are disabled to keep the strict -Werror build working on
# modern GCC:
#  - -Wno-implicit-fallthrough: bundled third party MurmurHash3.c uses
#    intentional, unannotated switch fall through.
#  - -Wno-format-overflow: bench.c builds fixed size path name buffers that
#    newer GCC flags statically. Neither affects the library itself.
# Every other strict check stays enabled for all library and test code.
CFLAGS = -O2 -Wall -Wextra -Wno-implicit-fallthrough -Wno-format-overflow -Wfloat-equal -Wshadow -Wpointer-arith -Werror -pedantic

lib_LTLIBRARIES = libsparkey.la
libsparkey_la_SOURCES = endiantools.h hashheader.h logheader.h \
MurmurHash3.h buf.c hashalgorithms.c hashiter.c hashwriter.c \
logreader.c returncodes.c util.c buf.h hashalgorithms.h hashiter.h \
sparkey.h util.h endiantools.c \
hashheader.c hashreader.c logheader.c logwriter.c MurmurHash3.c \
sparkey-internal.h compress.c

pkginclude_HEADERS = sparkey.h

bin_PROGRAMS = sparkey bench
sparkey_SOURCES = main.c
bench_SOURCES = bench.c
LDADD = libsparkey.la

check_PROGRAMS = testvlq testhash testutil testsystem testlogheader
TESTS = testvlq testhash testutil testsystem testlogheader
