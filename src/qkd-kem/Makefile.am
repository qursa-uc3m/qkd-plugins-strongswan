AM_CPPFLAGS = \
	-I$(strongswan_headers) \
	-include $(strongswan_config_h) \
	$(OPENSSL_CFLAGS) \
	-DQKD_KEM_PROVIDER_DIR='"$(qkd_kem_provider)"'

# Whether the QKD connection is server or client initiated
if QKD_SERVER_INITIATED
AM_CPPFLAGS += -DQKD_SERVER_INITIATED=1
else
AM_CPPFLAGS += -DQKD_CLIENT_INITIATED=1
endif

# _FORTIFY_SOURCE is a preprocessor macro, so it belongs here rather than in
# AM_CFLAGS, and it has to be undefined first: several toolchains predefine it
# (Ubuntu's GCC uses 3 from -O1 upwards) and redefining it emits a warning that
# the CI turns into an error with -Werror.
AM_CPPFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2

# Optional benchmarking instrumentation (--enable-timing-log)
if ENABLE_TIMING_LOG
AM_CPPFLAGS += -DQKD_ENABLE_TIMING_LOG=1 -DQKD_TIMING_LOG='"$(timing_log_file)"'
endif

AM_CFLAGS = \
	-Wall \
	-Wextra \
	-Wformat=2 \
	-Wno-unused-parameter \
	-fstack-protector-strong

AM_LDFLAGS = \
	-Wl,-z,relro \
	-Wl,-z,now \
	-Wl,-z,noexecstack

# Build the plugin
plugin_LTLIBRARIES = libstrongswan-qkd-kem.la

libstrongswan_qkd_kem_la_SOURCES = \
	qkd_kem.h qkd_kem.c \
	qkd_kem_plugin.h qkd_kem_plugin.c

libstrongswan_qkd_kem_la_LDFLAGS = \
	$(AM_LDFLAGS) \
	-module -avoid-version \
	-export-symbols-regex '^qkd_kem_plugin_create$$'

libstrongswan_qkd_kem_la_LIBADD = $(OPENSSL_LIBS)

# ---------------------------------------------------------------------------
# Tests
#
# Encapsulation and decapsulation need the qkd-kem provider and a live QKD
# backend, so the full exchange stays in the end-to-end docker test. This
# covers what is reachable before the provider is called: the algorithm name
# table, the bounds put on peer-controlled payloads, and the invariant that a
# cleared buffer is never served to IKE or to the peer. The test includes
# qkd_kem.c to reach its statics, so it is the only source listed.
# ---------------------------------------------------------------------------
check_PROGRAMS = tests/test_qkd_kem
TESTS = $(check_PROGRAMS)

tests_test_qkd_kem_SOURCES = tests/test_qkd_kem.c
tests_test_qkd_kem_CPPFLAGS = $(AM_CPPFLAGS) -I$(srcdir)
tests_test_qkd_kem_LDADD = $(OPENSSL_LIBS) $(STRONGSWAN_LIBS)
