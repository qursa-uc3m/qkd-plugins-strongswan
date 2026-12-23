AM_CPPFLAGS = \
	-I$(strongswan_headers) \
	-include $(strongswan_config_h) \
	$(OPENSSL_CFLAGS) \
	$(UUID_CFLAGS) \
	$(QKD_ETSI_API_CFLAGS)

# Which ETSI API version to use, from configure.ac
if ETSI_004_API
AM_CPPFLAGS += -DETSI_004_API=1
else
AM_CPPFLAGS += -DETSI_014_API=1
endif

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

# -Wno-unused-parameter is needed because strongSwan's METHOD() macro generates
# signatures with parameters an implementation may legitimately ignore. The
# other -Wno-* flags this used to carry (-Wno-format-security in particular)
# were hiding exactly the class of warning that matters here.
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

noinst_LTLIBRARIES = libqkd-etsi-adapter.la

libqkd_etsi_adapter_la_SOURCES = \
	qkd_etsi_adapter.h qkd_etsi_adapter.c \
	qkd_kex.h qkd_kex.c

libqkd_etsi_adapter_la_LIBADD = \
	$(QKD_ETSI_API_LIBS) \
	$(OPENSSL_LIBS) \
	$(UUID_LIBS)

# Build the plugin
plugin_LTLIBRARIES = libstrongswan-qkd.la

libstrongswan_qkd_la_SOURCES = \
	qkd_plugin.h qkd_plugin.c

# Export only the constructor and version. the adapter's qkd_open/qkd_close/
# qkd_get_key names are generic enough to collide with another plugin loaded
# into the same charon.
libstrongswan_qkd_la_LDFLAGS = \
	$(AM_LDFLAGS) \
	$(QKD_ETSI_API_RPATH) \
	-module -avoid-version \
	-export-symbols-regex '^qkd_plugin_(create|version)$$'

libstrongswan_qkd_la_LIBADD = libqkd-etsi-adapter.la

# ---------------------------------------------------------------------------
# Tests
#
# qkd_kex.c reaches the QKD system only through qkd_etsi_adapter.h, so the test
# links it against an in-memory stand-in for that adapter: no KME, no wrapper
# library, no network. What it covers is the role and retry state machine,
# whose expectations differ per initiation mode and ETSI API version -- which
# is why the CI runs `make check` in every configuration it builds.
# ---------------------------------------------------------------------------
check_PROGRAMS = tests/test_qkd_kex
TESTS = $(check_PROGRAMS)

tests_test_qkd_kex_SOURCES = \
	qkd_kex.h qkd_kex.c \
	tests/stub_etsi_adapter.h tests/stub_etsi_adapter.c \
	tests/test_qkd_kex.c

# Set explicitly so automake gives the test its own objects rather than sharing
# the libtool ones built for the plugin.
tests_test_qkd_kex_CPPFLAGS = $(AM_CPPFLAGS)
tests_test_qkd_kex_LDADD = $(STRONGSWAN_LIBS)
