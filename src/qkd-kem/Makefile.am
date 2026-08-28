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

# Optional benchmarking instrumentation (--enable-timing-log)
if ENABLE_TIMING_LOG
AM_CPPFLAGS += -DQKD_ENABLE_TIMING_LOG=1 -DQKD_TIMING_LOG='"$(timing_log_file)"'
endif

AM_CFLAGS = \
	-Wall \
	-Wextra \
	-Wformat=2 \
	-Wno-unused-parameter \
	-fstack-protector-strong \
	-D_FORTIFY_SOURCE=2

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
