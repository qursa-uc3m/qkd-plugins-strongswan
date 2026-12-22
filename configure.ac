#
# Copyright (C) 2024-2025 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
#

AC_PREREQ([2.69])
AC_INIT([qkd-plugins-strongswan], [1.0.0])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIR([m4])
dnl -Werror turns any future automake warning into a configure failure, so it
dnl is deliberately not enabled here.
AM_INIT_AUTOMAKE([foreign -Wall subdir-objects])

dnl Fail loudly when pkg.m4 is missing instead of emitting a configure script
dnl that runs PKG_CHECK_MODULES as a shell command and carries on with empty
dnl flags.
m4_ifndef([PKG_PROG_PKG_CONFIG],
    [m4_fatal([pkg.m4 not found: install pkg-config (pkgconf) before running autoreconf])])

dnl No source includes this header, and none needs to: every value the sources
dnl use is passed as -D from the Makefile.am files. It exists to keep autoconf's
dnl automatic definitions -- PACKAGE_NAME and friends, the HAVE_* set, LT_OBJDIR
dnl -- out of $(DEFS), which automake puts on every compile command line.
dnl
dnl That matters because AM_CPPFLAGS force-includes strongSwan's own installed
dnl config.h, which carries the same PACKAGE_* macros with different values. On
dnl the command line the two collide, and "PACKAGE_NAME redefined" is fatal
dnl under the -Werror the CI builds with. With this header in place $(DEFS) is
dnl just -DHAVE_CONFIG_H and nothing collides.
AC_CONFIG_HEADERS([config.h])

# Add archiver support for libtool libraries
AM_PROG_AR

# Programs
AC_PROG_CC
AC_PROG_INSTALL
LT_INIT([disable-static])

# ---------------------------------------------------------------------------
# Build selection. Validated first, before any dependency probing, so that a
# bad option value fails with the reason instead of a missing-header error.
# ---------------------------------------------------------------------------

# Enable/disable plugins
AC_ARG_ENABLE([qkd],
    [AS_HELP_STRING([--enable-qkd], [enable QKD plugin [default=yes]])],
    [enable_qkd=$enableval],
    [enable_qkd=yes])
AM_CONDITIONAL([ENABLE_QKD], [test "x$enable_qkd" = "xyes"])

AC_ARG_ENABLE([qkd-kem],
    [AS_HELP_STRING([--enable-qkd-kem], [enable QKD-KEM plugin [default=yes]])],
    [enable_qkd_kem=$enableval],
    [enable_qkd_kem=yes])
AM_CONDITIONAL([ENABLE_QKD_KEM], [test "x$enable_qkd_kem" = "xyes"])

# QKD initiation mode
AC_ARG_WITH([qkd-initiation-mode],
    [AS_HELP_STRING([--with-qkd-initiation-mode=client|server], [QKD initiation mode [default=client]])],
    [qkd_initiation_mode="$withval"],
    [qkd_initiation_mode="client"])

dnl An unrecognised value used to fall back to the default in silence, so a
dnl typo produced a build that does not interoperate and gives no clue why.
AS_CASE([$qkd_initiation_mode],
    [client|server], [],
    [AC_MSG_ERROR([--with-qkd-initiation-mode must be "client" or "server", got "$qkd_initiation_mode"])])

# Add appropriate defines based on QKD initiation mode
if test "x$qkd_initiation_mode" = "xserver"; then
    AC_DEFINE([QKD_SERVER_INITIATED], [1], [Using server-initiated QKD mode])
else
    AC_DEFINE([QKD_CLIENT_INITIATED], [1], [Using client-initiated QKD mode])
fi

AM_CONDITIONAL([QKD_SERVER_INITIATED], [test "x$qkd_initiation_mode" = "xserver"])

# Check for ETSI API version
AC_ARG_WITH([etsi-api-version],
    [AS_HELP_STRING([--with-etsi-api-version=004|014], [ETSI API version to use [default=014]])],
    [etsi_api_version="$withval"],
    [etsi_api_version="014"])

AS_CASE([$etsi_api_version],
    [004|014], [],
    [AC_MSG_ERROR([--with-etsi-api-version must be "004" or "014" (with the leading zero), got "$etsi_api_version"])])

# Add appropriate defines based on ETSI API version
if test "x$etsi_api_version" = "x004"; then
    AC_DEFINE([ETSI_004_API], [1], [Using ETSI 004 API])
else
    AC_DEFINE([ETSI_014_API], [1], [Using ETSI 014 API])
fi

AM_CONDITIONAL([ETSI_004_API], [test "x$etsi_api_version" = "x004"])

# Check compatibility between QKD initiation mode and ETSI API version
if test "x$qkd_initiation_mode" = "xserver" && test "x$etsi_api_version" = "x004"; then
    AC_MSG_WARN([Server-initiated QKD mode is not compatible with ETSI 004 API. Server-initiated mode requires ETSI 014 API.])
    AC_MSG_WARN([Consider using --with-etsi-api-version=014 or --with-qkd-initiation-mode=client])
    if test "x$enable_qkd" = "xyes"; then
        AC_MSG_ERROR([Incompatible configuration: server-initiated QKD with ETSI 004 API])
    fi
fi

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

# Get strongSwan headers location
AC_ARG_WITH([strongswan-headers],
    [AS_HELP_STRING([--with-strongswan-headers=DIR], [path to strongSwan headers])],
    [strongswan_headers="$withval"],
    [strongswan_headers="/usr/include/strongswan"])
AC_SUBST([strongswan_headers])

AS_CASE([$strongswan_headers],
    [yes|no|""], [AC_MSG_ERROR([--with-strongswan-headers requires a directory])])

dnl AC_CHECK_FILE aborts when cross compiling, so test directly.
AS_IF([test -f "$strongswan_headers/library.h"], [],
    [AC_MSG_ERROR([strongSwan headers not found at $strongswan_headers. Install the strongSwan development headers (configure strongSwan with --with-dev-headers) or pass --with-strongswan-headers=DIR.])])

# strongSwan's own config.h. It lives in LIBDIR/ipsec/include, which is not
# /usr/lib on Fedora (lib64) or Debian multiarch, so it is searched rather than
# hardcoded as it used to be in the Makefile.am files.
AC_ARG_WITH([strongswan-config-h],
    [AS_HELP_STRING([--with-strongswan-config-h=FILE], [path to strongSwan's installed config.h])],
    [strongswan_config_h="$withval"],
    [strongswan_config_h=""])

AC_MSG_CHECKING([for strongSwan config.h])
AS_CASE([$strongswan_config_h],
    [yes|no], [AC_MSG_ERROR([--with-strongswan-config-h requires a file path])])
AS_IF([test -z "$strongswan_config_h"],
    [for ss_candidate in \
        /usr/lib/ipsec/include/config.h \
        /usr/lib64/ipsec/include/config.h \
        /usr/local/lib/ipsec/include/config.h \
        /usr/lib/*/ipsec/include/config.h; do
        AS_IF([test -f "$ss_candidate"],
            [strongswan_config_h="$ss_candidate"; break])
     done])
AS_IF([test -n "$strongswan_config_h" && test -f "$strongswan_config_h"],
    [AC_MSG_RESULT([$strongswan_config_h])],
    [AC_MSG_RESULT([no])
     AC_MSG_ERROR([strongSwan config.h not found. It is installed as LIBDIR/ipsec/include/config.h when strongSwan is built with --with-dev-headers; pass --with-strongswan-config-h=FILE to point at it.])])
AC_SUBST([strongswan_config_h])

dnl libstrongswan itself, for the unit tests. strongSwan installs it in its
dnl ipseclibdir, LIBDIR/ipsec by default, two levels up from
dnl LIBDIR/ipsec/include/config.h, so it is derived from the file just found
dnl rather than assumed to sit on the default linker search path.
strongswan_libdir=`dirname "$strongswan_config_h"`
strongswan_libdir=`dirname "$strongswan_libdir"`
STRONGSWAN_LIBS="-L$strongswan_libdir -lstrongswan -Wl,-rpath,$strongswan_libdir"
AC_SUBST([STRONGSWAN_LIBS])

# The plugins use the strongSwan 6.0 key exchange API. Against 5.9 headers the
# names below do not exist and the build fails with a wall of unrelated errors.
AC_MSG_CHECKING([for the strongSwan 6.0 key exchange API])
qkd_saved_CPPFLAGS="$CPPFLAGS"
CPPFLAGS="$CPPFLAGS -I$strongswan_headers -include $strongswan_config_h"
AC_COMPILE_IFELSE(
    [AC_LANG_PROGRAM(
        [[#include <library.h>
          #include <crypto/key_exchange.h>
          #include <plugins/plugin.h>]],
        [[key_exchange_method_t method = KE_NONE;
          key_exchange_t *ke = NULL;
          (void)method; (void)ke;]])],
    [AC_MSG_RESULT([yes])],
    [AC_MSG_RESULT([no])
     AC_MSG_ERROR([these plugins require strongSwan >= 6.0 (key_exchange_t). strongSwan 5.9 and older use diffie_hellman_t instead.])])
CPPFLAGS="$qkd_saved_CPPFLAGS"

# Set plugin installation directory
AC_ARG_WITH([plugin-dir],
    [AS_HELP_STRING([--with-plugin-dir=DIR], [where to install the plugins])],
    [plugindir="$withval"],
    [plugindir=""])
AS_CASE([$plugindir],
    [yes|no], [AC_MSG_ERROR([--with-plugin-dir requires a directory])])
dnl Default derived from the strongSwan config.h we just found, so the plugins
dnl land next to the strongSwan they were built against.
AS_IF([test -z "$plugindir"],
    [plugindir="`dirname \`dirname "$strongswan_config_h"\``/plugins"])
AC_SUBST([plugindir])

# Check for OpenSSL - required by both adapters
PKG_CHECK_MODULES([openssl], [openssl >= 3.0],
    [
        AC_SUBST(OPENSSL_CFLAGS, $openssl_CFLAGS)
        AC_SUBST(OPENSSL_LIBS, $openssl_LIBS)
        openssl=true
    ],
    [
        # Try manual detection if pkg-config fails
        AC_CHECK_LIB([crypto], [OSSL_PROVIDER_load],
            [
                AC_SUBST(OPENSSL_LIBS, "-lcrypto")
                openssl=true
            ],
            [
                if test "x$enable_qkd" = "xyes" || test "x$enable_qkd_kem" = "xyes"; then
                    AC_MSG_ERROR([OpenSSL library not found, required for the enabled QKD plugins])
                else
                    AC_MSG_WARN([OpenSSL library not found, QKD-KEM plugin will not work if enabled])
                fi
            ]
        )
        AC_CHECK_HEADER([openssl/evp.h],
            [],
            [
                if test "x$enable_qkd" = "xyes" || test "x$enable_qkd_kem" = "xyes"; then
                    AC_MSG_ERROR([OpenSSL headers not found, required for the enabled QKD plugins])
                else
                    AC_MSG_WARN([OpenSSL headers not found, QKD-KEM plugin will not work if enabled])
                fi
            ]
        )
    ]
)

# QKD ETSI API configuration
AC_ARG_WITH([qkd-etsi-api],
    [AS_HELP_STRING([--with-qkd-etsi-api=DIR], [path to QKD ETSI API])],
    [qkd_etsi_api="$withval"],
    [qkd_etsi_api="/usr/local"])
AS_CASE([$qkd_etsi_api],
    [yes|no|""], [AC_MSG_ERROR([--with-qkd-etsi-api requires a directory])])
AC_SUBST([qkd_etsi_api])

# Set QKD ETSI API flags. Dual-API wrapper installations use API-specific
# library names; single-API installations retain the historical name.
QKD_ETSI_API_CFLAGS="-I${qkd_etsi_api}/include"
if test "x$etsi_api_version" = "x004"; then
    qkd_etsi_api_candidates="qkd-etsi004-api-c-wrapper qkd-etsi-api-c-wrapper"
else
    qkd_etsi_api_candidates="qkd-etsi014-api-c-wrapper qkd-etsi-api-c-wrapper"
fi
QKD_ETSI_API_LIBS=""
AC_SUBST([QKD_ETSI_API_CFLAGS])

# Check for QKD ETSI API
AC_MSG_CHECKING([for QKD ETSI API])
saved_CFLAGS=$CFLAGS
saved_LIBS=$LIBS
CFLAGS="$CFLAGS $QKD_ETSI_API_CFLAGS"
qkd_etsi_api_found=no
for qkd_etsi_api_library in $qkd_etsi_api_candidates; do
    LIBS="$saved_LIBS -L${qkd_etsi_api}/lib -L${qkd_etsi_api}/lib64 -l${qkd_etsi_api_library}"
    if test "x$etsi_api_version" = "x004"; then
        AC_LINK_IFELSE(
            [AC_LANG_PROGRAM(
                [[#include <qkd-etsi-api-c-wrapper/etsi004/api.h>]],
                [[struct qkd_qos_s qos = {0};
                  unsigned char id[QKD_KSID_SIZE] = {0};
                  uint32_t status = 0;
                  return OPEN_CONNECT("source", "destination", &qos, id, &status);]])],
            [qkd_etsi_api_found=yes],
            [qkd_etsi_api_found=no])
    else
        AC_LINK_IFELSE(
            [AC_LANG_PROGRAM(
                [[#include <qkd-etsi-api-c-wrapper/etsi014/api.h>]],
                [[qkd_status_t status = {0};
                  return GET_STATUS("kme", "sae", &status);]])],
            [qkd_etsi_api_found=yes],
            [qkd_etsi_api_found=no])
    fi
    if test "x$qkd_etsi_api_found" = "xyes"; then
        QKD_ETSI_API_LIBS="-L${qkd_etsi_api}/lib -L${qkd_etsi_api}/lib64 -l${qkd_etsi_api_library}"
        break
    fi
done
if test "x$qkd_etsi_api_found" = "xyes"; then
    AC_MSG_RESULT([yes ($qkd_etsi_api_library)])
    AC_DEFINE([HAVE_QKD_ETSI_API], [1], [Define if QKD ETSI API is available])
else
    AC_MSG_RESULT([no])
    if test "x$enable_qkd" = "xyes"; then
        AC_MSG_ERROR([QKD ETSI API not found for ETSI $etsi_api_version])
    fi
fi
CFLAGS=$saved_CFLAGS
LIBS=$saved_LIBS
AC_SUBST([QKD_ETSI_API_LIBS])

dnl Runtime search path for the wrapper, kept separate from QKD_ETSI_API_LIBS:
dnl libtool drops -Wl,-rpath entries that appear in a convenience library's
dnl LIBADD, so it has to be applied at the final link of the plugin. Without
dnl it charon cannot dlopen the plugin when the wrapper lives outside
dnl ld.so.conf, which is the usual case for /usr/local/lib.
QKD_ETSI_API_RPATH="-Wl,-rpath,${qkd_etsi_api}/lib"
AS_IF([test -d "${qkd_etsi_api}/lib64"],
    [QKD_ETSI_API_RPATH="$QKD_ETSI_API_RPATH -Wl,-rpath,${qkd_etsi_api}/lib64"])
AC_SUBST([QKD_ETSI_API_RPATH])

# libuuid: the ETSI 014 adapter uses uuid_parse()/uuid_unparse(). This used to
# be an unchecked -luuid in the Makefile, so a missing libuuid only showed up at
# link time.
AS_IF([test "x$enable_qkd" = "xyes"],
    [PKG_CHECK_MODULES([UUID], [uuid],
        [],
        [AC_CHECK_HEADER([uuid/uuid.h],
            [AC_CHECK_LIB([uuid], [uuid_parse],
                [UUID_CFLAGS=""; UUID_LIBS="-luuid"],
                [AC_MSG_ERROR([libuuid not found: install uuid-dev / libuuid-devel / util-linux-libs])])],
            [AC_MSG_ERROR([uuid/uuid.h not found: install uuid-dev / libuuid-devel / util-linux-libs])])])])
AC_SUBST([UUID_CFLAGS])
AC_SUBST([UUID_LIBS])

# Optional benchmarking instrumentation. Off by default: it appends to a file
# from inside charon, which runs as root.
AC_ARG_ENABLE([timing-log],
    [AS_HELP_STRING([--enable-timing-log], [write per-exchange timing records to a CSV file [default=no]])],
    [enable_timing_log=$enableval],
    [enable_timing_log=no])
AC_ARG_WITH([timing-log-file],
    [AS_HELP_STRING([--with-timing-log-file=FILE], [where to write timing records [default=/var/log/strongswan-qkd-timing.csv]])],
    [timing_log_file="$withval"],
    [timing_log_file="/var/log/strongswan-qkd-timing.csv"])
AS_CASE([$timing_log_file],
    [yes|no|""], [AC_MSG_ERROR([--with-timing-log-file requires a file path])])
AS_IF([test "x$enable_timing_log" = "xyes"],
    [AS_CASE([$timing_log_file],
        [/tmp/*|/var/tmp/*],
        [AC_MSG_WARN([$timing_log_file lives in a world-writable directory. charon runs as root; a symlink planted there would be followed on create. Use a root-owned directory.])])])
AM_CONDITIONAL([ENABLE_TIMING_LOG], [test "x$enable_timing_log" = "xyes"])
AC_SUBST([timing_log_file])

# QKD-KEM Provider configuration
AC_ARG_WITH([qkd-kem-provider],
    [AS_HELP_STRING([--with-qkd-kem-provider=DIR], [path to QKD-KEM Provider])],
    [qkd_kem_provider="$withval"],
    [qkd_kem_provider="/usr/local/lib/ossl-modules"])
AC_SUBST([qkd_kem_provider])
AC_DEFINE_UNQUOTED([QKD_KEM_PROVIDER_DIR], ["$qkd_kem_provider"],
    [Directory containing the QKD-KEM OpenSSL provider module])

# The QKD-KEM plugin loads the provider through OpenSSL at runtime; it does not
# include provider-private headers or link the module as a normal library.
AS_CASE([$qkd_kem_provider],
    [yes|no|""], [AC_MSG_ERROR([--with-qkd-kem-provider requires a directory])])

dnl The provider is a runtime dependency loaded through OpenSSL, and the path
dnl can still be overridden with OPENSSL_MODULES at runtime. Checking for the
dnl file at build time therefore proves nothing, and making it fatal stops the
dnl project from being built in a container or CI runner that is not the
dnl deployment host. Warn instead.
AC_MSG_CHECKING([for QKD-KEM Provider])
if test -f "${qkd_kem_provider}/qkdkemprovider.so"; then
    AC_MSG_RESULT([yes])
else
    AC_MSG_RESULT([no])
    if test "x$enable_qkd_kem" = "xyes"; then
        AC_MSG_WARN([qkdkemprovider.so not found in $qkd_kem_provider. This is only needed at runtime, so the build continues; charon will fail to load the qkd-kem plugin until the provider is installed there or OPENSSL_MODULES points elsewhere.])
    fi
fi

# Define directories to process
AC_CONFIG_FILES([
    Makefile
    src/Makefile
    src/qkd/Makefile
    src/qkd-kem/Makefile
])

AC_OUTPUT

echo
echo "strongSwan QKD plugins configuration:"
echo "------------------------------------"
echo "strongSwan headers:    ${strongswan_headers}"
echo "strongSwan config.h:   ${strongswan_config_h}"
echo "Plugin directory:      ${plugindir}"
echo "Timing log:            ${enable_timing_log}"
if test "x$enable_timing_log" = "xyes"; then
echo "Timing log file:       ${timing_log_file}"
fi

if test "x$enable_qkd" = "xyes"; then
    echo "QKD plugin:            enabled"
    echo "QKD ETSI API path:     ${qkd_etsi_api}"
    echo "ETSI API version:      ${etsi_api_version}"
    echo "QKD initiation mode:   ${qkd_initiation_mode}"
else
    echo "QKD plugin:            disabled"
fi
if test "x$enable_qkd_kem" = "xyes"; then
    echo "QKD-KEM plugin:        enabled"
    echo "QKD-KEM Provider path: ${qkd_kem_provider}"
else
    echo "QKD-KEM plugin:        disabled"
fi

echo
echo "Both peers must be built with the same initiation mode and the same ETSI"
echo "API version: they change what goes on the wire, and nothing in the IKE"
echo "negotiation detects a mismatch."
echo
