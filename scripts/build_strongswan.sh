#!/bin/bash
#
# Build and install strongSwan with the development headers required by the
# QKD plugins of this repository.
#
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"

# Defaults
STRONGSWAN_VERSION="6.2.0"
INSTALL_PREFIX="/usr"
SYSCONFDIR="/etc"
LIBDIR=""
LIBEXECDIR=""
OQS_MODE="auto"          # auto | yes | no
ASSUME_YES="no"
KEEP_BUILD_DIR="no"
JOBS="$(nproc 2>/dev/null || echo 1)"
REPO_URL="https://github.com/strongswan/strongswan.git"

WORK_DIR=""
SRC_DIR=""
CREATED_WORK_DIR="no"
BUILD_OK="no"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [options] [-- extra ./configure options]

Clones strongSwan, builds it with the options needed by the QKD plugins and
installs it (with the development headers) into the chosen prefix.

Options:
  -v, --version VERSION   strongSwan tag or branch to build (default: $STRONGSWAN_VERSION)
  -p, --prefix PREFIX     Installation prefix (default: $INSTALL_PREFIX)
      --sysconfdir DIR    Configuration directory (default: $SYSCONFDIR)
      --libdir DIR        Library directory (default: PREFIX/lib)
      --libexecdir DIR    Libexec directory (default: PREFIX/lib)
  -j, --jobs N            Parallel make jobs (default: $JOBS)
      --with-oqs          Force --enable-oqs (fails if liboqs is not installed)
      --without-oqs       Never pass --enable-oqs
  -y, --yes               Assume "yes" for every confirmation (for CI/Docker)
  -k, --keep-build-dir    Keep the temporary build tree after a successful build
  -h, --help              Display this help message

Anything after '--' is appended verbatim to strongSwan's ./configure.

Notes:
  * liboqs: strongSwan's oqs plugin needs liboqs, which this script does not
    install. By default (--oqs auto) it is enabled only when liboqs is detected
    and silently skipped otherwise; the QKD plugins in this repository do not
    require it. Use --with-oqs to make a missing liboqs a hard error.
  * --prefix=/usr overwrites the strongSwan shipped by your distribution
    without uninstalling it, which leaves the package manager inconsistent.
    The script warns and asks for confirmation before doing so. It is the
    default because src/*/Makefile.am of this project include
    /usr/lib/ipsec/include/config.h and install into /usr/lib/ipsec/plugins;
    if you change the prefix or libdir you must pass matching
    --with-plugin-dir / --with-strongswan-headers when configuring the plugins.
  * The build tree is created with mktemp -d. Set STRONGSWAN_BUILD_DIR to use a
    fixed directory instead; it must be owned by you and must not be writable
    by group or others, since 'make install' runs from it with root privileges.
EOF
}

info() { echo "$*"; }
warn() { echo "Warning: $*" >&2; }
die()  { echo "Error: $*" >&2; exit 1; }

have_command() { command -v "$1" >/dev/null 2>&1; }

# Ask the user for confirmation. Non-interactive sessions never assume "yes",
# so a script running with stdin closed stops instead of doing something
# destructive halfway through.
confirm() {
    local prompt="$1" answer=""

    if [ "$ASSUME_YES" = "yes" ]; then
        info "$prompt [assuming yes]"
        return 0
    fi
    if [ ! -t 0 ]; then
        warn "non-interactive session and --yes not given, assuming \"no\" for: $prompt"
        return 1
    fi
    read -r -p "$prompt [y/N]: " answer || answer=""
    case "$answer" in
        [yY]|[yY][eE][sS]) return 0 ;;
        *) return 1 ;;
    esac
}

# Run a command as root, without sudo when we already are root.
run_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        have_command sudo || die "root privileges are required for '$1' but sudo is not installed"
        sudo "$@"
    fi
}

require_arg() {
    [ "$2" -ge 2 ] || die "option $1 requires an argument"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -v|--version)      require_arg "$1" $#; STRONGSWAN_VERSION="$2"; shift 2 ;;
        --version=*)       STRONGSWAN_VERSION="${1#*=}"; shift ;;
        -p|--prefix)       require_arg "$1" $#; INSTALL_PREFIX="$2"; shift 2 ;;
        --prefix=*)        INSTALL_PREFIX="${1#*=}"; shift ;;
        --sysconfdir)      require_arg "$1" $#; SYSCONFDIR="$2"; shift 2 ;;
        --sysconfdir=*)    SYSCONFDIR="${1#*=}"; shift ;;
        --libdir)          require_arg "$1" $#; LIBDIR="$2"; shift 2 ;;
        --libdir=*)        LIBDIR="${1#*=}"; shift ;;
        --libexecdir)      require_arg "$1" $#; LIBEXECDIR="$2"; shift 2 ;;
        --libexecdir=*)    LIBEXECDIR="${1#*=}"; shift ;;
        -j|--jobs)         require_arg "$1" $#; JOBS="$2"; shift 2 ;;
        --jobs=*)          JOBS="${1#*=}"; shift ;;
        --with-oqs)        OQS_MODE="yes"; shift ;;
        --without-oqs)     OQS_MODE="no"; shift ;;
        -y|--yes)          ASSUME_YES="yes"; shift ;;
        -k|--keep-build-dir) KEEP_BUILD_DIR="yes"; shift ;;
        -h|--help)         usage; exit 0 ;;
        --)                shift; break ;;
        *)                 echo "Invalid option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# Anything left after '--' is passed straight to strongSwan's configure.
EXTRA_CONFIGURE_ARGS=()
if [ $# -gt 0 ]; then
    EXTRA_CONFIGURE_ARGS=("$@")
fi

[ -n "$STRONGSWAN_VERSION" ] || die "empty strongSwan version"
[ -n "$INSTALL_PREFIX" ] || die "empty installation prefix"
case "$JOBS" in
    ''|*[!0-9]*) die "--jobs expects a number, got '$JOBS'" ;;
esac

# libdir drives both the plugin directory and the location of the config.h that
# this project includes, so it is passed explicitly instead of relying on the
# distribution default (/usr/lib64 on Fedora, /usr/lib/<triplet> on Debian).
[ -n "$LIBDIR" ] || LIBDIR="$INSTALL_PREFIX/lib"
[ -n "$LIBEXECDIR" ] || LIBEXECDIR="$INSTALL_PREFIX/lib"

cleanup() {
    if [ -z "$WORK_DIR" ] || [ ! -d "$WORK_DIR" ]; then
        return
    fi
    if [ "$CREATED_WORK_DIR" = "yes" ] && [ "$BUILD_OK" = "yes" ] && [ "$KEEP_BUILD_DIR" = "no" ]; then
        rm -rf -- "$WORK_DIR"
    elif [ -n "$SRC_DIR" ] && [ -d "$SRC_DIR" ]; then
        echo "Build tree left at: $WORK_DIR"
    elif [ "$CREATED_WORK_DIR" = "yes" ]; then
        # Nothing was cloned into it, drop it if it is still empty.
        rmdir -- "$WORK_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "Building strongSwan from $REPO_URL (version: $STRONGSWAN_VERSION)"

case "$STRONGSWAN_VERSION" in
    *beta*|*alpha*|*rc*)
        warn "$STRONGSWAN_VERSION is a pre-release."
        ;;
esac

# ---------------------------------------------------------------------------
# Installation prefix
# ---------------------------------------------------------------------------
if [ "$INSTALL_PREFIX" = "/usr" ]; then
    warn "installing into /usr overwrites the strongSwan provided by your distribution"
    warn "without uninstalling it, leaving your package manager inconsistent."
    warn "Use -p /usr/local (and matching --with-plugin-dir/--with-strongswan-headers"
    warn "when configuring the plugins) if you want to keep the distribution package."
    confirm "Continue and install over the distribution's strongSwan in /usr?" ||
        die "aborted by user; re-run with -p <prefix> or -y"
fi

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
PKG_MANAGER="none"
for candidate in apt-get pacman dnf; do
    if have_command "$candidate"; then
        PKG_MANAGER="$candidate"
        break
    fi
done

# Check a header with the C compiler when there is one, otherwise fall back to
# the usual include directories.
have_header() {
    local header="$1" cc dir
    for cc in "${CC:-}" cc gcc clang; do
        [ -n "$cc" ] || continue
        if have_command "$cc"; then
            if printf '#include <%s>\nint main(void){return 0;}\n' "$header" |
                    "$cc" -fsyntax-only -x c - >/dev/null 2>&1; then
                return 0
            fi
            return 1
        fi
    done
    for dir in /usr/include /usr/local/include; do
        if [ -e "$dir/$header" ]; then
            return 0
        fi
    done
    return 1
}

have_liboqs() {
    if have_command pkg-config && pkg-config --exists liboqs; then
        return 0
    fi
    have_header oqs/oqs.h
}

# description|check|apt-get package|pacman package|dnf package
DEPENDENCIES=(
    "C compiler|command:cc|build-essential|base-devel|gcc"
    "make|command:make|build-essential|base-devel|make"
    "autoconf|command:autoconf|autoconf|autoconf|autoconf"
    "automake|command:automake|automake|automake|automake"
    "libtool|command:libtoolize|libtool|libtool|libtool"
    "pkg-config|command:pkg-config|pkg-config|pkgconf|pkgconf-pkg-config"
    "git|command:git|git|git|git"
    "gettext|command:gettextize|gettext|gettext|gettext-devel"
    "gperf|command:gperf|gperf|gperf|gperf"
    "flex|command:flex|flex|flex|flex"
    "bison|command:bison|bison|bison|bison"
    "GMP headers|header:gmp.h|libgmp-dev|gmp|gmp-devel"
    "OpenSSL headers|header:openssl/evp.h|libssl-dev|openssl|openssl-devel"
    "libuuid headers|header:uuid/uuid.h|uuid-dev|util-linux-libs|libuuid-devel"
)

missing_names=()
missing_packages=()

info "Checking build dependencies (package manager: $PKG_MANAGER)..."
for entry in "${DEPENDENCIES[@]}"; do
    IFS='|' read -r dep_name dep_check apt_pkg pacman_pkg dnf_pkg <<<"$entry"
    found=1
    case "$dep_check" in
        command:*) have_command "${dep_check#command:}" || found=0 ;;
        header:*)  have_header "${dep_check#header:}" || found=0 ;;
        *)         die "internal error: unknown dependency check '$dep_check'" ;;
    esac
    if [ "$found" -eq 1 ]; then
        continue
    fi
    missing_names+=("$dep_name")
    case "$PKG_MANAGER" in
        apt-get) missing_packages+=("$apt_pkg") ;;
        pacman)  missing_packages+=("$pacman_pkg") ;;
        dnf)     missing_packages+=("$dnf_pkg") ;;
    esac
done

if [ "${#missing_names[@]}" -gt 0 ]; then
    echo "Missing dependencies: ${missing_names[*]}"
    if [ "$PKG_MANAGER" = "none" ]; then
        die "unknown package manager: install the missing dependencies listed above and re-run"
    fi

    # Drop duplicates (several dependencies map to the same package).
    mapfile -t missing_packages < <(printf '%s\n' "${missing_packages[@]}" | sort -u)
    echo "Packages to install with $PKG_MANAGER: ${missing_packages[*]}"

    if confirm "Install them now (needs root)?"; then
        case "$PKG_MANAGER" in
            apt-get)
                run_root apt-get update
                run_root apt-get install -y "${missing_packages[@]}"
                ;;
            pacman)
                run_root pacman -Sy --needed --noconfirm "${missing_packages[@]}"
                ;;
            dnf)
                run_root dnf install -y "${missing_packages[@]}"
                ;;
        esac
    else
        die "missing dependencies not installed, aborting"
    fi
else
    info "All build dependencies are present."
fi

# ---------------------------------------------------------------------------
# liboqs (optional): strongSwan's oqs plugin needs it, this script never
# installs it. The QKD plugins of this repository do not depend on it.
# ---------------------------------------------------------------------------
ENABLE_OQS="no"
case "$OQS_MODE" in
    yes)
        have_liboqs || die "--with-oqs requested but liboqs was not found; install liboqs (https://github.com/open-quantum-safe/liboqs) or drop --with-oqs"
        ENABLE_OQS="yes"
        ;;
    auto)
        if have_liboqs; then
            ENABLE_OQS="yes"
            info "liboqs found: building strongSwan with --enable-oqs."
        else
            warn "liboqs not found: building without --enable-oqs. strongSwan's own"
            warn "post-quantum oqs plugin will be unavailable (the QKD plugins of this"
            warn "repository do not need it). Install liboqs and re-run with --with-oqs"
            warn "if you want it."
        fi
        ;;
    no)
        info "OQS support disabled by --without-oqs."
        ;;
esac

# ---------------------------------------------------------------------------
# Working directory
# ---------------------------------------------------------------------------
# Verify that nobody else can tamper with the tree we later run
# 'make install' from as root.
verify_work_dir() {
    local dir="$1" owner perms
    [ -d "$dir" ] || die "work directory $dir does not exist"
    [ -L "$dir" ] && die "work directory $dir is a symlink, refusing to use it"
    owner="$(stat -c '%u' "$dir")"
    perms="$(stat -c '%a' "$dir")"
    [ "$owner" = "$(id -u)" ] ||
        die "work directory $dir is owned by uid $owner, not by uid $(id -u)"
    [ "$(( 8#$perms & 8#22 ))" -eq 0 ] ||
        die "work directory $dir is group/world writable (mode $perms); another user could tamper with the tree that 'make install' runs as root"
    return 0
}

if [ -n "${STRONGSWAN_BUILD_DIR:-}" ]; then
    if [ ! -e "$STRONGSWAN_BUILD_DIR" ]; then
        mkdir -p "$STRONGSWAN_BUILD_DIR"
        chmod 700 "$STRONGSWAN_BUILD_DIR"
    fi
    # WORK_DIR is only set once the directory passed the checks, and an
    # explicitly requested directory is never removed automatically.
    verify_work_dir "$STRONGSWAN_BUILD_DIR"
    WORK_DIR="$STRONGSWAN_BUILD_DIR"
else
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/strongswan-build.XXXXXXXXXX")"
    CREATED_WORK_DIR="yes"
    verify_work_dir "$WORK_DIR"
fi

SRC_DIR="$WORK_DIR/strongswan"
info "Build directory: $WORK_DIR"

if [ -e "$SRC_DIR" ]; then
    echo "The directory $SRC_DIR already exists."
    if confirm "Remove it and clone a fresh copy?"; then
        rm -rf -- "$SRC_DIR"
    else
        die "existing directory kept, aborting (remove it manually or set STRONGSWAN_BUILD_DIR)"
    fi
fi

# ---------------------------------------------------------------------------
# Clone
# ---------------------------------------------------------------------------
# A shallow single-tag clone instead of the full ~500 MB history.
info "Cloning $STRONGSWAN_VERSION (shallow)..."
if ! git clone --depth 1 --branch "$STRONGSWAN_VERSION" "$REPO_URL" "$SRC_DIR"; then
    echo "Could not clone tag/branch '$STRONGSWAN_VERSION'." >&2
    echo "Available 6.x tags:" >&2
    git ls-remote --tags --refs "$REPO_URL" 'refs/tags/6.*' |
        sed 's#.*refs/tags/##' >&2 || true
    die "pass an existing tag or branch with -v"
fi

# Tags are mutable: record the exact commit this build came from.
STRONGSWAN_COMMIT="$(git -C "$SRC_DIR" rev-parse HEAD)"
info "strongSwan $STRONGSWAN_VERSION resolves to commit $STRONGSWAN_COMMIT"

cd "$SRC_DIR"

# ---------------------------------------------------------------------------
# Configure and build
# ---------------------------------------------------------------------------
info "Generating configure script..."
if [ -f "./autogen.sh" ]; then
    chmod +x ./autogen.sh
    ./autogen.sh
elif [ -f "./configure.ac" ]; then
    autoreconf -i
else
    die "neither autogen.sh nor configure.ac found in $SRC_DIR"
fi

[ -f "./configure" ] || die "failed to generate the configure script in $SRC_DIR"

CONFIGURE_ARGS=(
    "--prefix=$INSTALL_PREFIX"
    "--sysconfdir=$SYSCONFDIR"
    "--libdir=$LIBDIR"
    "--libexecdir=$LIBEXECDIR"
    "--with-dev-headers=$INSTALL_PREFIX/include/strongswan"
    --disable-defaults
    --enable-openssl
    --enable-kdf
    --enable-hmac
    --enable-pem
    --enable-pkcs1
    --enable-pkcs8
    --enable-x509
    --enable-pubkey
    --enable-nonce
    --enable-random
    --enable-kernel-netlink
    --enable-socket-default
    --enable-vici
    --enable-swanctl
    --enable-charon
    --enable-ikev2
)

if [ "$ENABLE_OQS" = "yes" ]; then
    if grep -q -- '--enable-oqs' ./configure; then
        CONFIGURE_ARGS+=(--enable-oqs)
    elif [ "$OQS_MODE" = yes ]; then
        die "strongSwan $STRONGSWAN_VERSION does not provide the oqs plugin"
    else
        ENABLE_OQS=no
    fi
fi

if [ "${#EXTRA_CONFIGURE_ARGS[@]}" -gt 0 ]; then
    CONFIGURE_ARGS+=("${EXTRA_CONFIGURE_ARGS[@]}")
fi

info "Running ./configure ${CONFIGURE_ARGS[*]}"
./configure "${CONFIGURE_ARGS[@]}"

info "Building with $JOBS job(s)..."
make -j"$JOBS"

info "Installing into $INSTALL_PREFIX (needs root)..."
run_root make install

BUILD_OK="yes"

echo "---------------------------------------------"
echo "strongSwan installed with development headers."
echo "  Version:             $STRONGSWAN_VERSION"
echo "  Commit:              $STRONGSWAN_COMMIT"
echo "  Prefix:              $INSTALL_PREFIX"
echo "  Libdir:              $LIBDIR"
echo "  Development headers: $INSTALL_PREFIX/include/strongswan"
echo "  Plugin directory:    $LIBDIR/ipsec/plugins"
echo "  OQS plugin:          $ENABLE_OQS"
echo "Now you can build your external QKD plugins."
