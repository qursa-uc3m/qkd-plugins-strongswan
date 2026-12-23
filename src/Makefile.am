if ENABLE_QKD
SUBDIRS_QKD = qkd
else
SUBDIRS_QKD =
endif

if ENABLE_QKD_KEM
SUBDIRS_QKD_KEM = qkd-kem
else
SUBDIRS_QKD_KEM =
endif

SUBDIRS = $(SUBDIRS_QKD) $(SUBDIRS_QKD_KEM)

# Without this, "make dist" from a --disable-qkd tree drops the subdirectory
# from the tarball and distcheck fails.
DIST_SUBDIRS = qkd qkd-kem
