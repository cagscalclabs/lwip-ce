# ----------------------------
# Makefile Options
# ----------------------------
# Dyload variant: links against the resident lwip.lib (installed into
# $(CEDEV)/lib/libload/ by build.yml's nightly dylib build) instead of
# statically compiling TLS core sources from src/.

NAME = XTIMING
ICON = icon.png
ARCHIVED = YES
BSSHEAP_LOW = 0xD06AC6
DESCRIPTION = "tls_timing test"
COMPRESSED = NO

# TLS_TIMING_AUTORUN: skip the per-primitive "Press any key" waits and the
# final "Done." prompt. Required for unattended CI runs (CEmu autotester has
# no way to send a keypress) -- without it, the test hangs forever on
# os_GetKey() after the first primitive (BYTES) and CI sees only that one
# result. Omit this define for interactive/manual runs on real hardware.
CFLAGS = -Wall -Wextra -Oz -DTLS_TIMING_AUTORUN -DTLS_HYBRID_GROUP_API
# CYC_ONLY=1 builds only the CPU-cycle rows (quick local check; not for
# captures that go to statistics/timing).
ifeq ($(CYC_ONLY),1)
CFLAGS += -DTLS_TIMING_CYC_ONLY
endif
# MLDSA=1 adds the opt-in MLDSA44-SG row (many hours; see README.md).
ifeq ($(MLDSA),1)
CFLAGS += -DTLS_TIMING_MLDSA
endif
CXXFLAGS = -Wall -Wextra -Oz -DTLS_TIMING_AUTORUN -DTLS_HYBRID_GROUP_API

SOURCES = src/main.c

# The per-group hybrid key-share functions are not exported by the dylib:
# build hybrid.c in (its ML-KEM, X25519 and P-256 calls resolve to lwip.lib).
EXTRA_C_SOURCES = ../../../src/tls/core/hybrid.c

# ----------------------------

include $(shell cedev-config --makefile)
