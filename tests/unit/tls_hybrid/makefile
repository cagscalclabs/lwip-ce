# ----------------------------
# Makefile Options
# ----------------------------
# Dyload variant: links against the resident lwip.lib.

NAME = XHYBRID
ICON = icon.png
ARCHIVED = YES
BSSHEAP_LOW = 0xD06AC6
DESCRIPTION = "tls hybrid key share test"
COMPRESSED = YES

CFLAGS = -Wall -Wextra -Oz -DTLS_HYBRID_GROUP_API
CXXFLAGS = -Wall -Wextra -Oz -DTLS_HYBRID_GROUP_API
LTO = NO

SOURCES = src/main.c

# The per-group hybrid key-share functions are not exported by the dylib:
# build hybrid.c in (its ML-KEM, X25519 and P-256 calls resolve to lwip.lib).
EXTRA_C_SOURCES = ../../../src/tls/core/hybrid.c

# ----------------------------

include $(shell cedev-config --makefile)
