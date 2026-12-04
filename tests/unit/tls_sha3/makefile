# ----------------------------
# Makefile Options
# ----------------------------
# Dyload variant: links against the resident lwip.lib.

NAME = XSHA3
ICON = icon.png
ARCHIVED = YES
BSSHEAP_LOW = 0xD072C6
DESCRIPTION = "tls_sha3 test"
COMPRESSED = YES

CFLAGS = -Wall -Wextra -Oz
CXXFLAGS = -Wall -Wextra -Oz
LTO = NO

SOURCES = src/main.c

# ----------------------------

include $(shell cedev-config --makefile)
