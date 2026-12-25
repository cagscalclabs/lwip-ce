# ----------------------------
# Makefile Options
# ----------------------------
# Dyload variant: links against the resident lwip.lib. The checksum and clock
# assembly is not exported by the dylib, so its sources are built in.

NAME = XASMREF
ICON = icon.png
ARCHIVED = YES
BSSHEAP_LOW = 0xD06AC6
DESCRIPTION = "assembly vs C reference test"
COMPRESSED = YES

CFLAGS = -Wall -Wextra -Oz
CXXFLAGS = -Wall -Wextra -Oz

SOURCES = src/main.c
EXTRA_ASM_SOURCES = ../../../src/arch/chksum.s ../../../src/arch/sys_now.s

# ----------------------------

include $(shell cedev-config --makefile)
