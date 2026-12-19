/*
 * Compile the rest of this file for speed (-O2) instead of the library's
 * size setting. Include it first, before any other header, in a .c file on
 * a hot path, so every function in the file (and the static inline helpers
 * it pulls in) gets the same options and can still be inlined together.
 *
 * Only GCC supports per-file optimization levels (#pragma GCC optimize).
 * Clang also defines __GNUC__ but ignores the pragma with a warning, so it
 * is excluded and builds the file at the normal setting. Define
 * LWIP_NO_SPEED_PRAGMAS to build everything at the normal setting.
 */
#ifndef TLS_OPTIMIZE_SPEED_H
#define TLS_OPTIMIZE_SPEED_H

#if defined(__GNUC__) && !defined(__clang__) && !defined(LWIP_NO_SPEED_PRAGMAS)
#pragma GCC optimize("O2")
#endif

#endif
