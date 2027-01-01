#ifndef LWIP_USERMEM_H
#define LWIP_USERMEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Spare user RAM, for two things: the allocator, the first time the heap is
 * full (see lwip_usermem_spill in lwIP.c), and the ARM coprocessor's library
 * (see armaccel.c).
 *
 * TI-OS keeps the running program at userMem, sized by asm_prgm_size, with
 * variable data above it growing upward and the VAT growing down from the
 * top of RAM. Free RAM is the gap between the two, and the OS uses it for
 * new variables and its own stacks, so it can't simply be borrowed.
 *
 * Instead the block is claimed the way libload claims space for libraries:
 * InsertMem at userMem + asm_prgm_size, then asm_prgm_size grows by the
 * same amount. The OS now counts the block as part of the program. Nothing
 * is ever inserted below it while the program runs, so its address is
 * fixed, and the OS frees it with the program on exit even if lwIP never
 * gets to. */

/* Hard cap: never claim more than half of the free RAM os_MemChk()
 * reports, rounded down to a whole KiB, whatever the setting says. The
 * other half stays free for variables (PCAP and log appvars, the app's
 * own) and the OS. */
/* Not worth claiming less than this. */
#define USERMEM_MIN_BYTES     (2u * 1024u)

#define USERMEM_BLOCKS        2u

/* Claim `want` bytes, or as many as free RAM allows but at least `least`.
 * Returns the block and its size, or NULL. InsertMem moves the variables in
 * RAM, so every pointer into one is stale after this. */
void *usermem_claim(size_t least, size_t want, size_t *got);

/* Done with a block. It goes back to the OS as soon as nothing is after it
 * in the program's area. Until then a new claim can have it, and the OS
 * frees it when the program exits. */
void usermem_release(void *block);

#endif
