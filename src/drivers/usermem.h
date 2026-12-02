#ifndef LWIP_USERMEM_H
#define LWIP_USERMEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Spare user RAM for the allocator, claimed the first time the heap is
 * full (see lwip_usermem_spill in lwIP.c).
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

/* Never claim more than this, whatever the setting says. */
#define USERMEM_CAP_BYTES     (48u * 1024u)
/* Always leave at least this much free RAM for variables (PCAP and log
 * appvars, the app's own) and the OS. */
#define USERMEM_RESERVE_BYTES (16u * 1024u)
/* Not worth claiming less than this. */
#define USERMEM_MIN_BYTES     (2u * 1024u)

/* Claim up to `want` bytes (less if free RAM is short). Returns the bytes
 * claimed, 0 if none; the block is then at usermem_base(). */
size_t usermem_claim(size_t want);
void *usermem_base(void);

/* Give the block back to the OS. Only possible while it is still the last
 * thing in the program's area; returns false otherwise, and the OS frees it
 * when the program exits instead. */
bool usermem_release(void);

#endif
