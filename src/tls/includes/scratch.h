#ifndef TLS_SCRATCH_H
#define TLS_SCRATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bytes.h"
#include "../../drivers/mem.h"

struct tls_hash_context;

/* Heap-allocates and initialises a hash context; NULL on failure. */
struct tls_hash_context *tls_hash_context_alloc(uint8_t algorithm);
/* Wipes and frees a context from tls_hash_context_alloc; NULL is a no-op. */
void tls_hash_context_free(struct tls_hash_context *ctx);

/* Short-lived TLS working buffers live on the lwIP heap, not the eZ80 stack.
 * The crypto guard only scrubs dead stack, so anything that held key material
 * must be wiped here before it goes back to the allocator. */
static inline void *tls_scratch_alloc(size_t len)
{
    return mem_buffer_custom_malloc(len);
}

static inline void tls_scratch_free(void *ptr, size_t len)
{
    if (ptr)
    {
        tls_secure_memzero(ptr, len);
        mem_buffer_custom_free(ptr);
    }
}

/* Crypto workspaces (crypto_ws.c): the large working memory of one P-256,
 * P-384, ML-KEM, ML-DSA or RSA operation.
 *
 * A TLS handshake reserves one shared block before it starts
 * (tls_crypto_ws_reserve), so its crypto cannot fail for lack of memory
 * halfway through. While the block is reserved and not lent out, an acquire
 * of at most its size borrows it. Any other acquire is a one-off heap
 * allocation. All of it is counted as TLS memory (mem_stats_tls_direct_*).
 *
 * Reservations are counted: the block is allocated by the first and wiped and
 * freed when the last is dropped. */
bool tls_crypto_ws_reserve(size_t cap);
void tls_crypto_ws_unreserve(void);
/* Zeroed workspace of len bytes, or NULL if the heap cannot supply it. */
void *tls_crypto_ws_acquire(size_t len);
/* Wipes a workspace from tls_crypto_ws_acquire and returns it. */
void tls_crypto_ws_release(void *ws, size_t len);
/* Block size a handshake reserves: the largest single operation (ecc_ws.c). */
size_t tls_crypto_ws_handshake_size(void);

#endif
