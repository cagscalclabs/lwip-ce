/* Host stand-in for the lwIP custom allocator used by tls_scratch_alloc and
 * the crypto workspaces (drivers/mem.c on the calculator). Counts live
 * allocations and the largest request so the test can check for leaks and the
 * one-shot workspace size, and can be told to fail so the fail-closed paths
 * can be exercised. Also builds the real crypto_ws.c, and tracks the TLS (T)
 * memory accounting it reports. */
#include <stddef.h>
#include <stdlib.h>
#include "../../../src/tls/core/crypto_ws.c"

size_t heap_shim_tls_used;

void mem_stats_tls_direct_add(size_t used, size_t limit)
{
    (void)limit;
    heap_shim_tls_used += used;
}

void mem_stats_tls_direct_release(size_t used, size_t limit)
{
    (void)limit;
    heap_shim_tls_used -= used;
}

size_t heap_shim_live, heap_shim_peak_request, heap_shim_calls;
int heap_shim_fail_next;   /* > 0: fail this many upcoming allocations */

void *mem_buffer_custom_malloc(size_t size)
{
    heap_shim_calls++;
    if (heap_shim_fail_next > 0) {
        heap_shim_fail_next--;
        return NULL;
    }
    void *p = malloc(size);
    if (p) {
        heap_shim_live++;
        if (size > heap_shim_peak_request)
            heap_shim_peak_request = size;
    }
    return p;
}

int heap_shim_accel_loaded;   /* the coprocessor's library is on the heap */

bool lwip_armaccel_give_up_heap(void)
{
    bool loaded = heap_shim_accel_loaded;

    heap_shim_accel_loaded = 0;
    return loaded;
}

void mem_buffer_custom_free(void *ptr)
{
    if (ptr) {
        heap_shim_live--;
        free(ptr);
    }
}
