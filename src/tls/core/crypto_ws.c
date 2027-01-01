/*
 * Crypto workspaces: see the declarations in includes/scratch.h.
 *
 * One block, shared by every TLS handshake in progress. Handshakes run their
 * crypto one call at a time (the stack is single-threaded), so one block is
 * enough. A call that finds it already lent out, for example a workspace
 * user nested inside another, gets a one-off heap allocation instead, so
 * nothing here can make a call fail that would have succeeded before.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../../armaccel/armaccel.h"
#include "../includes/scratch.h"

static uint8_t *g_ws;      /* the reserved block, NULL when none */
static size_t g_ws_cap;    /* its size */
static uint8_t g_ws_refs;  /* reservations held */
static bool g_ws_lent;     /* lent to a call in progress */

/* The eZ80 needs the workspace more than the coprocessor's library needs its memory. */
static uint8_t *ws_malloc(size_t len)
{
    uint8_t *block = (uint8_t *)mem_buffer_custom_malloc(len);

    if (block == NULL && lwip_armaccel_give_up_heap())
        block = (uint8_t *)mem_buffer_custom_malloc(len);
    return block;
}

static void ws_block_free(void)
{
    tls_secure_memzero(g_ws, g_ws_cap);
    mem_buffer_custom_free(g_ws);
    mem_stats_tls_direct_release(g_ws_cap, g_ws_cap);
    g_ws = NULL;
    g_ws_cap = 0;
}

bool tls_crypto_ws_reserve(size_t cap)
{
    if (g_ws_refs == UINT8_MAX || cap == 0)
        return false;
    if (g_ws_refs == 0 && g_ws == NULL)
    {
        uint8_t *block = ws_malloc(cap);
        if (block == NULL)
            return false;
        mem_stats_tls_direct_add(cap, cap);
        g_ws = block;
        g_ws_cap = cap;
    }
    g_ws_refs++;
    return true;
}

void tls_crypto_ws_unreserve(void)
{
    if (g_ws_refs == 0)
        return;
    g_ws_refs--;
    /* A block still lent out is freed when its call releases it. */
    if (g_ws_refs == 0 && !g_ws_lent)
        ws_block_free();
}

void *tls_crypto_ws_acquire(size_t len)
{
    uint8_t *ws;

    if (len == 0)
        return NULL;
    if (g_ws != NULL && g_ws_refs != 0 && !g_ws_lent && len <= g_ws_cap)
    {
        g_ws_lent = true;
        ws = g_ws;
    }
    else
    {
        ws = ws_malloc(len);
        if (ws == NULL)
            return NULL;
        mem_stats_tls_direct_add(len, len);
    }
    tls_secure_memzero(ws, len);
    return ws;
}

void tls_crypto_ws_release(void *ws, size_t len)
{
    if (ws == NULL)
        return;
    tls_secure_memzero(ws, len);
    if (g_ws_lent && ws == g_ws)
    {
        g_ws_lent = false;
        if (g_ws_refs == 0)
            ws_block_free();
        return;
    }
    mem_buffer_custom_free(ws);
    mem_stats_tls_direct_release(len, len);
}
