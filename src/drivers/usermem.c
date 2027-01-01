#include "usermem.h"

#include <ti/vars.h> /* os_MemChk */

#define OS_USERMEM       ((uint8_t *)0xD1A881)
#define OS_ASM_PRGM_SIZE (*(volatile size_t *)0xD0118C)

void usermem_os_insert(void *at, size_t size);
void usermem_os_delete(void *at, size_t size);

/* In the order they were claimed, so also by address. */
static struct
{
    uint8_t *at; /* NULL: no block */
    size_t size;
    bool used;   /* false: released, but something is still after it */
} g_blocks[USERMEM_BLOCKS];

void *usermem_claim(size_t least, size_t want, size_t *got)
{
    void *free_start;
    size_t free_ram;
    uint8_t i;

    for (i = 0; i < USERMEM_BLOCKS && g_blocks[i].at; i++)
    {
        if (!g_blocks[i].used && g_blocks[i].size >= least)
        {
            g_blocks[i].used = true;
            *got = g_blocks[i].size;
            return g_blocks[i].at;
        }
    }
    if (i == USERMEM_BLOCKS)
    {
        return NULL;
    }
    free_ram = os_MemChk(&free_start);
    /* Hard cap: half of free RAM, rounded down to a whole KiB. */
    free_ram = (free_ram / 2u) & ~(size_t)1023u;
    if (want > free_ram)
    {
        want = free_ram;
    }
    if (want == 0 || want < least)
    {
        return NULL;
    }

    g_blocks[i].at = OS_USERMEM + OS_ASM_PRGM_SIZE;
    g_blocks[i].size = want;
    g_blocks[i].used = true;
    usermem_os_insert(g_blocks[i].at, want);
    OS_ASM_PRGM_SIZE += want;
    *got = want;
    return g_blocks[i].at;
}

void usermem_release(void *block)
{
    uint8_t i;

    for (i = 0; i < USERMEM_BLOCKS; i++)
    {
        if (block && g_blocks[i].at == block)
        {
            g_blocks[i].used = false;
        }
    }
    while (i--)
    {
        if (!g_blocks[i].at)
        {
            continue;
        }
        /* Still in use, or something (a library, another claim) took space
         * after it: deleting it now would shift that down under its owner. */
        if (g_blocks[i].used ||
            OS_USERMEM + OS_ASM_PRGM_SIZE != g_blocks[i].at + g_blocks[i].size)
        {
            return;
        }
        usermem_os_delete(g_blocks[i].at, g_blocks[i].size);
        OS_ASM_PRGM_SIZE -= g_blocks[i].size;
        g_blocks[i].at = NULL;
    }
}
