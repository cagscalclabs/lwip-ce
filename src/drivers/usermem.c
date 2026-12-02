#include "usermem.h"

#include <ti/vars.h> /* os_MemChk */

#define OS_USERMEM       ((uint8_t *)0xD1A881)
#define OS_ASM_PRGM_SIZE (*(volatile size_t *)0xD0118C)

void usermem_os_insert(void *at, size_t size);
void usermem_os_delete(void *at, size_t size);

static uint8_t *g_usermem_block = NULL;
static size_t g_usermem_size = 0;

size_t usermem_claim(size_t want)
{
    void *free_start;
    size_t free_ram;
    uint8_t *at;

    if (g_usermem_block)
    {
        return g_usermem_size;
    }
    free_ram = os_MemChk(&free_start);
    if (free_ram <= USERMEM_RESERVE_BYTES)
    {
        return 0;
    }
    free_ram -= USERMEM_RESERVE_BYTES;
    if (want > free_ram)
    {
        want = free_ram;
    }
    if (want > USERMEM_CAP_BYTES)
    {
        want = USERMEM_CAP_BYTES;
    }
    if (want < USERMEM_MIN_BYTES)
    {
        return 0;
    }

    at = OS_USERMEM + OS_ASM_PRGM_SIZE;
    usermem_os_insert(at, want);
    OS_ASM_PRGM_SIZE += want;
    g_usermem_block = at;
    g_usermem_size = want;
    return want;
}

void *usermem_base(void)
{
    return g_usermem_block;
}

bool usermem_release(void)
{
    if (!g_usermem_block)
    {
        return true;
    }
    /* Something (a library, another claim) took space after ours: deleting
     * ours now would shift it down under its owner. */
    if (OS_USERMEM + OS_ASM_PRGM_SIZE != g_usermem_block + g_usermem_size)
    {
        return false;
    }
    usermem_os_delete(g_usermem_block, g_usermem_size);
    OS_ASM_PRGM_SIZE -= g_usermem_size;
    g_usermem_block = NULL;
    g_usermem_size = 0;
    return true;
}
