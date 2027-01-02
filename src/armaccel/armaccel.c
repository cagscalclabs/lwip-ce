#include <string.h>

#include "lwip/app_config.h"
#include "lwip/mem.h"
#include "drivers/usermem.h"
#include "lwIP.h"
#include "lwip-imports.h"
#include "armaccel.h"
#include "wireless/crypto.h"

/* ARMACCEL's functions, NULL when it is not in use. The library is the program's copy, or one that
 * lwIP-CE loaded into user RAM. */
typedef struct
{
    uint8_t (*init)(void);
    void (*cleanup)(void);
    uint8_t (*start)(uint8_t function, const lwip_armaccel_input_t *inputs, uint8_t count);
    uint8_t (*take)(uint8_t ticket, const lwip_armaccel_output_t *outputs, uint8_t count);
    uint8_t (*call)(uint8_t function, const lwip_armaccel_input_t *inputs, uint8_t input_count,
                    const lwip_armaccel_output_t *outputs, uint8_t output_count);
    bool (*op)(uint8_t op, bool in, void *data, size_t size);
    uint8_t features;
    uint8_t *own; /* the user RAM it is in, or NULL when it is the program's copy */
} accel_lib_t;

bool lwip_stack_running(void); /* lwIP.c */

static accel_lib_t *g_accel;
static bool g_program_off; /* the program opted out; lwip_network_up() must not undo that */

/* ARMACCEL is optional, and LibLoad has no optional libraries for a library, only for a program. So it is not a
 * dependency, and is found here. The AppVar holds: C0 C1, version, a word per export, the code, a word per address to
 * relocate, and then the offset and the size of the code. */
#define ACCEL_APPVAR  "ARMACCEL"
#define ACCEL_VERSION 1
#define ACCEL_RAM     ((uint8_t *)0xD1A881) /* the program and its libraries */
#define ACCEL_RAM_LEN (*(volatile size_t *)0xD0118C)

enum /* positions in ARMACCEL's exports.txt */
{
    ACCEL_INIT = 0,
    ACCEL_CLEANUP = 1,
    ACCEL_START = 3,
    ACCEL_TAKE = 4,
    ACCEL_CALL = 5,
    ACCEL_OP = 24
};
#define ACCEL_EXPORTS (ACCEL_OP + 1)

static unsigned int get(const uint8_t *at, uint8_t bytes)
{
    unsigned int value = 0;

    while (bytes--)
        value = value << 8 | at[bytes];
    return value;
}

/* The copy LibLoad loaded for the program. Both have to use the same one, as it counts its users. Compares the first
 * `size` bytes, which are code. A relocated address has to point into that same copy. */
static uint8_t *accel_loaded(const uint8_t *code, size_t size, const uint8_t *relocs, const uint8_t *relocs_end)
{
    uint8_t *at = ACCEL_RAM;
    uint8_t *end = at + ACCEL_RAM_LEN;

    while (at + size < end && (at = memchr(at, code[0], end - size - at)) != NULL)
    {
        size_t from = 0;
        bool same = true;

        for (const uint8_t *reloc = relocs; same && from < size; reloc += 2)
        {
            size_t to = reloc < relocs_end ? get(reloc, 2) : size;

            if (to > size)
                to = size;
            same = (to <= from || memcmp(at + from, code + from, to - from) == 0) &&
                   (to == size || get(at + to, 3) == ((get(code + to, 3) + (unsigned int)at) & 0xFFFFFF));
            from = to + 3;
        }
        if (same)
            return at;
        at++;
    }
    return NULL;
}

static void accel_free(accel_lib_t *lib)
{
    if (lib->own)
    {
        /* accel_loaded() searches there too: leave no copy to be found. */
        memset(lib->own, 0, 3); /* the least accel_load() accepts */
        usermem_release(lib->own);
    }
    mem_free(lib);
}

static accel_lib_t *accel_load(uint8_t h)
{
    const uint8_t *file = file_fn.ti_getdataptr(h);
    size_t size = file_fn.ti_getsize(h);
    const uint8_t *code;
    const uint8_t *relocs;
    const uint8_t *relocs_end;
    size_t start;
    size_t code_size;
    uint8_t *base;
    accel_lib_t *lib;

    if (size < 32 || file[0] != 0xC0 || file[1] != 0xC1 || file[2] < ACCEL_VERSION)
        return NULL;
    start = get(file + size - 6, 3);
    code_size = get(file + size - 3, 3);
    if (start < 3 + 2 * ACCEL_EXPORTS || start > size - 6 || code_size < 3 || code_size > size - 6 - start)
        return NULL;
    code = file + start;
    relocs = code + code_size;
    relocs_end = file + size - 6;
    for (uint8_t i = 0; i < ACCEL_EXPORTS; i++)
        if (get(file + 3 + 2 * i, 2) >= code_size)
            return NULL;

    base = accel_loaded(code, get(file + 3 + 2 * ACCEL_CALL, 2), relocs, relocs_end);
    lib = mem_malloc(sizeof *lib);
    if (!lib)
        return NULL;
    lib->own = NULL;
    if (!base)
    {
        /* About 9 KB. Never from the heap: the network needs that more. */
        lib->own = base = usermem_claim(code_size, code_size, &size);
        if (!base)
        {
            mem_free(lib);
            return NULL;
        }
    }
    /* Claiming user RAM, which a full heap also does, moves variables that are not archived. */
    file = file_fn.ti_getdataptr(h);
    code = file + start;
    relocs = code + code_size;
    relocs_end = file + file_fn.ti_getsize(h) - 6;
    if (lib->own)
    {
        memcpy(base, code, code_size);
        for (; relocs + 2 <= relocs_end; relocs += 2)
        {
            size_t at = get(relocs, 2);
            unsigned int address;

            if (at > code_size - 3)
            {
                accel_free(lib);
                return NULL;
            }
            address = get(base + at, 3) + (unsigned int)base;
            memcpy(base + at, &address, 3);
        }
    }
    lib->init = (void *)(base + get(file + 3 + 2 * ACCEL_INIT, 2));
    lib->cleanup = (void *)(base + get(file + 3 + 2 * ACCEL_CLEANUP, 2));
    lib->start = (void *)(base + get(file + 3 + 2 * ACCEL_START, 2));
    lib->take = (void *)(base + get(file + 3 + 2 * ACCEL_TAKE, 2));
    lib->call = (void *)(base + get(file + 3 + 2 * ACCEL_CALL, 2));
    lib->op = (void *)(base + get(file + 3 + 2 * ACCEL_OP, 2));
    lib->features = 0;
    return lib;
}

static bool open_library(void)
{
    uint8_t h;

    if (g_accel)
        return true;
    h = file_fn.ti_open(ACCEL_APPVAR, "r");
    if (!h)
        return false;
    g_accel = accel_load(h);
    file_fn.ti_close(h);
    if (g_accel && g_accel->init() != 0)
    {
        accel_free(g_accel);
        g_accel = NULL;
    }
    if (g_accel)
    {
        uint8_t info[ARMACCEL_INFO_SIZE];

        if (g_accel->op(ARMACCEL_OP_INFO, true, info, sizeof info))
            g_accel->features = info[ARMACCEL_INFO_FEATURES];
    }
    return g_accel != NULL;
}

void lwip_armaccel_open(void)
{
    if (!g_program_off && !(lwip_app_config_get()->flags & LWIP_CFG_NO_ARMACCEL) && open_library())
        lwip_crypto_accel_random();
}

void lwip_armaccel_close(void)
{
    if (!g_accel)
        return;
    lwip_crypto_accel_drop();
    g_accel->cleanup();
    accel_free(g_accel);
    g_accel = NULL;
}

bool lwip_use_armaccel(bool on)
{
    g_program_off = !on;
    /* The user's setting is final: a program can only opt out. */
    if (on && !(lwip_app_config_get()->flags & LWIP_CFG_NO_ARMACCEL))
        /* While stopped, only remember it: lwip_start() clears our variables, and the library's RAM would be lost. */
        return lwip_stack_running() && open_library();
    lwip_armaccel_close();
    return false;
}

bool lwip_armaccel_active(void)
{
    return g_accel != NULL;
}

uint8_t lwip_armaccel_features(void)
{
    return g_accel ? g_accel->features : 0;
}

uint8_t lwip_armaccel_start(uint8_t function, const lwip_armaccel_input_t *inputs, uint8_t count)
{
    return g_accel ? g_accel->start(function, inputs, count) : 0;
}

uint8_t lwip_armaccel_take(uint8_t ticket, const lwip_armaccel_output_t *outputs, uint8_t count)
{
    return g_accel ? g_accel->take(ticket, outputs, count) : ARMACCEL_JOB_LOST;
}

uint8_t lwip_armaccel_call(uint8_t function, const lwip_armaccel_input_t *inputs, uint8_t input_count,
                           const lwip_armaccel_output_t *outputs, uint8_t output_count)
{
    if (!g_accel)
        return ARMACCEL_JOB_NOT_SENT;
    lwip_crypto_accel_settle();
    return g_accel->call(function, inputs, input_count, outputs, output_count);
}
