#include <ti/screen.h>
#include <ti/getkey.h>
#include <fileioc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <lwip/parsers/lzss.h>
#include <lwip.h>

/* Forces a real log rotation through the installed library: with file
 * logging enabled, pre-fill lwIPLog to just under the 16 KiB cap. lwip_start()
 * stages its Session Start line and lwip_service_events() flushes it, which
 * fills the log and rotates it into a compressed archive slot. (The flush is
 * explicit because lwip_stop() only tears down a stack whose network was
 * brought up.) */

#define LOG_CAP    16384u
#define PREFILL    16330u
#define SLOT_HDR   6u

/* Kept off the BSS: lwip_start() needs the program's heap (24 KiB floor). */
static const char line[] = "12:00:00 EVT: link-up mod en0 rotation test line\n";
#define LINE_LEN (sizeof line - 1)
static uint8_t saved_cfg[128];
static size_t saved_cfg_len;

static void show_result(bool ok)
{
    printf(ok ? "success" : "failed");
    os_GetKey();
    os_ClrHome();
}

static bool write_var(const char *name, const void *data, size_t len, bool archive)
{
    uint8_t h;
    ti_Delete(name);
    if (!(h = ti_Open(name, "w")))
        return false;
    bool ok = ti_Write(data, len, 1, h) == 1;
    if (archive)
        ti_SetArchiveStatus(true, h);
    ti_Close(h);
    return ok;
}

static void clear_logs(void)
{
    char name[9];
    ti_Delete("lwIPLog");
    ti_Delete("lwIPLgMD");
    for (unsigned i = 0; i < 100; i++) {
        snprintf(name, sizeof name, "lwIPLg%02u", i);
        ti_Delete(name);
    }
}

/* lwIPCFG with file logging on and a 16 KiB archive budget (tagged format,
 * src/core/app_config.c: id 8 = file log enabled, id 16 = archive KiB). */
static bool enable_file_log(void)
{
    static const uint8_t cfg[] = {
        'L', 'W', 'C', 'F', 1, 8, 6, 0,
        8, 1, 1,
        16, 1, 16,
    };
    uint8_t h = ti_Open("lwIPCFG", "r");
    if (h) {
        saved_cfg_len = ti_GetSize(h);
        if (saved_cfg_len > sizeof saved_cfg)
            saved_cfg_len = 0;
        else
            ti_Read(saved_cfg, saved_cfg_len, 1, h);
        ti_Close(h);
    }
    return write_var("lwIPCFG", cfg, sizeof cfg, true);
}

static void restore_cfg(void)
{
    if (saved_cfg_len)
        write_var("lwIPCFG", saved_cfg, saved_cfg_len, true);
    else
        ti_Delete("lwIPCFG");
}

static bool write_prefill(void)
{
    uint8_t h;
    size_t left = PREFILL;
    ti_Delete("lwIPLog");
    if (!(h = ti_Open("lwIPLog", "w")))
        return false;
    while (left) {
        size_t n = left < LINE_LEN ? left : LINE_LEN;
        if (ti_Write(line, n, 1, h) != 1)
            break;
        left -= n;
    }
    ti_Close(h);
    return left == 0;
}

static bool matches_prefill(const uint8_t *p)
{
    for (unsigned i = 0; i < PREFILL; i++)
        if (p[i] != (uint8_t)line[i % LINE_LEN])
            return false;
    return true;
}

/* 1: a full active log rotates into a compressed, archived slot whose
 *    contents decompress to exactly the first 16 KiB of the log */
static bool test_rotation(void)
{
    uint8_t *out;
    uint8_t h;
    const uint8_t *slot;
    uint16_t size;
    bool ok;

    clear_logs();
    if (!enable_file_log() || !write_prefill())
        return false;

    if (!lwip_start())
        return false;
    lwip_service_events();
    lwip_stop();

    out = malloc(LOG_CAP);
    h = ti_Open("lwIPLg00", "r");
    if (!h || !out) {
        free(out);
        return false;
    }
    size = ti_GetSize(h);
    slot = ti_GetDataPtr(h);
    ok = ti_IsArchived(h) && size > SLOT_HDR && size < LOG_CAP / 2 &&
         !memcmp(slot, "\x1BLZ\x01", 4) &&
         (slot[4] | (slot[5] << 8)) == LOG_CAP &&
         lzss_decompress(slot + SLOT_HDR, size - SLOT_HDR, out, LOG_CAP) == LOG_CAP &&
         matches_prefill(out) &&
         /* then the start of "HH:MM:SS INFO: Session Start: ..." */
         out[PREFILL + 2] == ':' && out[PREFILL + 5] == ':' &&
         !memcmp(out + PREFILL + 8, " INFO: Session Start", 20);
    ti_Close(h);
    free(out);
    return ok;
}

/* 2: the rest of the flushed text starts a fresh active log, the ring
 *    metadata records one slot in a 100-slot ring, and no scratch appvar is
 *    left behind */
static bool test_ring_state(void)
{
    uint8_t h, meta[4];
    bool ok;

    h = ti_Open("lwIPLog", "r");
    ok = h && ti_GetSize(h) > 0 && ti_GetSize(h) < 256;
    if (h)
        ti_Close(h);
    h = ti_Open("lwIPLgMD", "r");
    ok = ok && h && ti_Read(meta, 4, 1, h) == 1 &&
         meta[0] == 0 && meta[1] == 1 && meta[2] == 100;
    if (h)
        ti_Close(h);
    h = ti_Open("lwIPLgTM", "r");
    ok = ok && !h;
    if (h)
        ti_Close(h);
    clear_logs();
    restore_cfg();
    return ok;
}

int main(void)
{
    os_ClrHome();
    show_result(test_rotation());
    show_result(test_ring_state());
    return 0;
}
