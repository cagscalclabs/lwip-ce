#!/usr/bin/env python3
"""Host regression test for log rotation in src/core/log_file.c.

Compiles the production logger against an in-memory appvar store (standing
in for the fileioc import table) and a stand-in lzss_compress(), then checks:
  * a full active log becomes one archived slot with the compressed-slot
    header, and the active log is removed;
  * a log that doesn't shrink is stored as plain text;
  * the oldest slots are deleted while the archive exceeds the byte budget,
    always keeping the newest slot;
  * the ring wraps at LWIP_LOG_RING_SLOTS slot names;
  * a ring written before the budget (ring size = old slot count 1-9) is
    migrated, keeping its newest run of slots;
  * too little free RAM leaves the active log untouched;
  * the normal staging path (log_stage_text -> flush) rotates on its own.

The real compressor is eZ80 assembly and is covered by the calculator unit
test tests/unit/parsers_lzss; here it is replaced by a deterministic stand-in
that keeps every fourth byte, so sizes are predictable.

Run: python3 tests/host/log_rotation/run.py
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]
source = root / 'src' / 'core' / 'log_file.c'

PROLOGUE = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- platform stubs replacing the headers stripped from log_file.c ---- */
static size_t g_free_ram = 1u << 20;
static size_t os_MemChk(void **free_start) { (void)free_start; return g_free_ram; }
static uint32_t rtc_tod_seconds(void) { return 12u * 3600u; }
static void rtc_tod_format(uint32_t tod, char out[9]) { (void)tod; memcpy(out, "12:00:00", 9); }
static void *mem_malloc(size_t n) { return malloc(n); }
static void mem_free(void *p) { free(p); }
static void boot_GetDate(uint8_t *d, uint8_t *m, uint16_t *y) { *d = 2; *m = 12; *y = 2026; }
#define LWIP_CE_VERSION_STRING "test"

/* In-memory appvar store. */
#define VARS 128
struct var { char name[9]; uint8_t *data; size_t size; bool used, archived; };
static struct var vars[VARS];
struct handle { int var; size_t off; bool used; };
static struct handle handles[8];

static int var_find(const char *name)
{
    for (int i = 0; i < VARS; i++)
        if (vars[i].used && !strcmp(vars[i].name, name))
            return i;
    return -1;
}
static int var_new(const char *name)
{
    for (int i = 0; i < VARS; i++)
        if (!vars[i].used) {
            memset(&vars[i], 0, sizeof vars[i]);
            vars[i].used = true;
            snprintf(vars[i].name, 9, "%s", name);
            vars[i].data = calloc(1, 65536);
            return i;
        }
    return -1;
}
static int f_delete(const char *name)
{
    int v = var_find(name);
    if (v < 0) return 0;
    free(vars[v].data);
    vars[v].used = false;
    return 1;
}
static uint8_t f_open(const char *name, const char *mode)
{
    int v = var_find(name);
    if (mode[0] == 'w') { if (v >= 0) f_delete(name); v = var_new(name); }
    if (v < 0) return 0;
    if (mode[0] != 'r' || mode[1] == '+') vars[v].archived = false;
    for (int h = 0; h < 8; h++)
        if (!handles[h].used) { handles[h] = (struct handle){v, 0, true}; return (uint8_t)(h + 1); }
    return 0;
}
static int f_close(uint8_t h) { handles[h - 1].used = false; return 1; }
static size_t f_write(const void *p, size_t sz, size_t n, uint8_t h)
{
    struct handle *hd = &handles[h - 1]; struct var *v = &vars[hd->var];
    memcpy(v->data + hd->off, p, sz * n); hd->off += sz * n;
    if (hd->off > v->size) v->size = hd->off;
    return n;
}
static size_t f_read(void *p, size_t sz, size_t n, uint8_t h)
{
    struct handle *hd = &handles[h - 1]; struct var *v = &vars[hd->var];
    size_t len = sz * n; if (len > v->size - hd->off) len = v->size - hd->off;
    memcpy(p, v->data + hd->off, len); hd->off += len;
    return sz ? len / sz : 0;
}
static uint16_t f_getsize(uint8_t h) { return (uint16_t)vars[handles[h - 1].var].size; }
static int f_seek(int off, unsigned int origin, uint8_t h)
{
    struct handle *hd = &handles[h - 1];
    hd->off = origin == SEEK_END ? vars[hd->var].size + off : (size_t)off;
    return 0;
}
/* Like fileioc's ti_Resize, a resize does not keep the contents. */
static int f_resize(size_t n, uint8_t h)
{
    struct var *v = &vars[handles[h - 1].var];
    memset(v->data, 0xA5, 65536);
    v->size = n; handles[h - 1].off = 0;
    return (int)n;
}
static int f_setarchive(uint8_t on, uint8_t h) { vars[handles[h - 1].var].archived = on; return 1; }
static void *f_getdataptr(uint8_t h) { struct handle *hd = &handles[h - 1]; return vars[hd->var].data + hd->off; }
static uint8_t f_rename(const char *a, const char *b)
{
    int v = var_find(a); if (v < 0 || var_find(b) >= 0) return 0;
    snprintf(vars[v].name, 9, "%s", b); vars[v].archived = false; return 1;
}
static struct {
    uint8_t (*ti_open)(const char *, const char *);
    int (*ti_close)(uint8_t);
    size_t (*ti_write)(const void *, size_t, size_t, uint8_t);
    size_t (*ti_read)(void *, size_t, size_t, uint8_t);
    uint16_t (*ti_getsize)(uint8_t);
    int (*ti_seek)(int, unsigned int, uint8_t);
    int (*ti_resize)(size_t, uint8_t);
    int (*ti_setarchivestatus)(uint8_t, uint8_t);
    int (*ti_delete)(const char *);
    void *(*ti_getdataptr)(uint8_t);
    uint8_t (*ti_rename)(const char *, const char *);
} file_fn = { f_open, f_close, f_write, f_read, f_getsize, f_seek, f_resize,
              f_setarchive, f_delete, f_getdataptr, f_rename };

/* Stand-in compressor: every fourth byte; inputs starting with 'R' "don't
 * compress". Same contract as lzss_compress(). */
#include "parsers/lzss.h"
size_t lzss_compress(const void *src, size_t n, void *dst, size_t cap)
{
    const uint8_t *s = src; uint8_t *d = dst; size_t o = 0;
    if (n && s[0] == 'R') return LZSS_ERR;
    for (size_t i = 0; i < n; i += 4) { if (o == cap) return LZSS_ERR; d[o++] = s[i]; }
    return o;
}

/* Event plumbing used by log_file.c. */
#include "lwip/logging.h"
static lwip_event_fn g_cb;
void lwip_set_event_cb(lwip_event_fn f) { g_cb = f; }
lwip_event_fn lwip_get_event_cb(void) { return g_cb; }
const char *lwip_debug_module_name(uint16_t m) { (void)m; return "mod"; }
const char *lwip_debug_file_name(uint8_t f) { (void)f; return "file.c"; }
const char *lwip_debug_state_change_name(uint16_t e) { (void)e; return "state"; }
const struct lwip_traceback_entry *lwip_traceback_at(size_t i) { (void)i; return NULL; }
size_t lwip_traceback_copy(struct lwip_traceback_entry *d, size_t c) { (void)d; (void)c; return 0; }
void lwip_event_emit_code(uint8_t module, uint8_t kind, uint32_t loc, uint16_t extra, uint16_t eid) {}
'''

TEST = r'''
static int failures;
#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void reset_store(void)
{
    for (int i = 0; i < VARS; i++) if (vars[i].used) { free(vars[i].data); vars[i].used = false; }
    memset(handles, 0, sizeof handles);
    g_free_ram = 1u << 20;
}

static void make_active(char fill, uint16_t size)
{
    uint8_t h = f_open(LWIP_LOG_APPVAR, "w");
    struct var *v = &vars[handles[h - 1].var];
    for (uint16_t i = 0; i < size; i++) v->data[i] = (uint8_t)(i % 7 ? fill : '\n');
    v->size = size;
    f_close(h);
}

static struct var *var_named(const char *name) { int v = var_find(name); return v < 0 ? NULL : &vars[v]; }
static struct var *slot(uint8_t idx) { char n[9]; slot_name(idx, n); return var_named(n); }

static void meta(uint8_t out[4])
{
    struct var *m = var_named(LWIP_LOG_META_APPVAR);
    memset(out, 0, 4);
    if (m) memcpy(out, m->data, 4);
}

static void put_meta(uint8_t head, uint8_t count, uint8_t ring)
{
    uint8_t h = f_open(LWIP_LOG_META_APPVAR, "w");
    uint8_t b[4] = {head, count, ring, 0};
    f_write(b, 1, 4, h); f_setarchive(1, h); f_close(h);
}

static void put_slot(uint8_t idx, char fill)
{
    char n[9]; slot_name(idx, n);
    uint8_t h = f_open(n, "w");
    uint8_t buf[100]; memset(buf, fill, sizeof buf);
    f_write(buf, 1, sizeof buf, h); f_setarchive(1, h); f_close(h);
}

#define FULL LWIP_CFG_LOG_FILE_MAX_BYTES
#define CSLOT (LWIP_LOG_SLOT_HDR_LEN + FULL / 4)   /* one stand-in compressed slot */

static void test_one_rotation(void)
{
    uint8_t m[4];
    reset_store();
    g_budget = 32u * 1024u;
    make_active('a', FULL);
    CHECK(log_rotate(FULL));
    CHECK(var_named(LWIP_LOG_APPVAR) == NULL);
    struct var *s = slot(0);
    CHECK(s && s->archived && s->size == CSLOT);
    CHECK(s && !memcmp(s->data, LWIP_LOG_SLOT_MAGIC, LWIP_LOG_SLOT_MAGIC_LEN));
    CHECK(s && (s->data[4] | s->data[5] << 8) == FULL);
    CHECK(s && s->data[LWIP_LOG_SLOT_HDR_LEN] == '\n' && s->data[LWIP_LOG_SLOT_HDR_LEN + 1] == 'a');
    CHECK(var_named("lwIPLgTM") == NULL);
    meta(m);
    CHECK(m[0] == 0 && m[1] == 1 && m[2] == LWIP_LOG_RING_SLOTS);
}

static void test_raw_fallback(void)
{
    reset_store();
    g_budget = 240u * 1024u;
    make_active('R', FULL);
    vars[var_find(LWIP_LOG_APPVAR)].data[0] = 'R';
    CHECK(log_rotate(FULL));
    struct var *s = slot(0);
    CHECK(s && s->size == FULL && s->data[0] == 'R' && s->archived);
}

static void test_budget(void)
{
    uint8_t m[4];
    reset_store();
    g_budget = 32u * 1024u;             /* 7 stand-in slots fit, 8 don't */
    for (int i = 0; i < 12; i++) { make_active('b', FULL); CHECK(log_rotate(FULL)); }
    meta(m);
    CHECK(m[1] == 7 && m[0] == 5);      /* slots 5..11 */
    CHECK(slot(4) == NULL && slot(5) && slot(11));
    uint32_t total = 0;
    for (int i = 0; i < m[1]; i++) total += slot((uint8_t)(m[0] + i))->size;
    CHECK(total <= g_budget);

    /* A budget smaller than one slot still keeps the newest. */
    g_budget = 1024u;
    make_active('c', FULL);
    CHECK(log_rotate(FULL));
    meta(m);
    CHECK(m[1] == 1 && m[0] == 12 && slot(12));
}

static void test_ring_wrap(void)
{
    uint8_t m[4];
    reset_store();
    g_budget = 240u * 1024u;
    for (int i = 0; i < (int)LWIP_LOG_RING_SLOTS + 5; i++) { make_active('d', 64); CHECK(log_rotate(64)); }
    meta(m);
    CHECK(m[1] == LWIP_LOG_RING_SLOTS && m[0] == 5);
    CHECK(slot(4) && slot(5));          /* index 4 is the newest, 5 the oldest */
}

static void test_migration(void)
{
    uint8_t m[4];
    /* Old ring of 2 slots that had wrapped: slot 1 older, slot 0 newer. */
    reset_store();
    g_budget = 240u * 1024u;
    put_slot(1, 'o'); put_slot(0, 'n'); put_meta(1, 2, 2);
    make_active('e', FULL);
    CHECK(log_rotate(FULL));
    meta(m);
    CHECK(m[0] == 0 && m[1] == 2 && m[2] == LWIP_LOG_RING_SLOTS);
    CHECK(slot(0) && slot(0)->data[0] == 'n');
    CHECK(slot(1) && !memcmp(slot(1)->data, LWIP_LOG_SLOT_MAGIC, 4));

    /* Old ring of 9 that had not wrapped keeps every slot. */
    reset_store();
    put_slot(0, 'x'); put_slot(1, 'y'); put_meta(0, 2, 9);
    make_active('f', FULL);
    CHECK(log_rotate(FULL));
    meta(m);
    CHECK(m[0] == 0 && m[1] == 3 && slot(0) && slot(1) && slot(2));
}

static void test_low_ram(void)
{
    uint8_t m[4];
    reset_store();
    make_active('g', FULL);
    g_free_ram = FULL;                  /* below active + header + margin */
    CHECK(!log_rotate(FULL));
    CHECK(var_named(LWIP_LOG_APPVAR) && var_named(LWIP_LOG_APPVAR)->size == FULL);
    CHECK(slot(0) == NULL);
    meta(m);
    CHECK(m[1] == 0);
}

static void test_staging_path(void)
{
    uint8_t m[4];
    char line[64];
    reset_store();
    CHECK(lwip_log_file_start(16));
    for (int i = 0; i < 2000; i++) {
        int n = snprintf(line, sizeof line, "12:00:00 EVT: line %05d padding padding\n", i);
        log_stage_text(line, (size_t)n);
    }
    lwip_log_file_stop();
    meta(m);
    /* ~88 KiB of lines = 5 rotations; a 16 KiB budget holds 3 stand-in
     * slots (3 * 4102 bytes), so slots 2..4 remain. */
    CHECK(m[0] == 2 && m[1] == 3 && m[2] == LWIP_LOG_RING_SLOTS && m[3] == 0);
    CHECK(slot(1) == NULL && slot(4) && !memcmp(slot(4)->data, LWIP_LOG_SLOT_MAGIC, 4));
    CHECK(var_named(LWIP_LOG_APPVAR) && var_named(LWIP_LOG_APPVAR)->size < FULL);
}

int main(void)
{
    test_one_rotation();
    test_raw_fallback();
    test_budget();
    test_ring_wrap();
    test_migration();
    test_low_ram();
    test_staging_path();
    if (failures) {
        printf("log rotation tests FAILED (%d)\n", failures);
        return 1;
    }
    printf("log rotation tests passed\n");
    return 0;
}
'''

STRIP = (
    '#include <sys/rtc.h>',
    '#include <ti/vars.h> /* os_MemChk */',
    '#include "lwip/mem.h"',
    '#include "../lwIP.h"',
    '#include "../lwip-imports.h"',
    '#include "../drivers/rtc_tod.h"',
    '#include "../parsers/lzss.h"',
)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="log_rotation_") as td:
        src = Path(td) / "test.c"
        exe = Path(td) / "test"
        body = source.read_text()
        for line in STRIP:
            if line not in body:
                print(f"log_file.c no longer contains: {line}")
                return 1
            body = body.replace(line, '')
        src.write_text(PROLOGUE + body + TEST)
        cmd = ["cc", "-std=c11", "-O1", "-g", "-Wall", "-Wextra",
               "-Wno-unused-parameter", "-Wno-unused-function",
               f"-I{root / 'src'}", f"-I{root / 'src' / 'include'}",
               str(src), "-o", str(exe)]
        build = subprocess.run(cmd, capture_output=True, text=True)
        if build.returncode != 0:
            print(build.stdout)
            print(build.stderr)
            return 1
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        print(run.stdout, end="")
        if run.returncode != 0:
            print(run.stderr, end="")
        return run.returncode


if __name__ == "__main__":
    raise SystemExit(main())
