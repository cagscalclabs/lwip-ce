#!/usr/bin/env python3
"""Host regression test for src/drivers/mem.c.

Compiles the production allocator with libc malloc/free behind the
platform callbacks and checks:
  * pool (block allocator) first-fit behaviour against a byte-level model,
    including runs that span bitmap bytes;
  * ring push/pop/peek byte content across wraparound, including the
    conditional-subtraction head/tail arithmetic;
  * used-block accounting after every operation.

Run: python3 tests/host/mem_pool/run.py
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]
source = root / 'src' / 'drivers' / 'mem.c'

PROLOGUE = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ERROR(eid) ((void)0)
#define ERROR_CODE(eid, x) ((void)0)
static void tls_secure_memzero(void *p, size_t n) { memset(p, 0, n); }
#ifndef SIZE_MAX
#define SIZE_MAX ((size_t)-1)
#endif
/* mem.c only needs the allocator-facing pieces of lwip/opt.h and
 * lwip/logging.h; stub those two headers so the host build stays hermetic. */
#define _LWIP_OPT_H_
#define LWIP_DBG_FILE_ID 0
#define LWIP_DBG_MODULE 0
#define LWIP_DEBUGF(debug, message) ((void)0)
'''

TEST = r'''
/* ---- fast xorshift for reproducible alloc/free patterns ---- */
static uint32_t rng_state = 0x12345678u;
static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return rng_state;
}

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
    printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

/* heap_full makes the CRT heap refuse everything, to push allocations into
 * the spill arena. */
static int heap_full;
static void *hw_malloc(size_t n) { return heap_full ? NULL : malloc(n); }
static void hw_free(void *p) { free(p); }
static void *hw_realloc(void *p, size_t n) { return heap_full ? NULL : realloc(p, n); }

/* Byte-level model of the pool bitmap: owned[k] = 1 when block k is used. */
static uint8_t owned[4096];

static void check_pool_model(struct mem_buffer *pool)
{
    uint32_t used = 0;
    for (size_t i = 0; i < pool->u.pool.pool_block_count; i++)
    {
        uint8_t bit = (uint8_t)((pool->u.pool.pool_bitmap[i >> 3] >> (i & 7u)) & 1u);
        CHECK(bit == owned[i]);
        used += bit;
    }
    CHECK(pool->u.pool.pool_used_blocks == used);
}

static void test_pool(void)
{
    /* 64-byte blocks, 4096 bytes => 64 blocks, bitmap spans 8 bytes. */
    struct mem_buffer *pool = mem_buffer_create(MEM_BUFFER_POOL, 4096, 4096, 64,
                                                BUFFER_LOCK_SIZE);
    CHECK(pool != NULL);
    if (!pool)
    {
        return;
    }
    memset(owned, 0, sizeof(owned));

    void *live[64];
    size_t live_blocks[64];
    size_t live_count = 0;

    for (unsigned iter = 0; iter < 4000; iter++)
    {
        uint32_t r = rnd();

        if ((r & 1u) || live_count == 0)
        {
            size_t blocks = 1 + (r >> 8) % 6;
            size_t bytes = blocks * 64 - 1 - (r >> 16) % 3;
            void *p = mem_buffer_malloc(pool, bytes);

            size_t expect_blocks = (bytes + 2 + 63) / 64;
            if (p == NULL)
            {
                /* Model must agree: no such run of free blocks exists. */
                size_t run = 0, best = 0;
                for (size_t i = 0; i < pool->u.pool.pool_block_count; i++)
                {
                    run = owned[i] ? 0 : run + 1;
                    if (run > best) best = run;
                }
                CHECK(best < expect_blocks);
                continue;
            }
            size_t off = (size_t)((uint8_t *)p - pool->buf) - 2;
            CHECK(off % 64 == 0);
            size_t start = off / 64;
            CHECK(start + expect_blocks <= pool->u.pool.pool_block_count);
            /* First-fit invariant: no free run long enough exists before
             * the chosen start. A shorter free run may be skipped. */
            for (size_t s0 = 0; s0 < start; s0++)
            {
                size_t run = 0;
                for (size_t j = s0; j < pool->u.pool.pool_block_count && !owned[j]; j++)
                {
                    run++;
                }
                CHECK(run < expect_blocks);
            }
            for (size_t i = start; i < start + expect_blocks; i++)
            {
                CHECK(!owned[i]);
                owned[i] = 1;
            }
            CHECK(*(uint16_t *)((uint8_t *)p - 2) == expect_blocks);
            live[live_count] = p;
            live_blocks[live_count] = start;
            live_count++;
        }
        else
        {
            size_t idx = (r >> 8) % live_count;
            void *p = live[idx];
            size_t start = live_blocks[idx];
            uint16_t blocks = *(uint16_t *)((uint8_t *)p - 2);
            for (size_t i = start; i < start + blocks; i++)
            {
                owned[i] = 0;
            }
            mem_buffer_free(pool, p);
            live[idx] = live[live_count - 1];
            live_blocks[idx] = live_blocks[live_count - 1];
            live_count--;
        }
        check_pool_model(pool);
    }

    while (live_count)
    {
        live_count--;
        void *p = live[live_count];
        size_t start = live_blocks[live_count];
        uint16_t blocks = *(uint16_t *)((uint8_t *)p - 2);
        for (size_t i = start; i < start + blocks; i++)
        {
            owned[i] = 0;
        }
        mem_buffer_free(pool, p);
    }
    check_pool_model(pool);
    mem_buffer_destroy(pool);
}

static void test_ring(void)
{
    struct mem_buffer *ring = mem_buffer_create(MEM_BUFFER_RING, 256, 256,
                                                256, BUFFER_LOCK_SIZE);
    CHECK(ring != NULL);
    if (!ring)
    {
        return;
    }

    uint8_t model[256];
    size_t mhead = 0, mlen = 0;
    uint8_t in[40], out[40];

    for (unsigned iter = 0; iter < 3000; iter++)
    {
        uint32_t r = rnd();
        if ((r & 1u) || mlen == 255)
        {
            size_t len = 1 + (r >> 8) % 37;
            if (len > 256 - mlen)
            {
                len = 256 - mlen;
            }
            if (len == 0)
            {
                continue;
            }
            for (size_t i = 0; i < len; i++)
            {
                in[i] = (uint8_t)rnd();
            }
            CHECK(mem_buffer_push(ring, in, len));
            for (size_t i = 0; i < len; i++)
            {
                model[(mhead + mlen + i) % 256] = in[i];
            }
            mlen += len;
        }
        else
        {
            size_t len = 1 + (r >> 8) % 37;
            if (len > mlen)
            {
                len = mlen;
            }
            if (len == 0)
            {
                continue;
            }
            CHECK(mem_buffer_pop(ring, out, len) == len);
            for (size_t i = 0; i < len; i++)
            {
                CHECK(out[i] == model[(mhead + i) % 256]);
            }
            mhead = (mhead + len) % 256;
            mlen -= len;
        }
        CHECK(ring->u.ring.len == mlen);
        CHECK(ring->u.ring.head == mhead);
        if (mlen)
        {
            size_t off = (r >> 20) % mlen;
            size_t len = 1 + (r >> 24) % (mlen - off);
            uint8_t peek[256];
            CHECK(mem_buffer_peek(ring, off, peek, len));
            for (size_t i = 0; i < len; i++)
            {
                CHECK(peek[i] == model[(mhead + off + i) % 256]);
            }
        }
    }

    mem_buffer_destroy(ring);
}

static uint8_t spill_buf[4096];

static int in_spill_buf(const void *p)
{
    return (const uint8_t *)p >= spill_buf &&
           (const uint8_t *)p < spill_buf + sizeof(spill_buf);
}

static int filled(const uint8_t *p, size_t n, uint8_t v)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != v)
            return 0;
    return 1;
}

static void test_spill(void)
{
    struct mem_accounting_stats st;
    size_t base_total, spill;

    CHECK(mem_get_stats(&st));
    base_total = st.total_heap;
    CHECK(mem_spill_size() == 0);
    CHECK(mem_detach_spill());              /* nothing attached: no-op */
    CHECK(!mem_attach_spill(spill_buf, 8)); /* too small */

    CHECK(mem_attach_spill(spill_buf, sizeof(spill_buf)));
    spill = mem_spill_size();
    CHECK(spill > 0 && spill <= sizeof(spill_buf));
    CHECK(!mem_attach_spill(spill_buf, sizeof(spill_buf))); /* already */
    CHECK(mem_get_stats(&st) && st.total_heap == base_total + spill);

    /* The cap set later keeps the spill on top. */
    CHECK(mem_set_max_heap(base_total));
    CHECK(mem_get_stats(&st) && st.total_heap == base_total + spill);

    /* Heap first. */
    uint8_t *h = mem_request(100);
    CHECK(h && !in_spill_buf(h));
    memset(h, 0xA5, 100);

    /* Heap full: new blocks land in the spill arena. */
    heap_full = 1;
    uint8_t *a = mem_request(500);
    CHECK(a && in_spill_buf(a));
    memset(a, 0x5A, 500);

    /* A heap block that can't grow on the heap moves into the arena. */
    uint8_t *h2 = mem_resize(h, 1000);
    CHECK(h2 && in_spill_buf(h2) && filled(h2, 100, 0xA5));

    /* Spill block grows within the arena, content kept. */
    uint8_t *a2 = mem_resize(a, 1500);
    CHECK(a2 && in_spill_buf(a2) && filled(a2, 500, 0x5A));

    /* Arena exhausted: fails cleanly. */
    CHECK(mem_request(3000) == NULL);

    /* Heap back: a spill block that can't grow in place moves out. */
    heap_full = 0;
    uint8_t *a3 = mem_resize(a2, 3500);
    CHECK(a3 && !in_spill_buf(a3) && filled(a3, 500, 0x5A));

    /* Detach refuses while anything lives in the arena. */
    CHECK(!mem_detach_spill());
    mem_release(h2);
    CHECK(mem_detach_spill());
    CHECK(mem_spill_size() == 0);
    CHECK(mem_get_stats(&st) && st.total_heap == base_total);
    CHECK(st.user_reserved == 3500 + sizeof(struct mem_direct_header));
    mem_release(a3);
    CHECK(mem_get_stats(&st) && st.user_reserved == 0);

    /* Reattach works after a detach. */
    CHECK(mem_attach_spill(spill_buf, sizeof(spill_buf)));
    CHECK(mem_detach_spill());
}

static int provider_calls;
static int provider_ok = 1;
static bool provider(void)
{
    provider_calls++;
    return provider_ok && mem_attach_spill(spill_buf, sizeof(spill_buf));
}

static void test_spill_lazy(void)
{
    struct mem_accounting_stats st;

    mem_set_spill_provider(provider);

    /* Room on the heap: the provider is never asked. */
    uint8_t *h = mem_request(64);
    CHECK(h && provider_calls == 0 && mem_spill_size() == 0);

    /* CRT heap out of memory: claimed on the spot, the block lands in it. */
    heap_full = 1;
    uint8_t *a = mem_request(256);
    CHECK(provider_calls == 1 && mem_spill_size() > 0);
    CHECK(a && in_spill_buf(a));
    heap_full = 0;
    mem_release(a);
    mem_release(h);
    CHECK(mem_detach_spill());

    /* Cap reached (CRT still has room): the claim raises the cap and the
     * same request then succeeds. */
    CHECK(mem_get_stats(&st));
    size_t room = st.heap_limit - st.heap_used - st.user_reserved;
    uint8_t *big = mem_request(room - sizeof(struct mem_direct_header));
    CHECK(big && provider_calls == 1);
    uint8_t *over = mem_request(1024);
    CHECK(over && provider_calls == 2 && mem_spill_size() > 0);
    mem_release(over);
    mem_release(big);
    CHECK(mem_detach_spill());

    /* A provider that fails is asked only once until reset. */
    provider_ok = 0;
    heap_full = 1;
    CHECK(mem_request(100) == NULL);
    CHECK(mem_request(100) == NULL);
    CHECK(provider_calls == 3);
    mem_set_spill_provider(provider);       /* reset */
    CHECK(mem_request(100) == NULL && provider_calls == 4);
    heap_full = 0;
    mem_set_spill_provider(NULL);
}

int main(void)
{
    if (!mem_init_dynamic(64 * 1024, hw_malloc, hw_free, hw_realloc))
    {
        printf("FAIL mem_init_dynamic\n");
        return 1;
    }
    test_pool();
    test_ring();
    test_spill();
    test_spill_lazy();
    if (failures)
    {
        printf("mem allocator tests FAILED (%d)\n", failures);
        return 1;
    }
    printf("mem allocator tests passed\n");
    return 0;
}
'''


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="mem_pool_") as td:
        src = Path(td) / "test.c"
        exe = Path(td) / "test"
        body = source.read_text()
        body = body.replace('#include "lwip/opt.h"', '')
        body = body.replace('#include "lwip/debug.h"', '')
        body = body.replace('#include "lwip/logging.h"', '')
        src.write_text(PROLOGUE + body + TEST)
        cmd = ["cc", "-std=c11", "-O1", "-g", "-Wall", "-Wextra",
               "-Wno-unused-parameter", "-Wno-unused-variable",
               "-Wno-unused-but-set-variable",
               f"-I{root / 'src'}", f"-I{root / 'src' / 'drivers'}",
               f"-I{root / 'src' / 'include'}", f"-I{root / 'src' / 'tls' / 'includes'}",
               "-DSIZE_MAX=((size_t)-1)", str(src), "-o", str(exe)]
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
