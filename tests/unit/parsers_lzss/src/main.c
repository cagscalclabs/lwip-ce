#include <ti/screen.h>
#include <ti/getkey.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include <lwip/parsers/lzss.h>
#include <lwip.h>

/* Expected lzss_compress() output, from gen_vectors.py (tools/lzss/lzss.py). */
#include "vectors.h"

#define NV   (sizeof(vecs) / sizeof(vecs[0]))
#define MAXN 6000
#define CAP  (LZSS_COMPRESS_BOUND(MAXN) + 16)

static uint8_t *inbuf, *cbuf, *obuf;

static void show_result(bool ok)
{
    if (ok)
        printf("success");
    else
        printf("failed");
    os_GetKey();
    os_ClrHome();
}

/* ---- deterministic inputs (mirrors gen_vectors.py) ---- */

static const char *words[] = {
    "the", "quick", "brown", "fox", "jumps", "over", "lazy", "dog", "lwip",
    "tcp", "udp", "packet", "socket", "buffer", "window", "offset", "length",
};
static uint32_t lcg_x;
static uint8_t lcg(void)
{
    lcg_x = lcg_x * 1103515245u + 12345u;
    return (uint8_t)(lcg_x >> 16);
}

static void gen(uint8_t kind, size_t n, uint8_t *o)
{
    size_t i = 0;
    switch (kind) {
    case 0:
        memset(o, 0, n);
        break;
    case 1:
        lcg_x = 1;
        while (i < n) {
            const char *w = words[lcg() % 17];
            while (*w && i < n)
                o[i++] = (uint8_t)*w++;
            if (i < n)
                o[i++] = ' ';
        }
        break;
    case 2:
        lcg_x = 2;
        for (; i < n; i++)
            o[i] = lcg();
        break;
    case 3:
        for (; i < n; i++)
            o[i] = (uint8_t)i;
        break;
    case 4:
        for (; i < n; i++)
            o[i] = "abcdefgh"[i & 7];
        break;
    case 5:
        gen(1, n, o);
        lcg_x = 5;
        for (i = 0; i < n; i += 97)
            if (lcg() < 40)
                for (size_t j = i; j < n && j < i + 9; j++)
                    o[j] = lcg();
        break;
    }
}

static uint32_t crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    }
    return ~c;
}

struct sink {
    uint8_t *p;
    size_t len, cap;
    bool clobber;
};

static bool sink_emit(const void *d, size_t n, void *u)
{
    struct sink *s = u;
    if (n > s->cap - s->len)
        return false;
    memcpy(s->p + s->len, d, n);
    s->len += n;
    /* Simulate a callback that runs crypto and clobbers the shared
     * 0xE30800 fast-RAM window, including the encoder's hash heads. */
    if (s->clobber)
        memset((void *)0xE30800, 0x55, 1024);
    return true;
}

/* 1: one-shot output is byte-identical to the host reference and round-trips */
static bool test_oneshot_vectors(void)
{
    for (unsigned i = 0; i < NV; i++) {
        size_t n = vecs[i].n, c, d;
        gen(vecs[i].kind, n, inbuf);
        c = lzss_compress(inbuf, n, cbuf, LZSS_COMPRESS_BOUND(n));
        if (c != vecs[i].clen || crc32(cbuf, c) != vecs[i].crc)
            return false;
        d = lzss_decompress(cbuf, c, obuf, MAXN);
        if (d != n || memcmp(obuf, inbuf, n))
            return false;
    }
    return true;
}

/* 2: exact-fit buffers succeed, one byte short fails cleanly */
static bool test_tight_capacity(void)
{
    for (unsigned i = 0; i < NV; i++) {
        size_t n = vecs[i].n, c = vecs[i].clen;
        gen(vecs[i].kind, n, inbuf);
        if (lzss_compress(inbuf, n, cbuf, c) != c)
            return false;
        if (c && lzss_compress(inbuf, n, obuf, c - 1) != LZSS_ERR)
            return false;
        if (lzss_decompress(cbuf, c, obuf, n) != n)
            return false;
        if (n && lzss_decompress(cbuf, c, obuf, n - 1) != LZSS_ERR)
            return false;
    }
    return true;
}

/* 3: streaming encoder matches one-shot for any split, with the fast window
 *    clobbered inside every callback */
static bool test_stream_encoder(void)
{
    static const size_t pieces[] = {7, 333, 4097};
    static const size_t chunks[] = {64, 1024};
    for (unsigned i = 0; i < NV; i++) {
        size_t n = vecs[i].n, c;
        gen(vecs[i].kind, n, inbuf);
        c = lzss_compress(inbuf, n, cbuf, LZSS_COMPRESS_BOUND(n));
        for (unsigned ci = 0; ci < 2; ci++)
            for (unsigned pi = 0; pi < 3; pi++) {
                lzss_encoder_t *e = lzss_encoder_new(chunks[ci]);
                struct sink s = {obuf, 0, CAP, pi == 1};
                size_t off = 0;
                if (!e)
                    return false;
                while (off < n) {
                    size_t k = n - off < pieces[pi] ? n - off : pieces[pi];
                    if (lzss_encoder_write(e, inbuf + off, k, sink_emit, &s) != LZSS_OK) {
                        lzss_encoder_free(e);
                        return false;
                    }
                    off += k;
                }
                if (lzss_encoder_finish(e, sink_emit, &s) != LZSS_OK) {
                    lzss_encoder_free(e);
                    return false;
                }
                lzss_encoder_free(e);
                if (s.len != c || memcmp(obuf, cbuf, c))
                    return false;
            }
    }
    return true;
}

/* 4: streaming decoder reproduces the input for any split */
static bool test_stream_decoder(void)
{
    static const size_t pieces[] = {1, 5, 100, 3000};
    for (unsigned i = 0; i < NV; i++) {
        size_t n = vecs[i].n, c;
        gen(vecs[i].kind, n, inbuf);
        c = lzss_compress(inbuf, n, cbuf, LZSS_COMPRESS_BOUND(n));
        for (unsigned pi = 0; pi < 4; pi++) {
            lzss_decoder_t *d = lzss_decoder_new(pi & 1 ? 144 : 0);
            struct sink s = {obuf, 0, MAXN, false};
            size_t off = 0;
            if (!d)
                return false;
            while (off < c) {
                size_t k = c - off < pieces[pi] ? c - off : pieces[pi];
                if (lzss_decoder_write(d, cbuf + off, k, sink_emit, &s) != LZSS_OK) {
                    lzss_decoder_free(d);
                    return false;
                }
                off += k;
            }
            if (lzss_decoder_finish(d) != LZSS_OK) {
                lzss_decoder_free(d);
                return false;
            }
            lzss_decoder_free(d);
            if (s.len != n || memcmp(obuf, inbuf, n))
                return false;
        }
    }
    return true;
}

/* 5: malformed streams are rejected (flags MSB first, 1 = match) */
static bool test_malformed(void)
{
    static const uint8_t trunc[] = {0x80, 0x05};            /* match cut short */
    static const uint8_t before[] = {0x80, 0x00, 0x00};     /* distance 1, no output yet */
    static const uint8_t lone[] = {0x00};                   /* flag byte only */
    static const uint8_t ok7[] = {0x40, 'A', 0x00, 0x30};   /* 'A' then copy 6 at distance 1 */
    static const uint8_t far[] = {0x40, 'A', 0x01, 0x00};   /* distance 2 > 1 byte of output */
    struct sink s = {obuf, 0, MAXN, false};
    lzss_decoder_t *d;
    bool ok;

    if (lzss_decompress(trunc, sizeof(trunc), obuf, 100) != LZSS_ERR) return false;
    if (lzss_decompress(before, sizeof(before), obuf, 100) != LZSS_ERR) return false;
    if (lzss_decompress(lone, sizeof(lone), obuf, 100) != LZSS_ERR) return false;
    if (lzss_decompress(ok7, sizeof(ok7), obuf, 100) != 7 || memcmp(obuf, "AAAAAAA", 7)) return false;
    if (lzss_decompress(ok7, sizeof(ok7), obuf, 6) != LZSS_ERR) return false;
    if (lzss_decompress(far, sizeof(far), obuf, 100) != LZSS_ERR) return false;

    d = lzss_decoder_new(0);
    if (!d) return false;
    ok = lzss_decoder_write(d, before, sizeof(before), sink_emit, &s) == LZSS_E_CORRUPT;
    lzss_decoder_finish(d);
    ok = ok && lzss_decoder_write(d, trunc, sizeof(trunc), sink_emit, &s) == LZSS_OK;
    ok = ok && lzss_decoder_finish(d) == LZSS_E_TRUNCATED;
    lzss_decoder_free(d);
    return ok;
}

int main(void)
{
    if (!lwip_start()) return 1;
    os_ClrHome();

    inbuf = malloc(MAXN);
    cbuf = malloc(CAP);
    obuf = malloc(CAP);
    if (!inbuf || !cbuf || !obuf) {
        show_result(false);
        return 1;
    }

    show_result(test_oneshot_vectors());
    show_result(test_tight_capacity());
    show_result(test_stream_encoder());
    show_result(test_stream_decoder());
    show_result(test_malformed());

    free(obuf);
    free(cbuf);
    free(inbuf);
    return 0;
}
