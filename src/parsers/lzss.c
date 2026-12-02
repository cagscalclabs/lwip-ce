/**
 * @file lzss.c
 * @brief LZSS one-shot and streaming wrappers around the eZ80 cores (lzss.s)
 * @author Anthony Cagliano
 * @author Claude Code
 */

#include "lzss.h"
#include "lwip/mem.h"
#include <string.h>
#include <stddef.h>

/* ---- core interface (layouts are mirrored by the offsets in lzss.s) ---- */

typedef struct {
    uint8_t *cur;        /* next input byte to encode */
    uint8_t *end;        /* end of available input */
    uint8_t *out;        /* next output byte */
    uint8_t *flagp;      /* flag byte of the current group */
    uint8_t *out_lim;    /* a new group is refused past this address */
    uint8_t *fast_end;   /* core scratch */
    uint8_t *safe;       /* core scratch */
    uint8_t flagacc;     /* sentinel accumulator; 0x01 = empty group */
    uint8_t final;       /* encode to the end with a short lookahead */
    uint8_t cnt;         /* core scratch */
    uint8_t rem;         /* core scratch */
} lzss_enc_core_t;

typedef struct {
    const uint8_t *src;
    const uint8_t *src_end;
    uint8_t *dst;
    uint8_t *dst_end;
    const uint8_t *floor;    /* oldest byte a match may copy from */
    uint8_t flags;           /* 0x80 = at a group boundary */
} lzss_dec_core_t;

_Static_assert(offsetof(lzss_enc_core_t, out_lim) == 12, "lzss.s ENC_OUT_LIM");
_Static_assert(offsetof(lzss_enc_core_t, flagacc) == 21, "lzss.s ENC_FLAGACC");
_Static_assert(offsetof(lzss_enc_core_t, rem) == 24, "lzss.s ENC_REM");
_Static_assert(offsetof(lzss_dec_core_t, floor) == 12, "lzss.s DEC_FLOOR");
_Static_assert(offsetof(lzss_dec_core_t, flags) == 15, "lzss.s DEC_FLAGS");

int8_t lzss_enc_core(lzss_enc_core_t *s);
int8_t lzss_dec_core(lzss_dec_core_t *s);

/* Encoder hash heads in fast RAM: low-byte plane then high-byte plane. */
#define LZ_TAB       ((uint8_t *)0xE30A00)
#define LZ_TAB_BYTES 512

/* A group needs at most 1 flag byte + 8 two-byte matches. */
#define LZ_GROUP_MAX 17
/* A group's worth of matches writes at most 8 * 18 bytes. */
#define LZ_GROUP_OUT 144

#define LZ_FLAGS_EMPTY 0x01  /* encoder: sentinel only, no tokens yet */
#define LZ_FLAGS_START 0x80  /* decoder: at a group boundary */

#define LZ_DEFAULT_CHUNK 1024
#define LZ_MIN_CHUNK     64
#define LZ_MAX_CHUNK     16384

/* Seed every head so its distance from `base` is 4097: out of range, so no
 * candidate is taken before a position is actually recorded. Heads hold
 * (position + 2), matching what the core stores. */
static void tab_seed(uint8_t *tab, const void *base)
{
    uint16_t v = (uint16_t)(uintptr_t)base + 2 - (LZSS_WINDOW_SIZE + 1);
    memset(tab, v & 0xFF, 256);
    memset(tab + 256, v >> 8, 256);
}

/* The window moved down by k bytes: move every recorded position with it. */
static void tab_shift(uint8_t *tab, size_t k)
{
    uint16_t kk = (uint16_t)k;
    for (unsigned i = 0; i < 256; i++) {
        uint16_t v = (uint16_t)(tab[i] | (tab[i + 256] << 8)) - kk;
        tab[i] = (uint8_t)v;
        tab[i + 256] = (uint8_t)(v >> 8);
    }
}

/* Write the final (partial) flag byte; returns the end of the stream. An
 * empty group gives back its reserved flag byte. */
static uint8_t *enc_close_group(lzss_enc_core_t *s)
{
    uint8_t a = s->flagacc;
    if (a == LZ_FLAGS_EMPTY)
        return s->flagp;
    /* Tokens sit below the sentinel, first token highest: shift the
     * sentinel out the top so the first token lands in bit 7. */
    while (!(a & 0x80))
        a <<= 1;
    *s->flagp = (uint8_t)(a << 1);
    return s->out;
}

/* ------------------------------ one-shot ------------------------------ */

size_t lzss_compress(const void *src, size_t src_len, void *dst, size_t dst_cap)
{
    lzss_enc_core_t s;
    uint8_t stage[48];
    uint8_t *d = dst;
    uint8_t *end;
    size_t done = 0;
    bool staged;

    if (!src_len)
        return 0;
    if (!src || !dst)
        return LZSS_ERR;

    tab_seed(LZ_TAB, src);
    s.cur = (uint8_t *)src;
    s.end = s.cur + src_len;
    s.flagacc = LZ_FLAGS_EMPTY;
    s.final = 1;

    /* Write straight into dst while a whole group is sure to fit. Near the
     * end of dst, continue through a small staging buffer so a tight dst_cap
     * still works. */
    staged = dst_cap < sizeof(stage);
    if (staged) {
        s.flagp = stage;
        s.out_lim = stage + sizeof(stage) - LZ_GROUP_MAX;
    } else {
        s.flagp = d;
        s.out_lim = d + dst_cap - LZ_GROUP_MAX;
    }
    s.out = s.flagp + 1;

    while (lzss_enc_core(&s)) {
        size_t keep;
        if (staged) {
            size_t k = s.flagp - stage;
            if (k > dst_cap - done)
                return LZSS_ERR;
            memcpy(d + done, stage, k);
            done += k;
        } else {
            done = s.flagp - d;
            staged = true;
        }
        keep = s.out - s.flagp;
        memmove(stage, s.flagp, keep);
        s.flagp = stage;
        s.out = stage + keep;
        s.out_lim = stage + sizeof(stage) - LZ_GROUP_MAX;
    }

    end = enc_close_group(&s);
    if (!staged)
        return end - d;
    {
        size_t k = end - stage;
        if (k > dst_cap - done)
            return LZSS_ERR;
        memcpy(d + done, stage, k);
        return done + k;
    }
}

size_t lzss_decompress(const void *src, size_t src_len, void *dst, size_t dst_cap)
{
    lzss_dec_core_t s;

    if (!src_len)
        return 0;
    if (!src || !dst)
        return LZSS_ERR;

    s.src = src;
    s.src_end = s.src + src_len;
    s.dst = dst;
    s.dst_end = s.dst + dst_cap;
    s.floor = dst;
    s.flags = LZ_FLAGS_START;

    if (lzss_dec_core(&s) != 0 || s.src != s.src_end)
        return LZSS_ERR;
    return s.dst - (uint8_t *)dst;
}

/* ------------------------------ encoder ------------------------------- */

#define LZ_OBUF 512

struct lzss_encoder {
    lzss_enc_core_t core;
    uint8_t *buf;       /* history (up to LZSS_WINDOW_SIZE) + input chunk */
    size_t buf_size;
    size_t fill;
    uint8_t tab[LZ_TAB_BYTES]; /* hash heads while not in fast RAM */
    uint8_t obuf[LZ_OBUF];
};

static void enc_reset(lzss_encoder_t *e)
{
    e->fill = 0;
    e->core.cur = e->buf;
    e->core.end = e->buf;
    e->core.flagp = e->obuf;
    e->core.out = e->obuf + 1;
    e->core.out_lim = e->obuf + LZ_OBUF - LZ_GROUP_MAX;
    e->core.flagacc = LZ_FLAGS_EMPTY;
    e->core.final = 0;
    tab_seed(e->tab, e->buf);
}

lzss_encoder_t *lzss_encoder_new(size_t chunk)
{
    lzss_encoder_t *e;
    if (!chunk)
        chunk = LZ_DEFAULT_CHUNK;
    if (chunk < LZ_MIN_CHUNK)
        chunk = LZ_MIN_CHUNK;
    if (chunk > LZ_MAX_CHUNK)
        chunk = LZ_MAX_CHUNK;
    e = mem_malloc(sizeof(*e) + LZSS_WINDOW_SIZE + chunk);
    if (!e)
        return NULL;
    e->buf = (uint8_t *)(e + 1);
    e->buf_size = LZSS_WINDOW_SIZE + chunk;
    enc_reset(e);
    return e;
}

void lzss_encoder_free(lzss_encoder_t *e)
{
    if (e)
        mem_free(e);
}

/* Emit completed groups and keep the open one at the start of obuf. The
 * caller has already saved the hash heads (emit may use the fast window). */
static lzss_status_t enc_emit(lzss_encoder_t *e, lzss_emit_fn emit, void *user)
{
    size_t k = e->core.flagp - e->obuf;
    size_t keep = e->core.out - e->core.flagp;
    if (k && !emit(e->obuf, k, user))
        return LZSS_E_ABORTED;
    memmove(e->obuf, e->core.flagp, keep);
    e->core.flagp = e->obuf;
    e->core.out = e->obuf + keep;
    return LZSS_OK;
}

static lzss_status_t enc_run(lzss_encoder_t *e, uint8_t final,
                             lzss_emit_fn emit, void *user)
{
    e->core.end = e->buf + e->fill;
    e->core.final = final;
    memcpy(LZ_TAB, e->tab, LZ_TAB_BYTES);
    while (lzss_enc_core(&e->core)) {
        lzss_status_t st;
        memcpy(e->tab, LZ_TAB, LZ_TAB_BYTES);
        st = enc_emit(e, emit, user);
        if (st != LZSS_OK)
            return st;
        memcpy(LZ_TAB, e->tab, LZ_TAB_BYTES);
    }
    memcpy(e->tab, LZ_TAB, LZ_TAB_BYTES);
    return LZSS_OK;
}

/* Drop input older than the window. Called only with a full buffer, after a
 * non-final run, so cur is within 17 bytes of the end and more than
 * LZSS_WINDOW_SIZE bytes from the start. */
static void enc_slide(lzss_encoder_t *e)
{
    size_t hist = e->core.cur - e->buf;
    size_t k;
    if (hist <= LZSS_WINDOW_SIZE)
        return;
    k = hist - LZSS_WINDOW_SIZE;
    memmove(e->buf, e->buf + k, e->fill - k);
    e->fill -= k;
    e->core.cur -= k;
    tab_shift(e->tab, k);
}

lzss_status_t lzss_encoder_write(lzss_encoder_t *e, const void *data, size_t len,
                                 lzss_emit_fn emit, void *user)
{
    const uint8_t *p = data;
    if (!e || !emit || (!data && len))
        return LZSS_E_ARG;
    while (len) {
        size_t n;
        if (e->fill == e->buf_size) {
            lzss_status_t st = enc_run(e, 0, emit, user);
            if (st != LZSS_OK)
                return st;
            enc_slide(e);
        }
        n = e->buf_size - e->fill;
        if (n > len)
            n = len;
        memcpy(e->buf + e->fill, p, n);
        e->fill += n;
        p += n;
        len -= n;
    }
    return LZSS_OK;
}

lzss_status_t lzss_encoder_finish(lzss_encoder_t *e, lzss_emit_fn emit, void *user)
{
    lzss_status_t st;
    uint8_t *end;
    if (!e || !emit)
        return LZSS_E_ARG;
    st = enc_run(e, 1, emit, user);
    if (st == LZSS_OK) {
        end = enc_close_group(&e->core);
        if (end != e->obuf && !emit(e->obuf, end - e->obuf, user))
            st = LZSS_E_ABORTED;
    }
    enc_reset(e);
    return st;
}

/* ------------------------------ decoder ------------------------------- */

struct lzss_decoder {
    lzss_dec_core_t core;
    uint8_t *win;       /* history (up to LZSS_WINDOW_SIZE) + output chunk */
    size_t win_size;
    uint8_t *emitted;   /* output before this has been handed to emit */
    uint8_t carry_len;
    uint8_t carry[20];  /* an incomplete token (at most 2 bytes) + new input */
};

static void dec_reset(lzss_decoder_t *d)
{
    d->core.dst = d->win;
    d->core.flags = LZ_FLAGS_START;
    d->emitted = d->win;
    d->carry_len = 0;
}

lzss_decoder_t *lzss_decoder_new(size_t chunk)
{
    lzss_decoder_t *d;
    if (!chunk)
        chunk = LZ_DEFAULT_CHUNK;
    if (chunk < LZ_GROUP_OUT)
        chunk = LZ_GROUP_OUT;
    if (chunk > LZ_MAX_CHUNK)
        chunk = LZ_MAX_CHUNK;
    d = mem_malloc(sizeof(*d) + LZSS_WINDOW_SIZE + chunk);
    if (!d)
        return NULL;
    d->win = (uint8_t *)(d + 1);
    d->win_size = LZSS_WINDOW_SIZE + chunk;
    dec_reset(d);
    return d;
}

void lzss_decoder_free(lzss_decoder_t *d)
{
    if (d)
        mem_free(d);
}

/* Decode as much of [src, src+len) as possible; *used = bytes consumed. */
static lzss_status_t dec_run(lzss_decoder_t *d, const uint8_t *src, size_t len,
                             size_t *used, lzss_emit_fn emit, void *user)
{
    d->core.src = src;
    d->core.src_end = src + len;
    d->core.floor = d->win;
    d->core.dst_end = d->win + d->win_size;
    for (;;) {
        int8_t r = lzss_dec_core(&d->core);
        size_t k;
        if (r < 0)
            return LZSS_E_CORRUPT;
        k = d->core.dst - d->emitted;
        if (k) {
            if (!emit(d->emitted, k, user))
                return LZSS_E_ABORTED;
            d->emitted = d->core.dst;
        }
        if (r == 0)
            break;
        /* Output full: keep only the window's worth of history. */
        k = d->core.dst - d->win;
        if (k > LZSS_WINDOW_SIZE) {
            k -= LZSS_WINDOW_SIZE;
            memmove(d->win, d->win + k, LZSS_WINDOW_SIZE);
            d->core.dst -= k;
            d->emitted = d->core.dst;
        }
    }
    *used = d->core.src - src;
    return LZSS_OK;
}

lzss_status_t lzss_decoder_write(lzss_decoder_t *d, const void *data, size_t len,
                                 lzss_emit_fn emit, void *user)
{
    const uint8_t *p = data;
    size_t used;
    lzss_status_t st;

    if (!d || !emit || (!data && len))
        return LZSS_E_ARG;

    /* Complete a token split across writes. */
    while (d->carry_len && len) {
        size_t have = d->carry_len;
        size_t take = sizeof(d->carry) - have;
        if (take > len)
            take = len;
        memcpy(d->carry + have, p, take);
        st = dec_run(d, d->carry, have + take, &used, emit, user);
        if (st != LZSS_OK)
            return st;
        if (used >= have) {
            used -= have;
            p += used;
            len -= used;
            d->carry_len = 0;
        } else {
            memmove(d->carry, d->carry + used, have + take - used);
            d->carry_len = (uint8_t)(have + take - used);
            p += take;
            len -= take;
        }
    }

    if (len) {
        size_t rem;
        st = dec_run(d, p, len, &used, emit, user);
        if (st != LZSS_OK)
            return st;
        rem = len - used;
        if (rem > 2)
            return LZSS_E_CORRUPT; /* cannot happen: at most flag + b0 */
        memcpy(d->carry, p + used, rem);
        d->carry_len = (uint8_t)rem;
    }
    return LZSS_OK;
}

lzss_status_t lzss_decoder_finish(lzss_decoder_t *d)
{
    lzss_status_t st;
    if (!d)
        return LZSS_E_ARG;
    st = d->carry_len ? LZSS_E_TRUNCATED : LZSS_OK;
    dec_reset(d);
    return st;
}
