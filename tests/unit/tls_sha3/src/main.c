#include <ti/screen.h>
#include <ti/getkey.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

#include <lwip/cryptography/sha3.h>
#include <lwip.h>

/*
 * FIPS 202 SHA3-256, SHA3-512, SHAKE128, SHAKE256 against NIST CAVP
 * byte-oriented vectors (see gen_vectors.py), plus sponge streaming checks:
 *   - incremental absorb in odd chunk sizes equals one-shot absorb
 *   - many small squeezes equal one large squeeze (ML-KEM SampleNTT style)
 *   - absorb after squeeze is refused
 */
#include "vectors.h"

enum alg { A_SHA3_256, A_SHA3_512, A_SHAKE128, A_SHAKE256 };

static struct tls_sha3_context ctx;
static uint8_t out[1300];
static uint8_t big[1300];
static unsigned pass, fail;

static void start(enum alg a)
{
    switch (a) {
    case A_SHA3_256: tls_sha3_256_init(&ctx); break;
    case A_SHA3_512: tls_sha3_512_init(&ctx); break;
    case A_SHAKE128: tls_shake128_init(&ctx); break;
    case A_SHAKE256: tls_shake256_init(&ctx); break;
    }
}

static void finish(enum alg a, uint8_t *o, size_t len)
{
    switch (a) {
    case A_SHA3_256: tls_sha3_256_digest(&ctx, o); break;
    case A_SHA3_512: tls_sha3_512_digest(&ctx, o); break;
    case A_SHAKE128: tls_shake128_squeeze(&ctx, o, len); break;
    case A_SHAKE256: tls_shake256_squeeze(&ctx, o, len); break;
    }
}

/* chunk == 0: one-shot absorb; otherwise absorb in chunk-byte pieces. */
static bool run_kat(enum alg a, const struct kat *k, size_t chunk)
{
    start(a);
    if (chunk == 0) {
        tls_keccak_absorb(&ctx, k->msg, k->msglen);
    } else {
        for (size_t i = 0; i < k->msglen; i += chunk) {
            size_t n = k->msglen - i < chunk ? k->msglen - i : chunk;
            tls_keccak_absorb(&ctx, k->msg + i, n);
        }
    }
    memset(out, 0xA5, sizeof out);
    finish(a, out, k->mdlen);
    return memcmp(out, k->md, k->mdlen) == 0;
}

static void suite(const char *label, enum alg a, const struct kat *t, size_t n)
{
    unsigned ok = 0;
    for (size_t i = 0; i < n; i++) {
        bool good = run_kat(a, &t[i], 0);
        /* incremental absorb in awkward chunk sizes on every 4th vector */
        if (good && (i & 3) == 0)
            good = run_kat(a, &t[i], 1) && run_kat(a, &t[i], 13);
        ok += good;
    }
    pass += ok; fail += (unsigned)n - ok;
    printf("%-10s%3u/%-3u%s\n", label, ok, (unsigned)n, ok == n ? "" : " FAIL");
}

/* VariableOut vectors again, squeezed in growing piece sizes 1,2,3,... */
static unsigned split_squeeze(enum alg a, const struct kat *t, size_t n)
{
    unsigned ok = 0;
    for (size_t i = 0; i < n; i++) {
        start(a);
        tls_keccak_absorb(&ctx, t[i].msg, t[i].msglen);
        size_t done = 0, piece = 1;
        while (done < t[i].mdlen) {
            size_t m = t[i].mdlen - done < piece ? t[i].mdlen - done : piece;
            finish(a, out + done, m);
            done += m; piece++;
        }
        ok += memcmp(out, t[i].md, t[i].mdlen) == 0;
    }
    return ok;
}

/* many small squeezes == one large squeeze, across several rate blocks */
static bool small_vs_large(enum alg a, size_t piece, size_t total)
{
    static const uint8_t seed[34] = "ML-KEM SampleNTT rho||i||j seed..";
    start(a);
    tls_keccak_absorb(&ctx, seed, sizeof seed);
    finish(a, big, total);
    start(a);
    tls_keccak_absorb(&ctx, seed, 17);          /* incremental absorb too */
    tls_keccak_absorb(&ctx, seed + 17, sizeof seed - 17);
    for (size_t d = 0; d < total; d += piece)
        finish(a, out + d, total - d < piece ? total - d : piece);
    return memcmp(out, big, total) == 0;
}

int main(void)
{
    if (!lwip_start()) return 1;
    os_ClrHome();

    suite("SHA3256 S", A_SHA3_256, s256s, sizeof s256s / sizeof *s256s);
    suite("SHA3256 L", A_SHA3_256, s256l, sizeof s256l / sizeof *s256l);
    suite("SHA3512 S", A_SHA3_512, s512s, sizeof s512s / sizeof *s512s);
    suite("SHA3512 L", A_SHA3_512, s512l, sizeof s512l / sizeof *s512l);
    suite("SHAKE128S", A_SHAKE128, k128s, sizeof k128s / sizeof *k128s);
    suite("SHAKE128L", A_SHAKE128, k128l, sizeof k128l / sizeof *k128l);
    suite("SHAKE128V", A_SHAKE128, k128v, sizeof k128v / sizeof *k128v);
    suite("SHAKE256S", A_SHAKE256, k256s, sizeof k256s / sizeof *k256s);
    suite("SHAKE256L", A_SHAKE256, k256l, sizeof k256l / sizeof *k256l);
    suite("SHAKE256V", A_SHAKE256, k256v, sizeof k256v / sizeof *k256v);

    unsigned nv = sizeof k128v / sizeof *k128v + sizeof k256v / sizeof *k256v;
    unsigned ok = split_squeeze(A_SHAKE128, k128v, sizeof k128v / sizeof *k128v) +
                  split_squeeze(A_SHAKE256, k256v, sizeof k256v / sizeof *k256v);
    pass += ok; fail += nv - ok;
    printf("XOF split %3u/%-3u%s\n", ok, nv, ok == nv ? "" : " FAIL");

    ok = small_vs_large(A_SHAKE128, 1, 1000) + small_vs_large(A_SHAKE128, 3, 1008) +
         small_vs_large(A_SHAKE128, 168, 1176) + small_vs_large(A_SHAKE256, 1, 700) +
         small_vs_large(A_SHAKE256, 7, 700);
    pass += ok; fail += 5 - ok;
    printf("sq small  %3u/5  %s\n", ok, ok == 5 ? "" : " FAIL");

    /* absorb after squeeze must be refused */
    tls_shake128_init(&ctx);
    tls_shake128_squeeze(&ctx, out, 1);
    ok = !tls_keccak_absorb(&ctx, out, 1);
    pass += ok; fail += !ok;
    tls_sha3_clear(&ctx);

    /* timing: 100 bare permutations */
    clock_t t0 = clock();
    for (int i = 0; i < 100; i++) tls_keccak_f1600(ctx.state);
    clock_t t1 = clock();
    unsigned long us = (unsigned long)(t1 - t0) * 10000UL / CLOCKS_PER_SEC;

    printf("ctx %u B  f1600 %lu us\n", (unsigned)sizeof(struct tls_sha3_context), us);
    printf("%s %u/%u\n", fail ? "FAILED" : "ALL PASS", pass, pass + fail);
    os_GetKey();
    lwip_stop();
    return 0;
}
