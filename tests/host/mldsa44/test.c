/* Host test for ML-DSA-44 (FIPS 204).
 *
 * stdin (prepared by run.py) carries NIST ACVP vectors and optional
 * independent signatures from pyca/cryptography. Then:
 *   - arithmetic: zetas, NTT round trip and products, the sparse c*t1 path
 *     against the literal NTT formula of Algorithm 8 step 9, Decompose /
 *     Power2Round exhaustive over Z_q, the UseHint/MakeHint property;
 *   - exact lengths: pk 1312, sig 2420, every other length rejected;
 *   - negative tests: single-bit flips in c~, z and the hint, non-canonical
 *     hint encodings, z on/over the norm bound, modified messages, contexts;
 *   - streaming == one-shot for empty, 1-byte and 10 KiB messages split at
 *     many boundaries, plus streaming-API misuse.
 * Prints "RESULT <set> <group> <passed> <run>" lines for run.py, then a
 * summary; exits non-zero on any failure. */
#define _POSIX_C_SOURCE 200809L   /* strtok_r */
#define TLS_MLDSA_TEST
#include "../../../src/tls/core/mldsa.c"
#include <stdio.h>
#include <stdlib.h>

static int failures;
extern size_t heap_shim_live, heap_shim_peak_request, heap_shim_calls;
extern int heap_shim_fail_next;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); } } while (0)

static size_t unhex(uint8_t *out, size_t cap, const char *hex)
{
    if (!strcmp(hex, "-"))
        return 0;
    size_t n = strlen(hex) / 2;
    if (n > cap) { fprintf(stderr, "hex field too long (%zu > %zu)\n", n, cap); exit(2); }
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return n;
}

/* Deterministic ML-DSA.Sign with chosen rnd: mu = H(tr || 0 || |ctx| || ctx || M). */
static bool sign_det(uint8_t *out, const uint8_t *key, const uint8_t *m, size_t ml,
                     const uint8_t *c, size_t cl, const uint8_t *r)
{
    uint8_t prefix[2] = {0, (uint8_t)cl}, mu_[64];
    struct tls_sha3_context h;
    return tls_shake256_init(&h) && tls_shake256_update(&h, key + 64, 64) &&
           tls_shake256_update(&h, prefix, 2) && (cl == 0 || tls_shake256_update(&h, c, cl)) &&
           (ml == 0 || tls_shake256_update(&h, m, ml)) && tls_shake256_squeeze(&h, mu_, 64) &&
           tls_mldsa44_sign_mu(out, key, mu_, r);
}

static int high_bits(mldsa_coeff r)
{
    int r0;
    return decompose(r, &r0);
}

/* Bit-at-a-time BitsToInteger / IntegerToBits (Algorithms 9-13), the literal
 * spec form, independent of the library's streaming bit reader/writer. */
static uint32_t tbits_get(const uint8_t *buf, size_t pos, unsigned n)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++, pos++)
        v |= (uint32_t)((buf[pos >> 3] >> (pos & 7)) & 1) << i;
    return v;
}

static void tbits_put(uint8_t *buf, size_t pos, unsigned n, uint32_t v)   /* ORs in */
{
    for (unsigned i = 0; i < n; i++, pos++)
        buf[pos >> 3] |= (uint8_t)(((v >> i) & 1) << (pos & 7));
}

static mldsa_coeff ref_mod_q(int64_t a)
{
    int64_t r = a % MLDSA_Q;
    return (mldsa_coeff)(r < 0 ? r + MLDSA_Q : r);
}

/* Algorithm 36, literally. */
static int32_t ref_decompose(int32_t r, int32_t *r0_out)
{
    int32_t r0 = r % (2 * MLDSA_GAMMA2);
    if (r0 > MLDSA_GAMMA2)
        r0 -= 2 * MLDSA_GAMMA2;
    if (r - r0 == MLDSA_Q - 1) {
        *r0_out = r0 - 1;
        return 0;
    }
    *r0_out = r0;
    return (r - r0) / (2 * MLDSA_GAMMA2);
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint32_t rnd32(void)
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}
static void rnd_bytes(uint8_t *p, size_t n) { while (n--) *p++ = (uint8_t)rnd32(); }

#define MSG_MAX 16384
static uint8_t pk[TLS_MLDSA44_PK_LEN], pk2[TLS_MLDSA44_PK_LEN];
static uint8_t sk[TLS_MLDSA44_SK_LEN], sk2[TLS_MLDSA44_SK_LEN];
static uint8_t sig[TLS_MLDSA44_SIG_LEN], sig2[TLS_MLDSA44_SIG_LEN], bad[TLS_MLDSA44_SIG_LEN + 8];
static uint8_t pkbig[TLS_MLDSA44_PK_LEN + 8];
static uint8_t msg[MSG_MAX], ctxs[256], mu[64], seed[32], rndv[32];
static char line[1 << 17];

/* ------------------------------------------------------------------ ACVP */

struct tally { char set[8]; int tg; unsigned run, pass; };
static struct tally tallies[64];
static int ntallies;
static void record(const char *set, int tg, bool ok)
{
    int i;
    for (i = 0; i < ntallies; i++)
        if (tallies[i].tg == tg && !strcmp(tallies[i].set, set)) break;
    if (i == ntallies) { snprintf(tallies[i].set, sizeof tallies[i].set, "%s", set); tallies[i].tg = tg; ntallies++; }
    tallies[i].run++;
    tallies[i].pass += ok;
}

static void acvp_vectors(void)
{
    while (fgets(line, sizeof line, stdin)) {
        char *f[10] = {0}, *save = NULL; int nf = 0;
        for (char *tok = strtok_r(line, " \n", &save); tok && nf < 10; tok = strtok_r(NULL, " \n", &save)) f[nf++] = tok;
        if (nf == 0) continue;
        int tg = nf > 1 ? atoi(f[1]) : 0;
        int tc = nf > 2 ? atoi(f[2]) : 0;
        if (!strcmp(f[0], "SV") && nf == 8) {          /* tg tc expect pk msg ctx sig: pure ML-DSA.Verify */
            bool expect = atoi(f[3]) != 0;
            size_t pl = unhex(pk, sizeof pk, f[4]), ml = unhex(msg, sizeof msg, f[5]);
            size_t cl = unhex(ctxs, sizeof ctxs, f[6]), sl = unhex(sig, sizeof sig, f[7]);
            bool got = tls_mldsa44_verify(pk, pl, sig, sl, ctxs, cl, msg, ml);
            CHECK(got == expect, "ACVP sigVer tg %d tc %d: got %d want %d", tg, tc, got, expect);
            record("sigVer", tg, got == expect);
        } else if (!strcmp(f[0], "SVI") && nf == 7) {  /* tg tc expect pk msg sig: Verify_internal */
            bool expect = atoi(f[3]) != 0;
            size_t pl = unhex(pk, sizeof pk, f[4]), ml = unhex(msg, sizeof msg, f[5]);
            size_t sl = unhex(sig, sizeof sig, f[6]);
            struct tls_mldsa44_verify_ctx c;
            bool got = tls_mldsa44_verify_init_internal(&c, pk, pl) &&
                       tls_mldsa44_verify_update(&c, msg, ml);
            got = tls_mldsa44_verify_final(&c, sig, sl) && got;
            CHECK(got == expect, "ACVP sigVer(internal) tg %d tc %d: got %d want %d", tg, tc, got, expect);
            record("sigVer", tg, got == expect);
        } else if (!strcmp(f[0], "SVM") && nf == 7) {  /* tg tc expect pk mu sig: externalMu */
            bool expect = atoi(f[3]) != 0;
            size_t pl = unhex(pk, sizeof pk, f[4]);
            unhex(mu, sizeof mu, f[5]);
            size_t sl = unhex(sig, sizeof sig, f[6]);
            bool got = tls_mldsa44_verify_mu(pk, pl, sig, sl, mu);
            CHECK(got == expect, "ACVP sigVer(mu) tg %d tc %d: got %d want %d", tg, tc, got, expect);
            record("sigVer", tg, got == expect);
        } else if (!strcmp(f[0], "KG") && nf == 6) {   /* tg tc seed pk sk */
            unhex(seed, sizeof seed, f[3]); unhex(pk2, sizeof pk2, f[4]); unhex(sk2, sizeof sk2, f[5]);
            bool ok = tls_mldsa44_keygen_internal(pk, sk, seed) && !memcmp(pk, pk2, sizeof pk) &&
                      !memcmp(sk, sk2, sizeof sk);
            CHECK(ok, "ACVP keyGen tg %d tc %d", tg, tc);
            record("keyGen", tg, ok);
        } else if ((!strcmp(f[0], "SG") && nf == 8) || (!strcmp(f[0], "SGM") && nf == 7)) {
            /* SG tg tc sk msg ctx rnd sig | SGM tg tc sk mu rnd sig */
            bool ok;
            unhex(sk, sizeof sk, f[3]);
            if (f[0][2] == 'M') {
                unhex(mu, sizeof mu, f[4]); unhex(rndv, sizeof rndv, f[5]); unhex(sig2, sizeof sig2, f[6]);
                ok = tls_mldsa44_sign_mu(sig, sk, mu, rndv);
            } else {
                size_t ml = unhex(msg, sizeof msg, f[4]), cl = unhex(ctxs, sizeof ctxs, f[5]);
                unhex(rndv, sizeof rndv, f[6]); unhex(sig2, sizeof sig2, f[7]);
                ok = sign_det(sig, sk, msg, ml, ctxs, cl, rndv);
            }
            ok = ok && !memcmp(sig, sig2, sizeof sig);
            CHECK(ok, "ACVP sigGen tg %d tc %d", tg, tc);
            record("sigGen", tg, ok);
        } else if (!strcmp(f[0], "SGI") && nf == 7) {  /* tg tc sk msg rnd sig: Sign_internal on M' = msg */
            unhex(sk, sizeof sk, f[3]);
            size_t ml = unhex(msg, sizeof msg, f[4]);
            unhex(rndv, sizeof rndv, f[5]); unhex(sig2, sizeof sig2, f[6]);
            struct tls_sha3_context h;
            bool ok = tls_shake256_init(&h) && tls_shake256_update(&h, sk + 64, 64) &&
                      (ml == 0 || tls_shake256_update(&h, msg, ml)) && tls_shake256_squeeze(&h, mu, 64) &&
                      tls_mldsa44_sign_mu(sig, sk, mu, rndv) && !memcmp(sig, sig2, sizeof sig);
            CHECK(ok, "ACVP sigGen(internal) tg %d tc %d", tg, tc);
            record("sigGen", tg, ok);
        } else if (!strcmp(f[0], "XV") && nf == 8) {   /* - idx seed pk msg ctx sig: pyca/cryptography */
            unhex(seed, sizeof seed, f[3]); unhex(pk2, sizeof pk2, f[4]);
            size_t ml = unhex(msg, sizeof msg, f[5]), cl = unhex(ctxs, sizeof ctxs, f[6]);
            size_t sl = unhex(sig, sizeof sig, f[7]);
            bool kg = tls_mldsa44_keygen_internal(pk, sk, seed) && !memcmp(pk, pk2, sizeof pk);
            bool v = tls_mldsa44_verify(pk2, sizeof pk2, sig, sl, ctxs, cl, msg, ml);
            CHECK(kg && v, "pyca cross-check %d: keygen %d verify %d", tc, kg, v);
            record("pyca", 0, kg && v);
        } else {
            fprintf(stderr, "bad input line: %s\n", f[0]);
            exit(2);
        }
    }
    for (int i = 0; i < ntallies; i++)
        printf("RESULT %s %d %u %u\n", tallies[i].set, tallies[i].tg, tallies[i].pass, tallies[i].run);
}

/* ------------------------------------------------------------ arithmetic */

static unsigned bitrev8(unsigned m)
{
    unsigned r = 0;
    for (int i = 0; i < 8; i++) r |= ((m >> i) & 1) << (7 - i);
    return r;
}

static void rnd_poly(mldsa_coeff a[MLDSA_N])
{
    for (int i = 0; i < MLDSA_N; i++) a[i] = (mldsa_coeff)(rnd32() % (uint32_t)MLDSA_Q);
}

/* Schoolbook product in Z_q[X]/(X^256 + 1). */
static void negacyclic_mul(mldsa_coeff out[MLDSA_N], const mldsa_coeff a[MLDSA_N], const mldsa_coeff b[MLDSA_N])
{
    memset(out, 0, sizeof(mldsa_poly));
    for (int i = 0; i < MLDSA_N; i++)
        for (int j = 0; j < MLDSA_N; j++) {
            mldsa_coeff p = mul_q(a[i], b[j]);
            int k = i + j;
            if (k >= MLDSA_N) out[k - MLDSA_N] = sub_q(out[k - MLDSA_N], p);
            else out[k] = add_q(out[k], p);
        }
}

static mldsa_poly pa, pb, pc, pd;

static void arithmetic_checks(void)
{
    /* White-box checks below drive internal helpers that use the workspace. */
    if (!ws_acquire(MLDSA_WS_FULL)) { CHECK(0, "workspace for arithmetic checks"); return; }
    /* zetas[k] = 1753^BitRev8(k) mod q (Section 7.5 / Appendix B). */
    CHECK(mldsa_zetas[0] == 0, "zetas[0]");
    for (unsigned k = 1; k < 256; k++) {
        mldsa_coeff z = 1;
        for (unsigned e = 0; e < bitrev8(k); e++) z = mul_q(z, 1753);
        CHECK((mldsa_coeff)mldsa_zetas[k] == z, "zetas[%u]", k);
    }
    CHECK(mul_q(256, MLDSA_NTT_F) == 1, "f = 256^-1 mod q");
    CHECK(mul_q(MLDSA_NTT_F, (1u << 23) % MLDSA_Q) == MLDSA_NTT_F_MONT, "f * 2^23 mod q");
    /* Montgomery product (the assembly's reduction) against a*b*2^-23 mod q. */
    {
        const mldsa_coeff rinv = 8372232;          /* 2^-23 mod q */
        CHECK(mul_q(rinv, (1u << 23) % MLDSA_Q) == 1, "2^-23 mod q");
        mldsa_coeff ed[] = {0, 1, 2, 4095, 4096, 8191, 8192, 1u << 22, MLDSA_Q / 2, MLDSA_Q - 2, MLDSA_Q - 1};
        unsigned bad_mont = 0;
        for (unsigned i = 0; i < sizeof ed / sizeof *ed; i++)
            for (unsigned j = 0; j < sizeof ed / sizeof *ed; j++)
                bad_mont += mont_mul(ed[i], ed[j]) != mul_q(mul_q(ed[i], ed[j]), rinv);
        for (int t = 0; t < 3000000; t++) {
            mldsa_coeff x = rnd32() % MLDSA_Q, y = rnd32() % MLDSA_Q;
            bad_mont += mont_mul(x, y) != mul_q(mul_q(x, y), rinv);
        }
        CHECK(bad_mont == 0, "Montgomery reduction: %u bad", bad_mont);
    }

    for (int t = 0; t < 20; t++) {
        rnd_poly(pa); memcpy(pb, pa, sizeof pa);
        tls_mldsa_ntt(pb); tls_mldsa_invntt(pb);
        for (int i = 0; i < MLDSA_N; i++) pc[i] = mul_q(pa[i], (1u << 23) % MLDSA_Q);
        CHECK(!memcmp(pc, pb, sizeof pa), "NTT round trip (times 2^23) %d", t);
        memcpy(pb, pa, sizeof pa);
        tls_mldsa_ntt(pb); tls_mldsa_invntt_plain(pb);
        CHECK(!memcmp(pa, pb, sizeof pa), "NTT round trip (plain inverse) %d", t);
    }
    for (int t = 0; t < 5; t++) {                  /* NTT^-1(NTT(a) o NTT(b)) = a*b */
        rnd_poly(pa); rnd_poly(pb);
        negacyclic_mul(pc, pa, pb);
        tls_mldsa_ntt(pa); tls_mldsa_ntt(pb);
        memset(pd, 0, sizeof pd);
        tls_mldsa_pointwise_acc(pd, pa, pb);
        tls_mldsa_invntt(pd);
        CHECK(!memcmp(pc, pd, sizeof pc), "NTT product via pointwise_acc + invntt %d", t);
    }
    for (int t = 0; t < 20; t++) {                 /* pointwise kernel: acc += a o b */
        rnd_poly(pa); rnd_poly(pb); rnd_poly(pc);
        if (t == 0) for (int i = 0; i < MLDSA_N; i++) pa[i] = pb[i] = pc[i] = MLDSA_Q - 1;
        for (int i = 0; i < MLDSA_N; i++)
            pd[i] = add_q(pc[i], mul_q(mul_q(pa[i], pb[i]), 8372232));   /* 2^-23 */
        tls_mldsa_pointwise_acc(pc, pa, pb);
        CHECK(!memcmp(pc, pd, sizeof pc), "pointwise_acc %d", t);
    }

    /* Sparse acc -= c*t1*2^d versus the literal step-9 formula
     * acc - NTT^-1(NTT(c) o NTT(t1*2^d)). */
    uint8_t t1p[MLDSA_POLY_T1_BYTES], ct[MLDSA_CTILDE_BYTES];
    for (int t = 0; t < 20; t++) {
        rnd_bytes(t1p, sizeof t1p);
        if (t == 0)                               /* t1 = 1023 everywhere: t1*2^d = q-1 */
            for (size_t i = 0; i < sizeof t1p; i++) t1p[i] = 0xFF;
        rnd_bytes(ct, sizeof ct);
        CHECK(sample_in_ball(ct), "SampleInBall");
        int weight = 0;
        for (int i = 0; i < MLDSA_N; i++) weight += ws.c[i] != 0;
        CHECK(weight == MLDSA_TAU, "SampleInBall weight %d", weight);
        for (int i = 0; i < MLDSA_TAU; i++)
            CHECK(ws.c[ws.cpos[i]] == ws.csgn[i] && ws.csgn[i] != 0 && (i == 0 || ws.cpos[i] > ws.cpos[i - 1]),
                  "sparse c form %d", i);
        rnd_poly(pa); memcpy(pb, pa, sizeof pa);
        /* verify_core's step: acc += (-c * t1) * 2^d */
        unpack_poly(ws.apoly, t1p, MLDSA_T1_BITS, 0);
        sparse_mul(ws.w[1], ws.apoly);
        for (int i = 0; i < MLDSA_N; i++) pa[i] = add_q(pa[i], shl13_q((int)ws.w[1][i]));
        for (int i = 0; i < MLDSA_N; i++) {
            pc[i] = ws.c[i] < 0 ? MLDSA_Q - 1 : (mldsa_coeff)ws.c[i];
            pd[i] = tbits_get(t1p, (size_t)i * 10, 10) << MLDSA_D;
        }
        tls_mldsa_ntt(pc); tls_mldsa_ntt(pd);
        for (int i = 0; i < MLDSA_N; i++) pc[i] = mul_q(mul_q(pc[i], pd[i]), 8372232);   /* invntt has *2^23 */
        tls_mldsa_invntt(pc);
        for (int i = 0; i < MLDSA_N; i++) pb[i] = sub_q(pb[i], pc[i]);
        CHECK(!memcmp(pa, pb, sizeof pa), "sparse c*t1 == NTT formula %d", t);
    }

    /* Signing's per-coefficient sparse c*s versus NTT^-1(NTT(c) o NTT(s)),
     * for eta-packed (3-bit) and t0-packed (13-bit) polynomials. */
    uint8_t sp[MLDSA_POLY_T0_BYTES];
    for (int t = 0; t < 20; t++) {
        unsigned bits = t & 1 ? MLDSA_D : MLDSA_ETA_BITS;
        int32_t b = t & 1 ? 1 << (MLDSA_D - 1) : MLDSA_ETA;
        memset(sp, 0, sizeof sp);
        for (int i = 0; i < MLDSA_N; i++)
            tbits_put(sp, (size_t)i * bits, bits, rnd32() % (t & 1 ? (1u << 13) : 5u));
        rnd_bytes(ct, sizeof ct);
        sample_in_ball(ct);
        for (int i = 0; i < MLDSA_N; i++) {
            pc[i] = ws.c[i] < 0 ? MLDSA_Q - 1 : (mldsa_coeff)ws.c[i];
            pd[i] = to_q(b - (int)tbits_get(sp, (size_t)i * bits, bits));
        }
        tls_mldsa_ntt(pc); tls_mldsa_ntt(pd);
        for (int i = 0; i < MLDSA_N; i++) pc[i] = mul_q(mul_q(pc[i], pd[i]), 8372232);   /* invntt has *2^23 */
        tls_mldsa_invntt(pc);
        unsigned badc = 0;
        c_times_packed(ws.vhat[0], ws.vhat[1], sp, bits, b);
        for (unsigned n = 0; n < MLDSA_N; n++) badc += to_q((int)ws.vhat[0][n]) != pc[n];
        CHECK(badc == 0, "sparse c*s (%u-bit) == NTT formula, case %d: %u bad", bits, t, badc);
    }
    /* x * 2^13 mod q for every |x| < 2^16 */
    unsigned bad_shl = 0;
    for (int32_t x = -(1 << 16) + 1; x < (1 << 16); x++)
        bad_shl += shl13_q((int)x) != ref_mod_q((int64_t)x * 8192);
    CHECK(bad_shl == 0, "shl13_q: %u bad", bad_shl);
    /* add/sub/to_q against plain arithmetic at the edges */
    mldsa_coeff edge[] = {0, 1, 2, MLDSA_Q / 2, MLDSA_Q - 2, MLDSA_Q - 1};
    for (unsigned i = 0; i < 6; i++)
        for (unsigned j = 0; j < 6; j++) {
            CHECK(add_q(edge[i], edge[j]) == (edge[i] + edge[j]) % MLDSA_Q, "add_q");
            CHECK(sub_q(edge[i], edge[j]) == ref_mod_q((int64_t)edge[i] - edge[j]), "sub_q");
        }

    /* Decompose (Algorithm 36) and Power2Round (Algorithm 35), all r in Z_q. */
    unsigned bad_dec = 0, bad_p2r = 0, bad_ref = 0;
    for (int32_t r = 0; r < MLDSA_Q; r++) {
        int r0, r1 = decompose((mldsa_coeff)r, &r0);
        int32_t f0, f1 = ref_decompose(r, &f0);
        bad_ref += r1 != f1 || r0 != f0;
        bool special = r - (r0 + 1) == MLDSA_Q - 1 && r1 == 0;
        if (r1 < 0 || r1 > 43 || r0 < -MLDSA_GAMMA2 || r0 > MLDSA_GAMMA2 ||
            (!special && r0 == -MLDSA_GAMMA2) ||
            ref_mod_q((int64_t)r1 * 2 * MLDSA_GAMMA2 + r0) != (mldsa_coeff)r)
            bad_dec++;
        int s0, s1 = power2round((mldsa_coeff)r, &s0);
        if (s1 < 0 || s1 > 1023 || s0 <= -(1 << 12) || s0 > (1 << 12) || s1 * (1 << 13) + s0 != r)
            bad_p2r++;
    }
    ws_release(MLDSA_WS_FULL);
    CHECK(bad_dec == 0, "Decompose: %u bad", bad_dec);
    CHECK(bad_ref == 0, "Decompose vs literal Algorithm 36: %u differ", bad_ref);
    CHECK(bad_p2r == 0, "Power2Round: %u bad", bad_p2r);

    /* FIPS 204 / Dilithium lemma: UseHint(MakeHint(z, r), r) = HighBits(r + z)
     * for ||z||_inf <= gamma2. */
    unsigned bad_hint = 0;
    for (int t = 0; t < 2000000; t++) {
        mldsa_coeff r = rnd32() % (uint32_t)MLDSA_Q;
        int32_t z = (int32_t)(rnd32() % (uint32_t)(2 * MLDSA_GAMMA2 + 1)) - MLDSA_GAMMA2;
        if (t < 4) r = (mldsa_coeff[]){0, MLDSA_Q - 1, MLDSA_GAMMA2, MLDSA_Q - 1 - MLDSA_GAMMA2}[t];
        mldsa_coeff zq = to_q(z);
        bool h = high_bits(r) != high_bits(add_q(r, zq));
        if (use_hint(h, r) != high_bits(add_q(r, zq))) bad_hint++;
    }
    CHECK(bad_hint == 0, "UseHint/MakeHint: %u bad", bad_hint);
    printf("arithmetic: zetas, NTT, sparse c*t1, Decompose/Power2Round exhaustive, hint lemma: %s\n",
           failures ? "FAIL" : "ok");
}

/* -------------------------------------------------------------- strictness */

static bool v1(const uint8_t *s, const uint8_t *m, size_t ml)
{
    return tls_mldsa44_verify(pk, sizeof pk, s, TLS_MLDSA44_SIG_LEN, NULL, 0, m, ml);
}

/* Fresh key pair and a signature on msg[0..ml) with empty context. */
static void make_signed(size_t ml)
{
    /* production paths: RNG keygen and hedged sign */
    CHECK(tls_mldsa44_keygen(pk, sk), "keygen");
    CHECK(tls_mldsa44_sign(sig, sk, sizeof sk, msg, ml, NULL, 0), "sign");
    CHECK(v1(sig, msg, ml), "own signature verifies");
}

static void length_checks(void)
{
    CHECK(TLS_MLDSA44_PK_LEN == 1312, "pk length constant is %d", TLS_MLDSA44_PK_LEN);
    CHECK(TLS_MLDSA44_SIG_LEN == 2420, "sig length constant is %d", TLS_MLDSA44_SIG_LEN);
    rnd_bytes(msg, 100);
    make_signed(100);
    memcpy(pkbig, pk, sizeof pk);
    memcpy(bad, sig, sizeof sig);
    CHECK(tls_mldsa44_verify(pkbig, 1312, bad, 2420, NULL, 0, msg, 100), "exact lengths accept");
    unsigned rejected = 0, tried = 0;
    size_t pk_lens[] = {0, 1, 32, 1280, 1311, 1313, 1312 + 8};
    size_t sig_lens[] = {0, 1, 32, 2336, 2419, 2421, 2420 + 8};
    for (size_t i = 0; i < sizeof pk_lens / sizeof *pk_lens; i++, tried++)
        rejected += !tls_mldsa44_verify(pkbig, pk_lens[i], bad, 2420, NULL, 0, msg, 100);
    for (size_t i = 0; i < sizeof sig_lens / sizeof *sig_lens; i++, tried++)
        rejected += !tls_mldsa44_verify(pkbig, 1312, bad, sig_lens[i], NULL, 0, msg, 100);
    for (size_t l = 0; l <= 4096; l++) {          /* every other length up to 4096 */
        if (l != 1312) { tried++; rejected += !tls_mldsa44_verify(pkbig, l > sizeof pkbig ? sizeof pkbig : l, bad, 2420, NULL, 0, msg, 100) || l > sizeof pkbig; }
        if (l != 2420) { tried++; rejected += !tls_mldsa44_verify(pkbig, 1312, bad, l > sizeof bad ? sizeof bad : l, NULL, 0, msg, 100) || l > sizeof bad; }
    }
    CHECK(rejected == tried, "wrong lengths: %u/%u rejected", rejected, tried);
    /* streaming entry points check lengths too */
    struct tls_mldsa44_verify_ctx c;
    CHECK(!tls_mldsa44_verify_init(&c, pk, 1311, NULL, 0), "init pk 1311");
    CHECK(!tls_mldsa44_verify_final(&c, sig, 2420), "final after failed init");
    CHECK(tls_mldsa44_verify_init(&c, pk, 1312, NULL, 0) && tls_mldsa44_verify_update(&c, msg, 100), "init ok");
    CHECK(!tls_mldsa44_verify_final(&c, sig, 2419), "final sig 2419");
    CHECK(tls_mldsa44_verify_init(&c, pk, 1312, NULL, 0) && tls_mldsa44_verify_update(&c, msg, 100), "init ok");
    CHECK(!tls_mldsa44_verify_final(&c, sig, 2421), "final sig 2421");
    printf("lengths: pk == 1312, sig == 2420; %u/%u wrong-length calls rejected\n", rejected, tried);
}

static void bit_flip_checks(void)
{
    rnd_bytes(msg, 333);
    make_signed(333);
    unsigned flips[3] = {0}, rejects[3] = {0};
    const char *names[3] = {"c~", "z", "hint"};
    size_t lo[3] = {0, MLDSA_SIG_Z_OFF, MLDSA_SIG_H_OFF};
    size_t hi[3] = {MLDSA_SIG_Z_OFF, MLDSA_SIG_H_OFF, TLS_MLDSA44_SIG_LEN};
    size_t step[3] = {1, 7, 1};                   /* every c~ and hint bit; every 7th z bit */
    for (int r = 0; r < 3; r++) {
        for (size_t bit = lo[r] * 8; bit < hi[r] * 8; bit += step[r]) {
            memcpy(sig2, sig, sizeof sig);
            sig2[bit >> 3] ^= (uint8_t)(1u << (bit & 7));
            flips[r]++;
            rejects[r] += !v1(sig2, msg, 333);
        }
        CHECK(rejects[r] == flips[r], "bit flips in %s: %u/%u rejected", names[r], rejects[r], flips[r]);
        printf("bit flips in %-4s: %u/%u rejected\n", names[r], rejects[r], flips[r]);
    }
}

static void hint_encoding_checks(void)
{
    /* Search for a signature whose hint has >= 2 entries in row 0 and
     * leaves at least one padding byte, so every case below applies. */
    const uint8_t *y;
    for (int tries = 0;; tries++) {
        rnd_bytes(msg, 64);
        make_signed(64);
        y = sig + MLDSA_SIG_H_OFF;
        if (y[MLDSA_OMEGA] >= 2 && y[MLDSA_OMEGA + 3] < MLDSA_OMEGA && y[MLDSA_OMEGA + 1] > y[MLDSA_OMEGA]) break;
        if (tries > 200) { CHECK(0, "no suitable signature for hint tests"); return; }
    }
    CHECK(hint_valid(y), "canonical hint accepted");
    uint8_t *h2 = sig2 + MLDSA_SIG_H_OFF;
    unsigned total = y[MLDSA_OMEGA + 3], cases = 0, rejected = 0;
#define HINT_CASE(desc, mutate) do {                                         \
        memcpy(sig2, sig, sizeof sig); mutate;                               \
        bool hv = hint_valid(h2), ok = v1(sig2, msg, 64);                    \
        cases++; rejected += !hv && !ok;                                     \
        CHECK(!hv && !ok, "non-canonical hint (%s): hint_valid %d verify %d", desc, hv, ok); \
    } while (0)
    HINT_CASE("positions swapped (decreasing)", { uint8_t t = h2[0]; h2[0] = h2[1]; h2[1] = t; });
    HINT_CASE("repeated position", h2[1] = h2[0]);
    HINT_CASE("row end > omega", h2[MLDSA_OMEGA] = MLDSA_OMEGA + 1);
    HINT_CASE("last row end > omega", h2[MLDSA_OMEGA + 3] = MLDSA_OMEGA + 1);
    HINT_CASE("row ends decreasing", h2[MLDSA_OMEGA + 1] = (uint8_t)(h2[MLDSA_OMEGA] - 1));
    HINT_CASE("non-zero padding byte", h2[total] = 1);
    HINT_CASE("non-zero last padding byte", h2[MLDSA_OMEGA - 1] = 0xFF);
    HINT_CASE("row end 255", h2[MLDSA_OMEGA + 2] = 0xFF);
    printf("non-canonical hints: %u/%u rejected (by HintBitUnpack and by verify)\n", rejected, cases);

    /* The all-zero hint (h = 0) is a canonical encoding; it must decode. */
    uint8_t zero[MLDSA_OMEGA + MLDSA_K] = {0};
    CHECK(hint_valid(zero), "all-zero hint is canonical");
}

static void z_bound_checks(void)
{
    /* decode_zhat on an all-zero z (v = gamma1) with one coefficient set to
     * the boundary values. Bound (Algorithm 8 step 13): |z| < gamma1 - beta = 130994. */
    static uint8_t zb[MLDSA_L * MLDSA_POLY_Z_BYTES];
    struct { int32_t z; bool ok; } cases[] = {
        {0, true}, {130993, true}, {-130993, true},
        {130994, false}, {-130994, false}, {131072, false}, {-131071, false}, {130995, false},
    };
    unsigned good = 0, n = sizeof cases / sizeof *cases;
    if (!ws_acquire(MLDSA_WS_FULL)) { CHECK(0, "workspace for z checks"); return; }
    for (unsigned i = 0; i < n; i++) {
        size_t where[] = {0, 255, 3 * 256 + 128};  /* first, last-in-poly, middle of last poly */
        for (unsigned w = 0; w < 3; w++) {
            memset(zb, 0, sizeof zb);
            for (size_t c = 0; c < MLDSA_L * MLDSA_N; c++)
                tbits_put(zb, c * MLDSA_Z_BITS, MLDSA_Z_BITS, (uint32_t)MLDSA_GAMMA1);
            size_t bit = where[w] * MLDSA_Z_BITS;
            for (unsigned b = 0; b < MLDSA_Z_BITS; b++) zb[(bit + b) >> 3] &= (uint8_t)~(1u << ((bit + b) & 7));
            tbits_put(zb, bit, MLDSA_Z_BITS, (uint32_t)(MLDSA_GAMMA1 - cases[i].z));
            bool got = decode_zhat(zb);
            good += got == cases[i].ok;
            CHECK(got == cases[i].ok, "z = %d at %zu: decode %d", (int)cases[i].z, where[w], got);
        }
    }
    ws_release(MLDSA_WS_FULL);
    /* And through the full API: put an out-of-bound z into a real signature. */
    rnd_bytes(msg, 40);
    make_signed(40);
    unsigned api_rejects = 0;
    int32_t outs[] = {130994, -130994, 131072, -131071};
    for (unsigned i = 0; i < 4; i++) {
        memcpy(sig2, sig, sizeof sig);
        size_t bit = (size_t)(17 + i * 300) * MLDSA_Z_BITS;
        uint8_t *zp = sig2 + MLDSA_SIG_Z_OFF;
        for (unsigned b = 0; b < MLDSA_Z_BITS; b++) zp[(bit + b) >> 3] &= (uint8_t)~(1u << ((bit + b) & 7));
        tbits_put(zp, bit, MLDSA_Z_BITS, (uint32_t)(MLDSA_GAMMA1 - outs[i]));
        api_rejects += !v1(sig2, msg, 40);
    }
    CHECK(api_rejects == 4, "out-of-bound z through verify: %u/4 rejected", api_rejects);
    printf("z norm bound: %u/%u boundary decodes correct, %u/4 out-of-bound signatures rejected\n",
           good, 3 * n, api_rejects);
}

static void message_checks(void)
{
    rnd_bytes(msg, 500);
    make_signed(500);
    unsigned rej = 0, n = 0;
    for (size_t i = 0; i < 500; i += 37) {        /* single-byte and single-bit changes */
        msg[i] ^= 0x01; n++; rej += !v1(sig, msg, 500); msg[i] ^= 0x01;
        msg[i] ^= 0x80; n++; rej += !v1(sig, msg, 500); msg[i] ^= 0x80;
    }
    n++; rej += !v1(sig, msg, 499);               /* truncated */
    msg[500] = 0; n++; rej += !v1(sig, msg, 501); /* extended */
    n++; rej += !v1(sig, msg, 0);                 /* empty */
    CHECK(rej == n, "modified message: %u/%u rejected", rej, n);
    CHECK(v1(sig, msg, 500), "original message still verifies");

    /* Context is bound: same signature with another context rejects. */
    uint8_t c1[3] = {1, 2, 3};
    CHECK(tls_mldsa44_sign(sig2, sk, sizeof sk, msg, 500, c1, 3), "sign with context");
    bool with = tls_mldsa44_verify(pk, sizeof pk, sig2, sizeof sig2, c1, 3, msg, 500);
    bool without = tls_mldsa44_verify(pk, sizeof pk, sig2, sizeof sig2, NULL, 0, msg, 500);
    bool other = tls_mldsa44_verify(pk, sizeof pk, sig2, sizeof sig2, c1, 2, msg, 500);
    CHECK(with && !without && !other, "context binding: %d %d %d", with, without, other);
    memset(ctxs, 0, sizeof ctxs);
    CHECK(!tls_mldsa44_verify(pk, sizeof pk, sig, sizeof sig, ctxs, 256, msg, 500), "context 256 rejected");
    CHECK(!tls_mldsa44_verify(pk, sizeof pk, sig, sizeof sig, NULL, 5, msg, 500), "NULL context, len 5");
    CHECK(!tls_mldsa44_verify(NULL, 1312, sig, sizeof sig, NULL, 0, msg, 500), "NULL pk");
    CHECK(!tls_mldsa44_verify(pk, sizeof pk, NULL, 2420, NULL, 0, msg, 500), "NULL sig");
    CHECK(!tls_mldsa44_verify(pk, sizeof pk, sig, sizeof sig, NULL, 0, NULL, 500), "NULL msg, len 500");
    /* wrong public key */
    memcpy(pk2, pk, sizeof pk);
    pk2[100] ^= 4;
    CHECK(!tls_mldsa44_verify(pk2, sizeof pk2, sig, sizeof sig, NULL, 0, msg, 500), "modified pk (t1)");
    pk2[100] ^= 4; pk2[5] ^= 1;
    CHECK(!tls_mldsa44_verify(pk2, sizeof pk2, sig, sizeof sig, NULL, 0, msg, 500), "modified pk (rho)");
    printf("modified messages: %u/%u rejected; context, NULL-argument and wrong-key cases rejected\n", rej, n);
}

/* ------------------------------------------------------------- streaming */

/* Verify msg[0..ml) streamed in the given chunk sizes (cycled). */
static bool stream_verify(const uint8_t *s, size_t ml, const size_t *chunks, size_t nchunks)
{
    struct tls_mldsa44_verify_ctx c;
    bool ok = tls_mldsa44_verify_init(&c, pk, sizeof pk, NULL, 0);
    size_t off = 0, k = 0;
    while (ok && off < ml) {
        size_t len = chunks[k++ % nchunks];
        if (len > ml - off) len = ml - off;
        ok = tls_mldsa44_verify_update(&c, msg + off, len);
        off += len;
    }
    return tls_mldsa44_verify_final(&c, s, TLS_MLDSA44_SIG_LEN) && ok;
}

static bool split_verify(const uint8_t *s, size_t ml, size_t at)
{
    struct tls_mldsa44_verify_ctx c;
    bool ok = tls_mldsa44_verify_init(&c, pk, sizeof pk, NULL, 0) &&
              tls_mldsa44_verify_update(&c, msg, at) &&
              tls_mldsa44_verify_update(&c, NULL, 0) &&       /* empty updates are no-ops */
              tls_mldsa44_verify_update(&c, msg + at, ml - at);
    return tls_mldsa44_verify_final(&c, s, TLS_MLDSA44_SIG_LEN) && ok;
}

static void streaming_checks(void)
{
    size_t sizes[3] = {0, 1, 10240};
    for (int m = 0; m < 3; m++) {
        size_t ml = sizes[m];
        rnd_bytes(msg, ml);
        make_signed(ml);
        memcpy(sig2, sig, sizeof sig);
        sig2[5] ^= 0x10;                          /* a bad signature, for the reject side */
        bool one_ok = v1(sig, msg, ml), one_bad = v1(sig2, msg, ml);
        CHECK(one_ok && !one_bad, "one-shot (%zu): %d %d", ml, one_ok, one_bad);
        unsigned runs = 0, match = 0;

        /* every single split point for small messages; for 10 KiB: 0..300,
         * around each SHAKE256 rate boundary (136) and every 61st byte. */
        for (size_t at = 0; at <= ml; at++) {
            if (ml > 300 && !(at <= 300 || at % 61 == 0 || at % 136 <= 1 || at % 136 == 135 || at >= ml - 2))
                continue;
            runs++; match += split_verify(sig, ml, at) == one_ok;
            if (at % 17 == 0) { runs++; match += split_verify(sig2, ml, at) == one_bad; }
        }
        size_t chunkings[][4] = {{1}, {2}, {3}, {7}, {135}, {136}, {137}, {167}, {168}, {169},
                                 {1000}, {4096}, {1, 135, 2, 4000}, {0, 5, 0, 1}};
        size_t nck[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4};
        for (size_t i = 0; i < sizeof nck / sizeof *nck; i++) {
            if (chunkings[i][0] == 0 && nck[i] == 4) {   /* zero-length chunks interleaved */
                runs++; match += stream_verify(sig, ml, chunkings[i], nck[i]) == one_ok;
                continue;
            }
            runs++; match += stream_verify(sig, ml, chunkings[i], nck[i]) == one_ok;
            runs++; match += stream_verify(sig2, ml, chunkings[i], nck[i]) == one_bad;
        }
        for (int t = 0; t < 30; t++) {            /* random chunkings */
            size_t ch[4];
            for (int j = 0; j < 4; j++) ch[j] = 1 + rnd32() % (ml > 1 ? ml : 2);
            runs++; match += stream_verify(sig, ml, ch, 4) == one_ok;
        }
        CHECK(match == runs, "streaming (%zu bytes): %u/%u match one-shot", ml, match, runs);
        printf("streaming == one-shot, %5zu-byte message: %u/%u splits/chunkings\n", ml, match, runs);
    }

    /* Misuse fails closed. */
    rnd_bytes(msg, 50);
    make_signed(50);
    struct tls_mldsa44_verify_ctx c;
    memset(&c, 0, sizeof c);
    CHECK(!tls_mldsa44_verify_update(&c, msg, 50), "update without init");
    CHECK(!tls_mldsa44_verify_final(&c, sig, sizeof sig), "final without init");
    CHECK(tls_mldsa44_verify_init(&c, pk, sizeof pk, NULL, 0), "init");
    CHECK(!tls_mldsa44_verify_update(&c, NULL, 10), "NULL chunk rejected");
    CHECK(!tls_mldsa44_verify_update(&c, msg, 50), "poisoned context refuses updates");
    CHECK(!tls_mldsa44_verify_final(&c, sig, sizeof sig), "poisoned context rejects valid sig");
    CHECK(tls_mldsa44_verify_init(&c, pk, sizeof pk, NULL, 0) && tls_mldsa44_verify_update(&c, msg, 50) &&
          tls_mldsa44_verify_final(&c, sig, sizeof sig), "valid stream");
    CHECK(!tls_mldsa44_verify_update(&c, msg, 1), "update after final");
    CHECK(!tls_mldsa44_verify_final(&c, sig, sizeof sig), "second final");
    CHECK(!tls_mldsa44_verify_init(&c, pk, sizeof pk, ctxs, 256), "init context 256");
    CHECK(!tls_mldsa44_verify_final(&c, sig, sizeof sig), "final after bad init");
    CHECK(!tls_mldsa44_verify_init(NULL, pk, sizeof pk, NULL, 0), "NULL ctx");
    CHECK(!tls_mldsa44_verify_update(NULL, msg, 1) && !tls_mldsa44_verify_final(NULL, sig, sizeof sig), "NULL ctx");
    printf("streaming misuse: fails closed\n");
}

static void signing_checks(void)
{
    /* Deterministic core is reproducible; hedged signatures differ but verify. */
    rnd_bytes(msg, 77);
    CHECK(tls_mldsa44_keygen(pk, sk), "keygen");
    memset(rndv, 0, sizeof rndv);
    CHECK(sign_det(sig, sk, msg, 77, NULL, 0, rndv) && sign_det(sig2, sk, msg, 77, NULL, 0, rndv) &&
          !memcmp(sig, sig2, sizeof sig), "deterministic sign reproducible");
    CHECK(v1(sig, msg, 77), "deterministic signature verifies");
    CHECK(tls_mldsa44_sign(sig, sk, sizeof sk, msg, 77, NULL, 0) &&
          tls_mldsa44_sign(sig2, sk, sizeof sk, msg, 77, NULL, 0), "hedged sign");
    CHECK(memcmp(sig, sig2, sizeof sig) && v1(sig, msg, 77) && v1(sig2, msg, 77), "hedged signatures differ and verify");

    /* Streaming sign over odd chunks gives a signature that verifies. */
    rnd_bytes(msg, 10240);
    struct tls_mldsa44_sign_ctx sc;
    bool ok = tls_mldsa44_sign_init(&sc, sk, sizeof sk, NULL, 0);
    for (size_t off = 0, k = 1; ok && off < 10240; off += k, k = k * 3 % 1000 + 1)
        ok = tls_mldsa44_sign_update(&sc, msg + off, off + k > 10240 ? 10240 - off : k);
    ok = tls_mldsa44_sign_final(&sc, sig) && ok;
    CHECK(ok && v1(sig, msg, 10240), "streaming sign verifies");

    /* Misuse and malformed keys fail closed and zero the output. */
    memset(sig, 0xAA, sizeof sig);
    CHECK(!tls_mldsa44_sign(sig, sk, sizeof sk - 1, msg, 10, NULL, 0), "sign sk 2559");
    bool zeroed = true;
    for (size_t i = 0; i < sizeof sig; i++) zeroed &= sig[i] == 0;
    CHECK(zeroed, "failed sign zeroes sig");
    CHECK(!tls_mldsa44_sign(sig, sk, sizeof sk, msg, 10, ctxs, 256), "sign context 256");
    CHECK(!tls_mldsa44_sign(sig, sk, sizeof sk, NULL, 10, NULL, 0), "sign NULL msg");
    memcpy(sk2, sk, sizeof sk);
    tbits_put(sk2 + 128, 0, 3, 7);                 /* s1[0][0] raw 7: eta - 7 = -5 */
    CHECK(!tls_mldsa44_sign(sig, sk2, sizeof sk2, msg, 10, NULL, 0), "malformed sk (s1) rejected");
    memcpy(sk2, sk, sizeof sk);
    tbits_put(SK_S2(sk2, 3), 255 * 3, 3, 5);       /* last s2 coefficient raw 5 */
    CHECK(!tls_mldsa44_sign(sig, sk2, sizeof sk2, msg, 10, NULL, 0), "malformed sk (s2) rejected");
    memset(&sc, 0, sizeof sc);
    CHECK(!tls_mldsa44_sign_update(&sc, msg, 1) && !tls_mldsa44_sign_final(&sc, sig), "sign without init");
    CHECK(tls_mldsa44_sign_init(&sc, sk, sizeof sk, NULL, 0) && !tls_mldsa44_sign_update(&sc, NULL, 3) &&
          !tls_mldsa44_sign_final(&sc, sig), "poisoned sign context");
    /* Seed-only keys: keygen_internal(xi) reproduces the same pair. */
    rnd_bytes(seed, sizeof seed);
    CHECK(tls_mldsa44_keygen_internal(pk, sk, seed) && tls_mldsa44_keygen_internal(pk2, sk2, seed) &&
          !memcmp(pk, pk2, sizeof pk) && !memcmp(sk, sk2, sizeof sk), "keygen_internal deterministic");
    printf("signing: deterministic/hedged/streaming sign verify; malformed sk and misuse rejected\n");
}

static void heap_checks(void)
{
    /* The workspace is a one-shot heap allocation: exactly the advertised
     * size, never more than one live, and gone after every call. */
    rnd_bytes(msg, 64);
    heap_shim_peak_request = 0;
    make_signed(64);
    CHECK(heap_shim_peak_request == tls_mldsa44_workspace_size(),
          "largest allocation %zu, workspace %zu", heap_shim_peak_request, tls_mldsa44_workspace_size());
    CHECK(heap_shim_live == 0, "%zu allocations live after keygen/sign/verify", heap_shim_live);

    /* Allocation failure fails closed and leaves outputs zeroed. */
    heap_shim_fail_next = 1;
    CHECK(!v1(sig, msg, 64), "verify with no heap rejects");
    CHECK(v1(sig, msg, 64), "verify recovers when the heap returns");
    heap_shim_fail_next = 1;
    memset(sig2, 0xAA, sizeof sig2);
    CHECK(!tls_mldsa44_sign(sig2, sk, sizeof sk, msg, 64, NULL, 0), "sign with no heap fails");
    bool zero = true;
    for (size_t i = 0; i < sizeof sig2; i++) zero &= sig2[i] == 0;
    CHECK(zero, "failed sign zeroes sig");
    heap_shim_fail_next = 1;
    memset(pk2, 0xAA, sizeof pk2);
    CHECK(!tls_mldsa44_keygen(pk2, sk2), "keygen with no heap fails");
    zero = true;
    for (size_t i = 0; i < sizeof pk2; i++) zero &= pk2[i] == 0;
    for (size_t i = 0; i < sizeof sk2; i++) zero &= sk2[i] == 0;
    CHECK(zero, "failed keygen zeroes pk and sk");
    heap_shim_fail_next = 0;

    /* A nested call while the workspace is held is refused. */
    CHECK(ws_acquire(MLDSA_WS_SMALL), "hold workspace");
    CHECK(!v1(sig, msg, 64), "nested verify refused");
    CHECK(!tls_mldsa44_sign(sig2, sk, sizeof sk, msg, 64, NULL, 0), "nested sign refused");
    ws_release(MLDSA_WS_SMALL);
    CHECK(v1(sig, msg, 64), "verify after release");
    CHECK(heap_shim_live == 0, "%zu allocations live at end", heap_shim_live);
    printf("heap: one %zu-byte workspace per call, %zu live after; alloc failure and nesting fail closed\n",
           tls_mldsa44_workspace_size(), heap_shim_live);
}

int main(void)
{
    acvp_vectors();
    arithmetic_checks();
    length_checks();
    bit_flip_checks();
    hint_encoding_checks();
    z_bound_checks();
    message_checks();
    streaming_checks();
    signing_checks();
    heap_checks();
    CHECK(heap_shim_live == 0, "leak: %zu allocations live", heap_shim_live);
    printf("workspace: %zu bytes (heap, per call); verify ctx: %zu bytes\n",
           tls_mldsa44_workspace_size(), sizeof(struct tls_mldsa44_verify_ctx));
    if (failures) { printf("%d FAILURES\n", failures); return 1; }
    printf("all checks passed\n");
    return 0;
}
