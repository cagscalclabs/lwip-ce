/*
 * ML-DSA-44 (FIPS 204).
 *
 * Verification:
 *   ML-DSA.Verify (Algorithm 3) -> ML-DSA.Verify_internal (Algorithm 8).
 *   The message is streamed into mu = H(tr || M', 64) by the caller-owned
 *   struct tls_mldsa44_verify_ctx, so init()/update() keep no global state.
 *
 * Key generation and signing:
 *   ML-DSA.KeyGen (Algorithm 1) -> KeyGen_internal (Algorithm 6) and
 *   ML-DSA.Sign (Algorithm 2, hedged) -> Sign_internal (Algorithm 7), with
 *   the message streamed into mu the same way. Only the chosen-rnd /
 *   chosen-mu / internal-interface hooks used by the ACVP host test are
 *   behind TLS_MLDSA_TEST.
 *
 * Every constant, bound and encoding is taken from FIPS 204 (August 2024):
 * Table 1/Table 2 for ML-DSA-44, Algorithms 14-42 for the subroutines and
 * Appendix B for the zetas table. Section and algorithm numbers are cited
 * at each use.
 *
 * Memory (see docs/perf/mldsa44-ram.md): no static buffers.
 *   - keygen, sign final() and verify final() each take one workspace from
 *     the lwIP heap for the duration of the call and wipe and free it before
 *     returning; nothing persists between calls. Verify and keygen take a
 *     shorter prefix of it (a row accumulator and one more row); sign takes
 *     all of it (the full w vector).
 *   - Matrix A is never stored. For each row i, each entry A[i][j] is
 *     sampled from rho with SHAKE128 (RejNTTPoly) into one polynomial buffer
 *     and multiply-accumulated into the row accumulator.
 *   - NTT(z) / NTT(y) / NTT(s1) is kept for all l columns (every row uses it).
 *   - Products with the challenge c (tau = 39 coefficients in {-1, 1}) are
 *     computed directly in R_q as sparse negacyclic products, so neither
 *     NTT(c) nor NTT(t1), NTT(s1), NTT(s2), NTT(t0) is stored. Because
 *     NTT^-1 is linear and NTT^-1(NTT(a) o NTT(b)) = a*b in R_q (Section 2.5)
 *     the results are identical to Algorithms 7 and 8.
 *   - w1' is never stored in verify: each row is UseHint-ed in place and its
 *     w1Encode bytes are absorbed into H(mu || w1Encode(w1'), lambda/4) as
 *     they are produced.
 *   - Signing keeps w = NTT^-1(A o NTT(y)) for the whole attempt (so A is
 *     expanded once per attempt), recovers y = NTT^-1(NTT(y)) in place when
 *     z is formed (NTT(y) is not modified by the matrix rows), unpacks
 *     s1/s2/t0 one polynomial at a time straight from the packed sk, and
 *     writes z and h directly into the caller's signature buffer.
 *   - Key generation streams s1/s2 straight into sk and computes t one row
 *     at a time (Power2Round into pk and sk as it goes).
 *
 * Arithmetic: coefficients are stored canonical in [0, q) in mldsa_coeff
 * (uint24_t on the eZ80, uint32_t on hosts). q < 2^23, so every add, sub,
 * compare and rounding step below is done in plain `int` (24 bits on the
 * eZ80: native registers, no 32-bit library calls) with every intermediate
 * kept inside the signed 24-bit range, so hosts compute identical values.
 * Only the field multiply needs more than 24 bits; it lives in the NTT and
 * pointwise kernels, which are eZ80 assembly in primitives/mldsa.s.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../includes/accel.h"
#include "../includes/mldsa.h"
#include "../includes/sha3.h"
#include "../includes/bytes.h"
#include "../includes/random.h"
#include "../includes/scratch.h"

/* ---------------------------------------------------------------------------
 * FIPS 204 Table 1, ML-DSA-44
 * ------------------------------------------------------------------------- */
#define MLDSA_N       256
#define MLDSA_Q       8380417                 /* < 2^23: fits a 24-bit int */
#define MLDSA_D       13                      /* dropped bits from t */
#define MLDSA_TAU     39                      /* +-1's in c */
#define MLDSA_LAMBDA  128                     /* collision strength of c~ */
#define MLDSA_GAMMA1  (1 << 17)               /* 2^17 */
#define MLDSA_GAMMA2  ((MLDSA_Q - 1) / 88)    /* (q-1)/88 = 95232 */
#define MLDSA_K       4
#define MLDSA_L       4
#define MLDSA_ETA     2
#define MLDSA_BETA    (MLDSA_TAU * MLDSA_ETA) /* 78 */
#define MLDSA_OMEGA   80                      /* max 1's in h */

/* Derived encoding sizes (Algorithms 22-28). */
#define MLDSA_CTILDE_BYTES (MLDSA_LAMBDA / 4)          /* 32 */
#define MLDSA_T1_BITS      10                          /* bitlen(q-1) - d = 23 - 13 */
#define MLDSA_Z_BITS       18                          /* 1 + bitlen(gamma1 - 1) */
#define MLDSA_W1_M         ((MLDSA_Q - 1) / (2 * MLDSA_GAMMA2))  /* 44 */
#define MLDSA_W1_BITS      6                           /* bitlen(m - 1) = bitlen(43) */
#define MLDSA_ETA_BITS     3                           /* bitlen(2*eta) */
#define MLDSA_POLY_T1_BYTES (32 * MLDSA_T1_BITS)       /* 320 */
#define MLDSA_POLY_Z_BYTES  (32 * MLDSA_Z_BITS)        /* 576 */
#define MLDSA_POLY_ETA_BYTES (32 * MLDSA_ETA_BITS)     /* 96 */
#define MLDSA_POLY_T0_BYTES (32 * MLDSA_D)             /* 416 */
#define MLDSA_POLY_W1_BYTES (32 * MLDSA_W1_BITS)       /* 192 */
#define MLDSA_SIG_Z_OFF     MLDSA_CTILDE_BYTES
#define MLDSA_SIG_H_OFF     (MLDSA_CTILDE_BYTES + MLDSA_L * MLDSA_POLY_Z_BYTES)
#define MLDSA_SHAKE128_RATE 168
#define MLDSA_SHAKE256_RATE 136

_Static_assert((MLDSA_Q - 1) % 88 == 0 && MLDSA_GAMMA2 == 95232, "gamma2");
_Static_assert((MLDSA_Q - 1) % (2 * MLDSA_GAMMA2) == 0 && MLDSA_W1_M == 44, "m");
_Static_assert(MLDSA_BETA == 78, "beta");
_Static_assert(32 + 32 * MLDSA_K * MLDSA_T1_BITS == TLS_MLDSA44_PK_LEN, "pk length (Table 2)");
_Static_assert(MLDSA_CTILDE_BYTES + MLDSA_L * 32 * MLDSA_Z_BITS + MLDSA_OMEGA + MLDSA_K
               == TLS_MLDSA44_SIG_LEN, "sig length (Table 2)");
_Static_assert(32 + 32 + 64 + 32 * ((MLDSA_K + MLDSA_L) * MLDSA_ETA_BITS + MLDSA_D * MLDSA_K)
               == TLS_MLDSA44_SK_LEN, "sk length (Table 2)");

#ifdef __ez80__
typedef uint24_t mldsa_coeff;
#define TLS_MLDSA_ASM     /* NTT / pointwise kernels in primitives/mldsa.s */
#else
typedef uint32_t mldsa_coeff;
#endif
typedef mldsa_coeff mldsa_poly[MLDSA_N];

#define INT_BITS ((int)(sizeof(int) * 8))
_Static_assert(sizeof(int) >= 3, "int must hold 24 bits");

/* ---------------------------------------------------------------------------
 * Workspace: one-shot heap allocation per keygen / sign final / verify final
 * ------------------------------------------------------------------------- */
struct mldsa_ws {
    mldsa_poly vhat[MLDSA_L];        /* NTT(z) verify / NTT(y) sign / NTT(s1) keygen;
                                        sign reuses it as scratch once w is formed */
    mldsa_poly apoly;                /* one entry A[i][j]; verify: t1*2^d row */
    uint8_t xbuf[MLDSA_POLY_W1_BYTES];    /* squeeze blocks, w1Encode of one row */
    int8_t c[MLDSA_N];               /* challenge c = SampleInBall(c~) */
    uint8_t cpos[MLDSA_TAU];         /* positions of c's non-zeros */
    int8_t csgn[MLDSA_TAU];          /* their signs */
    struct tls_sha3_context xof;     /* RejNTTPoly, SampleInBall, ExpandMask, RejBoundedPoly */
    uint8_t rhopp[64];               /* rho'' (sign) / rho' (keygen) */
    uint8_t seed[66];                /* rho||s||r, rho''||kappa, rho'||r */
    uint8_t ctilde2[MLDSA_CTILDE_BYTES];  /* recomputed c~' */
    uint8_t signs[8];                /* SampleInBall sign bits */
    mldsa_poly w[MLDSA_K];           /* MUST stay last: verify/keygen allocate
                                        only w[0] (the row accumulator) and
                                        w[1] (verify: c * t1) */
};
#define MLDSA_WS_SMALL (offsetof(struct mldsa_ws, w) + 2 * sizeof(mldsa_poly))
#define MLDSA_WS_FULL  sizeof(struct mldsa_ws)

/* Held only inside one public call. A second acquire while one is held is
 * refused, so accidental reentrancy fails closed instead of corrupting it. */
static struct mldsa_ws *g_mldsa_ws;
#define ws (*g_mldsa_ws)

static bool ws_acquire(size_t len)
{
    if (g_mldsa_ws)
        return false;
    g_mldsa_ws = (struct mldsa_ws *)tls_crypto_ws_acquire(len);
    return g_mldsa_ws != NULL;
}

/* Wipes and returns the workspace; len as passed to ws_acquire. */
static void ws_release(size_t len)
{
    tls_crypto_ws_release(g_mldsa_ws, len);
    g_mldsa_ws = NULL;
}

size_t tls_mldsa44_workspace_size(void)
{
    return MLDSA_WS_FULL;
}

/* ---------------------------------------------------------------------------
 * Arithmetic mod q in `int` (operands canonical in [0, q) unless noted), for
 * the host reference only. ez80-clang turns these mask selects into
 * conditional branches, so the eZ80 build must not run them on secrets: it
 * uses the kernels in primitives/mldsa.s for every coefficient-wise step.
 * ------------------------------------------------------------------------- */
#ifndef TLS_MLDSA_ASM
static inline int neg_mask(int v)           /* -1 if v < 0, else 0 */
{
    return v >> (INT_BITS - 1);
}

static inline mldsa_coeff add_q(mldsa_coeff a, mldsa_coeff b)
{
    int r = (int)a - MLDSA_Q + (int)b;            /* in [-q, q - 2] */
    return (mldsa_coeff)(r + (MLDSA_Q & neg_mask(r)));
}

static inline mldsa_coeff sub_q(mldsa_coeff a, mldsa_coeff b)
{
    int r = (int)a - (int)b;                      /* in (-q, q) */
    return (mldsa_coeff)(r + (MLDSA_Q & neg_mask(r)));
}

/* Small signed integer (|v| < q) to its canonical residue. */
static inline mldsa_coeff to_q(int v)
{
    return (mldsa_coeff)(v + (MLDSA_Q & neg_mask(v)));
}

/* Canonical residue to its mod+- q representative in (-(q-1)/2, (q-1)/2]. */
static inline int centered(mldsa_coeff x)
{
    int v = (int)x;
    return v - (MLDSA_Q & neg_mask((MLDSA_Q - 1) / 2 - v));
}

static inline int abs_ct(int v)
{
    int m = neg_mask(v);
    return (v ^ m) - m;
}
#endif

/* ---------------------------------------------------------------------------
 * NTT kernels (Algorithms 41, 42, 45). Canonical residues in and out.
 *
 *   tls_mldsa_ntt(f):              f = NTT(f)
 *   tls_mldsa_pointwise_acc(c,a,b): c += a o b * 2^-23        (Montgomery)
 *   tls_mldsa_invntt(f):           f = NTT^-1(f) * 2^23
 *   tls_mldsa_invntt_plain(f):     f = NTT^-1(f)
 *   tls_mldsa_sparse_acc(o,s,p,g): o += c * s in Z[X]/(X^256 + 1), plain
 *       integer (two's complement) arithmetic on small signed values, c
 *       given sparse: tau positions p[] (increasing) and signs g[] = +-1.
 *       o and s must not overlap. Every term costs exactly 256 add/subs;
 *       the split point and the add/sub choice depend only on c.
 *
 * The 2^-23 of the Montgomery product (R = 2^23; q^-1 mod R = 1 + 2^13, so
 * the reduction is shifts and adds) is cancelled by invntt, which
 * only ever runs on a sum of pointwise products, so
 * invntt(sum_j pointwise(a_j, b_j)) = NTT^-1(sum_j a_j o b_j) exactly.
 * ------------------------------------------------------------------------- */
#ifdef TLS_MLDSA_ASM
void tls_mldsa_ntt(mldsa_coeff *f);
void tls_mldsa_invntt(mldsa_coeff *f);
void tls_mldsa_invntt_plain(mldsa_coeff *f);
void tls_mldsa_pointwise_acc(mldsa_coeff *acc, const mldsa_coeff *a, const mldsa_coeff *b);
void tls_mldsa_sparse_acc(mldsa_coeff *out, const mldsa_coeff *in,
                          const uint8_t *cpos, const int8_t *csgn);
#else
/* zetas[k] = zeta^BitRev8(k) mod q, zeta = 1753 (FIPS 204 Appendix B).
 * Checked against the published table and recomputed by tests/host/mldsa44. */
static const int32_t mldsa_zetas[MLDSA_N] = {
          0, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178,  557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292,  676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
     394148,  928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354,  556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066,  482649, 1148858, 5418153, 7814814,  169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313,  235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980,  621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
     348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
       1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243,   87208,  636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605,  822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411,  635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219,  141835, 8291116, 2513018, 7025525,  613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610,  586241, 7200804,  527981, 5637006,
    6903432, 1994046, 2491325, 6987258,  507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469,  749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542,  214880,  545376, 7609976,
    3105558, 7277073,  508145, 7826699,  860144, 3430436,  140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983,
};
#define MLDSA_NTT_F 8347681                   /* 256^-1 mod q, Algorithm 42 */
#define MLDSA_NTT_F_MONT 32768                /* 256^-1 * 2^23 mod q = 2^15 */

static mldsa_coeff mul_q(mldsa_coeff a, mldsa_coeff b)
{
    return (mldsa_coeff)(((uint64_t)a * b) % MLDSA_Q);
}

/* a * b * 2^-23 mod q, step for step the reduction in primitives/mldsa.s
 * (d_mont), so the host test checks the assembly's arithmetic. R = 2^23,
 * q^-1 mod R = 1 + 2^13:
 *   x = P mod 2^23, M = x + ((x mod 2^10) << 13) < 2^24, k = M >> 23,
 *   m = M mod 2^23 = x q^-1 mod R;
 *   t = (P - m q) / 2^23 = (P >> 23) + (m >> 10) + k - m, in (-q, q),
 *   plus q if negative (P + m (2^13 - 1) splits as (m >> 10) 2^23 +
 *   [x + (m mod 2^10) 2^13 - m] and the bracket is M - m = k 2^23). */
static mldsa_coeff mont_mul(mldsa_coeff a, mldsa_coeff b)
{
    uint64_t p = (uint64_t)a * b;
    uint32_t x = (uint32_t)p & 0x7FFFFFu, phi = (uint32_t)(p >> 23);
    uint32_t mm = x + ((x & 1023u) << 13);
    uint32_t k = mm >> 23, m = mm & 0x7FFFFFu;
    int32_t t = (int32_t)(phi + (m >> 10) + k) - (int32_t)m;
    return (mldsa_coeff)(t + (MLDSA_Q & -(int32_t)(t < 0)));
}

/* Algorithm 41: NTT, in place. */
static void tls_mldsa_ntt(mldsa_coeff *w)
{
    unsigned m = 0;
    for (unsigned len = 128; len >= 1; len >>= 1) {
        for (unsigned start = 0; start < MLDSA_N; start += 2 * len) {
            mldsa_coeff z = (mldsa_coeff)mldsa_zetas[++m];
            for (unsigned j = start; j < start + len; j++) {
                mldsa_coeff t = mul_q(z, w[j + len]);
                w[j + len] = sub_q(w[j], t);
                w[j] = add_q(w[j], t);
            }
        }
    }
}

/* Algorithm 42: NTT^-1, in place, then times `scale`. */
static void invntt_scaled(mldsa_coeff *w, mldsa_coeff scale)
{
    unsigned m = MLDSA_N;
    for (unsigned len = 1; len < MLDSA_N; len <<= 1) {
        for (unsigned start = 0; start < MLDSA_N; start += 2 * len) {
            mldsa_coeff z = (mldsa_coeff)(MLDSA_Q - mldsa_zetas[--m]);   /* -zetas[m] mod q */
            for (unsigned j = start; j < start + len; j++) {
                mldsa_coeff t = w[j];
                w[j] = add_q(t, w[j + len]);
                w[j + len] = mul_q(z, sub_q(t, w[j + len]));
            }
        }
    }
    for (unsigned j = 0; j < MLDSA_N; j++)
        w[j] = mul_q(scale, w[j]);
}

static void tls_mldsa_invntt(mldsa_coeff *w)
{
    invntt_scaled(w, MLDSA_NTT_F_MONT);              /* f * 2^23 */
}

static void tls_mldsa_invntt_plain(mldsa_coeff *w)
{
    invntt_scaled(w, MLDSA_NTT_F);                   /* f */
}

static void tls_mldsa_sparse_acc(mldsa_coeff *out, const mldsa_coeff *in,
                                 const uint8_t *cpos, const int8_t *csgn)
{
    for (unsigned i = 0; i < MLDSA_TAU; i++) {
        unsigned m = cpos[i], k;
        mldsa_coeff *hi = out + m;                   /* no wrap: k + m < 256 */
        const mldsa_coeff *tw = in + (MLDSA_N - m);  /* wraps to k + m - 256, negated */
        if (csgn[i] < 0) {
            for (k = 0; k < MLDSA_N - m; k++)
                hi[k] -= in[k];
            for (k = 0; k < m; k++)
                out[k] += tw[k];
        } else {
            for (k = 0; k < MLDSA_N - m; k++)
                hi[k] += in[k];
            for (k = 0; k < m; k++)
                out[k] -= tw[k];
        }
    }
}

/* acc += a o b * 2^-23 (Algorithm 45, MultiplyNTT, accumulated). */
static void tls_mldsa_pointwise_acc(mldsa_coeff *acc, const mldsa_coeff *a, const mldsa_coeff *b)
{
    for (unsigned n = 0; n < MLDSA_N; n++)
        acc[n] = add_q(acc[n], mont_mul(a[n], b[n]));
}
#endif

/* ---------------------------------------------------------------------------
 * Rounding (Section 7.4), one coefficient at a time: the host reference for
 * tls_mldsa_decompose_poly / tls_mldsa_power2round / tls_mldsa_fold_t1,
 * checked by tests/host/mldsa44 against the literal algorithms for every
 * input.
 * ------------------------------------------------------------------------- */
#ifndef TLS_MLDSA_ASM
/* Algorithm 36: Decompose(r), r canonical. Returns r1, stores r0.
 * r1 = floor((r + gamma2 - 1) / (2 gamma2)) is the value before the q-1
 * special case. 2 gamma2 = 2^11 * 93, and floor(x / 93) = (x * 2819) >> 18
 * for x = (r + gamma2 - 1) >> 11 <= 4138 (x * 2819 < 2^24). The assembly
 * computes the same quotient as (11x + ((3x) >> 8)) >> 10, which is equal
 * because 2819 = 11 * 256 + 3. */
static int decompose(mldsa_coeff r, int *r0_out)
{
    unsigned x = ((unsigned)r + (MLDSA_GAMMA2 - 1)) >> 11;
    int r1 = (int)((x * 2819u) >> 18);
    int r0 = (int)r - r1 * (2 * MLDSA_GAMMA2);    /* in (-gamma2, gamma2] */
    int m = neg_mask(MLDSA_W1_M - 1 - r1);        /* -1 iff r - r0 = q - 1 */
    *r0_out = r0 + m;                             /* r0 - 1 */
    return r1 & ~m;                               /* 0 */
}

/* Algorithm 35: Power2Round(r), r canonical. Returns r1, stores r0 in
 * (-2^12, 2^12]. r1 = floor((r + 2^12 - 1) / 2^13), as the assembly does. */
static int power2round(mldsa_coeff r, int *r0_out)
{
    int r1 = (int)(((unsigned)r + (1u << (MLDSA_D - 1)) - 1) >> MLDSA_D);
    *r0_out = (int)r - (r1 << MLDSA_D);
    return r1;
}

/* x * 2^13 mod q for |x| < 2^16, canonical. x = hi 2^10 + lo with
 * 0 <= lo < 2^10, and 2^23 = 2^13 - 1 (mod q), so x 2^13 = lo 2^13 + hi
 * (2^13 - 1) with lo 2^13 <= q - 1 and |hi (2^13 - 1)| < q. */
static mldsa_coeff shl13_q(int x)
{
    int lo = x & 1023, hi = x >> 10;
    return add_q((mldsa_coeff)(lo << 13), to_q(hi * 8191));
}
#endif

/* Algorithm 40: UseHint(h, r) given (r1, r0) = Decompose(r). Public data
 * (verify). */
static int use_hint_parts(bool h, int r1, int r0)
{
    if (!h)
        return r1;
    if (r0 > 0)
        return r1 == MLDSA_W1_M - 1 ? 0 : r1 + 1;
    return r1 == 0 ? MLDSA_W1_M - 1 : r1 - 1;
}

#ifndef TLS_MLDSA_ASM
static inline int use_hint(bool h, mldsa_coeff r)    /* Algorithm 40 (host test) */
{
    int r0;
    int r1 = decompose(r, &r0);
    return use_hint_parts(h, r1, r0);
}
#endif

/* ---------------------------------------------------------------------------
 * Coefficient-wise kernels over whole polynomials (primitives/mldsa.s, with
 * the C reference below for the host). Everything that sees secrets (y, s1,
 * s2, t0, w, c*s, c*t0) goes through these, which have no data-dependent
 * branches or addresses. Fields are little-endian bit strings (Algorithms
 * 9-13).
 *
 *   tls_mldsa_unpack(o, in, bits, b, canon): o[k] = b - field k of `bits`
 *       bits (BitUnpack, Algorithm 19), as a small signed integer, or its
 *       canonical residue when canon. 3 <= bits <= 18. Fields are decoded
 *       last to first, so o may start at in: output k (bytes [sk, sk + s),
 *       s = sizeof(coeff) >= 3) never covers a byte of fields 0..k-1.
 *   tls_mldsa_pack(out, in, bits, b): BitPack (Algorithm 17) of field k =
 *       b - in[k], or SimpleBitPack (Algorithm 16) of in[k] when b == 0.
 *       Each field must lie in [0, 2^bits).
 *   tls_mldsa_decompose_poly(hi, r, keep): hi[n] = r1 of Decompose(r[n])
 *       (Algorithm 36), and r[n] = r0 unless keep. r canonical.
 *   tls_mldsa_power2round(t1, r): (t1[n], r[n]) = Power2Round(r[n])
 *       (Algorithm 35). r canonical.
 *   tls_mldsa_rej_parse(a, n, buf): the inner loop of RejNTTPoly (Algorithm
 *       30) over one 168-byte SHAKE128 block: candidates < q are appended to
 *       a from index n, up to 256; returns the new n. Public data.
 *   tls_mldsa_rej_eta(s, n, buf): the same for RejBoundedPoly, eta = 2
 *       (Algorithms 31 and 15), over one 136-byte SHAKE256 block: s[n] =
 *       2 - (b mod 5) as a signed integer for each half-byte b < 15. Only the
 *       rejection (b = 15) branches; b mod 5 is computed without branches.
 *   tls_mldsa_chknorm(p, bound): nonzero iff some |p[n]| >= bound (p signed,
 *       0 < bound < 2^22). Always visits all 256 coefficients.
 *   tls_mldsa_center(p): canonical residue -> mod+- q representative.
 *   tls_mldsa_poly_addq(o, in, sub): o = o + in (sub: o - in) mod q, with o
 *       canonical and in signed, |in| < q.
 *   tls_mldsa_fold_t1(acc, ct1): acc += ct1 * 2^13 mod q, |ct1| < 2^16,
 *       acc canonical. Public data (verify).
 * ------------------------------------------------------------------------- */
#ifdef TLS_MLDSA_ASM
void tls_mldsa_unpack(mldsa_coeff *out, const uint8_t *in, unsigned bits, int b, int canon);
void tls_mldsa_pack(uint8_t *out, const mldsa_coeff *in, unsigned bits, int b);
void tls_mldsa_decompose_poly(mldsa_coeff *hi, mldsa_coeff *r, int keep);
void tls_mldsa_power2round(mldsa_coeff *t1, mldsa_coeff *r);
unsigned tls_mldsa_rej_parse(mldsa_coeff *a, unsigned n, const uint8_t *buf);
unsigned tls_mldsa_rej_eta(mldsa_coeff *s, unsigned n, const uint8_t *buf);
int tls_mldsa_chknorm(const mldsa_coeff *p, int bound);
void tls_mldsa_center(mldsa_coeff *p);
void tls_mldsa_poly_addq(mldsa_coeff *out, const mldsa_coeff *in, int sub);
void tls_mldsa_fold_t1(mldsa_coeff *acc, const mldsa_coeff *ct1);
#else
static void tls_mldsa_unpack(mldsa_coeff *out, const uint8_t *in, unsigned bits, int b, int canon)
{
    const uint8_t *p = in + 32 * bits;            /* 256 * bits / 8 bytes */
    uint32_t acc = 0;
    unsigned have = 0;
    for (unsigned k = MLDSA_N; k-- > 0;) {
        while (have < bits) {
            acc = (acc << 8) | *--p;
            have += 8;
        }
        have -= bits;
        int v = b - (int)((acc >> have) & ((1u << bits) - 1));
        acc &= (1u << have) - 1;
        out[k] = canon ? to_q(v) : (mldsa_coeff)v;
    }
}

static void tls_mldsa_pack(uint8_t *out, const mldsa_coeff *in, unsigned bits, int b)
{
    uint32_t acc = 0;
    unsigned have = 0;
    for (unsigned k = 0; k < MLDSA_N; k++) {
        unsigned f = (unsigned)(b ? b - (int)in[k] : (int)in[k]) & ((1u << bits) - 1);
        acc |= (uint32_t)f << have;
        for (have += bits; have >= 8; have -= 8) {
            *out++ = (uint8_t)acc;
            acc >>= 8;
        }
    }
}

static void tls_mldsa_decompose_poly(mldsa_coeff *hi, mldsa_coeff *r, int keep)
{
    for (unsigned n = 0; n < MLDSA_N; n++) {
        int r0;
        hi[n] = (mldsa_coeff)decompose(r[n], &r0);
        if (!keep)
            r[n] = (mldsa_coeff)r0;
    }
}

static void tls_mldsa_power2round(mldsa_coeff *t1, mldsa_coeff *r)
{
    for (unsigned n = 0; n < MLDSA_N; n++) {
        int r0;
        t1[n] = (mldsa_coeff)power2round(r[n], &r0);
        r[n] = (mldsa_coeff)r0;
    }
}

static unsigned tls_mldsa_rej_parse(mldsa_coeff *a, unsigned n, const uint8_t *buf)
{
    for (const uint8_t *b = buf; b < buf + MLDSA_SHAKE128_RATE && n < MLDSA_N; b += 3) {
        /* Algorithm 14: CoeffFromThreeBytes, bottom if >= q. */
        uint32_t v = b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)(b[2] & 0x7F) << 16);
        if (v < (uint32_t)MLDSA_Q)
            a[n++] = (mldsa_coeff)v;
    }
    return n;
}

static unsigned tls_mldsa_rej_eta(mldsa_coeff *s, unsigned n, const uint8_t *buf)
{
    for (unsigned p = 0; p < 2 * MLDSA_SHAKE256_RATE && n < MLDSA_N; p++) {
        unsigned b = (p & 1) ? (unsigned)buf[p >> 1] >> 4 : buf[p >> 1] & 15u;
        if (b < 15)                               /* CoeffFromHalfByte, Algorithm 15 */
            s[n++] = (mldsa_coeff)(MLDSA_ETA - (int)(b % 5));
    }
    return n;
}

static int tls_mldsa_chknorm(const mldsa_coeff *p, int bound)
{
    int bad = 0;
    for (unsigned n = 0; n < MLDSA_N; n++)
        bad |= abs_ct((int)p[n]) >= bound;
    return bad;
}

static void tls_mldsa_center(mldsa_coeff *p)
{
    for (unsigned n = 0; n < MLDSA_N; n++)
        p[n] = (mldsa_coeff)centered(p[n]);
}

static void tls_mldsa_poly_addq(mldsa_coeff *out, const mldsa_coeff *in, int sub)
{
    for (unsigned n = 0; n < MLDSA_N; n++) {
        mldsa_coeff v = to_q((int)in[n]);
        out[n] = sub ? sub_q(out[n], v) : add_q(out[n], v);
    }
}

static void tls_mldsa_fold_t1(mldsa_coeff *acc, const mldsa_coeff *ct1)
{
    for (unsigned n = 0; n < MLDSA_N; n++)
        acc[n] = add_q(acc[n], shl13_q((int)ct1[n]));
}
#endif

/* out[k] = b - raw_k (BitUnpack), small signed integers. */
static void unpack_poly(mldsa_coeff out[MLDSA_N], const uint8_t *in, unsigned bits, int b)
{
    tls_mldsa_unpack(out, in, bits, b, 0);
}

/* ---------------------------------------------------------------------------
 * Sampling (Section 7.3)
 * ------------------------------------------------------------------------- */

/* Algorithm 29: SampleInBall(c~) into ws.c (coefficients in {-1, 0, 1}),
 * plus the sparse form ws.cpos/ws.csgn used by every product with c. */
static bool sample_in_ball(const uint8_t ctilde[MLDSA_CTILDE_BYTES])
{
    struct tls_sha3_context *h = &ws.xof;
    int8_t *c = ws.c;
    memset(c, 0, MLDSA_N);
    if (!tls_shake256_init(h) || !tls_shake256_update(h, ctilde, MLDSA_CTILDE_BYTES) ||
        !tls_shake256_squeeze(h, ws.signs, sizeof(ws.signs)))
        return false;
    for (unsigned i = MLDSA_N - MLDSA_TAU; i < MLDSA_N; i++) {
        uint8_t j;
        do {
            if (!tls_shake256_squeeze(h, &j, 1))
                return false;
        } while (j > i);
        unsigned b = i + MLDSA_TAU - MLDSA_N;     /* h[i + tau - 256] */
        c[i] = c[j];
        c[j] = ((ws.signs[b >> 3] >> (b & 7)) & 1) ? -1 : 1;
    }
    for (unsigned n = 0, t = 0; n < MLDSA_N; n++)
        if (c[n]) {
            ws.cpos[t] = (uint8_t)n;
            ws.csgn[t++] = c[n];
        }
    return true;
}

/* out = c * in (integers; |in| small so nothing wraps). */
static void sparse_mul(mldsa_coeff out[MLDSA_N], const mldsa_coeff in[MLDSA_N])
{
    memset(out, 0, sizeof(mldsa_poly));
    tls_mldsa_sparse_acc(out, in, ws.cpos, ws.csgn);
}

/* Algorithm 30: RejNTTPoly(rho || IntegerToBytes(s,1) || IntegerToBytes(r,1))
 * into a, squeezing one SHAKE128 block (56 three-byte candidates) at a time;
 * squeezing in blocks yields the same stream as 3 bytes at a time. Public. */
static bool rej_ntt_poly(mldsa_coeff a[MLDSA_N], const uint8_t rho[32], unsigned s, unsigned r)
{
    memcpy(ws.seed, rho, 32);
    ws.seed[32] = (uint8_t)s;
    ws.seed[33] = (uint8_t)r;
    if (!tls_shake128_init(&ws.xof) || !tls_shake128_update(&ws.xof, ws.seed, 34))
        return false;
    for (unsigned n = 0; n < MLDSA_N;) {
        if (!tls_shake128_squeeze(&ws.xof, ws.xbuf, MLDSA_SHAKE128_RATE))
            return false;
        n = tls_mldsa_rej_parse(a, n, ws.xbuf);
    }
    return true;
}

/* acc = sum_j A[i][j] o vhat[j] (NTT domain), i.e. row i of A o vhat
 * (Algorithm 32 entry by entry). */
static bool matrix_row_mul(mldsa_coeff acc[MLDSA_N], const uint8_t rho[32], unsigned i)
{
    memset(acc, 0, sizeof(mldsa_poly));
    for (unsigned j = 0; j < MLDSA_L; j++) {
        if (!rej_ntt_poly(ws.apoly, rho, j, i))
            return false;
        tls_mldsa_pointwise_acc(acc, ws.apoly, ws.vhat[j]);
    }
    return true;
}

/* Absorbs SimpleBitPack(w1, m - 1) (Algorithm 16, b = 43, 6 bits) for one
 * polynomial. */
static bool absorb_w1(struct tls_sha3_context *h, const mldsa_coeff w1[MLDSA_N])
{
    tls_mldsa_pack(ws.xbuf, w1, MLDSA_W1_BITS, 0);
    return tls_shake256_update(h, ws.xbuf, MLDSA_POLY_W1_BYTES);
}

/* ---------------------------------------------------------------------------
 * Verification
 * ------------------------------------------------------------------------- */

/* Algorithm 21 (HintBitUnpack) acceptance test: true iff y decodes, i.e.
 * the per-polynomial end indices are non-decreasing and <= omega, the
 * positions inside each polynomial are strictly increasing, and every
 * unused position byte is zero. Anything else is a non-canonical encoding
 * and the signature is rejected (Algorithm 8, step 3). */
static bool hint_valid(const uint8_t y[MLDSA_OMEGA + MLDSA_K])
{
    unsigned index = 0;
    for (unsigned i = 0; i < MLDSA_K; i++) {
        unsigned end = y[MLDSA_OMEGA + i];
        if (end < index || end > MLDSA_OMEGA)
            return false;
        unsigned first = index;
        while (index < end) {
            if (index > first && y[index - 1] >= y[index])
                return false;
            index++;
        }
    }
    for (unsigned i = index; i < MLDSA_OMEGA; i++)
        if (y[i] != 0)
            return false;
    return true;
}

/* z[j] = BitUnpack(x_j, gamma1 - 1, gamma1) (Algorithm 19): gamma1 - v for
 * an 18-bit v, so every encoding decodes into [-gamma1 + 1, gamma1]. The
 * Algorithm 8 step-13 bound ||z||_inf < gamma1 - beta is enforced here, before
 * any further work; on success ws.vhat = NTT(z). */
static bool decode_zhat(const uint8_t *zbytes)
{
    const mldsa_coeff lim = MLDSA_GAMMA1 - MLDSA_BETA;
    for (unsigned j = 0; j < MLDSA_L; j++) {
        mldsa_coeff *z = ws.vhat[j];
        tls_mldsa_unpack(z, zbytes + (size_t)j * MLDSA_POLY_Z_BYTES, MLDSA_Z_BITS, MLDSA_GAMMA1, 1);
        for (unsigned n = 0; n < MLDSA_N; n++)        /* canonical: |z| < lim */
            if (z[n] >= lim && z[n] <= MLDSA_Q - lim)
                return false;
        tls_mldsa_ntt(z);
    }
    return true;
}

/* Algorithm 8, steps 1-13, given mu. h is scratch for H(mu || w1Encode). */
static bool verify_ws(const uint8_t *pk, const uint8_t *sig, const uint8_t mu[64],
                      struct tls_sha3_context *h)
{
    const uint8_t *rho = pk;                      /* pkDecode (Algorithm 23) */
    const uint8_t *t1 = pk + 32;
    const uint8_t *ctilde = sig;                  /* sigDecode (Algorithm 27) */
    const uint8_t *zbytes = sig + MLDSA_SIG_Z_OFF;
    const uint8_t *hint = sig + MLDSA_SIG_H_OFF;
    mldsa_coeff *acc = ws.w[0];

    /* Step 3: h = bottom -> false. */
    if (!hint_valid(hint))
        return false;
    if (!decode_zhat(zbytes))
        return false;

    /* Step 8. */
    if (!sample_in_ball(ctilde))
        return false;

    /* Steps 9-12, one row at a time:
     *   w'Approx row i = NTT^-1(A o NTT(z))_i - c * (t1_i * 2^d). */
    if (!tls_shake256_init(h) || !tls_shake256_update(h, mu, 64))
        return false;
    for (unsigned i = 0; i < MLDSA_K; i++) {
        if (!matrix_row_mul(acc, rho, i))
            return false;
        tls_mldsa_invntt(acc);
        /* c * (t1 * 2^d) = (c * t1) * 2^d: the integer product c * t1 has
         * |c t1| <= tau (2^10 - 1) < 2^16, then each coefficient is scaled. */
        unpack_poly(ws.apoly, t1 + (size_t)i * MLDSA_POLY_T1_BYTES, MLDSA_T1_BITS, 0);
        sparse_mul(ws.w[1], ws.apoly);                /* -c * t1 (raw values negated) */
        tls_mldsa_fold_t1(acc, ws.w[1]);
        tls_mldsa_decompose_poly(ws.w[1], acc, 0);    /* w[1] = r1, acc = r0 */

        /* Row i of h holds positions y[start .. y[omega+i]) (Algorithm 21),
         * strictly increasing, already validated above. */
        unsigned p = i ? hint[MLDSA_OMEGA + i - 1] : 0;
        unsigned end = hint[MLDSA_OMEGA + i];
        for (unsigned n = 0; n < MLDSA_N; n++) {
            bool hb = p < end && hint[p] == n;
            if (hb)
                p++;
            acc[n] = (mldsa_coeff)use_hint_parts(hb, (int)ws.w[1][n], (int)acc[n]);
        }
        if (!absorb_w1(h, acc))
            return false;
    }
    if (!tls_shake256_squeeze(h, ws.ctilde2, MLDSA_CTILDE_BYTES))
        return false;

    /* Step 13 (the z bound already held). Public data: plain compare. */
    uint8_t diff = 0;
    for (unsigned i = 0; i < MLDSA_CTILDE_BYTES; i++)
        diff |= (uint8_t)(ws.ctilde2[i] ^ ctilde[i]);
    return diff == 0;
}

#define MLDSA_CTX_UNUSED    0x00
#define MLDSA_CTX_ABSORBING 0xA5
#define MLDSA_CTX_FAILED    0x5A

/* mu-hash prologue: ctx->mu = H.Absorb(H.Init(), tr) with tr = H(pk, 64)
 * (Algorithm 8, steps 6-7). Uses only the caller's context. */
static bool start_mu(struct tls_mldsa44_verify_ctx *ctx, const uint8_t *pk)
{
    uint8_t tr[64];
    bool ok = tls_shake256_init(&ctx->mu) &&
              tls_shake256_update(&ctx->mu, pk, TLS_MLDSA44_PK_LEN) &&
              tls_shake256_squeeze(&ctx->mu, tr, sizeof(tr)) &&
              tls_shake256_init(&ctx->mu) &&
              tls_shake256_update(&ctx->mu, tr, sizeof(tr));
    tls_secure_memzero(tr, sizeof(tr));
    return ok;
}

bool tls_mldsa44_verify_init(struct tls_mldsa44_verify_ctx *ctx,
                             const uint8_t *pk, size_t pk_len,
                             const uint8_t *context, size_t context_len)
{
    if (!ctx)
        return false;
    tls_secure_memzero(ctx, sizeof(*ctx));        /* state = UNUSED */
    if (!pk || pk_len != TLS_MLDSA44_PK_LEN ||
        context_len > TLS_MLDSA_CTX_MAX || (context_len && !context))
        return false;
    /* M' = IntegerToBytes(0,1) || IntegerToBytes(|ctx|,1) || ctx || M (Algorithm 3). */
    const uint8_t prefix[2] = {0, (uint8_t)context_len};
    if (!start_mu(ctx, pk) || !tls_shake256_update(&ctx->mu, prefix, sizeof(prefix)) ||
        (context_len && !tls_shake256_update(&ctx->mu, context, context_len))) {
        tls_secure_memzero(ctx, sizeof(*ctx));
        return false;
    }
    ctx->pk = pk;
    ctx->state = MLDSA_CTX_ABSORBING;
    return true;
}

bool tls_mldsa44_verify_update(struct tls_mldsa44_verify_ctx *ctx,
                               const uint8_t *msg, size_t len)
{
    if (!ctx)
        return false;
    if (ctx->state != MLDSA_CTX_ABSORBING)
        return false;
    if (len == 0)
        return true;
    if (!msg || !tls_shake256_update(&ctx->mu, msg, len)) {
        ctx->state = MLDSA_CTX_FAILED;
        return false;
    }
    return true;
}

/* The coprocessor needs no workspace, so it goes first. */
static bool verify_core(const uint8_t *pk, const uint8_t *sig, const uint8_t mu[64],
                        struct tls_sha3_context *h)
{
    tls_accel_t accel = tls_accel_mldsa44_verify(pk, sig, mu);
    if (accel != TLS_ACCEL_UNAVAILABLE)
        return accel == TLS_ACCEL_OK;
    if (!ws_acquire(MLDSA_WS_SMALL))
        return false;
    bool ok = verify_ws(pk, sig, mu, h);
    ws_release(MLDSA_WS_SMALL);
    return ok;
}

bool tls_mldsa44_verify_final(struct tls_mldsa44_verify_ctx *ctx,
                              const uint8_t *sig, size_t sig_len)
{
    uint8_t mu[64];
    bool ok = false;
    if (!ctx)
        return false;
    if (ctx->state == MLDSA_CTX_ABSORBING && ctx->pk && sig && sig_len == TLS_MLDSA44_SIG_LEN &&
        tls_shake256_squeeze(&ctx->mu, mu, sizeof(mu)))
        ok = verify_core(ctx->pk, sig, mu, &ctx->mu);
    tls_secure_memzero(mu, sizeof(mu));
    tls_secure_memzero(ctx, sizeof(*ctx));
    return ok;
}

bool tls_mldsa44_verify(const uint8_t *pk, size_t pk_len,
                        const uint8_t *sig, size_t sig_len,
                        const uint8_t *context, size_t context_len,
                        const uint8_t *msg, size_t msg_len)
{
    struct tls_mldsa44_verify_ctx ctx;
    bool ok = tls_mldsa44_verify_init(&ctx, pk, pk_len, context, context_len) &&
              tls_mldsa44_verify_update(&ctx, msg, msg_len);
    /* final() runs even after a failed init/update: it rejects and wipes. */
    return tls_mldsa44_verify_final(&ctx, sig, sig_len) && ok;
}

/* ---------------------------------------------------------------------------
 * Key generation
 * ------------------------------------------------------------------------- */

/* Algorithm 31: RejBoundedPoly(rho' || IntegerToBytes(r, 2)) for eta = 2
 * (Algorithm 15), squeezing one SHAKE256 block at a time (same stream as one
 * byte at a time), into ws.apoly as signed integers. The polynomial s is
 * written as BitPack(s, eta, eta) (Algorithm 17: eta - s in 3 bits) into
 * `packed`, and either stored into a (accumulate = false) or added to a
 * (accumulate = true), mod q. */
static bool rej_bounded_poly(mldsa_coeff a[MLDSA_N], bool accumulate, uint8_t *packed,
                             const uint8_t rhop[64], unsigned r)
{
    mldsa_coeff *s = ws.apoly;
    memcpy(ws.seed, rhop, 64);
    ws.seed[64] = (uint8_t)(r & 0xFF);
    ws.seed[65] = (uint8_t)(r >> 8);
    if (!tls_shake256_init(&ws.xof) || !tls_shake256_update(&ws.xof, ws.seed, 66))
        return false;
    for (unsigned n = 0; n < MLDSA_N;) {
        if (!tls_shake256_squeeze(&ws.xof, ws.xbuf, MLDSA_SHAKE256_RATE))
            return false;
        n = tls_mldsa_rej_eta(s, n, ws.xbuf);
    }
    tls_mldsa_pack(packed, s, MLDSA_ETA_BITS, MLDSA_ETA);
    if (!accumulate)
        memset(a, 0, sizeof(mldsa_poly));
    tls_mldsa_poly_addq(a, s, 0);
    return true;
}

#define SK_S1(sk, j) ((sk) + 128 + (size_t)(j) * MLDSA_POLY_ETA_BYTES)
#define SK_S2(sk, i) ((sk) + 128 + (size_t)(MLDSA_L + (i)) * MLDSA_POLY_ETA_BYTES)
#define SK_T0(sk, i) ((sk) + 128 + (size_t)(MLDSA_L + MLDSA_K) * MLDSA_POLY_ETA_BYTES + \
                      (size_t)(i) * MLDSA_POLY_T0_BYTES)

static bool keygen_ws(uint8_t *pk, uint8_t *sk, const uint8_t *xi)
{
    struct tls_sha3_context *h = &ws.xof;
    mldsa_coeff *acc = ws.w[0];

    /* Step 1: (rho, rho', K) = H(xi || IntegerToBytes(k,1) || IntegerToBytes(l,1), 128). */
    memcpy(ws.seed, xi, 32);
    ws.seed[32] = MLDSA_K;
    ws.seed[33] = MLDSA_L;
    if (!tls_shake256_init(h) || !tls_shake256_update(h, ws.seed, 34) ||
        !tls_shake256_squeeze(h, pk, 32) ||                  /* rho: pkEncode, Algorithm 22 */
        !tls_shake256_squeeze(h, ws.rhopp, 64) ||            /* rho' */
        !tls_shake256_squeeze(h, sk + 32, 32))               /* K */
        return false;
    memcpy(sk, pk, 32);                                      /* skEncode: rho || K || tr || ... */

    /* ExpandS (Algorithm 33), s1 part; NTT(s1) kept for the matrix rows. */
    for (unsigned j = 0; j < MLDSA_L; j++) {
        if (!rej_bounded_poly(ws.vhat[j], false, SK_S1(sk, j), ws.rhopp, j))
            return false;
        tls_mldsa_ntt(ws.vhat[j]);
    }
    /* t = NTT^-1(A o NTT(s1)) + s2, row by row; Power2Round (Algorithm 35)
     * into pk (t1, SimpleBitPack 10 bits) and sk (t0, BitPack(t0, 2^12-1, 2^12)). */
    for (unsigned i = 0; i < MLDSA_K; i++) {
        if (!matrix_row_mul(acc, pk, i))
            return false;
        tls_mldsa_invntt(acc);
        if (!rej_bounded_poly(acc, true, SK_S2(sk, i), ws.rhopp, MLDSA_L + i))
            return false;
        tls_mldsa_power2round(ws.apoly, acc);         /* apoly = t1, acc = t0 */
        tls_mldsa_pack(pk + 32 + (size_t)i * MLDSA_POLY_T1_BYTES, ws.apoly, MLDSA_T1_BITS, 0);
        tls_mldsa_pack(SK_T0(sk, i), acc, MLDSA_D, 1 << (MLDSA_D - 1));
    }
    /* tr = H(pk, 64). */
    return tls_shake256_init(h) && tls_shake256_update(h, pk, TLS_MLDSA44_PK_LEN) &&
           tls_shake256_squeeze(h, sk + 64, 64);
}

static bool keygen_core(uint8_t *pk, uint8_t *sk, const uint8_t *xi)
{
    tls_accel_t accel = tls_accel_mldsa44_keygen(pk, sk, xi);
    if (accel != TLS_ACCEL_UNAVAILABLE)
        return accel == TLS_ACCEL_OK;
    if (!ws_acquire(MLDSA_WS_SMALL))
        return false;
    bool ok = keygen_ws(pk, sk, xi);
    ws_release(MLDSA_WS_SMALL);
    return ok;
}

bool tls_mldsa44_keygen_internal(uint8_t pk[TLS_MLDSA44_PK_LEN],
                                 uint8_t sk[TLS_MLDSA44_SK_LEN],
                                 const uint8_t xi[TLS_MLDSA44_SEED_LEN])
{
    if (!pk || !sk || !xi)
        return false;
    bool ok = keygen_core(pk, sk, xi);
    if (!ok) {
        tls_secure_memzero(pk, TLS_MLDSA44_PK_LEN);
        tls_secure_memzero(sk, TLS_MLDSA44_SK_LEN);
    }
    return ok;
}

bool tls_mldsa44_keygen(uint8_t pk[TLS_MLDSA44_PK_LEN], uint8_t sk[TLS_MLDSA44_SK_LEN])
{
    uint8_t xi[TLS_MLDSA44_SEED_LEN];
    bool ok = pk && sk;
    /* Section 3.6.1: ML-DSA-44 should use an RBG of at least 192-bit strength. */
    ok = ok && tls_random_bytes_ex(xi, sizeof(xi), TLS_RNG_STRENGTH_192) != NULL;
    ok = ok && tls_mldsa44_keygen_internal(pk, sk, xi);
    tls_secure_memzero(xi, sizeof(xi));
    if (!ok && pk && sk) {
        tls_secure_memzero(pk, TLS_MLDSA44_PK_LEN);
        tls_secure_memzero(sk, TLS_MLDSA44_SK_LEN);
    }
    return ok;
}

/* ---------------------------------------------------------------------------
 * Signing
 * ------------------------------------------------------------------------- */

/* skDecode (Algorithm 25) may yield s1/s2 coefficients outside [-eta, eta]
 * for a malformed sk; refuse such keys (raw value must be <= 2*eta). The sk
 * is secret, so every field is checked without an early exit. */
static bool sk_valid(const uint8_t *sk)
{
    int bad = 0;
    for (unsigned k = 0; k < MLDSA_L + MLDSA_K; k++) {   /* s1 then s2, contiguous */
        unpack_poly(ws.apoly, SK_S1(sk, k), MLDSA_ETA_BITS, MLDSA_ETA);
        bad |= tls_mldsa_chknorm(ws.apoly, MLDSA_ETA + 1);   /* eta - raw >= -eta */
    }
    return bad == 0;
}

/* ExpandMask (Algorithm 34), one polynomial: y = BitUnpack(H(rho'' ||
 * IntegerToBytes(kappa, 2), 576), gamma1 - 1, gamma1) into y, canonical.
 * The 576 squeezed bytes are placed at the start of y itself and unpacked
 * in place (tls_mldsa_unpack decodes last to first). */
static bool expand_mask(mldsa_coeff y[MLDSA_N], unsigned kappa)
{
    uint8_t *bytes = (uint8_t *)y;
    _Static_assert(sizeof(mldsa_poly) >= MLDSA_POLY_Z_BYTES, "mask fits in place");
    memcpy(ws.seed, ws.rhopp, 64);
    ws.seed[64] = (uint8_t)(kappa & 0xFF);
    ws.seed[65] = (uint8_t)(kappa >> 8);
    if (!tls_shake256_init(&ws.xof) || !tls_shake256_update(&ws.xof, ws.seed, 66) ||
        !tls_shake256_squeeze(&ws.xof, bytes, MLDSA_POLY_Z_BYTES))
        return false;
    tls_mldsa_unpack(y, bytes, MLDSA_Z_BITS, MLDSA_GAMMA1, 1);
    return true;
}

/* out = c * (b - raw) for the packed polynomial (BitUnpack, bits wide), as
 * signed integers (|out| <= tau * 2^12). tmp is scratch for the unpacked
 * polynomial. */
static void c_times_packed(mldsa_coeff out[MLDSA_N], mldsa_coeff tmp[MLDSA_N],
                           const uint8_t *poly, unsigned bits, int b)
{
    unpack_poly(tmp, poly, bits, b);
    sparse_mul(out, tmp);
}

/* Algorithm 7 given mu and rnd. h is scratch for H(mu || w1Encode(w1)).
 * sig is also the storage for c~, z and h while an attempt is built. */
static bool sign_ws(uint8_t *sig, const uint8_t *sk, const uint8_t mu[64], const uint8_t rnd[32],
                    struct tls_sha3_context *h)
{
    const uint8_t *rho = sk, *key = sk + 32;
    uint8_t *ctilde = sig, *zout = sig + MLDSA_SIG_Z_OFF, *hout = sig + MLDSA_SIG_H_OFF;
    /* Hint pass scratch inside vhat (dead once z is formed). */
    mldsa_coeff *tmp = ws.vhat[0], *r0 = ws.vhat[1], *ct0 = ws.vhat[2], *r1 = ws.vhat[3];

    if (!sk_valid(sk))
        return false;
    /* Step 7: rho'' = H(K || rnd || mu, 64). */
    if (!tls_shake256_init(h) || !tls_shake256_update(h, key, 32) || !tls_shake256_update(h, rnd, 32) ||
        !tls_shake256_update(h, mu, 64) || !tls_shake256_squeeze(h, ws.rhopp, 64))
        return false;

    /* kappa is encoded in 2 bytes (Algorithm 34): stop before it would wrap.
     * That is ~16k attempts, far above the Appendix C minimum of 814. */
    for (unsigned kappa = 0; kappa + MLDSA_L - 1 <= 0xFFFF; kappa += MLDSA_L) {
        /* Steps 11-12: NTT(y). */
        for (unsigned j = 0; j < MLDSA_L; j++) {
            if (!expand_mask(ws.vhat[j], kappa + j))
                return false;
            tls_mldsa_ntt(ws.vhat[j]);
        }
        /* Steps 12-15: w = NTT^-1(A o NTT(y)) kept whole; w1 = HighBits(w)
         * row by row into c~ = H(mu || w1Encode(w1), lambda/4). ws.apoly
         * holds w1 of the current row. */
        if (!tls_shake256_init(h) || !tls_shake256_update(h, mu, 64))
            return false;
        for (unsigned i = 0; i < MLDSA_K; i++) {
            if (!matrix_row_mul(ws.w[i], rho, i))
                return false;
            tls_mldsa_invntt(ws.w[i]);
            tls_mldsa_decompose_poly(ws.apoly, ws.w[i], 1);   /* HighBits (Algorithm 37) */
            if (!absorb_w1(h, ws.apoly))
                return false;
        }
        if (!tls_shake256_squeeze(h, ctilde, MLDSA_CTILDE_BYTES))
            return false;
        /* Step 16: c = SampleInBall(c~), kept sparse. */
        if (!sample_in_ball(ctilde))
            return false;
        memset(zout, 0, TLS_MLDSA44_SIG_LEN - MLDSA_SIG_Z_OFF);

        /* Steps 20, 23: z = y + c*s1, ||z|| < gamma1 - beta; packed as
         * BitPack(z, gamma1 - 1, gamma1) (Algorithm 26). y = NTT^-1(NTT(y))
         * is recovered in place as centered integers and c*s1 is added to it
         * in place (|y + c s1| <= gamma1 + beta, so nothing wraps). Which
         * polynomial fails may leak; which coefficient, its sign and value
         * do not. */
        bool reject = false;
        for (unsigned j = 0; j < MLDSA_L && !reject; j++) {
            mldsa_coeff *z = ws.vhat[j];
            tls_mldsa_invntt_plain(z);
            tls_mldsa_center(z);
            unpack_poly(ws.apoly, SK_S1(sk, j), MLDSA_ETA_BITS, MLDSA_ETA);
            tls_mldsa_sparse_acc(z, ws.apoly, ws.cpos, ws.csgn);
            if (tls_mldsa_chknorm(z, MLDSA_GAMMA1 - MLDSA_BETA))
                reject = true;
            else
                tls_mldsa_pack(zout + (size_t)j * MLDSA_POLY_Z_BYTES, z, MLDSA_Z_BITS, MLDSA_GAMMA1);
        }

        /* Steps 21-28, row by row from the stored w:
         *   r0 = LowBits(w - c s2), ||r0|| < gamma2 - beta;
         *   ||c t0|| < gamma2;
         *   h = MakeHint(-c t0, w - c s2 + c t0) (Algorithm 39), at most omega
         *   ones, written as HintBitPack (Algorithm 20) as they are found. */
        unsigned ones = 0;
        for (unsigned i = 0; i < MLDSA_K && !reject; i++) {
            mldsa_coeff *w = ws.w[i];
            c_times_packed(r0, tmp, SK_S2(sk, i), MLDSA_ETA_BITS, MLDSA_ETA);
            tls_mldsa_poly_addq(w, r0, 1);                    /* w - c s2 */
            memcpy(r0, w, sizeof(mldsa_poly));
            tls_mldsa_decompose_poly(r1, r0, 0);              /* (r1, r0) */
            c_times_packed(ct0, tmp, SK_T0(sk, i), MLDSA_D, 1 << (MLDSA_D - 1));
            if (tls_mldsa_chknorm(r0, MLDSA_GAMMA2 - MLDSA_BETA) |
                tls_mldsa_chknorm(ct0, MLDSA_GAMMA2)) {
                reject = true;
                break;
            }
            tls_mldsa_poly_addq(w, ct0, 0);                   /* w - c s2 + c t0 */
            tls_mldsa_decompose_poly(tmp, w, 1);
            for (unsigned n = 0; n < MLDSA_N; n++) {
                if (tmp[n] != r1[n]) {
                    if (ones >= MLDSA_OMEGA) {
                        reject = true;
                        break;
                    }
                    hout[ones++] = (uint8_t)n;
                }
            }
            hout[MLDSA_OMEGA + i] = (uint8_t)ones;
        }
        if (!reject)
            return true;
    }
    return false;
}

#define MLDSA_CTX_SIGNING   0xC3

bool tls_mldsa44_sign_init(struct tls_mldsa44_sign_ctx *ctx,
                           const uint8_t *sk, size_t sk_len,
                           const uint8_t *context, size_t context_len)
{
    if (!ctx)
        return false;
    tls_secure_memzero(ctx, sizeof(*ctx));
    if (!sk || sk_len != TLS_MLDSA44_SK_LEN ||
        context_len > TLS_MLDSA_CTX_MAX || (context_len && !context))
        return false;
    /* mu = H(tr || M', 64), M' = 0 || |ctx| || ctx || M (Algorithms 2 and 7). */
    const uint8_t prefix[2] = {0, (uint8_t)context_len};
    if (!tls_shake256_init(&ctx->mu) || !tls_shake256_update(&ctx->mu, sk + 64, 64) ||
        !tls_shake256_update(&ctx->mu, prefix, sizeof(prefix)) ||
        (context_len && !tls_shake256_update(&ctx->mu, context, context_len))) {
        tls_secure_memzero(ctx, sizeof(*ctx));
        return false;
    }
    ctx->sk = sk;
    ctx->state = MLDSA_CTX_SIGNING;
    return true;
}

bool tls_mldsa44_sign_update(struct tls_mldsa44_sign_ctx *ctx, const uint8_t *msg, size_t len)
{
    if (!ctx || ctx->state != MLDSA_CTX_SIGNING)
        return false;
    if (len == 0)
        return true;
    if (!msg || !tls_shake256_update(&ctx->mu, msg, len)) {
        ctx->state = MLDSA_CTX_FAILED;
        return false;
    }
    return true;
}

static bool sign_core(uint8_t *sig, const uint8_t *sk, const uint8_t mu[64], const uint8_t rnd[32],
                      struct tls_sha3_context *h)
{
    tls_accel_t accel = tls_accel_mldsa44_sign(sig, sk, mu, rnd);
    if (accel != TLS_ACCEL_UNAVAILABLE)
        return accel == TLS_ACCEL_OK;
    if (!ws_acquire(MLDSA_WS_FULL))
        return false;
    bool ok = sign_ws(sig, sk, mu, rnd, h);
    ws_release(MLDSA_WS_FULL);
    return ok;
}

/* deterministic: rnd = 0^32 (FIPS 204 Algorithm 2, deterministic variant). */
static bool sign_final_rnd(struct tls_mldsa44_sign_ctx *ctx, uint8_t sig[TLS_MLDSA44_SIG_LEN],
                           bool deterministic)
{
    uint8_t rnd[32], mu[64];
    bool ok = false;
    if (!ctx)
        return false;
    tls_secure_memzero(rnd, sizeof(rnd));
    if (ctx->state == MLDSA_CTX_SIGNING && ctx->sk && sig &&
        tls_shake256_squeeze(&ctx->mu, mu, sizeof(mu)) &&
        (deterministic ||
         tls_random_bytes_ex(rnd, sizeof(rnd), TLS_RNG_STRENGTH_128) != NULL))   /* hedged */
        ok = sign_core(sig, ctx->sk, mu, rnd, &ctx->mu);
    if (!ok && sig)
        tls_secure_memzero(sig, TLS_MLDSA44_SIG_LEN);
    tls_secure_memzero(rnd, sizeof(rnd));
    tls_secure_memzero(mu, sizeof(mu));
    tls_secure_memzero(ctx, sizeof(*ctx));
    return ok;
}

bool tls_mldsa44_sign_final(struct tls_mldsa44_sign_ctx *ctx, uint8_t sig[TLS_MLDSA44_SIG_LEN])
{
    return sign_final_rnd(ctx, sig, false);
}

bool tls_mldsa44_sign(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                      const uint8_t *sk, size_t sk_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *context, size_t context_len)
{
    struct tls_mldsa44_sign_ctx ctx;
    bool ok = tls_mldsa44_sign_init(&ctx, sk, sk_len, context, context_len) &&
              tls_mldsa44_sign_update(&ctx, msg, msg_len);
    if (!ok) {                                    /* final() then fails and zeroes sig */
        ctx.state = MLDSA_CTX_FAILED;
    }
    return tls_mldsa44_sign_final(&ctx, sig) && ok;
}

bool tls_mldsa44_sign_deterministic(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                                    const uint8_t *sk, size_t sk_len,
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t *context, size_t context_len)
{
    struct tls_mldsa44_sign_ctx ctx;
    bool ok = tls_mldsa44_sign_init(&ctx, sk, sk_len, context, context_len) &&
              tls_mldsa44_sign_update(&ctx, msg, msg_len);
    if (!ok) {
        tls_secure_memzero(&ctx, sizeof(ctx));
        if (sig)
            tls_secure_memzero(sig, TLS_MLDSA44_SIG_LEN);
        return false;
    }
    return sign_final_rnd(&ctx, sig, true);
}

/* ===========================================================================
 * Test-only hooks (TLS_MLDSA_TEST): internal interface, external mu and
 * caller-chosen rnd, for the NIST ACVP host test. Never in the library.
 * ========================================================================= */
#ifdef TLS_MLDSA_TEST

bool tls_mldsa44_verify_init_internal(struct tls_mldsa44_verify_ctx *ctx,
                                      const uint8_t *pk, size_t pk_len)
{
    if (!ctx)
        return false;
    tls_secure_memzero(ctx, sizeof(*ctx));
    if (!pk || pk_len != TLS_MLDSA44_PK_LEN || !start_mu(ctx, pk)) {
        tls_secure_memzero(ctx, sizeof(*ctx));
        return false;
    }
    ctx->pk = pk;
    ctx->state = MLDSA_CTX_ABSORBING;
    return true;
}

bool tls_mldsa44_verify_mu(const uint8_t *pk, size_t pk_len,
                           const uint8_t *sig, size_t sig_len,
                           const uint8_t mu[64])
{
    struct tls_sha3_context h;
    bool ok = pk && pk_len == TLS_MLDSA44_PK_LEN && sig && sig_len == TLS_MLDSA44_SIG_LEN && mu &&
              verify_core(pk, sig, mu, &h);
    tls_secure_memzero(&h, sizeof(h));
    return ok;
}

bool tls_mldsa44_sign_mu(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                         const uint8_t sk[TLS_MLDSA44_SK_LEN],
                         const uint8_t mu[64], const uint8_t rnd[32])
{
    struct tls_sha3_context h;
    bool ok = sig && sk && mu && rnd && sign_core(sig, sk, mu, rnd, &h);
    if (!ok && sig)
        tls_secure_memzero(sig, TLS_MLDSA44_SIG_LEN);
    tls_secure_memzero(&h, sizeof(h));
    return ok;
}

#endif /* TLS_MLDSA_TEST */
