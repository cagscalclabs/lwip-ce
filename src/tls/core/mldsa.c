/*
 * ML-DSA-44 (FIPS 204), portable C reference implementation.
 *
 * Verification (always built):
 *   ML-DSA.Verify (Algorithm 3) -> ML-DSA.Verify_internal (Algorithm 8).
 *   The message is streamed into mu = H(tr || M', 64) by the caller-owned
 *   struct tls_mldsa44_verify_ctx, so init()/update() keep no global state.
 *
 * Key generation and signing (always built):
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
 *     the lwIP heap (tls_scratch_alloc) for the duration of the call and
 *     wipe and free it before returning; nothing persists between calls.
 *     It holds one NTT-domain vector of l polynomials (NTT(s1) in keygen,
 *     NTT(y) in sign, NTT(z) in verify) plus one row accumulator.
 *   - Matrix A is never stored. For each row i, the l entries A[i][j] are
 *     sampled from rho with SHAKE128 (RejNTTPoly) one coefficient at a time
 *     and multiply-accumulated straight into one row accumulator.
 *   - NTT(z) is kept for all l columns (it is used by every row).
 *   - c*t1*2^d is computed directly in R_q as a sparse negacyclic product
 *     (c has tau = 39 non-zero coefficients in {-1, 1}), so neither NTT(c)
 *     nor NTT(t1*2^d) is stored. Because NTT^-1 is linear and
 *     NTT^-1(NTT(a) o NTT(b)) = a*b in R_q (Section 2.5), this equals
 *     step 9 of Algorithm 8 exactly:
 *       NTT^-1(A o NTT(z) - NTT(c) o NTT(t1*2^d))
 *         = NTT^-1(A o NTT(z)) - c*(t1*2^d).
 *   - w1' is never stored either: each row is UseHint-ed in place and its
 *     w1Encode bytes are absorbed into H(mu || w1Encode(w1'), lambda/4) as
 *     they are produced.
 *   - Signing never holds s1, s2, t0, y, z, w or h as polynomial vectors:
 *     c*s1, c*s2 and c*t0 are sparse products evaluated one coefficient at a
 *     time straight from the packed sk; y is regenerated from rho'' when z is
 *     formed; each row of w is recomputed from NTT(y) when needed; z and h
 *     are written directly into the caller's signature buffer. The result is
 *     identical to Algorithm 7 (same values, same rejection decisions).
 *   - Key generation streams s1/s2 straight into sk and computes t one row
 *     at a time (Power2Round into pk and sk as it goes).
 *
 * Arithmetic: coefficients are kept canonical in [0, q) in int32_t
 * (not `int`, which is 24 bits on the eZ80). Products use int64_t and a
 * plain `%`. This is deliberately simple; it is the correctness baseline
 * for later optimisation.
 */
#include <stdint.h>
#include <string.h>
#include "../includes/mldsa.h"
#include "../includes/sha3.h"
#include "../includes/bytes.h"
#include "../includes/random.h"
#include "../includes/scratch.h"

/* ---------------------------------------------------------------------------
 * FIPS 204 Table 1, ML-DSA-44
 * ------------------------------------------------------------------------- */
#define MLDSA_N       256
#define MLDSA_Q       ((int32_t)8380417)
#define MLDSA_D       13                      /* dropped bits from t */
#define MLDSA_TAU     39                      /* +-1's in c */
#define MLDSA_LAMBDA  128                     /* collision strength of c~ */
#define MLDSA_GAMMA1  ((int32_t)1 << 17)      /* 2^17 */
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
#define MLDSA_SIG_Z_OFF     MLDSA_CTILDE_BYTES
#define MLDSA_SIG_H_OFF     (MLDSA_CTILDE_BYTES + MLDSA_L * MLDSA_POLY_Z_BYTES)

_Static_assert((MLDSA_Q - 1) % 88 == 0 && MLDSA_GAMMA2 == 95232, "gamma2");
_Static_assert((MLDSA_Q - 1) % (2 * MLDSA_GAMMA2) == 0 && MLDSA_W1_M == 44, "m");
_Static_assert(MLDSA_BETA == 78, "beta");
_Static_assert(32 + 32 * MLDSA_K * MLDSA_T1_BITS == TLS_MLDSA44_PK_LEN, "pk length (Table 2)");
_Static_assert(MLDSA_CTILDE_BYTES + MLDSA_L * 32 * MLDSA_Z_BITS + MLDSA_OMEGA + MLDSA_K
               == TLS_MLDSA44_SIG_LEN, "sig length (Table 2)");
_Static_assert(32 + 32 + 64 + 32 * ((MLDSA_K + MLDSA_L) * MLDSA_ETA_BITS + MLDSA_D * MLDSA_K)
               == TLS_MLDSA44_SK_LEN, "sk length (Table 2)");

typedef int32_t mldsa_poly[MLDSA_N];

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
#define MLDSA_NTT_F ((int32_t)8347681)        /* 256^-1 mod q, Algorithm 42 */

/* ---------------------------------------------------------------------------
 * Workspace: one-shot heap allocation per keygen / sign final / verify final
 * ------------------------------------------------------------------------- */
struct mldsa_ws {
    mldsa_poly vhat[MLDSA_L];        /* NTT(z) verify / NTT(y) sign / NTT(s1) keygen */
    mldsa_poly acc;                  /* one row: w'Approx then w1' / w / t */
    int8_t c[MLDSA_N];               /* challenge c = SampleInBall(c~) */
    uint8_t cpos[MLDSA_TAU];         /* sign: positions of c's non-zeros */
    int8_t csgn[MLDSA_TAU];          /* sign: their signs */
    struct tls_sha3_context xof;     /* RejNTTPoly, SampleInBall, ExpandMask, RejBoundedPoly */
    uint8_t mu[64];                  /* message representative */
    uint8_t rhopp[64];               /* rho'' (sign) / rho' (keygen) */
    uint8_t seed[66];                /* rho||s||r, rho''||kappa, rho'||r */
    uint8_t ctilde2[MLDSA_CTILDE_BYTES];  /* recomputed c~' */
    uint8_t signs[8];                /* SampleInBall sign bits */
    uint8_t buf[9];                  /* ExpandMask: 4 coefficients x 18 bits */
};
/* Held only inside one public call. A second acquire while one is held is
 * refused, so accidental reentrancy fails closed instead of corrupting it. */
static struct mldsa_ws *g_mldsa_ws;
#define ws (*g_mldsa_ws)

static bool ws_acquire(void)
{
    if (g_mldsa_ws)
        return false;
    g_mldsa_ws = (struct mldsa_ws *)tls_crypto_ws_acquire(sizeof(struct mldsa_ws));
    return g_mldsa_ws != NULL;
}

/* Wipes and returns the workspace. */
static void ws_release(void)
{
    tls_crypto_ws_release(g_mldsa_ws, sizeof(struct mldsa_ws));
    g_mldsa_ws = NULL;
}

size_t tls_mldsa44_workspace_size(void)
{
    return sizeof(struct mldsa_ws);
}

/* ---------------------------------------------------------------------------
 * Arithmetic mod q (operands canonical in [0, q))
 * ------------------------------------------------------------------------- */
static int32_t mod_q(int64_t a)
{
    int64_t r = a % MLDSA_Q;
    return (int32_t)(r < 0 ? r + MLDSA_Q : r);
}

/* add/sub use a sign mask instead of a branch (they also see secrets). */
static int32_t add_q(int32_t a, int32_t b)
{
    int32_t r = a + b - MLDSA_Q;
    return r + (MLDSA_Q & -(int32_t)((uint32_t)r >> 31));
}

static int32_t sub_q(int32_t a, int32_t b)
{
    int32_t r = a - b;
    return r + (MLDSA_Q & -(int32_t)((uint32_t)r >> 31));
}

/* Small signed integer (|v| < q) to its canonical residue. */
static int32_t to_q(int32_t v)
{
    return v + (MLDSA_Q & -(int32_t)((uint32_t)v >> 31));
}

static int32_t mul_q(int32_t a, int32_t b)
{
    return mod_q((int64_t)a * b);
}

/* Algorithm 41: NTT, in place. */
static void ntt(int32_t w[MLDSA_N])
{
    unsigned m = 0;
    for (unsigned len = 128; len >= 1; len >>= 1) {
        for (unsigned start = 0; start < MLDSA_N; start += 2 * len) {
            int32_t z = mldsa_zetas[++m];
            for (unsigned j = start; j < start + len; j++) {
                int32_t t = mul_q(z, w[j + len]);
                w[j + len] = sub_q(w[j], t);
                w[j] = add_q(w[j], t);
            }
        }
    }
}

/* Algorithm 42: NTT^-1, in place. */
static void ntt_inv(int32_t w[MLDSA_N])
{
    unsigned m = MLDSA_N;
    for (unsigned len = 1; len < MLDSA_N; len <<= 1) {
        for (unsigned start = 0; start < MLDSA_N; start += 2 * len) {
            int32_t z = MLDSA_Q - mldsa_zetas[--m];      /* -zetas[m] mod q */
            for (unsigned j = start; j < start + len; j++) {
                int32_t t = w[j];
                w[j] = add_q(t, w[j + len]);
                w[j + len] = mul_q(z, sub_q(t, w[j + len]));
            }
        }
    }
    for (unsigned j = 0; j < MLDSA_N; j++)
        w[j] = mul_q(MLDSA_NTT_F, w[j]);
}

/* ---------------------------------------------------------------------------
 * Bit strings (Algorithms 9-13: little-endian bit order within bytes)
 * ------------------------------------------------------------------------- */

/* BitsToInteger of bits [pos, pos+n) of BytesToBits(buf). */
static uint32_t bits_get(const uint8_t *buf, size_t pos, unsigned n)
{
    uint32_t v = 0;
    for (unsigned i = 0; i < n; i++, pos++)
        v |= (uint32_t)((buf[pos >> 3] >> (pos & 7)) & 1) << i;
    return v;
}

/* Writes IntegerToBits(v, n) at bit pos of buf (bits must start zeroed). */
static void bits_put(uint8_t *buf, size_t pos, unsigned n, uint32_t v)
{
    for (unsigned i = 0; i < n; i++, pos++)
        buf[pos >> 3] |= (uint8_t)(((v >> i) & 1) << (pos & 7));
}

/* ---------------------------------------------------------------------------
 * Rounding (Section 7.4)
 * ------------------------------------------------------------------------- */

/* Algorithm 36: Decompose(r), r canonical. Returns r1, stores r0. */
static int32_t decompose(int32_t r, int32_t *r0_out)
{
    int32_t r0 = r % (2 * MLDSA_GAMMA2);          /* r+ mod (2*gamma2) */
    if (r0 > MLDSA_GAMMA2)                        /* mod+-: (-gamma2, gamma2] */
        r0 -= 2 * MLDSA_GAMMA2;
    if (r - r0 == MLDSA_Q - 1) {
        *r0_out = r0 - 1;
        return 0;
    }
    *r0_out = r0;
    return (r - r0) / (2 * MLDSA_GAMMA2);
}

/* Algorithm 40: UseHint(h, r). */
static int32_t use_hint(bool h, int32_t r)
{
    int32_t r0;
    int32_t r1 = decompose(r, &r0);
    if (h && r0 > 0)
        return (r1 + 1) % MLDSA_W1_M;
    if (h && r0 <= 0)
        return (r1 + MLDSA_W1_M - 1) % MLDSA_W1_M;
    return r1;
}

/* ---------------------------------------------------------------------------
 * Sampling (Section 7.3)
 * ------------------------------------------------------------------------- */

/* Algorithm 29: SampleInBall(c~) into ws.c (coefficients in {-1, 0, 1}). */
static bool sample_in_ball(int8_t c[MLDSA_N], const uint8_t ctilde[MLDSA_CTILDE_BYTES])
{
    struct tls_sha3_context *h = &ws.xof;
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
    return true;
}

/* acc = sum_j A[i][j] o vhat[j] (NTT domain), i.e. row i of A o vhat.
 * A[i][j] = RejNTTPoly(rho || IntegerToBytes(j,1) || IntegerToBytes(i,1))
 * (Algorithms 30, 32; Algorithm 14 for each 3-byte candidate). Each sampled
 * coefficient is consumed immediately, so no entry of A is ever stored. */
static bool matrix_row_mul(int32_t acc[MLDSA_N], const uint8_t rho[32], unsigned i,
                           const mldsa_poly vhat[MLDSA_L])
{
    memset(acc, 0, sizeof(mldsa_poly));
    memcpy(ws.seed, rho, 32);
    ws.seed[33] = (uint8_t)i;                     /* r: row */
    for (unsigned j = 0; j < MLDSA_L; j++) {
        ws.seed[32] = (uint8_t)j;                 /* s: column */
        if (!tls_shake128_init(&ws.xof) || !tls_shake128_update(&ws.xof, ws.seed, 34))
            return false;
        for (unsigned n = 0; n < MLDSA_N;) {
            uint8_t b[3];
            if (!tls_shake128_squeeze(&ws.xof, b, sizeof(b)))
                return false;
            uint32_t a = ((uint32_t)(b[2] & 0x7F) << 16) | ((uint32_t)b[1] << 8) | b[0];
            if (a < (uint32_t)MLDSA_Q) {          /* CoeffFromThreeBytes != bottom */
                acc[n] = add_q(acc[n], mul_q((int32_t)a, vhat[j][n]));
                n++;
            }
        }
    }
    return true;
}

/* Absorbs SimpleBitPack(w1, m - 1) (Algorithm 16, b = 43, 6 bits) for one
 * polynomial: four coefficients at a time make exactly three bytes. */
static bool absorb_w1(struct tls_sha3_context *h, const int32_t w1[MLDSA_N])
{
    for (unsigned n = 0; n < MLDSA_N; n += 4) {
        uint8_t g[3] = {0, 0, 0};
        for (unsigned t = 0; t < 4; t++)
            bits_put(g, t * MLDSA_W1_BITS, MLDSA_W1_BITS, (uint32_t)w1[n + t]);
        if (!tls_shake256_update(h, g, sizeof(g)))
            return false;
    }
    return true;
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

/* acc -= c * (t1 * 2^d) in R_q = Z_q[X]/(X^256 + 1), with t1 read straight
 * from its pkDecode encoding (Algorithm 23: SimpleBitUnpack, 10 bits). */
static void sub_c_t1(int32_t acc[MLDSA_N], const int8_t c[MLDSA_N], const uint8_t *t1_packed)
{
    for (unsigned k = 0; k < MLDSA_N; k++) {
        /* t1 <= 2^10 - 1, so t1 * 2^13 <= q - 1: already canonical. */
        int32_t t = (int32_t)bits_get(t1_packed, (size_t)k * MLDSA_T1_BITS, MLDSA_T1_BITS) << MLDSA_D;
        if (t == 0)
            continue;
        for (unsigned m = 0; m < MLDSA_N; m++) {
            if (c[m] == 0)
                continue;
            unsigned idx = m + k;
            bool negative = c[m] < 0;
            if (idx >= MLDSA_N) {                 /* X^256 = -1 */
                idx -= MLDSA_N;
                negative = !negative;
            }
            acc[idx] = negative ? add_q(acc[idx], t) : sub_q(acc[idx], t);
        }
    }
}

/* z[j] = BitUnpack(x_j, gamma1 - 1, gamma1) (Algorithm 19): gamma1 - v for
 * an 18-bit v, so every encoding decodes into [-gamma1 + 1, gamma1]. The
 * Algorithm 8 step-13 bound ||z||_inf < gamma1 - beta is enforced here, before
 * any further work; on success ws.vhat = NTT(z). */
static bool decode_zhat(const uint8_t *zbytes)
{
    for (unsigned j = 0; j < MLDSA_L; j++) {
        for (unsigned n = 0; n < MLDSA_N; n++) {
            int32_t v = (int32_t)bits_get(zbytes + (size_t)j * MLDSA_POLY_Z_BYTES,
                                          (size_t)n * MLDSA_Z_BITS, MLDSA_Z_BITS);
            int32_t z = MLDSA_GAMMA1 - v;
            if (z >= MLDSA_GAMMA1 - MLDSA_BETA || z <= -(MLDSA_GAMMA1 - MLDSA_BETA))
                return false;
            ws.vhat[j][n] = z < 0 ? z + MLDSA_Q : z;
        }
        ntt(ws.vhat[j]);
    }
    return true;
}

/* Algorithm 8, steps 1-13, given mu. h is scratch for H(mu || w1Encode). */
static bool verify_core(const uint8_t *pk, const uint8_t *sig, const uint8_t mu[64],
                        struct tls_sha3_context *h)
{
    const uint8_t *rho = pk;                      /* pkDecode (Algorithm 23) */
    const uint8_t *t1 = pk + 32;
    const uint8_t *ctilde = sig;                  /* sigDecode (Algorithm 27) */
    const uint8_t *zbytes = sig + MLDSA_SIG_Z_OFF;
    const uint8_t *hint = sig + MLDSA_SIG_H_OFF;

    /* Step 3: h = bottom -> false. */
    if (!hint_valid(hint))
        return false;
    if (!decode_zhat(zbytes))
        return false;

    /* Step 8. */
    if (!sample_in_ball(ws.c, ctilde))
        return false;

    /* Steps 9-12, one row at a time. */
    if (!tls_shake256_init(h) || !tls_shake256_update(h, mu, 64))
        return false;
    for (unsigned i = 0; i < MLDSA_K; i++) {
        if (!matrix_row_mul(ws.acc, rho, i, ws.vhat))
            return false;
        ntt_inv(ws.acc);
        sub_c_t1(ws.acc, ws.c, t1 + (size_t)i * MLDSA_POLY_T1_BYTES);

        /* Row i of h holds positions y[start .. y[omega+i]) (Algorithm 21),
         * strictly increasing, already validated above. */
        unsigned p = i ? hint[MLDSA_OMEGA + i - 1] : 0;
        unsigned end = hint[MLDSA_OMEGA + i];
        for (unsigned n = 0; n < MLDSA_N; n++) {
            bool hb = p < end && hint[p] == n;
            if (hb)
                p++;
            ws.acc[n] = use_hint(hb, ws.acc[n]);
        }
        if (!absorb_w1(h, ws.acc))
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

bool tls_mldsa44_verify_final(struct tls_mldsa44_verify_ctx *ctx,
                              const uint8_t *sig, size_t sig_len)
{
    bool ok = false, held = false;
    if (!ctx)
        return false;
    if (ctx->state == MLDSA_CTX_ABSORBING && ctx->pk && sig && sig_len == TLS_MLDSA44_SIG_LEN &&
        (held = ws_acquire()) && tls_shake256_squeeze(&ctx->mu, ws.mu, sizeof(ws.mu)))
        ok = verify_core(ctx->pk, sig, ws.mu, &ctx->mu);
    if (held)
        ws_release();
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
 * (Algorithm 15). Each coefficient s is written as BitPack(s, eta, eta)
 * (Algorithm 17: eta - s in 3 bits) into the zeroed `packed`, and either
 * stored into a (accumulate = false) or added to a (accumulate = true). */
static bool rej_bounded_poly(int32_t a[MLDSA_N], bool accumulate, uint8_t *packed,
                             const uint8_t rhop[64], unsigned r)
{
    memcpy(ws.seed, rhop, 64);
    ws.seed[64] = (uint8_t)(r & 0xFF);
    ws.seed[65] = (uint8_t)(r >> 8);
    if (!tls_shake256_init(&ws.xof) || !tls_shake256_update(&ws.xof, ws.seed, 66))
        return false;
    for (unsigned j = 0; j < MLDSA_N;) {
        uint8_t z;
        if (!tls_shake256_squeeze(&ws.xof, &z, 1))
            return false;
        unsigned half[2] = {z & 15u, (unsigned)z >> 4};
        for (unsigned t = 0; t < 2 && j < MLDSA_N; t++) {
            if (half[t] >= 15)                    /* CoeffFromHalfByte = bottom */
                continue;
            int32_t v = 2 - (int32_t)(half[t] % 5);
            a[j] = accumulate ? add_q(a[j], to_q(v)) : to_q(v);
            bits_put(packed, (size_t)j * MLDSA_ETA_BITS, MLDSA_ETA_BITS, (uint32_t)(MLDSA_ETA - v));
            j++;
        }
    }
    return true;
}

/* Algorithm 35: Power2Round(r), r canonical. Returns r1, stores r0. */
static int32_t power2round(int32_t r, int32_t *r0_out)
{
    int32_t r0 = r & ((1 << MLDSA_D) - 1);        /* r+ mod 2^d */
    if (r0 > (1 << (MLDSA_D - 1)))                /* mod+-: (-2^12, 2^12] */
        r0 -= 1 << MLDSA_D;
    *r0_out = r0;
    return (r - r0) >> MLDSA_D;
}

#define SK_S1(sk, j) ((sk) + 128 + (size_t)(j) * MLDSA_POLY_ETA_BYTES)
#define SK_S2(sk, i) ((sk) + 128 + (size_t)(MLDSA_L + (i)) * MLDSA_POLY_ETA_BYTES)
#define SK_T0(sk, i) ((sk) + 128 + (size_t)(MLDSA_L + MLDSA_K) * MLDSA_POLY_ETA_BYTES + \
                      (size_t)(i) * MLDSA_POLY_T0_BYTES)

static bool keygen_core(uint8_t *pk, uint8_t *sk, const uint8_t *xi)
{
    struct tls_sha3_context *h = &ws.xof;
    memset(pk, 0, TLS_MLDSA44_PK_LEN);
    memset(sk, 0, TLS_MLDSA44_SK_LEN);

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
        ntt(ws.vhat[j]);
    }
    /* t = NTT^-1(A o NTT(s1)) + s2, row by row; Power2Round into pk and sk. */
    for (unsigned i = 0; i < MLDSA_K; i++) {
        if (!matrix_row_mul(ws.acc, pk, i, ws.vhat))
            return false;
        ntt_inv(ws.acc);
        if (!rej_bounded_poly(ws.acc, true, SK_S2(sk, i), ws.rhopp, MLDSA_L + i))
            return false;
        for (unsigned n = 0; n < MLDSA_N; n++) {
            int32_t t0, t1 = power2round(ws.acc[n], &t0);
            bits_put(pk + 32 + (size_t)i * MLDSA_POLY_T1_BYTES, (size_t)n * MLDSA_T1_BITS,
                     MLDSA_T1_BITS, (uint32_t)t1);
            bits_put(SK_T0(sk, i), (size_t)n * MLDSA_D, MLDSA_D,
                     (uint32_t)((1 << (MLDSA_D - 1)) - t0));  /* BitPack(t0, 2^12-1, 2^12) */
        }
    }
    /* tr = H(pk, 64). */
    return tls_shake256_init(h) && tls_shake256_update(h, pk, TLS_MLDSA44_PK_LEN) &&
           tls_shake256_squeeze(h, sk + 64, 64);
}

bool tls_mldsa44_keygen_internal(uint8_t pk[TLS_MLDSA44_PK_LEN],
                                 uint8_t sk[TLS_MLDSA44_SK_LEN],
                                 const uint8_t xi[TLS_MLDSA44_SEED_LEN])
{
    if (!pk || !sk || !xi)
        return false;
    bool ok = ws_acquire();
    if (ok) {
        ok = keygen_core(pk, sk, xi);
        ws_release();
    }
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
 * for a malformed sk; refuse such keys (raw value must be <= 2*eta). */
static bool sk_valid(const uint8_t *sk)
{
    for (unsigned p = 0; p < MLDSA_L + MLDSA_K; p++)
        for (unsigned n = 0; n < MLDSA_N; n++)
            if (bits_get(SK_S1(sk, p), (size_t)n * MLDSA_ETA_BITS, MLDSA_ETA_BITS) > 2 * MLDSA_ETA)
                return false;
    return true;
}

/* Coefficient k of BitUnpack(poly, b - 1 or similar, b): b - raw (Algorithm 19). */
static int32_t packed_coeff(const uint8_t *poly, unsigned bits, int32_t b, unsigned k)
{
    return b - (int32_t)bits_get(poly, (size_t)k * bits, bits);
}

/* Coefficient n of c * s in Z[X]/(X^256 + 1), s given packed; c is the sparse
 * challenge in ws.cpos/ws.csgn. |result| <= tau * max|s|, far below q/2, so
 * it is also the mod+- q representative. */
static int32_t c_times_packed(unsigned n, const uint8_t *poly, unsigned bits, int32_t b)
{
    int32_t sum = 0;
    for (unsigned t = 0; t < MLDSA_TAU; t++) {
        unsigned m = ws.cpos[t];
        int32_t s = n >= m ? packed_coeff(poly, bits, b, n - m)
                           : -packed_coeff(poly, bits, b, n + MLDSA_N - m);   /* X^256 = -1 */
        sum += ws.csgn[t] * s;
    }
    return sum;
}

/* ExpandMask (Algorithm 34), streamed: y[col] = BitUnpack(H(rho'' ||
 * IntegerToBytes(kappa + col, 2), 576), gamma1 - 1, gamma1), four
 * coefficients (9 bytes) per call to mask_next4. */
static bool mask_start(unsigned col, unsigned kappa)
{
    memcpy(ws.seed, ws.rhopp, 64);
    ws.seed[64] = (uint8_t)((kappa + col) & 0xFF);
    ws.seed[65] = (uint8_t)((kappa + col) >> 8);
    return tls_shake256_init(&ws.xof) && tls_shake256_update(&ws.xof, ws.seed, 66);
}

static bool mask_next4(int32_t y[4])
{
    if (!tls_shake256_squeeze(&ws.xof, ws.buf, sizeof(ws.buf)))
        return false;
    for (unsigned t = 0; t < 4; t++)
        y[t] = MLDSA_GAMMA1 - (int32_t)bits_get(ws.buf, t * MLDSA_Z_BITS, MLDSA_Z_BITS);
    return true;
}

static int32_t abs32(int32_t v)
{
    return v < 0 ? -v : v;
}

/* Algorithm 7 given mu and rnd. h is scratch for H(mu || w1Encode(w1)).
 * sig is also the storage for c~, z and h while an attempt is built. */
static bool sign_core(uint8_t *sig, const uint8_t *sk, const uint8_t mu[64], const uint8_t rnd[32],
                      struct tls_sha3_context *h)
{
    const uint8_t *rho = sk, *key = sk + 32;
    uint8_t *ctilde = sig, *zout = sig + MLDSA_SIG_Z_OFF, *hout = sig + MLDSA_SIG_H_OFF;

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
            if (!mask_start(j, kappa))
                return false;
            for (unsigned n = 0; n < MLDSA_N; n += 4) {
                if (!mask_next4(&ws.vhat[j][n]))
                    return false;
                for (unsigned t = 0; t < 4; t++)
                    ws.vhat[j][n + t] = to_q(ws.vhat[j][n + t]);
            }
            ntt(ws.vhat[j]);
        }
        /* Steps 12-15: w1 = HighBits(w) row by row, c~ = H(mu || w1Encode(w1), lambda/4). */
        if (!tls_shake256_init(h) || !tls_shake256_update(h, mu, 64))
            return false;
        for (unsigned i = 0; i < MLDSA_K; i++) {
            if (!matrix_row_mul(ws.acc, rho, i, ws.vhat))
                return false;
            ntt_inv(ws.acc);
            for (unsigned n = 0; n < MLDSA_N; n++) {
                int32_t r0;
                ws.acc[n] = decompose(ws.acc[n], &r0);     /* HighBits (Algorithm 37) */
            }
            if (!absorb_w1(h, ws.acc))
                return false;
        }
        if (!tls_shake256_squeeze(h, ctilde, MLDSA_CTILDE_BYTES))
            return false;
        /* Step 16: c = SampleInBall(c~), kept sparse. */
        if (!sample_in_ball(ws.c, ctilde))
            return false;
        for (unsigned n = 0, t = 0; n < MLDSA_N; n++)
            if (ws.c[n]) {
                ws.cpos[t] = (uint8_t)n;
                ws.csgn[t++] = ws.c[n];
            }
        memset(zout, 0, TLS_MLDSA44_SIG_LEN - MLDSA_SIG_Z_OFF);

        /* Steps 20, 23: z = y + c*s1, ||z|| < gamma1 - beta; packed as
         * BitPack(z, gamma1 - 1, gamma1) (Algorithm 26). |y + c s1| < q/2, so
         * the integer sum is z mod+- q. */
        bool reject = false;
        for (unsigned j = 0; j < MLDSA_L && !reject; j++) {
            if (!mask_start(j, kappa))
                return false;
            for (unsigned n = 0; n < MLDSA_N && !reject; n += 4) {
                int32_t y[4];
                if (!mask_next4(y))
                    return false;
                for (unsigned t = 0; t < 4; t++) {
                    int32_t z = y[t] + c_times_packed(n + t, SK_S1(sk, j), MLDSA_ETA_BITS, MLDSA_ETA);
                    if (abs32(z) >= MLDSA_GAMMA1 - MLDSA_BETA) {
                        reject = true;
                        break;
                    }
                    bits_put(zout + (size_t)j * MLDSA_POLY_Z_BYTES, (size_t)(n + t) * MLDSA_Z_BITS,
                             MLDSA_Z_BITS, (uint32_t)(MLDSA_GAMMA1 - z));
                }
            }
        }

        /* Steps 21-28, row by row with w recomputed from NTT(y):
         *   r0 = LowBits(w - c s2), ||r0|| < gamma2 - beta;
         *   ||c t0|| < gamma2;
         *   h = MakeHint(-c t0, w - c s2 + c t0) (Algorithm 39), at most omega
         *   ones, written as HintBitPack (Algorithm 20) as they are found. */
        unsigned ones = 0;
        for (unsigned i = 0; i < MLDSA_K && !reject; i++) {
            if (!matrix_row_mul(ws.acc, rho, i, ws.vhat))
                return false;
            ntt_inv(ws.acc);
            for (unsigned n = 0; n < MLDSA_N; n++) {
                int32_t r0;
                int32_t wcs2 = sub_q(ws.acc[n], to_q(c_times_packed(n, SK_S2(sk, i), MLDSA_ETA_BITS, MLDSA_ETA)));
                int32_t r1 = decompose(wcs2, &r0);
                int32_t ct0 = c_times_packed(n, SK_T0(sk, i), MLDSA_D, 1 << (MLDSA_D - 1));
                if (abs32(r0) >= MLDSA_GAMMA2 - MLDSA_BETA || abs32(ct0) >= MLDSA_GAMMA2) {
                    reject = true;
                    break;
                }
                int32_t v0;
                if (decompose(add_q(wcs2, to_q(ct0)), &v0) != r1) {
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

bool tls_mldsa44_sign_final(struct tls_mldsa44_sign_ctx *ctx, uint8_t sig[TLS_MLDSA44_SIG_LEN])
{
    uint8_t rnd[32];
    bool ok = false, held = false;
    if (!ctx)
        return false;
    if (ctx->state == MLDSA_CTX_SIGNING && ctx->sk && sig && (held = ws_acquire()) &&
        tls_shake256_squeeze(&ctx->mu, ws.mu, sizeof(ws.mu)) &&
        tls_random_bytes_ex(rnd, sizeof(rnd), TLS_RNG_STRENGTH_128) != NULL)   /* hedged */
        ok = sign_core(sig, ctx->sk, ws.mu, rnd, &ctx->mu);
    if (!ok && sig)
        tls_secure_memzero(sig, TLS_MLDSA44_SIG_LEN);
    tls_secure_memzero(rnd, sizeof(rnd));
    if (held)
        ws_release();
    tls_secure_memzero(ctx, sizeof(*ctx));
    return ok;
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
    bool held = false;
    bool ok = pk && pk_len == TLS_MLDSA44_PK_LEN && sig && sig_len == TLS_MLDSA44_SIG_LEN && mu &&
              (held = ws_acquire()) && verify_core(pk, sig, mu, &h);
    if (held)
        ws_release();
    tls_secure_memzero(&h, sizeof(h));
    return ok;
}

bool tls_mldsa44_sign_mu(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                         const uint8_t sk[TLS_MLDSA44_SK_LEN],
                         const uint8_t mu[64], const uint8_t rnd[32])
{
    struct tls_sha3_context h;
    bool held = false;
    bool ok = sig && sk && mu && rnd && (held = ws_acquire()) && sign_core(sig, sk, mu, rnd, &h);
    if (!ok && sig)
        tls_secure_memzero(sig, TLS_MLDSA44_SIG_LEN);
    if (held)
        ws_release();
    tls_secure_memzero(&h, sizeof(h));
    return ok;
}

#endif /* TLS_MLDSA_TEST */
