/* Portable P-256 reference for the host hybrid tests: tls_p256_publickey and
 * tls_p256_secret with the same contract as p256.s (uncompressed points,
 * point validation, scalar range, infinity rejection). Simple and slow
 * (bit-serial field multiply, Jacobian double-and-add); not constant-time.
 * Test-only. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef uint32_t fe[8]; /* little-endian 32-bit limbs */

static const fe P = {0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, 0, 1, 0xFFFFFFFF};
static const fe N = {0xFC632551, 0xF3B9CAC2, 0xA7179E84, 0xBCE6FAAD,
                     0xFFFFFFFF, 0xFFFFFFFF, 0, 0xFFFFFFFF};
static const fe B = {0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
                     0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8};
static const fe GX = {0xD898C296, 0xF4A13945, 0x2DEB33A0, 0x77037D81,
                      0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2};
static const fe GY = {0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357,
                      0x7C0F9E16, 0x8EE7EB4A, 0xFE1A7F9B, 0x4FE342E2};

static int cmp(const fe a, const fe b)
{
    for (int i = 7; i >= 0; i--)
        if (a[i] != b[i])
            return a[i] > b[i] ? 1 : -1;
    return 0;
}

static bool is_zero(const fe a)
{
    uint32_t t = 0;
    for (int i = 0; i < 8; i++)
        t |= a[i];
    return t == 0;
}

static uint32_t add(fe r, const fe a, const fe b)
{
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (uint64_t)a[i] + b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

static uint32_t sub(fe r, const fe a, const fe b)
{
    int64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (int64_t)a[i] - b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)(c != 0);
}

static void fadd(fe r, const fe a, const fe b)
{
    if (add(r, a, b) || cmp(r, P) >= 0)
        sub(r, r, P);
}

static void fsub(fe r, const fe a, const fe b)
{
    if (sub(r, a, b))
        add(r, r, P);
}

static void fmul(fe r, const fe a, const fe b)
{
    fe t = {0};
    for (int i = 255; i >= 0; i--) {
        fadd(t, t, t);
        if ((b[i / 32] >> (i % 32)) & 1)
            fadd(t, t, a);
    }
    memcpy(r, t, sizeof t);
}

static void finv(fe r, const fe a)
{
    fe e, t = {1};
    memcpy(e, P, sizeof e);
    e[0] -= 2; /* p - 2 */
    for (int i = 255; i >= 0; i--) {
        fmul(t, t, t);
        if ((e[i / 32] >> (i % 32)) & 1)
            fmul(t, t, a);
    }
    memcpy(r, t, sizeof t);
}

typedef struct { fe x, y, z; } jac;

static void dbl(jac *r, const jac *p)
{
    fe delta, gamma, beta, alpha, t, u;
    if (is_zero(p->z)) { *r = *p; return; }
    fmul(delta, p->z, p->z);
    fmul(gamma, p->y, p->y);
    fmul(beta, p->x, gamma);
    fsub(t, p->x, delta);
    fadd(u, p->x, delta);
    fmul(alpha, t, u);
    fadd(t, alpha, alpha);
    fadd(alpha, alpha, t);                    /* 3(x-d)(x+d) */
    jac o;
    fadd(t, p->y, p->z);
    fmul(t, t, t);
    fsub(t, t, gamma);
    fsub(o.z, t, delta);
    fmul(o.x, alpha, alpha);
    fadd(t, beta, beta); fadd(t, t, t); fadd(u, t, t); /* t = 4beta, u = 8beta */
    fsub(o.x, o.x, u);
    fsub(t, t, o.x);
    fmul(o.y, alpha, t);
    fmul(u, gamma, gamma);
    fadd(u, u, u); fadd(u, u, u); fadd(u, u, u);       /* 8 gamma^2 */
    fsub(o.y, o.y, u);
    *r = o;
}

static void padd(jac *r, const jac *p, const jac *q)
{
    fe z1z1, z2z2, u1, u2, s1, s2, h, rr, hh, hhh, v, t;
    if (is_zero(p->z)) { *r = *q; return; }
    if (is_zero(q->z)) { *r = *p; return; }
    fmul(z1z1, p->z, p->z);
    fmul(z2z2, q->z, q->z);
    fmul(u1, p->x, z2z2);
    fmul(u2, q->x, z1z1);
    fmul(s1, p->y, q->z); fmul(s1, s1, z2z2);
    fmul(s2, q->y, p->z); fmul(s2, s2, z1z1);
    fsub(h, u2, u1);
    fsub(rr, s2, s1);
    if (is_zero(h)) {
        if (is_zero(rr)) { dbl(r, p); return; }
        memset(r, 0, sizeof *r);
        return;
    }
    jac o;
    fmul(hh, h, h);
    fmul(hhh, hh, h);
    fmul(v, u1, hh);
    fmul(o.x, rr, rr);
    fsub(o.x, o.x, hhh);
    fsub(o.x, o.x, v);
    fsub(o.x, o.x, v);
    fsub(t, v, o.x);
    fmul(o.y, rr, t);
    fmul(t, s1, hhh);
    fsub(o.y, o.y, t);
    fmul(o.z, p->z, q->z);
    fmul(o.z, o.z, h);
    *r = o;
}

static void load(fe r, const uint8_t *be)
{
    for (int i = 0; i < 8; i++)
        r[i] = (uint32_t)be[31 - 4 * i] | (uint32_t)be[30 - 4 * i] << 8 |
               (uint32_t)be[29 - 4 * i] << 16 | (uint32_t)be[28 - 4 * i] << 24;
}

static void store(uint8_t *be, const fe a)
{
    for (int i = 0; i < 8; i++) {
        be[31 - 4 * i] = (uint8_t)a[i];
        be[30 - 4 * i] = (uint8_t)(a[i] >> 8);
        be[29 - 4 * i] = (uint8_t)(a[i] >> 16);
        be[28 - 4 * i] = (uint8_t)(a[i] >> 24);
    }
}

/* k*P to affine; false on an out-of-range scalar or the point at infinity. */
static bool mult(fe x, fe y, const uint8_t k_be[32], const fe px, const fe py)
{
    fe k, zi, zi2;
    load(k, k_be);
    if (is_zero(k) || cmp(k, N) >= 0)
        return false;
    jac acc, base;
    memset(&acc, 0, sizeof acc);
    memcpy(base.x, px, sizeof(fe));
    memcpy(base.y, py, sizeof(fe));
    memset(base.z, 0, sizeof(fe));
    base.z[0] = 1;
    for (int i = 255; i >= 0; i--) {
        dbl(&acc, &acc);
        if ((k[i / 32] >> (i % 32)) & 1)
            padd(&acc, &acc, &base);
    }
    if (is_zero(acc.z))
        return false;
    finv(zi, acc.z);
    fmul(zi2, zi, zi);
    fmul(x, acc.x, zi2);
    fmul(zi2, zi2, zi);
    fmul(y, acc.y, zi2);
    return true;
}

bool tls_p256_publickey(uint8_t pub[65], const uint8_t priv[32])
{
    fe x, y;
    if (!mult(x, y, priv, GX, GY))
        return false;
    pub[0] = 0x04;
    store(pub + 1, x);
    store(pub + 33, y);
    return true;
}

bool tls_p256_secret(uint8_t ss[32], const uint8_t priv[32], const uint8_t peer[65])
{
    fe x, y, l, r, t;
    if (peer[0] != 0x04)
        return false;
    load(x, peer + 1);
    load(y, peer + 33);
    if (cmp(x, P) >= 0 || cmp(y, P) >= 0)
        return false;
    fmul(l, y, y);                    /* y^2 == x^3 - 3x + b */
    fmul(r, x, x);
    fmul(r, r, x);
    fadd(t, x, x);
    fadd(t, t, x);
    fsub(r, r, t);
    fadd(r, r, B);
    if (cmp(l, r) != 0)
        return false;
    if (!mult(x, y, priv, x, y))
        return false;
    store(ss, x);
    return true;
}
