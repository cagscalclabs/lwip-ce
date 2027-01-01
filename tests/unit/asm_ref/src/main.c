/*
 * Randomized differential test: the hand-written assembly against plain C.
 *
 * chksum.s and sys_now.s are built into this program and compared with the C
 * they replaced. AES-GCM and AES-CCM go through lwip.lib and are compared with
 * the byte-wise reference below, with random lengths and random chunk sizes.
 * The host fuzzers and sanitizers can't run eZ80 code; this is their stand-in.
 */
#include <ti/screen.h>
#include <ti/getkey.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <lwip/cryptography/aes.h>
#include <lwip.h>

static uint8_t in[4400], out[4400], ref[4400];
static unsigned bad;

static void report(const char *name)
{
    printf("%s %s %u\n", name, bad ? "failed" : "passed", bad);
    os_GetKey();
    os_ClrHome();
    bad = 0;
}

static void fill(uint8_t *p, size_t n)
{
    while (n--)
        *p++ = (uint8_t)rand();
}

/* ---- src/arch/chksum.s ---- */

uint16_t lwip_ce_chksum(const void *dataptr, int len);
uint16_t lwip_ce_csum_add(uint16_t a, uint16_t b);

static uint16_t ref_add(uint16_t a, uint16_t b)
{
    uint32_t s = (uint32_t)a + b;
    return (uint16_t)((s >> 16) + (s & 0xFFFFu));
}

static uint16_t ref_chksum(const uint8_t *p, unsigned len)
{
    uint32_t acc = 0;
    for (; len > 1; len -= 2, p += 2)
        acc += p[0] | ((uint32_t)p[1] << 8);
    if (len)
        acc += *p;
    acc = (acc >> 16) + (acc & 0xFFFFu);
    acc = (acc >> 16) + (acc & 0xFFFFu);
    return (uint16_t)acc;
}

static void test_chksum(void)
{
    static const uint16_t edge[] = {0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF};
    static const uint16_t big[] = {4095, 4096, 4097, 65520, 65534, 65535};

    fill(in, sizeof in);
    for (unsigned n = 0; n < 1600; n += n < 300 ? 1 : 1 + (rand() & 31))
        for (unsigned o = 0; o < 2; o++)
            bad += lwip_ce_chksum(in + o, n) != ref_chksum(in + o, n);
    for (unsigned i = 0; i < 6; i++) /* long runs over OS flash */
    {
        const uint8_t *p = (const uint8_t *)(0x20000 + i * 777);
        bad += lwip_ce_chksum(p, big[i]) != ref_chksum(p, big[i]);
    }
    memset(in, 0xFF, 64);
    memset(out, 0, 64);
    for (unsigned n = 0; n < 64; n++)
        bad += lwip_ce_chksum(in, n) != ref_chksum(in, n) ||
               lwip_ce_chksum(out, n) != 0;
    for (unsigned i = 0; i < 36; i++)
        bad += lwip_ce_csum_add(edge[i / 6], edge[i % 6]) != ref_add(edge[i / 6], edge[i % 6]);
    for (unsigned i = 0; i < 2000; i++)
    {
        uint16_t a = (uint16_t)rand(), b = (uint16_t)rand();
        bad += lwip_ce_csum_add(a, b) != ref_add(a, b);
    }
    report("chksum");
}

/* ---- src/arch/sys_now.s, on a fake clock ---- */

struct sys_now_state
{
    uint32_t last_ticks, ms, remainder;
};
struct sys_now_state sys_now_state;
static struct sys_now_state want;
static uint32_t fake_ticks;
uint32_t sys_now(void);

/* sys_now.s calls clock(); this definition takes the place of the CRT's. */
unsigned long clock(void)
{
    return fake_ticks;
}

static void ref_now(struct sys_now_state *s, uint32_t elapsed)
{
    s->ms += elapsed / 32768u * 1000u;
    s->remainder += elapsed % 32768u * 1000u;
    s->ms += s->remainder / 32768u;
    s->remainder %= 32768u;
}

uint32_t sys_now_slow(uint32_t elapsed)
{
    ref_now(&sys_now_state, elapsed);
    return sys_now_state.ms;
}

static void test_sys_now(void)
{
    for (unsigned i = 0; i < 6000; i++)
    {
        uint32_t step = rand() & 0x7FF;
        if (i == 2000)
            fake_ticks = want.last_ticks = sys_now_state.last_ticks = 0xFFFF0000u; /* ticks wrap */
        if (i == 4000)
            want.ms = sys_now_state.ms = 0xFFFFF000u; /* ms wraps */
        if (i % 8 == 0)
            step = 0;
        else if (i % 8 == 1)
            step = 16383;
        else if (i % 8 == 2)
            step = 16384;
        else if (i % 8 == 3)
            step = ((uint32_t)rand() << 8) & 0xFFFFFFu;
        fake_ticks += step;
        ref_now(&want, fake_ticks - want.last_ticks);
        want.last_ticks = fake_ticks;
        bad += sys_now() != want.ms || memcmp(&want, &sys_now_state, sizeof want) != 0;
    }
    report("sys_now");
}

/* ---- AES reference (FIPS 197, SP 800-38C, SP 800-38D), byte by byte ---- */

static uint8_t sbox[256], rk[240], rounds;

static uint8_t xt(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0));
}

static void make_sbox(void)
{
    uint8_t p = 1, q = 1;
    do
    {
        p ^= xt(p);                     /* p * 3 */
        q ^= (uint8_t)(q << 1);         /* q / 3 */
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80)
            q ^= 0x09;
        uint8_t s = q, x = q;
        for (uint8_t i = 0; i < 4; i++)
        {
            s = (uint8_t)((s << 1) | (s >> 7));
            x ^= s;
        }
        sbox[p] = x ^ 0x63;
    } while (p != 1);
    sbox[0] = 0x63;
}

static void ref_key(const uint8_t *key, uint8_t len)
{
    uint8_t rcon = 1;
    rounds = (uint8_t)(len / 4 + 6);
    memcpy(rk, key, len);
    for (unsigned i = len; i < 16u * (rounds + 1u); i += 4)
    {
        uint8_t t[4];
        memcpy(t, rk + i - 4, 4);
        if (i % len == 0)
        {
            uint8_t t0 = t[0];
            t[0] = sbox[t[1]] ^ rcon;
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[t0];
            rcon = xt(rcon);
        }
        else if (len == 32 && i % 32 == 16)
            for (uint8_t j = 0; j < 4; j++)
                t[j] = sbox[t[j]];
        for (uint8_t j = 0; j < 4; j++)
            rk[i + j] = rk[i + j - len] ^ t[j];
    }
}

static void ref_block(const uint8_t *src, uint8_t *dst)
{
    uint8_t s[16], t[16];
    for (uint8_t i = 0; i < 16; i++)
        s[i] = src[i] ^ rk[i];
    for (uint8_t r = 1; r <= rounds; r++)
    {
        for (uint8_t i = 0; i < 16; i++)
            t[i] = sbox[s[(i + 4 * (i & 3)) & 15]];
        for (uint8_t c = 0; c < 16; c += 4)
            for (uint8_t i = 0; i < 4; i++)
            {
                uint8_t a = t[c + i], b = t[c + ((i + 1) & 3)];
                s[c + i] = r == rounds ? a
                    : (uint8_t)(xt(a) ^ xt(b) ^ b ^ t[c + ((i + 2) & 3)] ^ t[c + ((i + 3) & 3)]);
            }
        for (uint8_t i = 0; i < 16; i++)
            s[i] ^= rk[16u * r + i];
    }
    memcpy(dst, s, 16);
}

static void ref_ghash(const uint8_t *h, uint8_t *y, const uint8_t *p, size_t n)
{
    while (n)
    {
        uint8_t v[16], z[16] = {0}, k = n < 16 ? (uint8_t)n : 16;
        for (uint8_t i = 0; i < k; i++)
            y[i] ^= p[i];
        p += k;
        n -= k;
        memcpy(v, h, 16);
        for (uint8_t i = 0; i < 128; i++)
        {
            if (y[i >> 3] & (0x80 >> (i & 7)))
                for (uint8_t j = 0; j < 16; j++)
                    z[j] ^= v[j];
            /* volatile: ez80-clang v16.0 would otherwise read v[15] again after the
             * loop has changed it (see tools/build/scripts/check_codegen.py). */
            volatile uint8_t low = v[15] & 1;
            for (uint8_t j = 15; j; j--)
                v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
            v[0] = (uint8_t)((v[0] >> 1) ^ (low ? 0xE1 : 0));
        }
        memcpy(y, z, 16);
    }
}

static void put_bits(uint8_t *p, size_t bytes)
{
    p[5] = (uint8_t)(bytes >> 13);
    p[6] = (uint8_t)(bytes >> 5);
    p[7] = (uint8_t)(bytes << 3);
}

static void ctr_step(uint8_t *ctr, uint8_t width)
{
    for (uint8_t i = 15; i >= 16 - width && ++ctr[i] == 0; i--)
        ;
}

static void ref_ctr(uint8_t *ctr, uint8_t width, const uint8_t *p, size_t n, uint8_t *o)
{
    uint8_t ks[16];
    for (size_t i = 0; i < n; i++)
    {
        if ((i & 15) == 0)
        {
            ctr_step(ctr, width);
            ref_block(ctr, ks);
        }
        o[i] = p[i] ^ ks[i & 15];
    }
}

static void ref_gcm(const uint8_t *iv, size_t ivn, const uint8_t *a, size_t an,
                    const uint8_t *p, size_t n, uint8_t *o, uint8_t *tag)
{
    uint8_t h[16] = {0}, j[16] = {0}, y[16] = {0}, len[16] = {0}, ej[16];
    ref_block(h, h);
    if (ivn == 12)
    {
        memcpy(j, iv, 12);
        j[15] = 1;
    }
    else
    {
        put_bits(len + 8, ivn);
        ref_ghash(h, j, iv, ivn);
        ref_ghash(h, j, len, 16);
    }
    ref_block(j, ej);
    ref_ctr(j, 4, p, n, o);
    ref_ghash(h, y, a, an);
    ref_ghash(h, y, o, n);
    put_bits(len, an);
    put_bits(len + 8, n);
    ref_ghash(h, y, len, 16);
    for (uint8_t i = 0; i < 16; i++)
        tag[i] = y[i] ^ ej[i];
}

static void cbc_mac(uint8_t *x, const uint8_t *p, size_t n, uint8_t at)
{
    while (n--)
    {
        x[at++] ^= *p++;
        if (at == 16 || n == 0)
        {
            ref_block(x, x);
            at = 0;
        }
    }
}

static void ref_ccm(const uint8_t *iv, const uint8_t *a, size_t an,
                    const uint8_t *p, size_t n, uint8_t *o, uint8_t *tag)
{
    uint8_t x[16] = {0}, c[16] = {2}, s0[16]; /* 12-byte nonce, 16-byte tag */
    memcpy(c + 1, iv, 12);
    memcpy(x, c, 16);
    x[0] = (uint8_t)((an ? 0x40 : 0) | (7 << 3) | 2);
    x[14] = (uint8_t)(n >> 8);
    x[15] = (uint8_t)n;
    ref_block(x, x);
    if (an)
    {
        x[0] ^= (uint8_t)(an >> 8);
        x[1] ^= (uint8_t)an;
        cbc_mac(x, a, an, 2);
    }
    cbc_mac(x, p, n, 0);
    ref_block(c, s0);
    ref_ctr(c, 3, p, n, o);
    for (uint8_t i = 0; i < 16; i++)
        tag[i] = x[i] ^ s0[i];
}

/* n bytes of in[] through lwip.lib in random pieces, one-shot if chunk == 0 */
static void compare(uint8_t mode, const uint8_t *key, uint8_t kn, const uint8_t *iv, size_t ivn,
                    const uint8_t *aad, size_t an, size_t n, unsigned chunk)
{
    static struct tls_aes_context ctx;
    uint8_t tag[16], want_tag[16];
    bool ok;

    ref_key(key, kn);
    if (mode == TLS_AES_GCM)
        ref_gcm(iv, ivn, aad, an, in, n, ref, want_tag);
    else
        ref_ccm(iv, aad, an, in, n, ref, want_tag);

#define INIT() (mode == TLS_AES_GCM ? tls_aes_init(&ctx, mode, key, kn, iv, ivn) \
                : tls_aes_ccm_init(&ctx, key, kn, iv, ivn, 16, n, an))
    ok = INIT() && (an == 0 || tls_aes_update_aad(&ctx, aad, an));
    for (size_t at = 0; at < n;)
    {
        size_t k = chunk ? 1 + rand() % chunk : n;
        if (k > n - at)
            k = n - at;
        ok = ok && tls_aes_encrypt(&ctx, in + at, k, out + at);
        at += k;
    }
    ok = ok && tls_aes_digest(&ctx, tag);
    bad += !ok || memcmp(out, ref, n) != 0 || memcmp(tag, want_tag, 16) != 0;

    /* and back: accept the right tag, reject a wrong one */
    want_tag[rand() & 15] ^= 0x10;
    bad += !INIT() || tls_aes_verify(&ctx, aad, an, ref, n, want_tag);
    bad += !INIT() || !tls_aes_verify(&ctx, aad, an, ref, n, tag);
    bad += !tls_aes_decrypt(&ctx, ref, n, ref) || memcmp(ref, in, n) != 0;
    tls_aes_destroy_ctx(&ctx);
}

static void test_aes(uint8_t mode, const char *name)
{
    uint8_t key[32], iv[33], aad[70];
    fill(in, sizeof in);
    for (unsigned t = 0; t < 60; t++)
    {
        size_t ivn = 12;
        if (mode == TLS_AES_GCM && t % 5 == 0)
            ivn = 13 + rand() % 21;
        fill(key, sizeof key);
        fill(iv, sizeof iv);
        fill(aad, sizeof aad);
        compare(mode, key, (uint8_t)(16 + 8 * (t % 3)), iv, ivn, aad, rand() % 70,
                1 + rand() % 200, t & 1 ? 1 + rand() % 50 : 0);
    }
    /* counter bytes above the lowest: 275 blocks */
    compare(mode, key, 16, iv, 12, aad, 13, sizeof in, 900);
    if (mode == TLS_AES_GCM)
    {
        /* GHASH(iv) ends in FFFFFFFD, so the 32-bit counter wraps in the third
         * block and must not carry into the 96 bits above it. */
        static const uint8_t wrap_iv[16] = {0x4a,0x5a,0xc1,0xe8,0xb0,0x5c,0x5e,0xa5,0x7f,0x60,0x83,0x23,0x36,0x10,0x11,0x64};
        static const uint8_t wrap_tag[16] = {0x3c,0xc4,0xe6,0xd7,0x33,0x99,0x62,0xf6,0x15,0xe2,0x5f,0xe0,0xaa,0xbe,0x50,0x91};
        static uint8_t o[96];
        uint8_t tag[16];
        for (uint8_t i = 0; i < 16; i++)
            key[i] = i;
        compare(mode, key, 16, wrap_iv, 16, aad, 0, 96, 0);
        memset(o, 0, sizeof o);
        ref_key(key, 16);
        ref_gcm(wrap_iv, 16, aad, 0, o, 96, o, tag);
        bad += memcmp(tag, wrap_tag, 16) != 0; /* the reference itself, vs OpenSSL */
    }
    report(name);
}

int main(void)
{
    os_ClrHome();
    if (!lwip_start())
    {
        printf("lwip_start failed");
        os_GetKey();
        return 1;
    }
    srand(0x1CE);
    test_chksum();
    test_sys_now();
    make_sbox();
    test_aes(TLS_AES_GCM, "gcm");
    test_aes(TLS_AES_CCM, "ccm");
    lwip_stop();
    printf("Done");
    os_GetKey();
    os_ClrHome();
    return 0;
}
