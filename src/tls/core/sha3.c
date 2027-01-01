/*
 * FIPS 202 sponge construction over the eZ80 Keccak-f[1600] in
 * primitives/keccak.s: SHA3-256, SHA3-512, SHAKE128, SHAKE256.
 *
 * Padding is pad10*1 with the domain suffix folded into the first pad byte
 * (FIPS 202 Section 6 / Appendix B.2): 0x06 for SHA3 ("01" || 1), 0x1F for
 * SHAKE ("1111" || 1). The final pad bit is 0x80 in byte r-1; when the
 * message fills r-1 bytes both land in the same byte, as B.2 requires.
 */
#include "../includes/optimize_speed.h" /* first: see the header */
#include <stdint.h>
#include <string.h>
#include "../includes/sha3.h"
#include "../includes/accel.h"
#include "../includes/bytes.h"

#define SHA3_DS  0x06
#define SHAKE_DS 0x1F

bool tls_keccak_init(struct tls_sha3_context *ctx, uint8_t rate, uint8_t dsbyte)
{
    if (ctx == NULL || rate == 0 || rate >= TLS_KECCAK_STATE_LEN || dsbyte == 0)
        return false;
    tls_secure_memzero(ctx, sizeof(*ctx));
    ctx->rate = rate;
    ctx->dsbyte = dsbyte;
    return true;
}

bool tls_keccak_absorb(struct tls_sha3_context *ctx, const uint8_t *data, size_t len)
{
    if (ctx == NULL || ctx->rate == 0 || ctx->squeezing || (data == NULL && len != 0))
        return false;
    uint8_t rate = ctx->rate;
    uint8_t pos = ctx->pos;
    while (len)
    {
        if (pos == 0)
        {
            size_t done = tls_accel_keccak(ctx->state, rate, data, len);
            data += done;
            len -= done;
        }
        size_t n = (size_t)(rate - pos);
        if (n > len)
            n = len;
        uint8_t *s = &ctx->state[pos];
        len -= n;
        pos += (uint8_t)n;
        while (n--)
            *s++ ^= *data++;
        if (pos == rate)
        {
            tls_keccak_f1600(ctx->state);
            pos = 0;
        }
    }
    ctx->pos = pos;
    return true;
}

static void keccak_pad(struct tls_sha3_context *ctx)
{
    ctx->state[ctx->pos] ^= ctx->dsbyte;
    ctx->state[ctx->rate - 1] ^= 0x80;
    tls_keccak_f1600(ctx->state);
    ctx->pos = 0;
    ctx->squeezing = 1;
}

bool tls_keccak_squeeze(struct tls_sha3_context *ctx, uint8_t *out, size_t len)
{
    if (ctx == NULL || ctx->rate == 0 || (out == NULL && len != 0))
        return false;
    if (!ctx->squeezing)
        keccak_pad(ctx);
    uint8_t rate = ctx->rate;
    uint8_t pos = ctx->pos;
    while (len)
    {
        /* Permute lazily, only when more output is actually requested, so
         * any split of the output length yields the same stream. */
        if (pos == rate)
        {
            tls_keccak_f1600(ctx->state);
            pos = 0;
        }
        size_t n = (size_t)(rate - pos);
        if (n > len)
            n = len;
        memcpy(out, &ctx->state[pos], n);
        out += n;
        len -= n;
        pos += (uint8_t)n;
    }
    ctx->pos = pos;
    return true;
}

void tls_sha3_clear(struct tls_sha3_context *ctx)
{
    if (ctx != NULL)
        tls_secure_memzero(ctx, sizeof(*ctx));
}

/* Fixed-length digests: squeeze, then wipe the sponge so the finished
 * context holds no message-derived state. */
static bool sha3_digest(struct tls_sha3_context *ctx, uint8_t *digest, size_t len)
{
    if (ctx == NULL || digest == NULL)
        return false;
    if (!tls_keccak_squeeze(ctx, digest, len))
        return false;
    tls_sha3_clear(ctx);
    return true;
}

bool tls_sha3_256_init(struct tls_sha3_context *ctx)
{
    return tls_keccak_init(ctx, TLS_SHA3_256_RATE, SHA3_DS);
}

bool tls_sha3_256_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len)
{
    return tls_keccak_absorb(ctx, data, len);
}

bool tls_sha3_256_digest(struct tls_sha3_context *ctx, uint8_t *digest)
{
    return sha3_digest(ctx, digest, TLS_SHA3_256_DIGEST_LEN);
}

bool tls_sha3_512_init(struct tls_sha3_context *ctx)
{
    return tls_keccak_init(ctx, TLS_SHA3_512_RATE, SHA3_DS);
}

bool tls_sha3_512_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len)
{
    return tls_keccak_absorb(ctx, data, len);
}

bool tls_sha3_512_digest(struct tls_sha3_context *ctx, uint8_t *digest)
{
    return sha3_digest(ctx, digest, TLS_SHA3_512_DIGEST_LEN);
}

bool tls_shake128_init(struct tls_sha3_context *ctx)
{
    return tls_keccak_init(ctx, TLS_SHAKE128_RATE, SHAKE_DS);
}

bool tls_shake128_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len)
{
    return tls_keccak_absorb(ctx, data, len);
}

bool tls_shake128_squeeze(struct tls_sha3_context *ctx, uint8_t *out, size_t len)
{
    return tls_keccak_squeeze(ctx, out, len);
}

bool tls_shake256_init(struct tls_sha3_context *ctx)
{
    return tls_keccak_init(ctx, TLS_SHAKE256_RATE, SHAKE_DS);
}

bool tls_shake256_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len)
{
    return tls_keccak_absorb(ctx, data, len);
}

bool tls_shake256_squeeze(struct tls_sha3_context *ctx, uint8_t *out, size_t len)
{
    return tls_keccak_squeeze(ctx, out, len);
}
