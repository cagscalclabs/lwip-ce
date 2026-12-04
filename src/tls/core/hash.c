#include <stdint.h>
#include <string.h>
#include "../includes/hash.h"
#include "../includes/bytes.h"
#include "../includes/crypto_guard.h"
#include "../includes/scratch.h"
#include "sha512_internal.h"

#define LWIP_DBG_FILE_ID LWIP_FILE_HASH
#define LWIP_DBG_MODULE  LWIP_DBG_MOD_TLS
#include "lwip/logging.h"

static bool tls_sha256_init_adapter(void *ctx)
{
    return tls_sha256_init((struct tls_sha256_context *)ctx);
}

static void tls_sha256_update_adapter(void *ctx, const uint8_t *data, size_t len)
{
    tls_sha256_update((struct tls_sha256_context *)ctx, data, len);
}

static void tls_sha256_digest_adapter(void *ctx, uint8_t *digest)
{
    tls_sha256_digest((struct tls_sha256_context *)ctx, digest);
}

static bool tls_sha384_init_adapter(void *ctx)
{
    return tls_sha384_init((struct tls_sha384_context *)ctx);
}

static void tls_sha384_update_adapter(void *ctx, const uint8_t *data, size_t len)
{
    tls_sha384_update((struct tls_sha384_context *)ctx, data, len);
}

static void tls_sha384_digest_adapter(void *ctx, uint8_t *digest)
{
    tls_sha384_digest((struct tls_sha384_context *)ctx, digest);
}

static bool tls_sha512_init_adapter(void *ctx)
{
    return tls_sha512_init((struct tls_sha512_context *)ctx);
}

static void tls_sha512_update_adapter(void *ctx, const uint8_t *data, size_t len)
{
    tls_sha512_update((struct tls_sha512_context *)ctx, data, len);
}

static void tls_sha512_digest_adapter(void *ctx, uint8_t *digest)
{
    tls_sha512_digest((struct tls_sha512_context *)ctx, digest);
}

static bool tls_sha3_256_init_adapter(void *ctx)
{
    return tls_sha3_256_init((struct tls_sha3_context *)ctx);
}

static bool tls_sha3_512_init_adapter(void *ctx)
{
    return tls_sha3_512_init((struct tls_sha3_context *)ctx);
}

static void tls_sha3_update_adapter(void *ctx, const uint8_t *data, size_t len)
{
    tls_keccak_absorb((struct tls_sha3_context *)ctx, data, len);
}

/* The front end's digest leaves the context usable, as SHA-2's does (the
 * transcript hash relies on it), whereas tls_sha3_*_digest wipes its context.
 * So squeeze a copy, held in the static digest scratch shared with SHA-512
 * (sha512_internal.h): the adapter cannot report failure, so no heap. The
 * front end owns the definition; sha512.c uses it through the header. */
union tls_hash_state tls_hash_digest_scratch;

static void tls_sha3_digest_copy(void *ctx, uint8_t *digest, size_t len)
{
    struct tls_sha3_context *copy = &tls_hash_digest_scratch.sha3;
    memcpy(copy, ctx, sizeof *copy);
    tls_keccak_squeeze(copy, digest, len);
    tls_secure_memzero(&tls_hash_digest_scratch, sizeof tls_hash_digest_scratch);
}

static void tls_sha3_256_digest_adapter(void *ctx, uint8_t *digest)
{
    tls_sha3_digest_copy(ctx, digest, TLS_SHA3_256_DIGEST_LEN);
}

static void tls_sha3_512_digest_adapter(void *ctx, uint8_t *digest)
{
    tls_sha3_digest_copy(ctx, digest, TLS_SHA3_512_DIGEST_LEN);
}

bool tls_hash_context_init(struct tls_hash_context *ctx, uint8_t algorithm)
{
    if (ctx == NULL)
    {
        ERROR(LWIP_E0269);
        return false;
    }
    tls_hash_clear(ctx);
    switch (algorithm)
    {
    case TLS_HASH_SHA256:
        ctx->digestlen = TLS_SHA256_DIGEST_LEN;
        ctx->blocklen = TLS_SHA256_BLOCK_LEN;
        ctx->init = tls_sha256_init_adapter;
        ctx->update = tls_sha256_update_adapter;
        ctx->digest = tls_sha256_digest_adapter;
        break;
    case TLS_HASH_SHA384:
        ctx->digestlen = TLS_SHA384_DIGEST_LEN;
        ctx->blocklen = TLS_SHA384_BLOCK_LEN;
        ctx->init = tls_sha384_init_adapter;
        ctx->update = tls_sha384_update_adapter;
        ctx->digest = tls_sha384_digest_adapter;
        break;
    case TLS_HASH_SHA512:
        ctx->digestlen = TLS_SHA512_DIGEST_LEN;
        ctx->blocklen = TLS_SHA512_BLOCK_LEN;
        ctx->init = tls_sha512_init_adapter;
        ctx->update = tls_sha512_update_adapter;
        ctx->digest = tls_sha512_digest_adapter;
        break;
    case TLS_HASH_SHA3_256:
        ctx->digestlen = TLS_SHA3_256_DIGEST_LEN;
        ctx->blocklen = TLS_SHA3_256_RATE;
        ctx->init = tls_sha3_256_init_adapter;
        ctx->update = tls_sha3_update_adapter;
        ctx->digest = tls_sha3_256_digest_adapter;
        break;
    case TLS_HASH_SHA3_512:
        ctx->digestlen = TLS_SHA3_512_DIGEST_LEN;
        ctx->blocklen = TLS_SHA3_512_RATE;
        ctx->init = tls_sha3_512_init_adapter;
        ctx->update = tls_sha3_update_adapter;
        ctx->digest = tls_sha3_512_digest_adapter;
        break; /*
    case TLS_SHA256_HW:
        ctx->digestlen = TLS_SHA256_DIGEST_LEN;
        ctx->init = tls_sha256hw_init;
        ctx->update = tls_sha256hw_update;
        ctx->digest = tls_sha256hw_digest;
        break;      */
    default:
        ERROR_CODE(LWIP_E026A, algorithm);
        return false;
    }
    if (!ctx->init(&ctx->_private))
    {
        tls_hash_clear(ctx);
        return false;
    }
    return true;
}

void tls_hash_context_copy(struct tls_hash_context *dst, const struct tls_hash_context *src)
{
    memcpy(dst, src, sizeof(*dst));
}

void tls_hash_update(struct tls_hash_context *ctx, const uint8_t *data, size_t len)
{
    if (ctx == NULL || ctx->update == NULL ||
        (data == NULL && len != 0))
    {
        ERROR(LWIP_E026B);
        return;
    }
    tls_crypto_guard_enable();
    ctx->update(&ctx->_private, data, len);
    tls_crypto_guard_disable();
}

void tls_hash_digest(struct tls_hash_context *ctx, uint8_t *digest)
{
    if (ctx == NULL || ctx->digest == NULL || digest == NULL)
    {
        ERROR(LWIP_E026C);
        return;
    }
    tls_crypto_guard_enable();
    ctx->digest(&ctx->_private, digest);
    tls_crypto_guard_disable();
}

void tls_hash_clear(struct tls_hash_context *ctx)
{
    if (ctx != NULL)
        tls_secure_memzero(ctx, sizeof(*ctx));
}

struct tls_hash_context *tls_hash_context_alloc(uint8_t algorithm)
{
    struct tls_hash_context *ctx = tls_scratch_alloc(sizeof(*ctx));
    if (!ctx)
    {
        ERROR(LWIP_E026D);
        return NULL;
    }
    if (!tls_hash_context_init(ctx, algorithm))
    {
        tls_scratch_free(ctx, sizeof(*ctx));
        return NULL;
    }
    return ctx;
}

void tls_hash_context_free(struct tls_hash_context *ctx)
{
    tls_scratch_free(ctx, sizeof(*ctx));
}

bool tls_mgf1(const uint8_t *data, size_t datalen, uint8_t *outbuf, size_t outlen, uint8_t hash_alg)
{
    uint32_t ctr = 0;
    uint8_t ctr_data[4];
    struct {
        uint8_t hash_digest[TLS_HASH_MAX_DIGEST_LEN];
        struct tls_hash_context hash_data, hash_ctr;
    } *t;
    if (outbuf == NULL || (data == NULL && datalen != 0))
    {
        ERROR(LWIP_E026E);
        return false;
    }
    t = tls_scratch_alloc(sizeof(*t));
    if (!t)
    {
        ERROR(LWIP_E026F);
        return false;
    }
    if (!tls_hash_context_init(&t->hash_data, hash_alg))
    {
        tls_scratch_free(t, sizeof(*t));
        return false;
    }
    size_t hashlen = t->hash_data.digestlen;
    tls_crypto_guard_enable();
    t->hash_data.update(&t->hash_data._private, data, datalen);
    for (size_t printlen = 0; printlen < outlen; printlen += hashlen, ctr++)
    {
        size_t copylen = (outlen - printlen > hashlen) ? hashlen : outlen - printlen;
        // memcpy(ctr_data, &ctr, 4);
        ctr_data[0] = (uint8_t)((ctr >> 24) & 0xff);
        ctr_data[1] = (uint8_t)((ctr >> 16) & 0xff);
        ctr_data[2] = (uint8_t)((ctr >> 8) & 0xff);
        ctr_data[3] = (uint8_t)((ctr >> 0) & 0xff);
        memcpy(&t->hash_ctr, &t->hash_data, sizeof t->hash_ctr);
        t->hash_ctr.update(&t->hash_ctr._private, ctr_data, 4);
        t->hash_ctr.digest(&t->hash_ctr._private, t->hash_digest);
        memcpy(&outbuf[printlen], t->hash_digest, copylen);
    }
    tls_crypto_guard_disable();
    tls_scratch_free(t, sizeof(*t));
    tls_secure_memzero(ctr_data, sizeof ctr_data);
    return true;
}
