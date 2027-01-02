#include "../../includes/optimize_speed.h" /* first: see the header */
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "../../includes/accel.h"
#include "../../includes/aes.h"
#include "../../includes/bytes.h"
#include "../../includes/crypto_guard.h"
#include "../../includes/scratch.h"

#define LWIP_DBG_FILE_ID LWIP_FILE_AES
#define LWIP_DBG_MODULE  LWIP_DBG_MOD_TLS
#include "lwip/logging.h"

#define MIN(x, y) ((x) < (y)) ? (x) : (y)
#include "../../../armaccel/armaccel_proto.h"
#define KE_ROTWORD(x) (((x) << 8) | ((x) >> 24))

void bytelen_to_bitlen(size_t val, uint8_t *dst);

/**************************** DATA TYPES ****************************/
#define AES_128_ROUNDS 10
#define AES_192_ROUNDS 12
#define AES_256_ROUNDS 14

#define AES_BLOCK_SIZE 16 // AES operates on 16 bytes at a time

// External functions implemented in aes.s

// XORs the in and out buffers, storing the result in out. Length is in bytes, must be <= AES_BLOCK_SIZE
void aes_xor_buf(const uint8_t in[], uint8_t out[], size_t len);

// Must be called before aes_key_schedule or aes_encrypt_block. Loads data and code into fastmem.
void aes_prepare_encrypt(void);
// Expands the given AES key into the round_keys buffer. key_len must be pre-validated as a supported key size
void aes_key_schedule(uint8_t *round_keys, const uint8_t *key, size_t key_len);
// Encrypts an AES block with the given initialized context.
void aes_encrypt_block(const uint8_t *in, uint8_t *out, struct tls_aes_context *ks);

/* CTR over whole blocks (32-bit big-endian counter); blocks != 0. Needs
 * aes_prepare_encrypt. */
void aes_ctr_blocks(struct tls_aes_context *ctx, const uint8_t *in, uint8_t *out,
                    size_t blocks, uint8_t *ctr, uint8_t *ks);

/* Loads the GHASH code and builds its tables from H in fast RAM. It replaces
 * the aes_prepare_encrypt code, and the other way round. The tables are key
 * material: call aes_ghash_wipe after the last ghash(). */
void aes_prepare_ghash(const uint8_t *h);
void aes_ghash_wipe(void);

/* acc = (acc ^ block) * H for each block; blocks != 0. */
void ghash_blocks(uint8_t acc[16], const uint8_t *data, size_t blocks);

/* The same with larger tables (ghash_wide.s), in place of aes_prepare_ghash. */
void ghash_wide_prepare(const uint8_t h[16], uint8_t *tables);
void ghash_wide_blocks(uint8_t acc[16], const uint8_t *data, size_t blocks);
void ghash_wide_wipe(void);

// Must be called before aes_decrypt_block. Loads data and code into fastmem.
void aes_prepare_decrypt(void);
// Decrypts an AES block with the given initialized context.
void aes_decrypt_block(const uint8_t *in, uint8_t *out, struct tls_aes_context *ks);

/*********************** FUNCTION DEFINITIONS ***********************/

enum _aes_op_assoc
{
    AES_OP_NONE,
    AES_OP_ENCRYPT,
    AES_OP_DECRYPT,
    AES_OP_FAILED /* output was lost halfway: the same counter must not run again */
};
enum GCM_OPS_ALLOWED
{
    LOCK_ALLOW_ALL,
    LOCK_ALLOW_ENCRYPT,
    LOCK_VERIFIED,
    LOCK_ALLOW_NONE
};

static void increment_iv(uint8_t iv[], size_t counter_start, size_t counter_size)
{
    uint24_t idx;

    // Use counter_size bytes at the end of the IV as the big-endian integer to increment.
    for (idx = counter_start + counter_size - 1; idx >= counter_start; idx--)
    {
        iv[idx]++;
        if (iv[idx] != 0)
            break;
    }
}

// CCM helpers
#define AES_CCM_NONCE_MIN_LEN 7
#define AES_CCM_NONCE_MAX_LEN 13
#define AES_CCM_TAG_MIN_LEN 4
#define AES_CCM_TAG_MAX_LEN 16

static bool ccm_validate_params(size_t nonce_len, uint8_t tag_len, size_t msg_len)
{
    if ((nonce_len < AES_CCM_NONCE_MIN_LEN) || (nonce_len > AES_CCM_NONCE_MAX_LEN))
        return false;
    if ((tag_len < AES_CCM_TAG_MIN_LEN) || (tag_len > AES_CCM_TAG_MAX_LEN) || (tag_len & 1))
        return false;
    uint8_t L = 15 - (uint8_t)nonce_len;
    if ((L < 2) || (L > 8))
        return false;
    if (L < 8)
    {
        uint64_t max = 1ULL << (8 * L);
        if ((uint64_t)msg_len >= max)
            return false;
    }
    return true;
}

static void ccm_store_len_be(uint8_t *dst, size_t len, uint8_t bytes)
{
    uint64_t v = (uint64_t)len;
    for (uint8_t idx = 0; idx < bytes; idx++)
        dst[bytes - 1 - idx] = (uint8_t)((v >> (idx * 8)) & 0xFF);
}

static void ccm_mac_update_block(struct tls_aes_context *ctx, const uint8_t *block)
{
    aes_xor_buf(block, ctx->private.ccm.mac, AES_BLOCK_SIZE);
    aes_encrypt_block(ctx->private.ccm.mac, ctx->private.ccm.mac, ctx);
}

static bool ccm_update_aad(struct tls_aes_context *ctx, const uint8_t *aad, size_t aad_len)
{
    uint8_t block[AES_BLOCK_SIZE];
    uint8_t hdr[10];
    size_t hdr_len;
    size_t hdr_pos = 0;
    size_t aad_pos = 0;

    if (aad_len == 0)
        return ctx->private.ccm.aad_len_total == 0;
    if ((aad == NULL) || (ctx->private.ccm.aad_len != 0))
        return false;
    if (ctx->private.ccm.aad_len_total != aad_len)
        return false;

    uint64_t len64 = (uint64_t)aad_len;
    if (len64 < 0xFF00)
    {
        hdr_len = 2;
        hdr[0] = (uint8_t)((len64 >> 8) & 0xFF);
        hdr[1] = (uint8_t)(len64 & 0xFF);
    }
    else if (len64 <= 0xFFFFFFFFu)
    {
        uint32_t len32 = (uint32_t)len64;
        hdr_len = 6;
        hdr[0] = 0xFF;
        hdr[1] = 0xFE;
        hdr[2] = (uint8_t)((len32 >> 24) & 0xFF);
        hdr[3] = (uint8_t)((len32 >> 16) & 0xFF);
        hdr[4] = (uint8_t)((len32 >> 8) & 0xFF);
        hdr[5] = (uint8_t)(len32 & 0xFF);
    }
    else
    {
        hdr_len = 10;
        hdr[0] = 0xFF;
        hdr[1] = 0xFF;
        hdr[2] = (uint8_t)((len64 >> 56) & 0xFF);
        hdr[3] = (uint8_t)((len64 >> 48) & 0xFF);
        hdr[4] = (uint8_t)((len64 >> 40) & 0xFF);
        hdr[5] = (uint8_t)((len64 >> 32) & 0xFF);
        hdr[6] = (uint8_t)((len64 >> 24) & 0xFF);
        hdr[7] = (uint8_t)((len64 >> 16) & 0xFF);
        hdr[8] = (uint8_t)((len64 >> 8) & 0xFF);
        hdr[9] = (uint8_t)(len64 & 0xFF);
    }

    while ((hdr_pos < hdr_len) || (aad_pos < aad_len))
    {
        size_t idx = 0;
        while ((idx < AES_BLOCK_SIZE) && (hdr_pos < hdr_len))
            block[idx++] = hdr[hdr_pos++];
        while ((idx < AES_BLOCK_SIZE) && (aad_pos < aad_len))
            block[idx++] = aad[aad_pos++];
        while (idx < AES_BLOCK_SIZE)
            block[idx++] = 0;
        ccm_mac_update_block(ctx, block);
    }

    ctx->private.ccm.aad_len = aad_len;
    tls_secure_memzero(block, sizeof block);
    tls_secure_memzero(hdr, sizeof hdr);
    return true;
}

static void ccm_prepare_counter(struct tls_aes_context *ctx, uint32_t counter)
{
    uint8_t L = ctx->private.ccm.L;
    size_t counter_start = AES_BLOCK_SIZE - L;
    tls_secure_memzero(ctx->private.ccm.ctr, AES_BLOCK_SIZE);
    ctx->private.ccm.ctr[0] = (uint8_t)(L - 1);
    memcpy(&ctx->private.ccm.ctr[1], ctx->private.ccm.nonce, ctx->private.ccm.nonce_len);
    ccm_store_len_be(&ctx->private.ccm.ctr[counter_start], counter, L);
}

static bool offload(struct tls_aes_context *ctx, const tls_accel_aes_t *accel, const uint8_t *in, uint8_t *out,
                    size_t len, size_t *done)
{
    if (tls_accel_aes(accel, in, out, len, done))
        return true;
    ctx->op_assoc = AES_OP_FAILED;
    return false;
}

static bool ccm_process_message(struct tls_aes_context *ctx, const uint8_t *inbuf, size_t in_len,
                                uint8_t *outbuf, bool encrypt)
{
    struct _ccm_private *ccm = &ctx->private.ccm;
    bool authenticate = ccm->lock != LOCK_VERIFIED;
    size_t offset = 0;

    if ((inbuf == NULL && in_len != 0) ||
        in_len > ccm->msg_len - ccm->msg_processed)
        return false;

    aes_prepare_encrypt();
    while (offset < in_len)
    {
        size_t stream_pos = ccm->last_block_len;
        size_t take;

        if (stream_pos == 0 && (!authenticate || (ccm->msg_cache_len == 0 && (encrypt || !outbuf))))
        {
            const tls_accel_aes_t accel = {
                .mode = !authenticate ? ARMACCEL_AES_CTR : encrypt ? ARMACCEL_AES_CCM_ENCRYPT : ARMACCEL_AES_CCM_VERIFY,
                .key_len = ctx->keysize >> 3, .key = (const uint8_t *)ctx->round_keys,
                .iv = ccm->ctr, .mac = authenticate ? ccm->mac : NULL};
            size_t done;

            if (!offload(ctx, &accel, inbuf + offset, outbuf ? outbuf + offset : NULL, in_len - offset, &done))
                return false;
            offset += done;
            if (offset == in_len)
                break;
        }
        if (stream_pos == 0)
        {
            aes_encrypt_block(ccm->ctr, ccm->last_block, ctx);
            increment_iv(ccm->ctr, AES_BLOCK_SIZE - ccm->L, ccm->L);
            /* Whole aligned block: no byte queue. The MAC covers the
             * plaintext, so it is taken before encrypting in place. */
            if (in_len - offset >= AES_BLOCK_SIZE && ccm->msg_cache_len == 0)
            {
                uint8_t *dst = outbuf ? outbuf + offset : ccm->msg_cache;
                if (encrypt && authenticate)
                    ccm_mac_update_block(ctx, inbuf + offset);
                memmove(dst, inbuf + offset, AES_BLOCK_SIZE);
                aes_xor_buf(ccm->last_block, dst, AES_BLOCK_SIZE);
                if (!encrypt && authenticate)
                    ccm_mac_update_block(ctx, dst);
                offset += AES_BLOCK_SIZE;
                continue;
            }
        }
        take = MIN((size_t)AES_BLOCK_SIZE - stream_pos, in_len - offset);

        for (size_t i = 0; i < take; i++)
        {
            uint8_t plaintext = encrypt
                ? inbuf[offset + i]
                : (uint8_t)(inbuf[offset + i] ^ ccm->last_block[stream_pos + i]);

            if (outbuf)
            {
                outbuf[offset + i] = encrypt
                    ? (uint8_t)(plaintext ^ ccm->last_block[stream_pos + i])
                    : plaintext;
            }
            if (authenticate)
            {
                ccm->msg_cache[ccm->msg_cache_len++] = plaintext;
                if (ccm->msg_cache_len == AES_BLOCK_SIZE)
                {
                    ccm_mac_update_block(ctx, ccm->msg_cache);
                    ccm->msg_cache_len = 0;
                }
            }
        }
        offset += take;
        stream_pos += take;
        ccm->last_block_len = (stream_pos == AES_BLOCK_SIZE) ? 0 : (uint8_t)stream_pos;
    }

    ccm->msg_processed += in_len;
    if (authenticate && ccm->msg_processed == ccm->msg_len &&
        ccm->msg_cache_len != 0)
    {
        tls_secure_memzero(ccm->msg_cache + ccm->msg_cache_len,
                           AES_BLOCK_SIZE - ccm->msg_cache_len);
        ccm_mac_update_block(ctx, ccm->msg_cache);
        ccm->msg_cache_len = 0;
    }
    return true;
}

#define AES_GCM_NONCE_LEN 12
#define AES_GCM_CTR_LEN 4
#define AES_GCM_POLY 0xe1 // polynomial used in AES-GCM
#define ghash_start(buf) tls_secure_memzero((buf), 16)

#define GHASH_WIDE_PAGE 256
#define GHASH_WIDE_TABLES (18 * GHASH_WIDE_PAGE)
#define GHASH_WIDE_ALLOC (GHASH_WIDE_TABLES + GHASH_WIDE_PAGE - 1) /* leaves room to align them */
#define GHASH_WIDE_MIN 512 /* bytes; building the tables takes about as long as hashing half of this */

static uint8_t *g_ghash_wide; /* their allocation, while they are in use */

static uint8_t *ghash_wide_align(uint8_t *memory)
{
    return (uint8_t *)(((uintptr_t)memory + GHASH_WIDE_PAGE - 1) & ~(uintptr_t)(GHASH_WIDE_PAGE - 1));
}

static bool ghash_wide_crosses(const uint8_t *tables)
{
    return ((uintptr_t)tables ^ ((uintptr_t)tables + GHASH_WIDE_TABLES - 1)) >> 16;
}

/* Loads the GHASH code for about len bytes: with the large tables if that pays off and there is memory. */
static void ghash_begin(struct tls_aes_context *ctx, size_t len)
{
    if (len >= GHASH_WIDE_MIN)
    {
        uint8_t *memory = tls_scratch_alloc(GHASH_WIDE_ALLOC);

        if (memory && ghash_wide_crosses(ghash_wide_align(memory)))
        {
            /* The next one cannot be around the same 64 KB boundary. */
            uint8_t *other = tls_scratch_alloc(GHASH_WIDE_ALLOC);

            mem_buffer_custom_free(memory);
            memory = other;
        }
        if (memory)
        {
            g_ghash_wide = memory;
            ghash_wide_prepare(ctx->private.gcm.ghash_key, ghash_wide_align(memory));
            return;
        }
    }
    aes_prepare_ghash(ctx->private.gcm.ghash_key);
}

static void ghash_end(void)
{
    if (g_ghash_wide)
    {
        ghash_wide_wipe();
        tls_scratch_free(g_ghash_wide, GHASH_WIDE_ALLOC);
        g_ghash_wide = NULL;
    }
    else
        aes_ghash_wipe();
}

static void hash_blocks(uint8_t acc[16], const uint8_t *data, size_t blocks)
{
    (g_ghash_wide ? ghash_wide_blocks : ghash_blocks)(acc, data, blocks);
}

static void ghash(struct tls_aes_context *ctx, uint8_t *out_buf, const uint8_t *data, size_t len)
{
    size_t data_offset = 0;

    // the cache allows for incomplete blocks to be queued
    // the next call to update will concat the queue and new aad
    if (ctx->private.gcm.aad_cache_len)
    {
        size_t cache_len = ctx->private.gcm.aad_cache_len;
        data_offset = MIN(len, AES_BLOCK_SIZE - cache_len);
        if (data_offset + cache_len < AES_BLOCK_SIZE)
        {
            // if new aad is not enough to fill a block, update queue and stop w/o processing
            memcpy(&ctx->private.gcm.aad_cache[cache_len], data, data_offset);
            ctx->private.gcm.aad_cache_len += data_offset;
            return;
        }
        else
        {
            // if new aad is enough to fill a block, complete the queued one
            // and update hash
            memcpy(&ctx->private.gcm.aad_cache[cache_len], data, data_offset);
            hash_blocks(out_buf, ctx->private.gcm.aad_cache, 1);
            ctx->private.gcm.aad_cache_len = 0;
        }
    }

    // whole blocks, then queue what is left
    data += data_offset;
    len -= data_offset;

    const tls_accel_aes_t accel = {
        .mode = ARMACCEL_AES_GHASH, .key_len = ctx->keysize >> 3, .key = (const uint8_t *)ctx->round_keys,
        .hash_key = ctx->private.gcm.ghash_key, .mac = out_buf};
    size_t done;
    tls_accel_aes(&accel, data, NULL, len, &done);
    data += done;
    len -= done;

    if (len >= AES_BLOCK_SIZE)
    {
        size_t blocks = len / AES_BLOCK_SIZE;
        hash_blocks(out_buf, data, blocks);
        data += blocks * AES_BLOCK_SIZE;
        len %= AES_BLOCK_SIZE;
    }
    if (len)
    {
        memcpy(ctx->private.gcm.aad_cache, data, len);
        ctx->private.gcm.aad_cache_len = len;
    }
}

static void aes_gcm_prepare_iv(struct tls_aes_context *ctx, const uint8_t *iv, size_t iv_len)
{
    // memset(ctx->iv, 0, AES_BLOCK_SIZE);
    // ^^ this should already be zero'd from aes_init

    if (iv_len == 12)
    {
        /* Prepare block J_0 = IV || 0^31 || 1 [len(IV) = 96] */
        // memcpy(ctx->iv, iv, iv_len);
        // ^^ this should already be done by aes_init
        ctx->iv[AES_BLOCK_SIZE - 1] = 0x01;
    }
    else
    {
        aes_prepare_ghash(ctx->private.gcm.ghash_key);
        /*
         * SP 800-38D §5.2.1.1 (len(IV) != 96):
         *   s = 128 * ceil(len(IV)/128) - len(IV)
         *   J_0 = GHASH_H(IV || 0^(s+64) || [len(IV)]_64)
         *
         * Feed the IV through GHASH in 16-byte blocks, zero-padding the
         * final partial block, then append the 16-byte length block.
         * ctx->iv is already zeroed (tls_secure_memzero above).
         */
        tls_secure_memzero(ctx->iv, AES_BLOCK_SIZE);
        size_t remaining = iv_len;
        const uint8_t *p = iv;
        while (remaining > 0)
        {
            uint8_t tbuf[AES_BLOCK_SIZE] = {0};
            size_t chunk = remaining < AES_BLOCK_SIZE ? remaining : AES_BLOCK_SIZE;
            memcpy(tbuf, p, chunk);
            ghash(ctx, ctx->iv, tbuf, AES_BLOCK_SIZE);
            p += chunk;
            remaining -= chunk;
        }
        /* Final block: 0^64 || [len(IV)]_64 (big-endian bit length) */
        uint8_t len_block[AES_BLOCK_SIZE] = {0};
        bytelen_to_bitlen(iv_len, &len_block[8]);
        ghash(ctx, ctx->iv, len_block, AES_BLOCK_SIZE);
        aes_ghash_wipe();
    }
}

#define AES_GCM_NONCE_LEN 12
#define AES_GCM_CTR_LEN 4
#define AES_GCM_POLY 0xe1 // polynomial used in AES-GCM

static __attribute__((noinline)) void aes_destroy_ctx_impl(struct tls_aes_context *ctx)
{
    if (ctx != NULL)
        tls_secure_memzero(ctx, sizeof(*ctx));
}

void tls_aes_destroy_ctx(struct tls_aes_context *ctx)
{
    tls_crypto_guard_enable();
    aes_destroy_ctx_impl(ctx);
    tls_crypto_guard_disable();
}

// Performs the action of generating the keys that will be used in every round of
// encryption. "key" is the user-supplied input key, "w" is the output key schedule,
// "keysize" is the length in bits of "key", must be 128, 192, or 256.
static __attribute__((noinline)) bool aes_init_impl(struct tls_aes_context *ctx, uint8_t mode, const uint8_t *key, size_t key_len, const uint8_t *iv, size_t iv_len)
{
    if (ctx == NULL)
    {
        ERROR(LWIP_E0289);
        return false;
    }
    /* A failed reinitialization must not leave the previous key schedule, nor
     * may a later validation failure leave a partially initialized one. */
    aes_destroy_ctx_impl(ctx);

    if ((key == NULL) || (iv == NULL))
    {
        ERROR(LWIP_E028A);
        return false;
    }

    if (((mode != TLS_AES_GCM) && (mode != TLS_AES_CBC)) ||
        (mode != TLS_AES_GCM && iv_len > AES_BLOCK_SIZE) ||
        (mode == TLS_AES_GCM && iv_len == 0))
    {
        /* SP 800-38D 5.2.1.1: a GCM IV is at least 1 bit; an empty one would
         * make J0 depend on the key alone.  Non-GCM modes are limited to one
         * block (CBC/CCM IVs/nonces are always <= 16 bytes). */
        ERROR(LWIP_E028B);
        return false;
    }
    switch (key_len)
    {
    case 16:
        break;
    case 24:
        break;
    case 32:
        break;
    default:
        ERROR_CODE(LWIP_E028C, key_len);
        return false;
    }

    /* For GCM with iv_len != 12, J0 is computed by aes_gcm_prepare_iv via
     * GHASH — do not pre-copy a potentially oversized IV into the 16-byte
     * ctx->iv.  For iv_len == 12 and all non-GCM modes, iv_len <= 16. */
    if (!(mode == TLS_AES_GCM && iv_len != 12))
        memcpy(ctx->iv, iv, iv_len);
    ctx->keysize = key_len << 3;

    aes_prepare_encrypt();
    aes_key_schedule(ctx->round_keys, key, key_len);

    switch (mode)
    {
    case TLS_AES_GCM:
    {
        // generate ghash key
        uint8_t tmp[16] = {0};
        aes_encrypt_block(tmp, ctx->private.gcm.ghash_key, ctx);
        // sort out IV wonkiness in GCM mode
        aes_gcm_prepare_iv(ctx, iv, iv_len);
        tls_secure_memzero(ctx->private.gcm.auth_tag, AES_BLOCK_SIZE);
        memcpy(ctx->private.gcm.auth_j0, ctx->iv, AES_BLOCK_SIZE);
        increment_iv(ctx->iv, AES_GCM_NONCE_LEN, AES_GCM_CTR_LEN);
        break;
    }
    case TLS_AES_CBC:
        // i don't think anything needs setup here
        break;
    default:
        ERROR_CODE(LWIP_E028D, mode);
        aes_destroy_ctx_impl(ctx);
        return false;
    }
    ctx->mode = mode;

    return true;
}

bool tls_aes_init(struct tls_aes_context *ctx, uint8_t mode, const uint8_t *key,
                  size_t key_len, const uint8_t *iv, size_t iv_len)
{
    tls_crypto_guard_enable();
    bool ok = aes_init_impl(ctx, mode, key, key_len, iv, iv_len);
    tls_crypto_guard_disable();
    return ok;
}

static __attribute__((noinline)) bool aes_ccm_init_impl(struct tls_aes_context *ctx,
                      const uint8_t *key, size_t key_len,
                      const uint8_t *nonce, size_t nonce_len,
                      uint8_t tag_len, size_t msg_len, size_t aad_len)
{
    uint8_t b0[AES_BLOCK_SIZE];
    uint8_t zero_iv[AES_BLOCK_SIZE] = {0};

    if (ctx == NULL)
        return false;
    aes_destroy_ctx_impl(ctx);

    if ((key == NULL) || (nonce == NULL))
        return false;
    if (!ccm_validate_params(nonce_len, tag_len, msg_len))
        return false;

    if (!aes_init_impl(ctx, TLS_AES_CBC, key, key_len, zero_iv, 0))
        return false;

    ctx->mode = TLS_AES_CCM;
    ctx->private.ccm.nonce_len = (uint8_t)nonce_len;
    ctx->private.ccm.tag_len = tag_len;
    ctx->private.ccm.L = (uint8_t)(15 - nonce_len);
    ctx->private.ccm.msg_len = msg_len;
    ctx->private.ccm.aad_len_total = aad_len;
    ctx->private.ccm.lock = LOCK_ALLOW_ALL;
    ctx->private.ccm.msg_processed = 0;
    ctx->private.ccm.aad_len = 0;
    ctx->private.ccm.msg_cache_len = 0;
    ctx->private.ccm.last_block_len = 0;

    memcpy(ctx->private.ccm.nonce, nonce, nonce_len);

    b0[0] = (uint8_t)((aad_len ? 0x40 : 0x00) | (((tag_len - 2) / 2) << 3) | (ctx->private.ccm.L - 1));
    memcpy(&b0[1], nonce, nonce_len);
    ccm_store_len_be(&b0[AES_BLOCK_SIZE - ctx->private.ccm.L], msg_len, ctx->private.ccm.L);
    aes_encrypt_block(b0, ctx->private.ccm.mac, ctx);

    ccm_prepare_counter(ctx, 0);
    aes_encrypt_block(ctx->private.ccm.ctr, ctx->private.ccm.s0, ctx);
    ccm_prepare_counter(ctx, 1);

    tls_secure_memzero(b0, sizeof b0);
    return true;
}

bool tls_aes_ccm_init(struct tls_aes_context *ctx,
                      const uint8_t *key, size_t key_len,
                      const uint8_t *nonce, size_t nonce_len,
                      uint8_t tag_len, size_t msg_len, size_t aad_len)
{
    tls_crypto_guard_enable();
    bool ok = aes_ccm_init_impl(ctx, key, key_len, nonce, nonce_len,
                                tag_len, msg_len, aad_len);
    tls_crypto_guard_disable();
    return ok;
}

static __attribute__((noinline)) bool aes_update_aad_impl(struct tls_aes_context *ctx, const uint8_t *aad, size_t aad_len)
{
    if (ctx == NULL || (aad == NULL && aad_len != 0))
        return false;
    if (ctx->mode == TLS_AES_GCM)
    {
        if (ctx->private.gcm.lock > LOCK_ALLOW_ALL ||
            aad_len > SIZE_MAX - ctx->private.gcm.aad_len)
            return false;
        // update the tag for full blocks of aad in input, cache any partial blocks
        // (a TLS record header only gets queued, which needs no tables)
        bool full_block = aad_len >= (size_t)(AES_BLOCK_SIZE - ctx->private.gcm.aad_cache_len);
        if (full_block)
            aes_prepare_ghash(ctx->private.gcm.ghash_key);
        ghash(ctx, ctx->private.gcm.auth_tag, aad, aad_len);
        if (full_block)
            aes_ghash_wipe();
        ctx->private.gcm.aad_len += aad_len;
        return true;
    }
    if (ctx->mode == TLS_AES_CCM)
    {
        if (ctx->private.ccm.lock > LOCK_ALLOW_ALL)
            return false;
        return ccm_update_aad(ctx, aad, aad_len);
    }
    return false;
}

bool tls_aes_update_aad(struct tls_aes_context *ctx, const uint8_t *aad,
                        size_t aad_len)
{
    tls_crypto_guard_enable();
    bool ok = aes_update_aad_impl(ctx, aad, aad_len);
    tls_crypto_guard_disable();
    return ok;
}

static __attribute__((noinline)) bool aes_digest_impl(struct tls_aes_context *ctx, uint8_t *digest)
{
    if ((ctx == NULL) || (digest == NULL))
        return false;

    uint8_t tbuf[AES_BLOCK_SIZE];
    if (ctx->mode == TLS_AES_GCM)
    {
        if (ctx->private.gcm.lock >= LOCK_VERIFIED)
            return false;
        aes_prepare_ghash(ctx->private.gcm.ghash_key);

        ctx->private.gcm.lock = LOCK_ALLOW_NONE;
        uint8_t *tag = ctx->private.gcm.auth_tag;

        // pad rest of ciphertext cache with 0s — but ONLY if there's
        // actually a cached partial block. Without the guard, the zero-fill
        // ghashes a phantom full block when both AAD and CT happen to be
        // block-aligned (or empty), corrupting the tag. Caught by the
        // CAVP test: see whitepaper section on continuous validation.
        if (ctx->private.gcm.aad_cache_len)
        {
            tls_secure_memzero(tbuf, AES_BLOCK_SIZE);
            ghash(ctx, tag, tbuf, AES_BLOCK_SIZE - ctx->private.gcm.aad_cache_len);
        }
        // at this point, tag should be GHASH(0-padded aad || 0-padded ciphertext)

        // final tag computed as GHASH( 0-padded aad || 0-padded ciphertext || u64-be-aad-len || u64-be-ciphertext-len)
        bytelen_to_bitlen(ctx->private.gcm.aad_len, tbuf);
        bytelen_to_bitlen(ctx->private.gcm.ct_len, &tbuf[8]);
        ghash(ctx, tag, tbuf, AES_BLOCK_SIZE);
        aes_ghash_wipe();

        // encrypt auth tag with CTR0
        aes_prepare_encrypt();
        aes_encrypt_block(ctx->private.gcm.auth_j0, digest, ctx);
        aes_xor_buf(tag, digest, AES_BLOCK_SIZE);
        tls_secure_memzero(tbuf, sizeof tbuf);
        return true;
    }
    else if (ctx->mode == TLS_AES_CCM)
    {
        if (ctx->private.ccm.lock >= LOCK_VERIFIED)
            return false;
        if (ctx->private.ccm.aad_len_total != ctx->private.ccm.aad_len)
            return false;
        if (ctx->private.ccm.msg_processed != ctx->private.ccm.msg_len)
            return false;
        ctx->private.ccm.lock = LOCK_ALLOW_NONE;
        memcpy(tbuf, ctx->private.ccm.mac, AES_BLOCK_SIZE);
        aes_xor_buf(ctx->private.ccm.s0, tbuf, AES_BLOCK_SIZE);
        tls_secure_memzero(digest, AES_BLOCK_SIZE);
        memcpy(digest, tbuf, ctx->private.ccm.tag_len);
        tls_secure_memzero(tbuf, sizeof tbuf);
        return true;
    }
    return false;
}

bool tls_aes_digest(struct tls_aes_context *ctx, uint8_t *digest)
{
    tls_crypto_guard_enable();
    bool ok = aes_digest_impl(ctx, digest);
    tls_crypto_guard_disable();
    return ok;
}

static bool aes_gcm_update_ciphertext(struct tls_aes_context *ctx,
                                      const uint8_t *ct, size_t ct_len)
{
    if (ctx == NULL || (ct == NULL && ct_len != 0) || ctx->mode != TLS_AES_GCM)
        return false;

    if (ctx->private.gcm.lock >= LOCK_VERIFIED ||
        ct_len > SIZE_MAX - ctx->private.gcm.ct_len)
        return false;

    ghash_begin(ctx, ct_len);

    uint8_t *tag = ctx->private.gcm.auth_tag;

    /* Transition: if we are still allowing AAD, we must now close the AAD section.
     * GCM requires zero-padding the AAD hash context to the next block boundary. */
    if (ctx->private.gcm.lock == LOCK_ALLOW_ALL)
    {
        if (ctx->private.gcm.aad_cache_len > 0)
        {
            uint8_t zero_pad[16] = {0};
            ghash(ctx, tag, zero_pad, 16 - ctx->private.gcm.aad_cache_len);
            ctx->private.gcm.aad_cache_len = 0; /* Reset cache for ciphertext use */
        }
        ctx->private.gcm.lock = LOCK_ALLOW_ENCRYPT;
    }

    /* Update the hash over the provided ciphertext bytes */
    ghash(ctx, tag, ct, ct_len);
    ghash_end();
    ctx->private.gcm.ct_len += ct_len;
    return true;
}

static __attribute__((noinline)) bool aes_update_ciphertext_impl(
    struct tls_aes_context *ctx, const uint8_t *ct, size_t ct_len)
{
    /* Internal streaming-authentication path for the TLS record layer.
     * Encryption hashes its own output through the private helper. */
    if (ctx != NULL && (ctx->op_assoc == AES_OP_ENCRYPT || ctx->op_assoc == AES_OP_FAILED))
        return false;
    return aes_gcm_update_ciphertext(ctx, ct, ct_len);
}

#define AES_BLOCKSIZE 16

/*
 * GCM CTR keystream XOR — the shared core of both streaming encrypt and
 * decrypt. GCM encryption and decryption apply the *same* CTR keystream to the
 * data (only the GHASH-vs-ciphertext ordering differs between the two), so this
 * single routine handles both directions correctly across an arbitrary number
 * of chunked calls.
 *
 * Streaming-state contract (struct _gcm_private):
 *   - ctx->iv holds the counter block for the NEXT fresh keystream block to
 *     generate (init leaves it at J0+1; we advance it as blocks are produced).
 *   - last_block holds the most recently generated keystream block.
 *   - last_block_len is how many bytes of last_block have ALREADY been consumed
 *     (0..15). 0 means "no partial block pending — generate a fresh block for
 *     the next byte". It never holds 16; a fully consumed block wraps to 0.
 *
 * This replaces the previous last_block/bytes_offset continuation, which had an
 * off-by-one block loop (idx <= blocks), incoherent counter advance across
 * chunk boundaries, and a size_t underflow in the per-iteration length — all of
 * which desynced the keystream on the first non-block-aligned chunk (observed
 * as a freeze right after the multi-chunk Certificate record was "decrypted"
 * into garbage).
 */
static bool gcm_ctr_xor(struct tls_aes_context *ctx,
                        const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t *ks = ctx->private.gcm.last_block;
    size_t consumed = ctx->private.gcm.last_block_len;
    size_t i = 0;

    /* 1. Drain any leftover keystream from a previously partial block. */
    if (consumed != 0)
    {
        while (i < len && consumed < AES_BLOCK_SIZE)
        {
            out[i] = in[i] ^ ks[consumed];
            i++;
            consumed++;
        }
        if (consumed == AES_BLOCK_SIZE)
        {
            consumed = 0; /* block fully spent */
        }
        ctx->private.gcm.last_block_len = (uint8_t)consumed;
        if (consumed != 0)
        {
            /* Ran out of input mid-block; leftover keystream stays cached. */
            return true;
        }
    }

    const tls_accel_aes_t accel = {
        .mode = ARMACCEL_AES_CTR, .key_len = ctx->keysize >> 3, .key = (const uint8_t *)ctx->round_keys,
        .iv = ctx->iv};
    size_t done;
    if (!offload(ctx, &accel, in + i, out + i, len - i, &done))
        return false;
    i += done;

    /* 2. Generate fresh keystream blocks for the remaining input. */
    if (i == len)
        return true;
    aes_prepare_encrypt();
    if (len - i >= AES_BLOCK_SIZE)
    {
        size_t blocks = (len - i) / AES_BLOCK_SIZE;
        aes_ctr_blocks(ctx, in + i, out + i, blocks, ctx->iv, ks);
        i += blocks * AES_BLOCK_SIZE;
        ctx->private.gcm.last_block_len = 0;
    }
    while (i < len)
    {
        size_t take = MIN((size_t)AES_BLOCK_SIZE, len - i);

        aes_encrypt_block(ctx->iv, ks, ctx);
        increment_iv(ctx->iv, AES_GCM_NONCE_LEN, AES_GCM_CTR_LEN);

        for (size_t j = 0; j < take; j++)
        {
            out[i + j] = in[i + j] ^ ks[j];
        }
        i += take;

        /* If this block was only partially used, remember how much so the next
         * chunk continues from the right keystream offset. */
        ctx->private.gcm.last_block_len =
            (take == AES_BLOCK_SIZE) ? 0 : (uint8_t)take;
    }
    return true;
}

// CRYPTO_FN
static __attribute__((noinline)) bool aes_encrypt_impl(struct tls_aes_context *ctx, const uint8_t *inbuf, size_t in_len, uint8_t *outbuf)
{
    // int keysize = key->keysize;
    // uint32_t *round_keys = key->round_keys;
    bool ok = false;

    if (inbuf == NULL || outbuf == NULL || ctx == NULL)
        return false;
    if ((in_len == 0) && !(ctx && (ctx->mode == TLS_AES_CCM) && (ctx->private.ccm.msg_len == 0)))
        return false;
    if (ctx->op_assoc >= AES_OP_DECRYPT)
        goto cleanup;
    if ((ctx->mode == TLS_AES_GCM && ctx->private.gcm.lock > LOCK_ALLOW_ENCRYPT) ||
        (ctx->mode == TLS_AES_CCM && ctx->private.ccm.lock > LOCK_ALLOW_ENCRYPT))
        goto cleanup;
    ctx->op_assoc = AES_OP_ENCRYPT;
    uint8_t *iv = ctx->iv;

    switch (ctx->mode)
    {
    case TLS_AES_GCM:
    {
        uint8_t *tag = ctx->private.gcm.auth_tag;

        /* Close the AAD section on first encrypt: zero-pad the cached partial
         * AAD block up to the GHASH boundary before any ciphertext is hashed. */
        if ((ctx->private.gcm.lock == LOCK_ALLOW_ALL) &&
            (ctx->private.gcm.aad_cache_len))
        {
            aes_prepare_ghash(ctx->private.gcm.ghash_key);
            uint8_t buf[AES_BLOCK_SIZE] = {0};
            ghash(ctx, tag, buf, AES_BLOCK_SIZE - ctx->private.gcm.aad_cache_len);
            aes_ghash_wipe();
        }
        ctx->private.gcm.lock = LOCK_ALLOW_ENCRYPT;

        /* CTR-encrypt this chunk (correctly continues a partial keystream block
         * left over from a previous chunk), then GHASH the produced ciphertext. */
        if (ctx->private.gcm.last_block_len == 0 && in_len <= SIZE_MAX - ctx->private.gcm.ct_len)
        {
            const tls_accel_aes_t accel = {
                .mode = ARMACCEL_AES_GCM_ENCRYPT, .key_len = ctx->keysize >> 3,
                .key = (const uint8_t *)ctx->round_keys, .iv = iv,
                .hash_key = ctx->private.gcm.ghash_key, .mac = tag};
            size_t done;

            if (!offload(ctx, &accel, inbuf, outbuf, in_len, &done))
                goto cleanup;
            ctx->private.gcm.ct_len += done;
            inbuf += done;
            outbuf += done;
            in_len -= done;
        }
        if (!gcm_ctr_xor(ctx, inbuf, outbuf, in_len))
            goto cleanup;

        if (!aes_gcm_update_ciphertext(ctx, outbuf, in_len))
            goto cleanup;
        break;
    }
    case TLS_AES_CBC:
    {
        if (in_len % AES_BLOCK_SIZE != 0)
            goto cleanup;
        const tls_accel_aes_t accel = {
            .mode = ARMACCEL_AES_CBC_ENCRYPT, .key_len = ctx->keysize >> 3,
            .key = (const uint8_t *)ctx->round_keys, .iv = iv};
        size_t done;
        if (!offload(ctx, &accel, inbuf, outbuf, in_len, &done))
            goto cleanup;
        inbuf += done;
        outbuf += done;
        in_len -= done;
        aes_prepare_encrypt();
        size_t blocks = in_len / AES_BLOCK_SIZE;
        for (size_t idx = 0; idx < blocks; idx++)
        {
            aes_xor_buf(inbuf, iv, AES_BLOCK_SIZE);
            aes_encrypt_block(iv, iv, ctx);
            memcpy(outbuf, iv, AES_BLOCK_SIZE);
            inbuf += AES_BLOCK_SIZE;
            outbuf += AES_BLOCK_SIZE;
        }
        break;
    }
    case TLS_AES_CCM:
    {
        if (ctx->private.ccm.lock > LOCK_ALLOW_ENCRYPT)
            goto cleanup;
        ctx->private.ccm.lock = LOCK_ALLOW_ENCRYPT;
        if (!ccm_process_message(ctx, inbuf, in_len, outbuf, true))
            goto cleanup;
        break;
    }
    }
    ok = true;
cleanup:
    return ok;
}

bool tls_aes_encrypt(struct tls_aes_context *ctx, const uint8_t *inbuf,
                     size_t in_len, uint8_t *outbuf)
{
    tls_crypto_guard_enable();
    bool ok = aes_encrypt_impl(ctx, inbuf, in_len, outbuf);
    tls_crypto_guard_disable();
    return ok;
}

static __attribute__((noinline)) bool aes_decrypt_impl(struct tls_aes_context *ctx, const uint8_t *inbuf, size_t in_len, uint8_t *outbuf)
{

    if ((ctx == NULL) ||
        (inbuf == NULL) ||
        ((outbuf == NULL) && (ctx->mode == TLS_AES_CBC)) ||
        ((in_len == 0) && !(ctx->mode == TLS_AES_CCM && ctx->private.ccm.msg_len == 0)))
        return false;
    bool ok = false;

    if ((ctx->op_assoc == AES_OP_ENCRYPT || ctx->op_assoc == AES_OP_FAILED))
        goto cleanup;
    if (ctx->mode == TLS_AES_GCM)
    {
        if ((outbuf && ctx->private.gcm.lock != LOCK_VERIFIED) ||
            (!outbuf && ctx->private.gcm.lock >= LOCK_VERIFIED))
            goto cleanup;
    }
    else if (ctx->mode == TLS_AES_CCM)
    {
        if ((outbuf && ctx->private.ccm.lock != LOCK_VERIFIED) ||
            (!outbuf && ctx->private.ccm.lock >= LOCK_VERIFIED))
            goto cleanup;
    }
    ctx->op_assoc = AES_OP_DECRYPT;
    uint8_t *iv = ctx->iv;

    switch (ctx->mode)
    {
    case TLS_AES_GCM:
    {
        if (outbuf)
        {
            /* The verified context is pristine, so CTR starts at J0 + 1. */
            if (!gcm_ctr_xor(ctx, inbuf, outbuf, in_len))
                goto cleanup;
        }
        else if (!aes_update_ciphertext_impl(ctx, inbuf, in_len))
        {
            goto cleanup;
        }
        break;
    }
    case TLS_AES_CBC:
    {
        if ((in_len % AES_BLOCK_SIZE) != 0)
            goto cleanup;
        const tls_accel_aes_t accel = {
            .mode = ARMACCEL_AES_CBC_DECRYPT, .key_len = ctx->keysize >> 3,
            .key = (const uint8_t *)ctx->round_keys, .iv = iv};
        size_t done;
        if (!offload(ctx, &accel, inbuf, outbuf, in_len, &done))
            goto cleanup;
        inbuf += done;
        outbuf += done;
        in_len -= done;

        aes_prepare_decrypt();

        uint8_t block_in[AES_BLOCK_SIZE];
        size_t blocks = in_len / AES_BLOCK_SIZE;
        for (size_t idx = 0; idx < blocks; idx++)
        {
            /* Copy into a temporary block buffer in case inbuf == outbuf */
            memcpy(block_in, inbuf, AES_BLOCK_SIZE);
            aes_decrypt_block(block_in, outbuf, ctx);
            aes_xor_buf(iv, outbuf, AES_BLOCK_SIZE);
            memcpy(iv, block_in, AES_BLOCK_SIZE);
            inbuf += AES_BLOCK_SIZE;
            outbuf += AES_BLOCK_SIZE;
        }
        tls_secure_memzero(block_in, sizeof block_in);
        ok = true;
        break;
    }
    case TLS_AES_CCM:
    {
        if (!outbuf)
            ctx->private.ccm.lock = LOCK_ALLOW_ENCRYPT;
        if (!ccm_process_message(ctx, inbuf, in_len, outbuf, false))
            goto cleanup;
        ok = true;
        break;
    }
    }
    ok = true;
cleanup:
    return ok;
}

bool tls_aes_decrypt(struct tls_aes_context *ctx, const uint8_t *inbuf,
                     size_t in_len, uint8_t *outbuf)
{
    tls_crypto_guard_enable();
    bool ok = aes_decrypt_impl(ctx, inbuf, in_len, outbuf);
    tls_crypto_guard_disable();
    return ok;
}

static void aes_mark_verified(struct tls_aes_context *ctx)
{
    ctx->op_assoc = AES_OP_DECRYPT;
    if (ctx->mode == TLS_AES_GCM)
    {
        ctx->private.gcm.lock = LOCK_VERIFIED;
    }
    else
    {
        /* Authentication-only CCM consumes the counter stream. Reset it for
         * the plaintext-producing pass; authentication is not recomputed. */
        ccm_prepare_counter(ctx, 1);
        tls_secure_memzero(ctx->private.ccm.last_block,
                           sizeof(ctx->private.ccm.last_block));
        tls_secure_memzero(ctx->private.ccm.msg_cache,
                           sizeof(ctx->private.ccm.msg_cache));
        ctx->private.ccm.last_block_len = 0;
        ctx->private.ccm.msg_cache_len = 0;
        ctx->private.ccm.msg_processed = 0;
        ctx->private.ccm.lock = LOCK_VERIFIED;
    }
}

/* Internal streaming counterpart to tls_aes_verify(): authenticate the data
 * already fed into ctx, then authorize plaintext-producing decryption. */
static __attribute__((noinline)) bool aes_verify_tag_impl(struct tls_aes_context *ctx, const uint8_t *tag)
{
    uint8_t digest[AES_BLOCK_SIZE];
    bool ok = false;

    if (!ctx || !tag || (ctx->op_assoc == AES_OP_ENCRYPT || ctx->op_assoc == AES_OP_FAILED) ||
        (ctx->mode != TLS_AES_GCM && ctx->mode != TLS_AES_CCM))
        return false;
    if ((ctx->mode == TLS_AES_GCM && ctx->private.gcm.lock >= LOCK_VERIFIED) ||
        (ctx->mode == TLS_AES_CCM && ctx->private.ccm.lock >= LOCK_VERIFIED))
        return false;
    if (!aes_digest_impl(ctx, digest))
        goto done;
    ok = ctx->mode == TLS_AES_CCM
        ? tls_bytes_compare(tag, digest, ctx->private.ccm.tag_len)
        : tls_bytes_compare(tag, digest, AES_BLOCK_SIZE);
    if (ok)
        aes_mark_verified(ctx);
done:
    tls_secure_memzero(digest, sizeof(digest));
    return ok;
}

static __attribute__((noinline)) bool aes_decrypt_unverified_impl(struct tls_aes_context *ctx,
                                                                  const tls_accel_part_t *parts, uint8_t count)
{
    size_t len = 0;
    size_t whole;
    bool aligned;

    if (ctx == NULL || parts == NULL || ctx->op_assoc != AES_OP_NONE)
        return false;
    for (uint8_t i = 0; i < count; i++)
        len += parts[i].len;
    whole = len & ~(size_t)(AES_BLOCK_SIZE - 1);
    if (whole > ARMACCEL_AES_MAX)
        whole = ARMACCEL_AES_MAX;
    if (ctx->mode == TLS_AES_GCM)
    {
        if (ctx->private.gcm.lock >= LOCK_VERIFIED || len > SIZE_MAX - ctx->private.gcm.ct_len ||
            (ctx->private.gcm.lock == LOCK_ALLOW_ALL && !aes_gcm_update_ciphertext(ctx, NULL, 0)))
            return false;
        aligned = ctx->private.gcm.aad_cache_len == 0 && ctx->private.gcm.last_block_len == 0;
    }
    else if (ctx->mode == TLS_AES_CCM)
    {
        if (ctx->private.ccm.lock >= LOCK_VERIFIED || ctx->private.ccm.aad_len != ctx->private.ccm.aad_len_total ||
            len > ctx->private.ccm.msg_len - ctx->private.ccm.msg_processed)
            return false;
        aligned = ctx->private.ccm.msg_cache_len == 0 && ctx->private.ccm.last_block_len == 0;
    }
    else
        return false;

    if (aligned && whole)
    {
        bool gcm = ctx->mode == TLS_AES_GCM;
        const tls_accel_aes_t accel = {
            .mode = gcm ? ARMACCEL_AES_GCM_DECRYPT : ARMACCEL_AES_CCM_DECRYPT, .key_len = ctx->keysize >> 3,
            .key = (const uint8_t *)ctx->round_keys, .iv = gcm ? ctx->iv : ctx->private.ccm.ctr,
            .hash_key = gcm ? ctx->private.gcm.ghash_key : NULL,
            .mac = gcm ? ctx->private.gcm.auth_tag : ctx->private.ccm.mac};
        tls_accel_t done = tls_accel_aes_parts(&accel, parts, count, whole);

        if (done == TLS_ACCEL_REJECTED)
        {
            ctx->op_assoc = AES_OP_FAILED;
            return false;
        }
        if (done == TLS_ACCEL_UNAVAILABLE)
            whole = 0;
        else if (gcm)
            ctx->private.gcm.ct_len += whole;
        else
            ctx->private.ccm.msg_processed += whole;
    }
    else
        whole = 0;

    /* The coprocessor did the first `whole` bytes. GHASH and AES take turns in fast RAM, so each does all the pieces. */
    if (ctx->mode == TLS_AES_GCM && whole < len)
    {
        size_t skip = whole;

        ghash_begin(ctx, len - whole);
        for (uint8_t i = 0; i < count; i++)
        {
            size_t done = MIN(skip, parts[i].len);

            skip -= done;
            ghash(ctx, ctx->private.gcm.auth_tag, parts[i].data + done, parts[i].len - done);
        }
        ghash_end();
        ctx->private.gcm.ct_len += len - whole;
    }
    for (uint8_t i = 0; i < count; i++)
    {
        size_t done = MIN(whole, parts[i].len);
        uint8_t *data = parts[i].data + done;
        size_t left = parts[i].len - done;

        whole -= done;
        if (left && !(ctx->mode == TLS_AES_GCM ? gcm_ctr_xor(ctx, data, data, left)
                                               : ccm_process_message(ctx, data, left, data, false)))
            return false;
    }
    return true;
}

/* Internal single-pass path for the TLS record layer: decrypts the next pieces of a message in place and authenticates
 * them. The caller must not use or pass on the result before tls_aes_verify_tag() accepts the tag, and wipes it
 * otherwise. */
bool tls_aes_decrypt_unverified(struct tls_aes_context *ctx, const tls_accel_part_t *parts, uint8_t count)
{
    tls_crypto_guard_enable();
    bool ok = aes_decrypt_unverified_impl(ctx, parts, count);
    tls_crypto_guard_disable();
    return ok;
}

bool tls_aes_verify_tag(struct tls_aes_context *ctx, const uint8_t *tag)
{
    tls_crypto_guard_enable();
    bool ok = aes_verify_tag_impl(ctx, tag);
    tls_crypto_guard_disable();
    return ok;
}

static __attribute__((noinline)) bool aes_verify_impl(struct tls_aes_context *ctx, const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext, size_t ciphertext_len, const uint8_t *tag)
{
    if ((ctx == NULL) ||
        ((aad == NULL) && (aad_len != 0)) ||
        ((ciphertext == NULL) && (ciphertext_len != 0)) ||
        (tag == NULL))
        return false;
    if ((ctx->mode != TLS_AES_GCM) && (ctx->mode != TLS_AES_CCM))
        return false;
    if ((ctx->mode == TLS_AES_GCM && ctx->private.gcm.lock >= LOCK_VERIFIED) ||
        (ctx->mode == TLS_AES_CCM && ctx->private.ccm.lock >= LOCK_VERIFIED))
        return false;
    struct tls_aes_context *tmp;
    uint8_t digest[AES_BLOCK_SIZE];
    bool tag_ok = false;

    // do this work on a copy of ctx; the copy holds the round keys and the
    // GHASH key, so it is wiped on every exit
    tmp = tls_scratch_alloc(sizeof(*tmp));
    if (tmp == NULL)
        return false;
    memcpy(tmp, ctx, sizeof(*tmp));

    if (aad_len && !aes_update_aad_impl(tmp, aad, aad_len))
        goto done;
    if (ciphertext_len)
    {
        if (tmp->mode == TLS_AES_CCM)
        {
            if (!aes_decrypt_impl(tmp, ciphertext, ciphertext_len, NULL))
                goto done;
        }
        else if (!aes_update_ciphertext_impl(tmp, ciphertext, ciphertext_len))
            goto done;
    }
    if (!aes_digest_impl(tmp, digest))
        goto done;

    tag_ok = (ctx->mode == TLS_AES_CCM)
        ? tls_bytes_compare(tag, digest, ctx->private.ccm.tag_len)
        : tls_bytes_compare(tag, digest, AES_BLOCK_SIZE);
    if (!tag_ok)
    {
        ERROR(LWIP_E028E);
    }
    else
    {
        aes_mark_verified(ctx);
    }
done:
    aes_destroy_ctx_impl(tmp);
    tls_scratch_free(tmp, sizeof(*tmp));
    tls_secure_memzero(digest, sizeof digest);
    return tag_ok;
}

bool tls_aes_verify(struct tls_aes_context *ctx, const uint8_t *aad,
                    size_t aad_len, const uint8_t *ciphertext,
                    size_t ciphertext_len, const uint8_t *tag)
{
    tls_crypto_guard_enable();
    bool ok = aes_verify_impl(ctx, aad, aad_len, ciphertext,
                              ciphertext_len, tag);
    tls_crypto_guard_disable();
    return ok;
}

size_t tls_aes_pkcs7_apply(const uint8_t *inbuf, size_t in_len, uint8_t *outbuf)
{
    if (!inbuf || !outbuf)
        return 0;
    size_t rem = in_len % AES_BLOCK_SIZE;
    uint8_t pad = (uint8_t)(AES_BLOCK_SIZE - rem);
    size_t out_len = in_len + pad;
    /* memmove so inbuf == outbuf is safe */
    memmove(outbuf, inbuf, in_len);
    memset(outbuf + in_len, pad, pad);
    return out_len;
}

size_t tls_aes_pkcs7_remove(uint8_t *buf, size_t len)
{
    if (!buf || len == 0 || len % AES_BLOCK_SIZE != 0)
        return 0;
    uint8_t pad = buf[len - 1];
    if (pad == 0 || pad > AES_BLOCK_SIZE)
        return 0;
    /* Constant-time validation of all padding bytes */
    uint8_t diff = 0;
    for (size_t i = 0; i < pad; i++)
        diff |= buf[len - 1 - i] ^ pad;
    if (diff != 0)
        return 0;
    memset(buf + len - pad, 0, pad);
    return len - pad;
}
