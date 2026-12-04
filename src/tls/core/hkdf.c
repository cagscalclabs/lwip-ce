/**
 * @file hkdf.c
 * @brief HMAC-based Key Derivation Function (HKDF) - RFC 5869
 *
 * Implementation of HKDF for TLS 1.3 key derivation.
 */

#include "../includes/hkdf.h"
#include "../includes/hmac.h"
#include "../includes/hash.h"
#include "../includes/bytes.h"
#include "../includes/scratch.h"
#include <string.h>

#define LWIP_DBG_FILE_ID LWIP_FILE_HKDF
#define LWIP_DBG_MODULE  LWIP_DBG_MOD_TLS
#include "lwip/logging.h"

#define TLS_HKDF_LABEL_SCRATCH_SIZE 520u

/* Shared RSA/HKDF member of the linker-enforced BSS crypto overlay. This is
 * not persistent and must not be used concurrently with powmod. HKDF key
 * derivation and RSA modexp are not live at the same time in the TLS flow, so
 * using it here keeps the 512-byte HkdfLabel builder off the eZ80 stack. */
extern uint8_t __tls_scratch[TLS_HKDF_LABEL_SCRATCH_SIZE];

/**
 * @brief Get hash output length for algorithm
 */
static size_t get_hash_length(uint8_t hash_algorithm) {
    switch (hash_algorithm) {
        case TLS_HASH_SHA256:
            return TLS_SHA256_DIGEST_LEN;
        case TLS_HASH_SHA384:
            return TLS_SHA384_DIGEST_LEN;
        case TLS_HASH_SHA512:
            return TLS_SHA512_DIGEST_LEN;
        case TLS_HASH_SHA3_256:
            return TLS_SHA3_256_DIGEST_LEN;
        case TLS_HASH_SHA3_512:
            return TLS_SHA3_512_DIGEST_LEN;
        default:
            return 0;
    }
}

/**
 * @brief HKDF-Extract: Extract a fixed-length pseudorandom key
 *
 * RFC 5869:
 *   HKDF-Extract(salt, IKM) -> PRK
 *   PRK = HMAC-Hash(salt, IKM)
 *
 * If salt is NULL or zero-length, use HashLen zero bytes.
 */
bool tls_hkdf_extract(
    uint8_t hash_algorithm,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *ikm,
    size_t ikm_len,
    uint8_t *prk
) {
    struct tls_hmac_context *ctx;
    size_t hash_len = get_hash_length(hash_algorithm);

    if (hash_len == 0 || !prk) {
        ERROR(LWIP_E0270);
        return false;
    }
    if (!salt && salt_len != 0) {
        ERROR(LWIP_E0271);
        return false;
    }

    /* If no salt or IKM provided, use hash_len zeros. Symmetric handling
     * keeps callers from having to keep their own zero buffer just to
     * pass it in (TLS 1.3 PSK-only-no-ECDHE needs ikm=zeros). */
    static const uint8_t zeros[TLS_HASH_MAX_DIGEST_LEN] = {0};
    if (!salt || salt_len == 0) {
        salt = zeros;
        salt_len = hash_len;
    }
    if (!ikm) {
        /* ikm_len kept as-is so the caller controls how many zero bytes, but
         * it can never exceed the zero buffer (HashLen at most). */
        if (ikm_len > sizeof(zeros)) {
            ERROR(LWIP_E0272);
            return false;
        }
        ikm = zeros;
    }

    ctx = tls_scratch_alloc(sizeof(*ctx));
    if (!ctx) {
        ERROR(LWIP_E0273);
        return false;
    }

    /* PRK = HMAC(salt, ikm) */
    if (!tls_hmac_context_init(ctx, hash_algorithm, salt, salt_len)) {
        ERROR(LWIP_E0274);
        tls_scratch_free(ctx, sizeof(*ctx));
        return false;
    }

    tls_hmac_update(ctx, ikm, ikm_len);
    tls_hmac_digest(ctx, prk);
    tls_scratch_free(ctx, sizeof(*ctx));

    return true;
}

/**
 * @brief HKDF-Expand: Expand PRK to desired length
 *
 * RFC 5869:
 *   HKDF-Expand(PRK, info, L) -> OKM
 *
 *   N = ceil(L/HashLen)
 *   T = T(1) | T(2) | ... | T(N)
 *   OKM = first L octets of T
 *
 *   where:
 *   T(0) = empty string
 *   T(1) = HMAC(PRK, T(0) | info | 0x01)
 *   T(2) = HMAC(PRK, T(1) | info | 0x02)
 *   ...
 *   T(N) = HMAC(PRK, T(N-1) | info | N)
 */
bool tls_hkdf_expand(
    uint8_t hash_algorithm,
    const uint8_t *prk,
    size_t prk_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *okm,
    size_t okm_len
) {
    struct {
        struct tls_hmac_context ctx;
        uint8_t t_prev[TLS_HASH_MAX_DIGEST_LEN];  /* Previous T(i) */
    } *t;
    size_t hash_len = get_hash_length(hash_algorithm);
    uint8_t counter;
    size_t n, i;
    size_t offset = 0;

    if (hash_len == 0 || !prk || !okm) {
        ERROR(LWIP_E0275);
        return false;
    }

    if (prk_len < hash_len) {
        ERROR(LWIP_E0276);
        return false;
    }

    if (!info && info_len > 0) {
        ERROR(LWIP_E0277);
        return false;
    }

    /* Check okm_len is not too large: max = 255 * HashLen */
    if (okm_len > 255 * hash_len) {
        ERROR(LWIP_E0278);
        return false;
    }

    /* Calculate N = ceil(okm_len / hash_len) */
    n = (okm_len + hash_len - 1) / hash_len;

    t = tls_scratch_alloc(sizeof(*t));
    if (!t) {
        ERROR(LWIP_E0279);
        return false;
    }

    /* Generate T(1) through T(N) */
    for (i = 1; i <= n; i++) {
        counter = (uint8_t)i;

        /* Initialize HMAC with PRK */
        if (!tls_hmac_context_init(&t->ctx, hash_algorithm, prk, prk_len)) {
            ERROR(LWIP_E027A);
            tls_scratch_free(t, sizeof(*t));
            return false;
        }

        /* T(i) = HMAC(PRK, T(i-1) | info | i) */
        if (i > 1) {
            /* Add T(i-1) */
            tls_hmac_update(&t->ctx, t->t_prev, hash_len);
        }

        /* Add info */
        if (info && info_len > 0) {
            tls_hmac_update(&t->ctx, info, info_len);
        }

        /* Add counter byte */
        tls_hmac_update(&t->ctx, &counter, 1);

        /* Compute T(i) */
        tls_hmac_digest(&t->ctx, t->t_prev);
        tls_hmac_clear(&t->ctx);

        /* Copy to output (possibly partial on last iteration) */
        size_t to_copy = hash_len;
        if (offset + to_copy > okm_len) {
            to_copy = okm_len - offset;
        }
        memcpy(okm + offset, t->t_prev, to_copy);
        offset += to_copy;
    }

    tls_scratch_free(t, sizeof(*t));
    return true;
}

/**
 * @brief HKDF-Expand-Label: TLS 1.3 specific key derivation
 *
 * RFC 8446 Section 7.1:
 *   HKDF-Expand-Label(Secret, Label, Context, Length) =
 *       HKDF-Expand(Secret, HkdfLabel, Length)
 *
 *   Where HkdfLabel is:
 *   struct {
 *       uint16 length = Length;
 *       opaque label<7..255> = "tls13 " + Label;
 *       opaque context<0..255> = Context;
 *   } HkdfLabel;
 */
bool tls_hkdf_expand_label(
    uint8_t hash_algorithm,
    const uint8_t *secret,
    size_t secret_len,
    const char *label,
    size_t label_len,
    const uint8_t *context,
    size_t context_len,
    uint8_t *out,
    size_t out_len
) {
    uint8_t *hkdf_label = __tls_scratch;  /* shared HkdfLabel builder */
    size_t offset = 0;
    const char *tls13_prefix = "tls13 ";
    size_t prefix_len = 6;
    size_t full_label_len = prefix_len + label_len;
    size_t needed;
    bool ok;

    if (!secret || !label || !out ||
        (!context && context_len != 0)) {
        ERROR(LWIP_E027B);
        return false;
    }

    /* Check label length: "tls13 " + label must be 7..255 bytes */
    if (full_label_len < 7 || full_label_len > 255) {
        ERROR_CODE(LWIP_E027C, full_label_len > 0xFFFF ? 0xFFFF : full_label_len);
        return false;
    }

    /* Check context length: 0..255 bytes */
    if (context_len > 255) {
        ERROR_CODE(LWIP_E027D, context_len > 0xFFFF ? 0xFFFF : context_len);
        return false;
    }

    needed = 2u + 1u + full_label_len + 1u + context_len;
    if (needed > TLS_HKDF_LABEL_SCRATCH_SIZE) {
        ERROR_CODE(LWIP_E027E, needed > 0xFFFF ? 0xFFFF : needed);
        return false;
    }

    /* Build HkdfLabel structure:
     * struct {
     *     uint16 length;           // big-endian
     *     opaque label<7..255>;    // length byte + data
     *     opaque context<0..255>;  // length byte + data
     * }
     */

    /* uint16 length (big-endian) */
    hkdf_label[offset++] = (uint8_t)(out_len >> 8);
    hkdf_label[offset++] = (uint8_t)(out_len & 0xFF);

    /* opaque label<7..255> */
    hkdf_label[offset++] = (uint8_t)full_label_len;
    memcpy(hkdf_label + offset, tls13_prefix, prefix_len);
    offset += prefix_len;
    memcpy(hkdf_label + offset, label, label_len);
    offset += label_len;

    /* opaque context<0..255> */
    hkdf_label[offset++] = (uint8_t)context_len;
    if (context && context_len > 0) {
        memcpy(hkdf_label + offset, context, context_len);
        offset += context_len;
    }

    /* Call HKDF-Expand with constructed HkdfLabel as info */
    ok = tls_hkdf_expand(
        hash_algorithm,
        secret,
        secret_len,
        hkdf_label,
        offset,
        out,
        out_len
    );
    tls_secure_memzero(hkdf_label, offset);
    return ok;
}

/**
 * @brief Derive-Secret: TLS 1.3 transcript-based key derivation
 *
 * RFC 8446 Section 7.1:
 *   Derive-Secret(Secret, Label, Messages) =
 *       HKDF-Expand-Label(Secret, Label,
 *                         Transcript-Hash(Messages), Hash.length)
 */
bool tls_derive_secret(
    uint8_t hash_algorithm,
    const uint8_t *secret,
    size_t secret_len,
    const char *label,
    size_t label_len,
    const uint8_t *transcript_hash,
    size_t transcript_hash_len,
    uint8_t *out
) {
    size_t hash_len = get_hash_length(hash_algorithm);

    if (hash_len == 0 || transcript_hash_len != hash_len) {
        ERROR(LWIP_E027F);
        return false;
    }

    return tls_hkdf_expand_label(
        hash_algorithm,
        secret,
        secret_len,
        label,
        label_len,
        transcript_hash,
        transcript_hash_len,
        out,
        hash_len
    );
}

bool tls_key_schedule_handshake_secret(uint8_t hash_algorithm,
                                       const uint8_t *psk, size_t psk_len,
                                       const uint8_t *dhe, size_t dhe_len,
                                       uint8_t *out)
{
    struct {
        uint8_t early_secret[TLS_HASH_MAX_DIGEST_LEN];
        uint8_t derived_secret[TLS_HASH_MAX_DIGEST_LEN];
        uint8_t empty_hash[TLS_HASH_MAX_DIGEST_LEN];
        struct tls_hash_context hash_ctx;
    } *t;
    size_t hlen;
    bool ok;

    if (!out || (hash_algorithm != TLS_HASH_SHA256 && hash_algorithm != TLS_HASH_SHA384))
        return false;
    hlen = hash_algorithm == TLS_HASH_SHA384 ? TLS_SHA384_DIGEST_LEN : TLS_SHA256_DIGEST_LEN;
    t = tls_scratch_alloc(sizeof(*t));
    if (!t)
        return false;
    /* A missing PSK or (EC)DHE input is a string of hash-length zeros. */
    ok = tls_hkdf_extract(hash_algorithm, NULL, 0, psk, psk ? psk_len : hlen,
                          t->early_secret) &&
         tls_hash_context_init(&t->hash_ctx, hash_algorithm);
    if (ok)
    {
        tls_hash_digest(&t->hash_ctx, t->empty_hash);
        ok = tls_derive_secret(hash_algorithm, t->early_secret, hlen, "derived", 7,
                               t->empty_hash, hlen, t->derived_secret) &&
             tls_hkdf_extract(hash_algorithm, t->derived_secret, hlen,
                              dhe, dhe ? dhe_len : hlen, out);
    }
    tls_secure_memzero(t, sizeof(*t));
    tls_scratch_free(t, sizeof(*t));
    return ok;
}
