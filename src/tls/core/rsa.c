
#include <stdint.h>
#include <string.h>
#include "../includes/accel.h"
#include "../includes/bytes.h"
#include "../includes/random.h"
#include "../includes/hash.h"
#include "../includes/rsa.h"
#include "../includes/scratch.h"

#define LWIP_DBG_FILE_ID LWIP_FILE_RSA
#define LWIP_DBG_MODULE  LWIP_DBG_MOD_TLS
#include "lwip/logging.h"

#define TLS_SCRATCH_SIZE 1647u

/* Temporary RSA decrypt tracing (key-gated). Set RSA_TRACE_ON 1 to
 * re-enable. Superseded by the TLS debug callback (tls_debug.h). */
#define RSA_TRACE_ON 0
#if RSA_TRACE_ON
#include <ti/screen.h>
#include <ti/getkey.h>
#define RSA_TRACE(msg) do { os_ClrHome(); os_PutStrFull(msg); \
                            os_PutStrFull(" [key]"); os_GetKey(); } while (0)
#else
#define RSA_TRACE(msg) ((void)0)
#endif

#define ENCODE_START 0
#define ENCODE_SALT (1 + ENCODE_START)

static bool rsa_buffers_overlap(const void *a, size_t a_len,
                                const void *b, size_t b_len)
{
    uintptr_t a_start = (uintptr_t)a;
    uintptr_t b_start = (uintptr_t)b;
    uintptr_t a_end = a_start + a_len;
    uintptr_t b_end = b_start + b_len;

    return a_len != 0 && b_len != 0 && a_start < b_end && b_start < a_end;
}

bool tls_rsa_public_key_shape_ok(const struct tls_rsa_key *key)
{
    uint32_t exp = 0;

    if (!key || !key->modulus || !key->exponent ||
        key->mod_len < RSA_MODULUS_MIN_SUPPORTED ||
        key->mod_len > RSA_MODULUS_MAX_SUPPORTED ||
        !(key->modulus[0] & 0x80) ||
        !(key->modulus[key->mod_len - 1] & 1) ||
        key->exp_len == 0 || key->exp_len > 3)
        return false;

    for (size_t i = 0; i < key->exp_len; i++)
        exp = (exp << 8) | key->exponent[i];

    /* FIPS 186-5 section 5.4 requires 2^16 < e < 2^256. This
     * implementation accepts at most 24 exponent bits, so enforce the lower
     * bound and oddness here. */
    return exp > UINT32_C(65536) && (exp & 1);
}

static bool rsa_mgf1_digest(const uint8_t *seed, size_t seed_len,
                            uint32_t counter, uint8_t *digest,
                            size_t *digest_len, uint8_t hash_alg)
{
    struct tls_hash_context *hash = tls_hash_context_alloc(hash_alg);
    uint8_t ctr[4] = {0};
    bool ok = false;

    if (!hash)
        goto cleanup;
    if (hash->digestlen > TLS_SHA256_DIGEST_LEN)
        goto cleanup;

    ctr[0] = (uint8_t)(counter >> 24);
    ctr[1] = (uint8_t)(counter >> 16);
    ctr[2] = (uint8_t)(counter >> 8);
    ctr[3] = (uint8_t)counter;

    hash->update(&hash->_private, seed, seed_len);
    hash->update(&hash->_private, ctr, sizeof(ctr));
    hash->digest(&hash->_private, digest);
    *digest_len = hash->digestlen;
    ok = true;

cleanup:
    tls_hash_context_free(hash);
    tls_secure_memzero(ctr, sizeof ctr);
    return ok;
}

static bool rsa_mgf1_xor(uint8_t *buf, size_t len,
                         const uint8_t *seed, size_t seed_len,
                         uint8_t hash_alg)
{
    uint8_t *digest = tls_scratch_alloc(TLS_SHA256_DIGEST_LEN);
    size_t digest_len = 0;
    uint32_t counter = 0;
    size_t off = 0;
    bool ok = false;

    if (!digest)
        return false;
    while (off < len)
    {
        if (!rsa_mgf1_digest(seed, seed_len, counter++, digest, &digest_len, hash_alg))
            goto cleanup;
        size_t chunk = len - off;
        if (chunk > digest_len)
            chunk = digest_len;
        for (size_t i = 0; i < chunk; i++)
            buf[off + i] ^= digest[i];
        off += chunk;
    }
    ok = true;

cleanup:
    tls_scratch_free(digest, TLS_SHA256_DIGEST_LEN);
    return ok;
}

// CRYPTO_FN
bool tls_rsa_encode_oaep(const uint8_t *inbuf, size_t in_len, uint8_t *outbuf,
                         size_t modulus_len, const char *auth, uint8_t hash_alg)
{
    // initial sanity checks
    if ((modulus_len > RSA_MODULUS_MAX_SUPPORTED) ||
        (modulus_len < RSA_MODULUS_MIN_SUPPORTED) ||
        (inbuf == NULL) ||
        (outbuf == NULL) ||
        (in_len == 0))
    {
        ERROR(LWIP_E0298);
        return false;
    }

    bool ok = false;

    struct tls_hash_context *hash = tls_hash_context_alloc(hash_alg);
    if (!hash)
        goto cleanup;
    size_t min_padding_len = (hash->digestlen << 1) + 2;
    size_t ps_len = modulus_len - in_len - min_padding_len;
    size_t db_len = modulus_len - hash->digestlen - 1;
    size_t encode_lhash = ENCODE_SALT + hash->digestlen;
    size_t encode_ps = encode_lhash + hash->digestlen;

    if ((in_len + min_padding_len) > modulus_len)
        goto cleanup;
    if (inbuf != outbuf && rsa_buffers_overlap(inbuf, in_len, outbuf, modulus_len))
        goto cleanup;

    size_t msg_offset = encode_ps + ps_len + 1;
    /* Exact in-place encode is allowed. Move the plaintext to its final
     * OAEP location before writing the leading fields that would overwrite it. */
    memmove(&outbuf[msg_offset], inbuf, in_len);

    // set first byte to 00
    outbuf[ENCODE_START] = 0x00;
    // seed next 32 bytes
    if (tls_random_bytes(&outbuf[ENCODE_SALT], hash->digestlen) == NULL)
        goto cleanup;

    // hash the authentication string
    if (auth != NULL)
        hash->update(&hash->_private, (const uint8_t *)auth, strlen(auth));
    hash->digest(&hash->_private, &outbuf[encode_lhash]); // nothing to actually hash

    memset(&outbuf[encode_ps], 0, ps_len);                  // write padding zeros
    outbuf[encode_ps + ps_len] = 0x01;                      // write 0x01

    // XOR MGF1(seed) with DB in place.
    if (!rsa_mgf1_xor(&outbuf[encode_lhash], db_len,
                      &outbuf[ENCODE_SALT], hash->digestlen, hash_alg))
        goto cleanup;

    // XOR MGF1(maskedDB) with seed in place.
    if (!rsa_mgf1_xor(&outbuf[ENCODE_SALT], hash->digestlen,
                      &outbuf[encode_lhash], db_len, hash_alg))
        goto cleanup;

    ok = true;
cleanup:
    tls_hash_context_free(hash);
    return ok;
}

// CRYPTO_FN
/* RFC 8017 §7.1.2 step 3 requires that all decoding errors be
 * indistinguishable — an early exit on Y!=0 vs lHash mismatch vs bad PS
 * is a Manger-style timing oracle.  This implementation accumulates all
 * error conditions into `bad` and runs every loop iteration regardless,
 * returning 0 on any failure. */
size_t tls_rsa_decode_oaep(const uint8_t *inbuf, size_t in_len, uint8_t *outbuf, const char *auth, uint8_t hash_alg)
{
    if ((in_len > RSA_MODULUS_MAX_SUPPORTED) ||
        (in_len < RSA_MODULUS_MIN_SUPPORTED) ||
        (inbuf == NULL) ||
        (outbuf == NULL))
        return 0;
    if (inbuf != outbuf && rsa_buffers_overlap(inbuf, in_len, outbuf, in_len))
        return 0;

    /* seed/sha256_digest/mgf_block below hold the recovered OAEP seed
     * and its derived masks -- real secret material. Every post-validation
     * exit converges on cleanup so this public API is self-cleaning. */
    size_t out_len = 0;

    struct {
        struct tls_hash_context hash;
        uint8_t sha256_digest[TLS_SHA256_DIGEST_LEN];
        uint8_t seed[TLS_SHA256_DIGEST_LEN];
        uint8_t mgf_block[TLS_SHA256_DIGEST_LEN];
    } *t = tls_scratch_alloc(sizeof(*t));
    if (!t)
        return 0;
    memset(t, 0, sizeof(*t));
    if (!tls_hash_context_init(&t->hash, hash_alg))
        goto cleanup;

    size_t db_len = in_len - t->hash.digestlen - 1;
    size_t mgf_len = 0;
    uint32_t counter = 0;
    size_t masked_db = ENCODE_SALT + t->hash.digestlen;

    if (t->hash.digestlen > sizeof(t->seed))
        goto cleanup;

    /* Accumulate all decode errors; never exit the loop early.
     * bad != 0 at the end means some check failed. */
    uint8_t bad = inbuf[ENCODE_START]; /* Y byte must be 0x00 */

    memcpy(t->seed, &inbuf[ENCODE_SALT], t->hash.digestlen);
    if (!rsa_mgf1_xor(t->seed, t->hash.digestlen, &inbuf[masked_db], db_len, hash_alg))
        goto cleanup;

    // verify authentication
    if (auth != NULL)
        t->hash.update(&t->hash._private, (const uint8_t *)auth, strlen(auth));
    t->hash.digest(&t->hash._private, t->sha256_digest);

    /* Scan DB: lHash region, then PS zeros, then 0x01 delimiter, then M.
     * All iterations run unconditionally; errors accumulate into `bad`. */
    size_t msg_start = db_len; /* index of first M byte; db_len = not found */
    for (size_t i = 0; i < db_len; i++)
    {
        if ((i % t->hash.digestlen) == 0)
        {
            if (!rsa_mgf1_digest(t->seed, t->hash.digestlen, counter++,
                                 t->mgf_block, &mgf_len, hash_alg))
                goto cleanup;
        }

        uint8_t db = inbuf[masked_db + i] ^ t->mgf_block[i % t->hash.digestlen];
        if (i < t->hash.digestlen)
        {
            /* lHash check: accumulate mismatch into bad (constant-time OR). */
            bad |= db ^ t->sha256_digest[i];
        }
        else if (msg_start == db_len)
        {
            /* PS/delimiter scan: 0x00 bytes are padding, 0x01 is the
             * delimiter; anything else is an error.  Use arithmetic to
             * avoid branches that leak the position of the delimiter. */
            uint8_t is_delim = (uint8_t)((db == 0x01) ? 1 : 0);
            uint8_t is_zero  = (uint8_t)((db == 0x00) ? 1 : 0);
            bad |= (uint8_t)(1 - is_delim - is_zero); /* error if neither */
            if (is_delim)
                msg_start = i + 1;
        }
        else
        {
            outbuf[out_len++] = db;
        }
    }

    /* Delimiter never found, or some earlier check failed. */
    bad |= (uint8_t)(msg_start == db_len ? 1 : 0);
    if (bad)
        out_len = 0;

cleanup:
    tls_scratch_free(t, sizeof(*t));
    return out_len;
}

void powmod_exp_u24(uint16_t size, uint8_t *restrict base, uint24_t exp, const uint8_t *restrict mod);

/* One past the end of powmod's working area (acc and tmp, 2*size bytes,
 * growing down from here). primitives/rsa.s reads it; it is set only for
 * the duration of a powmod call. */
uint8_t *tls_powmod_ws_end;

/* Takes powmod's working area (tls_crypto_ws_acquire); false if it is
 * unavailable. */
static bool rsa_powmod_acquire(size_t mod_len)
{
    uint8_t *ws = tls_crypto_ws_acquire(2 * mod_len);
    if (!ws)
        return false;
    tls_powmod_ws_end = ws + 2 * mod_len;
    return true;
}

/* Wipes and returns powmod's working area. */
static void rsa_powmod_release(size_t mod_len)
{
    tls_crypto_ws_release(tls_powmod_ws_end - 2 * mod_len, 2 * mod_len);
    tls_powmod_ws_end = NULL;
}

static bool rsa_powmod(size_t mod_len, uint8_t *base, uint24_t exp, const uint8_t *mod)
{
    const uint8_t exponent[3] = {(uint8_t)(exp >> 16), (uint8_t)(exp >> 8), (uint8_t)exp};

    tls_accel_t done = tls_accel_rsa(base, mod_len, exponent, mod);

    if (done == TLS_ACCEL_UNAVAILABLE)
        powmod_exp_u24((uint16_t)mod_len, base, exp, mod);
    return done != TLS_ACCEL_REJECTED;
}
#define RSA_PUBLIC_EXP 65537
// CRYPTO_FN
bool tls_rsa_encrypt(const uint8_t *inbuf, size_t in_len, uint8_t *outbuf,
                     const struct tls_rsa_key *key, uint8_t hash_alg)
{
    if ((inbuf == NULL) ||
        (key == NULL) ||
        (key->modulus == NULL) ||
        (key->exponent == NULL) ||
        (outbuf == NULL) ||
        (in_len == 0) ||
        (key->mod_len > RSA_MODULUS_MAX_SUPPORTED) ||
        (key->mod_len < RSA_MODULUS_MIN_SUPPORTED) ||
        (!(key->modulus[key->mod_len - 1] & 1)))
    {
        ERROR(LWIP_E0299);
        return false;
    }

    /* Decode exponent from big-endian bytes into a uint24_t (LE). */
    if (key->exp_len == 0 || key->exp_len > 3)
    {
        ERROR(LWIP_E029A);
        return false;
    }
    uint24_t exp = 0;
    for (size_t i = 0; i < key->exp_len; i++)
        exp = (exp << 8) | key->exponent[i];
    if (!tls_rsa_public_key_shape_ok(key))
    {
        ERROR(LWIP_E029B);
        return false;
    }

    bool ok = false;
    size_t spos = 0;

    /* Take the working area first, so a heap failure can never leave the
     * OAEP-encoded plaintext in outbuf. */
    if (!rsa_powmod_acquire(key->mod_len))
    {
        ERROR(LWIP_E031D);
        return false;
    }
    while (key->modulus[spos] == 0)
    {
        outbuf[spos++] = 0;
    }
    if (!tls_rsa_encode_oaep(inbuf, in_len, &outbuf[spos], key->mod_len - spos, NULL, hash_alg))
        goto cleanup;
    ok = rsa_powmod(key->mod_len, outbuf, exp, key->modulus);
cleanup:
    rsa_powmod_release(key->mod_len);
    return ok;
}

// CRYPTO_FN
bool tls_rsa_decrypt_signature(const uint8_t *signature,
                               size_t signature_len,
                               uint8_t *outbuf,
                               const struct tls_rsa_key *key)
{
    if ((signature == NULL) ||
        (key == NULL) ||
        (key->modulus == NULL) ||
        (key->exponent == NULL) ||
        (outbuf == NULL) ||
        (signature_len == 0) ||
        /* An RSA signature is always exactly one modulus-width block (RFC
         * 8017). A caller can hand us a signature stashed from a chain link
         * whose actual algorithm wasn't verified to be RSA at this modulus
         * size (e.g. an ECDSA signature paired against an RSA truststore
         * root by a subject-name collision) -- without this check the
         * memcpy below reads past the end of a shorter signature buffer. */
        (signature_len != key->mod_len) ||
        (key->mod_len > RSA_MODULUS_MAX_SUPPORTED) ||
        (key->mod_len < RSA_MODULUS_MIN_SUPPORTED) ||
        (!(key->modulus[key->mod_len - 1] & 1)) ||
        (key->exp_len == 0) ||
        (key->exp_len > 3))
    {
        ERROR(LWIP_E029C);
        return false;
    }

    /* Decode big-endian exponent bytes into uint24_t (LE for powmod). */
    uint24_t exp = 0;
    for (size_t i = 0; i < key->exp_len; i++)
        exp = (exp << 8) | key->exponent[i];
    if (!tls_rsa_public_key_shape_ok(key))
    {
        ERROR(LWIP_E029D);
        return false;
    }

    RSA_TRACE("decsig: pre-guard");
    bool ok = false;

    /* RFC 8017 §5.2.2 step 1: s must be in [0, n-1]. A non-CT compare is
     * fine because both signature and modulus are public values. */
    if (memcmp(signature, key->modulus, key->mod_len) >= 0)
    {
        ERROR(LWIP_E029E);
        return false;
    }

    if (!rsa_powmod_acquire(key->mod_len))
    {
        ERROR(LWIP_E031E);
        return false;
    }
    memcpy(outbuf, signature, key->mod_len);
    RSA_TRACE("decsig: pre-powmod");
    ok = rsa_powmod(key->mod_len, outbuf, exp, key->modulus);
    rsa_powmod_release(key->mod_len);
    RSA_TRACE("decsig: post-powmod");
    return ok;
}

/**
 * @brief Verify RSA-PSS padding on an already-decrypted signature.
 *
 * This function verifies that the encoded message (EM) matches the expected
 * PSS padding structure for the given message hash. It does NOT perform
 * RSA modular exponentiation - the caller must decrypt the signature first.
 *
 * Uses only fixed-size local scratch buffers.
 * em_bits is derived internally as (em_len * 8) - 1.
 *
 * @param encoded_msg   The decrypted signature (EM), big-endian, emLen bytes
 * @param em_len        Length of encoded message in bytes (same as modulus length)
 * @param mhash         Hash of the message being verified
 * @param mhash_len     Length of mhash (must equal hash digest length)
 * @param hash_alg      Hash algorithm ID (TLS_HASH_SHA256, etc.)
 * @return true if PSS padding is valid, false otherwise
 */
// CRYPTO_FN
bool tls_rsa_pss_verify(const uint8_t *encoded_msg, size_t em_len,
                        const uint8_t *mhash, size_t mhash_len,
                        uint8_t hash_alg)
{
    if (encoded_msg == NULL || mhash == NULL)
        return false;
    if (em_len == 0)
        return false;

    /* Derive em_bits from em_len: modBits - 1 */
    uint16_t em_bits = (uint16_t)((em_len * 8) - 1);

    bool ok = false;

    struct {
        struct tls_hash_context hash;
        uint8_t mgf_block[TLS_SHA256_DIGEST_LEN];
        uint8_t digest[TLS_SHA256_DIGEST_LEN];
    } *t = tls_scratch_alloc(sizeof(*t));
    if (!t)
        return false;
    if (!tls_hash_context_init(&t->hash, hash_alg))
        goto cleanup;
    if (mhash_len != t->hash.digestlen)
        goto cleanup; /* enforce TLS 1.3 salt length rule */

    size_t db_len = em_len - t->hash.digestlen - 1;
    if (db_len <= t->hash.digestlen)
        goto cleanup;

    /* RFC 8017: Verify unused bits are zero */
    uint8_t unused = (uint8_t)(em_len * 8 - em_bits);
    if (unused > 8 || unused == 0)
        goto cleanup;
    uint8_t top_mask = (uint8_t)(0xFFu >> unused);

    if ((encoded_msg[0] & ~top_mask) != 0)
        goto cleanup;

    /* Verify 0xBC trailer */
    if (encoded_msg[em_len - 1] != 0xBC)
        goto cleanup;

    const uint8_t *H = &encoded_msg[em_len - 1 - t->hash.digestlen];
    uint8_t zeros[8] = {0};
    size_t mgf_len = 0;
    uint32_t counter = 0;
    size_t sep_index = db_len - t->hash.digestlen - 1;

    if (t->hash.digestlen > sizeof(t->mgf_block))
        goto cleanup;

    t->hash.update(&t->hash._private, zeros, sizeof(zeros));
    t->hash.update(&t->hash._private, mhash, t->hash.digestlen);

    /* Decode DB byte-by-byte as maskedDB XOR MGF1(H). TLS 1.3 fixes
     * salt length to hLen, so the 0x01 separator has one valid position. */
    for (size_t i = 0; i < db_len; i++)
    {
        if ((i % t->hash.digestlen) == 0)
        {
            if (!rsa_mgf1_digest(H, t->hash.digestlen, counter++,
                                 t->mgf_block, &mgf_len, hash_alg))
                goto cleanup;
        }

        uint8_t db = encoded_msg[i] ^ t->mgf_block[i % t->hash.digestlen];
        if (i == 0)
            db &= top_mask;

        if (i < sep_index)
        {
            if (db != 0)
                goto cleanup;
        }
        else if (i == sep_index)
        {
            if (db != 0x01)
                goto cleanup;
        }
        else
        {
            t->hash.update(&t->hash._private, &db, 1);
        }
    }

    t->hash.digest(&t->hash._private, t->digest);

    /* Verify H' == H */
    ok = tls_bytes_compare(t->digest, H, t->hash.digestlen);
    if (!ok)
    {
        ERROR(LWIP_E029F);
    }
cleanup:
    tls_scratch_free(t, sizeof(*t));
    return ok;
}

/* DER DigestInfo prefix for SHA-256: SEQUENCE { SEQUENCE { OID sha-256, NULL }, OCTET STRING(32) } */
static const uint8_t tls_pkcs1_sha256_digestinfo_prefix[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};

bool tls_rsa_pkcs1_v15_sha256_verify(const uint8_t *sig, size_t sig_len,
                                     const uint8_t digest[32],
                                     const struct tls_rsa_key *key)
{
    uint8_t *em;
    size_t pos;
    bool ok = false;

    if (!sig || !digest || !key || sig_len != key->mod_len ||
        key->mod_len > RSA_TRANSIENT_SIZE)
    {
        return false;
    }
    if (key->mod_len < sizeof(tls_pkcs1_sha256_digestinfo_prefix) + 32 + 11)
    {
        return false;
    }

    em = tls_scratch_alloc(key->mod_len);
    if (!em)
    {
        return false;
    }
    if (!tls_rsa_decrypt_signature(sig, sig_len, em, key))
    {
        goto cleanup;
    }

    /* EM = 0x00 || 0x01 || PS || 0x00 || T  (PS >= 8 bytes of 0xFF) */
    if (em[0] != 0x00 || em[1] != 0x01)
    {
        goto cleanup;
    }
    pos = 2;
    while (pos < key->mod_len && em[pos] == 0xFF)
    {
        pos++;
    }
    if (pos < 10 || pos >= key->mod_len || em[pos] != 0x00)
    {
        goto cleanup;
    }
    pos++;
    if (key->mod_len - pos != sizeof(tls_pkcs1_sha256_digestinfo_prefix) + 32)
    {
        goto cleanup;
    }
    if (memcmp(em + pos, tls_pkcs1_sha256_digestinfo_prefix,
               sizeof(tls_pkcs1_sha256_digestinfo_prefix)) != 0)
    {
        goto cleanup;
    }
    if (memcmp(em + pos + sizeof(tls_pkcs1_sha256_digestinfo_prefix), digest, 32) != 0)
    {
        goto cleanup;
    }
    ok = true;

cleanup:
    tls_scratch_free(em, key->mod_len);
    return ok;
}
