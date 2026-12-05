/* ACVP network validation service.
 *
 * The host owns ACVP JSON, credentials and test-session state.  This program
 * only accepts compact operation frames over the private CEmu TAP network and
 * dispatches them to the cryptographic primitives exported by lwip.lib.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <lwip/cryptography/bytes.h>
#include <lwip/cryptography/aes.h>
#include <lwip/cryptography/hash.h>
#include <lwip/cryptography/hkdf.h>
#include <lwip/cryptography/hmac.h>
#include <lwip/cryptography/mldsa.h>
#include <lwip/cryptography/mlkem.h>
#include <lwip/cryptography/p256.h>
#include <lwip/cryptography/p384.h>
#include <lwip/cryptography/passwords.h>
#include <lwip/cryptography/rsa.h>
#include <lwip/cryptography/sha3.h>
#include <lwip/cryptography/random.h>
#include <lwip/cryptography/x25519.h>

#include "net.h"

#define ACVP_PORT 7200
#define HEADER_LEN 12
#define MAX_REQUEST 8192
/* Requests may carry a short operation prefix (e.g. SHAKE's be16 output
 * length) ahead of a message of up to MAX_REQUEST bytes. */
#define REQUEST_PREFIX_MAX 16

enum acvp_operation {
    ACVP_OP_STOP = 0,
    ACVP_OP_SHA2_256 = 1,
    ACVP_OP_HMAC_SHA2_256 = 2,
    ACVP_OP_SHA2_256_MCT = 3,
    ACVP_OP_AES_CBC = 4,
    ACVP_OP_AES_GCM = 5,
    ACVP_OP_AES_CCM = 6,
    ACVP_OP_PBKDF2_SHA2_256 = 7,
    ACVP_OP_HKDF_SHA2_256 = 8,
    ACVP_OP_RSA_PSS_SHA2_256_VERIFY = 9,
    ACVP_OP_RSA_PKCS1_SHA2_256_VERIFY = 10,
    ACVP_OP_X25519_PUBLIC = 11,
    ACVP_OP_X25519_SECRET = 12,
    ACVP_OP_P256_PUBLIC = 13,
    ACVP_OP_P256_SECRET = 14,
    ACVP_OP_P256_SIGGEN = 15,
    ACVP_OP_P256_SIGVER = 16,
    ACVP_OP_X25519_SSC = 17,
    ACVP_OP_P256_CDH = 18,
    ACVP_OP_P256_SIGGEN_BEGIN = 19,
    ACVP_OP_P256_SIGGEN_ACTIVE = 20,
    ACVP_OP_AES_CBC_MCT = 21,
    ACVP_OP_SHA2_384 = 22,
    ACVP_OP_HMAC_SHA2_384 = 23,
    ACVP_OP_SHA2_384_MCT = 24,
    ACVP_OP_SHA2_512 = 25,
    ACVP_OP_HMAC_SHA2_512 = 26,
    ACVP_OP_SHA2_512_MCT = 27,
    ACVP_OP_P384_PUBLIC = 28,
    ACVP_OP_P384_SECRET = 29,
    ACVP_OP_P384_SIGGEN = 30,
    ACVP_OP_P384_SIGVER = 31,
    ACVP_OP_P384_CDH = 32,
    ACVP_OP_P384_SIGGEN_BEGIN = 33,
    ACVP_OP_P384_SIGGEN_ACTIVE = 34,
    ACVP_OP_SHA3_256 = 35,
    ACVP_OP_SHA3_512 = 36,
    ACVP_OP_SHAKE128 = 37,
    ACVP_OP_SHAKE256 = 38,
    ACVP_OP_SHA3_256_MCT = 39,
    ACVP_OP_SHA3_512_MCT = 40,
    ACVP_OP_MLKEM_DECAPS = 41,
    ACVP_OP_MLKEM_EK_CHECK = 42,
    ACVP_OP_MLKEM_DK_CHECK = 43,
    ACVP_OP_TLS13_KDF = 44,
    ACVP_OP_HMAC_SHA3_256 = 45,
    ACVP_OP_HMAC_SHA3_512 = 46,
    ACVP_OP_SHA3_256_MCT_ALT = 47,
    ACVP_OP_SHA3_512_MCT_ALT = 48,
    ACVP_OP_MLDSA44_KEYGEN = 49,
    ACVP_OP_MLDSA44_SIGVER = 50,
    ACVP_OP_MLDSA44_SIGGEN = 51,
};

enum acvp_status {
    ACVP_STATUS_OK = 0,
    ACVP_STATUS_UNSUPPORTED = 1,
    ACVP_STATUS_MALFORMED = 2,
    ACVP_STATUS_INTERNAL = 3,
};

enum acvp_primitive {
    ACVP_PRIMITIVE_ALL = 0,
    ACVP_PRIMITIVE_SHA2_256 = 1,
    ACVP_PRIMITIVE_SHA2_384,
    ACVP_PRIMITIVE_SHA2_512,
    ACVP_PRIMITIVE_HMAC_SHA2_256,
    ACVP_PRIMITIVE_HMAC_SHA2_384,
    ACVP_PRIMITIVE_HMAC_SHA2_512,
    ACVP_PRIMITIVE_AES_CBC,
    ACVP_PRIMITIVE_AES_GCM,
    ACVP_PRIMITIVE_AES_CCM,
    ACVP_PRIMITIVE_PBKDF,
    ACVP_PRIMITIVE_HKDF,
    ACVP_PRIMITIVE_RSA_SIGVER,
    ACVP_PRIMITIVE_ECDSA_SIGVER,
    ACVP_PRIMITIVE_DETECDSA_SIGGEN,
    ACVP_PRIMITIVE_X25519_SSC,
    ACVP_PRIMITIVE_KAS_ECC_CDH,
    ACVP_PRIMITIVE_SHA3_256,
    ACVP_PRIMITIVE_SHA3_512,
    ACVP_PRIMITIVE_SHAKE128,
    ACVP_PRIMITIVE_SHAKE256,
    ACVP_PRIMITIVE_MLKEM,
    ACVP_PRIMITIVE_TLS13_KDF,
    ACVP_PRIMITIVE_HMAC_SHA3_256,
    ACVP_PRIMITIVE_HMAC_SHA3_512,
    ACVP_PRIMITIVE_MLDSA,
};

#ifndef ACVP_PRIMITIVE
#define ACVP_PRIMITIVE ACVP_PRIMITIVE_ALL
#endif

static bool operation_allowed(uint8_t operation)
{
    if (ACVP_PRIMITIVE == ACVP_PRIMITIVE_ALL) return true;
    switch (ACVP_PRIMITIVE) {
    case ACVP_PRIMITIVE_SHA2_256:
        return operation == ACVP_OP_SHA2_256 || operation == ACVP_OP_SHA2_256_MCT;
    case ACVP_PRIMITIVE_SHA2_384:
        return operation == ACVP_OP_SHA2_384 || operation == ACVP_OP_SHA2_384_MCT;
    case ACVP_PRIMITIVE_SHA2_512:
        return operation == ACVP_OP_SHA2_512 || operation == ACVP_OP_SHA2_512_MCT;
    case ACVP_PRIMITIVE_HMAC_SHA2_256: return operation == ACVP_OP_HMAC_SHA2_256;
    case ACVP_PRIMITIVE_HMAC_SHA2_384: return operation == ACVP_OP_HMAC_SHA2_384;
    case ACVP_PRIMITIVE_HMAC_SHA2_512: return operation == ACVP_OP_HMAC_SHA2_512;
    case ACVP_PRIMITIVE_AES_CBC:
        return operation == ACVP_OP_AES_CBC || operation == ACVP_OP_AES_CBC_MCT;
    case ACVP_PRIMITIVE_AES_GCM: return operation == ACVP_OP_AES_GCM;
    case ACVP_PRIMITIVE_AES_CCM: return operation == ACVP_OP_AES_CCM;
    case ACVP_PRIMITIVE_PBKDF: return operation == ACVP_OP_PBKDF2_SHA2_256;
    case ACVP_PRIMITIVE_HKDF: return operation == ACVP_OP_HKDF_SHA2_256;
    case ACVP_PRIMITIVE_RSA_SIGVER:
        return operation == ACVP_OP_RSA_PSS_SHA2_256_VERIFY ||
               operation == ACVP_OP_RSA_PKCS1_SHA2_256_VERIFY;
    case ACVP_PRIMITIVE_ECDSA_SIGVER:
        return operation == ACVP_OP_SHA2_256 ||
               operation == ACVP_OP_SHA2_384 ||
               operation == ACVP_OP_P256_SIGVER ||
               operation == ACVP_OP_P384_SIGVER;
    case ACVP_PRIMITIVE_DETECDSA_SIGGEN:
        return operation == ACVP_OP_SHA2_256 ||
               operation == ACVP_OP_SHA2_384 ||
               operation == ACVP_OP_P256_SIGGEN_BEGIN ||
               operation == ACVP_OP_P256_SIGGEN_ACTIVE ||
               operation == ACVP_OP_P384_SIGGEN_BEGIN ||
               operation == ACVP_OP_P384_SIGGEN_ACTIVE;
    case ACVP_PRIMITIVE_X25519_SSC: return operation == ACVP_OP_X25519_SSC;
    case ACVP_PRIMITIVE_KAS_ECC_CDH:
        return operation == ACVP_OP_P256_CDH || operation == ACVP_OP_P384_CDH;
    case ACVP_PRIMITIVE_SHA3_256:
        return operation == ACVP_OP_SHA3_256 || operation == ACVP_OP_SHA3_256_MCT ||
               operation == ACVP_OP_SHA3_256_MCT_ALT;
    case ACVP_PRIMITIVE_SHA3_512:
        return operation == ACVP_OP_SHA3_512 || operation == ACVP_OP_SHA3_512_MCT ||
               operation == ACVP_OP_SHA3_512_MCT_ALT;
    case ACVP_PRIMITIVE_SHAKE128: return operation == ACVP_OP_SHAKE128;
    case ACVP_PRIMITIVE_SHAKE256: return operation == ACVP_OP_SHAKE256;
    case ACVP_PRIMITIVE_MLKEM:
        return operation == ACVP_OP_MLKEM_DECAPS || operation == ACVP_OP_MLKEM_EK_CHECK ||
               operation == ACVP_OP_MLKEM_DK_CHECK;
    case ACVP_PRIMITIVE_TLS13_KDF: return operation == ACVP_OP_TLS13_KDF;
    case ACVP_PRIMITIVE_HMAC_SHA3_256: return operation == ACVP_OP_HMAC_SHA3_256;
    case ACVP_PRIMITIVE_HMAC_SHA3_512: return operation == ACVP_OP_HMAC_SHA3_512;
    case ACVP_PRIMITIVE_MLDSA:
        return operation == ACVP_OP_MLDSA44_KEYGEN || operation == ACVP_OP_MLDSA44_SIGVER ||
               operation == ACVP_OP_MLDSA44_SIGGEN;
    default: return false;
    }
}

static uint8_t request[MAX_REQUEST + REQUEST_PREFIX_MAX];
static uint8_t result[MAX_REQUEST];
static uint8_t p256_signing_key[32];
static bool p256_signing_key_ready;
static uint8_t p384_signing_key[48];
static bool p384_signing_key_ready;

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void write_be16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void write_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static bool sha256(const uint8_t *message, size_t message_len, uint8_t digest[32])
{
    struct tls_hash_context ctx;
    if (!tls_hash_context_init(&ctx, TLS_HASH_SHA256)) return false;
    if (message_len) tls_hash_update(&ctx, message, message_len);
    tls_hash_digest(&ctx, digest);
    tls_hash_clear(&ctx);
    return true;
}

static bool sha256_mct(const uint8_t seed[32], uint8_t digest[32])
{
    static uint8_t state[96];
    memcpy(state, seed, 32);
    memcpy(state + 32, seed, 32);
    memcpy(state + 64, seed, 32);
    for (uint16_t i = 0; i < 1000; i++) {
        if (!sha256(state, sizeof(state), digest)) {
            tls_secure_memzero(state, sizeof(state));
            return false;
        }
        memmove(state, state + 32, 64);
        memcpy(state + 64, digest, 32);
    }
    tls_secure_memzero(state, sizeof(state));
    return true;
}

static bool sha384(const uint8_t *message, size_t message_len, uint8_t digest[48])
{
    struct tls_hash_context ctx;
    if (!tls_hash_context_init(&ctx, TLS_HASH_SHA384)) return false;
    if (message_len) tls_hash_update(&ctx, message, message_len);
    tls_hash_digest(&ctx, digest);
    tls_hash_clear(&ctx);
    return true;
}

static bool sha384_mct(const uint8_t seed[48], uint8_t digest[48])
{
    static uint8_t state[144];
    memcpy(state, seed, 48);
    memcpy(state + 48, seed, 48);
    memcpy(state + 96, seed, 48);
    for (uint16_t i = 0; i < 1000; i++) {
        if (!sha384(state, sizeof(state), digest)) {
            tls_secure_memzero(state, sizeof(state));
            return false;
        }
        memmove(state, state + 48, 96);
        memcpy(state + 96, digest, 48);
    }
    tls_secure_memzero(state, sizeof(state));
    return true;
}

static bool sha512(const uint8_t *message, size_t message_len, uint8_t digest[64])
{
    struct tls_hash_context ctx;
    if (!tls_hash_context_init(&ctx, TLS_HASH_SHA512)) return false;
    if (message_len) tls_hash_update(&ctx, message, message_len);
    tls_hash_digest(&ctx, digest);
    tls_hash_clear(&ctx);
    return true;
}

static bool sha512_mct(const uint8_t seed[64], uint8_t digest[64])
{
    static uint8_t state[192];
    memcpy(state, seed, 64);
    memcpy(state + 64, seed, 64);
    memcpy(state + 128, seed, 64);
    for (uint16_t i = 0; i < 1000; i++) {
        if (!sha512(state, sizeof(state), digest)) {
            tls_secure_memzero(state, sizeof(state));
            return false;
        }
        memmove(state, state + 64, 128);
        memcpy(state + 128, digest, 64);
    }
    tls_secure_memzero(state, sizeof(state));
    return true;
}

/* Symmetric payload: direction, key length+key, IV length+IV, AAD length+AAD,
 * data length+data, tag length+tag (tag is present only for decrypt).
 * All lengths wider than one byte are network byte order.  The response is
 * accepted, data length+data, tag length+tag. */
static uint8_t run_aead(enum tls_aes_modes mode, const uint8_t *in, size_t in_len,
                        size_t *out_len)
{
    size_t off = 0;
    if (in_len < 2) return ACVP_STATUS_MALFORMED;
    uint8_t decrypt = in[off++], key_len = in[off++];
    if (decrypt > 1 || (key_len != 16 && key_len != 24 && key_len != 32) ||
        off + key_len + 1 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *key = in + off; off += key_len;
    uint8_t iv_len = in[off++];
    if (off + iv_len + 2 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *iv = in + off; off += iv_len;
    uint16_t aad_len = read_be16(in + off); off += 2;
    if (off + aad_len + 2 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *aad = in + off; off += aad_len;
    uint16_t data_len = read_be16(in + off); off += 2;
    if (off + data_len + 1 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *data = in + off; off += data_len;
    uint8_t tag_len = in[off++];
    if (off + (decrypt ? tag_len : 0) != in_len ||
        (mode == TLS_AES_GCM && tag_len != TLS_AES_AUTH_TAG_SIZE))
        return ACVP_STATUS_MALFORMED;
    const uint8_t *tag = decrypt ? in + off : NULL;
    if ((size_t)data_len + tag_len + 4 > sizeof(result)) return ACVP_STATUS_MALFORMED;

    struct tls_aes_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    bool ok = mode == TLS_AES_CCM
        ? tls_aes_ccm_init(&ctx, key, key_len, iv, iv_len, tag_len, data_len, aad_len)
        : tls_aes_init(&ctx, mode, key, key_len, iv, iv_len);
    if (!ok) return ACVP_STATUS_INTERNAL;

    result[0] = 1;
    write_be16(result + 1, data_len);
    size_t o = 3;
    if (!decrypt) {
        ok = (!aad_len || tls_aes_update_aad(&ctx, aad, aad_len)) &&
             (!data_len || tls_aes_encrypt(&ctx, data, data_len, result + o));
        o += data_len;
        result[o++] = tag_len;
        uint8_t digest[TLS_AES_AUTH_TAG_SIZE];
        if (ok) ok = tls_aes_digest(&ctx, digest);
        if (ok) memcpy(result + o, digest, tag_len);
        tls_secure_memzero(digest, sizeof(digest));
        o += tag_len;
    } else {
        ok = tls_aes_verify(&ctx, aad_len ? aad : NULL, aad_len,
                            data_len ? data : NULL, data_len, tag);
        result[0] = ok ? 1 : 0;
        if (ok && data_len) ok = tls_aes_decrypt(&ctx, data, data_len, result + o);
        if (ok) o += data_len;
        else { result[0] = 0; write_be16(result + 1, 0); o = 3; }
        result[o++] = 0;
    }
    tls_aes_destroy_ctx(&ctx);
    if (!ok && !decrypt) return ACVP_STATUS_INTERNAL;
    *out_len = o;
    return ACVP_STATUS_OK;
}

/* CBC payload: direction, key length+key, IV[16], data length+data. */
static uint8_t run_cbc(const uint8_t *in, size_t in_len, size_t *out_len)
{
    if (in_len < 20) return ACVP_STATUS_MALFORMED;
    size_t off = 0;
    uint8_t decrypt = in[off++], key_len = in[off++];
    if (decrypt > 1 || (key_len != 16 && key_len != 24 && key_len != 32) ||
        off + key_len + 18 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *key = in + off; off += key_len;
    const uint8_t *iv = in + off; off += 16;
    uint16_t data_len = read_be16(in + off); off += 2;
    if (off + data_len != in_len || data_len % 16 || data_len + 2 > sizeof(result))
        return ACVP_STATUS_MALFORMED;
    struct tls_aes_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (!tls_aes_init(&ctx, TLS_AES_CBC, key, key_len, iv, 16))
        return ACVP_STATUS_INTERNAL;
    bool ok = decrypt ? tls_aes_decrypt(&ctx, in + off, data_len, result + 2)
                      : tls_aes_encrypt(&ctx, in + off, data_len, result + 2);
    tls_aes_destroy_ctx(&ctx);
    if (!ok) return ACVP_STATUS_INTERNAL;
    write_be16(result, data_len); *out_len = data_len + 2;
    return ACVP_STATUS_OK;
}

/* One 1000-iteration ACVP CBC Monte Carlo inner loop.  Return the
 * penultimate and final output blocks; the host performs the specified key
 * shuffle and emits the 100 outer-loop records. */
static uint8_t run_cbc_mct(const uint8_t *in, size_t in_len, size_t *out_len)
{
    if (in_len < 52) return ACVP_STATUS_MALFORMED;
    size_t off = 0;
    uint8_t decrypt = in[off++], key_len = in[off++];
    if (decrypt > 1 || (key_len != 16 && key_len != 24 && key_len != 32) ||
        off + key_len + 34 != in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *key = in + off; off += key_len;
    uint8_t initial_iv[16], chain[16], input[16], previous[16], output[16];
    memcpy(initial_iv, in + off, 16); memcpy(chain, initial_iv, 16); off += 16;
    if (read_be16(in + off) != 16) return ACVP_STATUS_MALFORMED;
    off += 2; memcpy(input, in + off, 16); memset(previous, 0, sizeof(previous));
    for (uint16_t j = 0; j < 1000; j++) {
        struct tls_aes_context ctx;
        memset(&ctx, 0, sizeof(ctx));
        bool ok = tls_aes_init(&ctx, TLS_AES_CBC, key, key_len, chain, 16) &&
                  (decrypt ? tls_aes_decrypt(&ctx, input, 16, output)
                           : tls_aes_encrypt(&ctx, input, 16, output));
        tls_aes_destroy_ctx(&ctx);
        if (!ok) return ACVP_STATUS_INTERNAL;
        uint8_t next[16];
        memcpy(next, j == 0 ? initial_iv : previous, 16);
        memcpy(chain, decrypt ? input : output, 16);
        memcpy(previous, output, 16);
        memcpy(input, next, 16);
        tls_secure_memzero(next, sizeof(next));
    }
    memcpy(result, input, 16); memcpy(result + 16, previous, 16);
    tls_secure_memzero(initial_iv, sizeof(initial_iv));
    tls_secure_memzero(chain, sizeof(chain)); tls_secure_memzero(input, sizeof(input));
    tls_secure_memzero(previous, sizeof(previous)); tls_secure_memzero(output, sizeof(output));
    *out_len = 32; return ACVP_STATUS_OK;
}

static uint8_t run_pbkdf2(const uint8_t *in, size_t in_len, size_t *out_len)
{
    size_t off = 0;
    if (in_len < 2) return ACVP_STATUS_MALFORMED;
    uint16_t pw_len = read_be16(in + off); off += 2;
    if (off + pw_len + 2 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *pw = in + off; off += pw_len;
    uint16_t salt_len = read_be16(in + off); off += 2;
    if (off + salt_len + 8 != in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *salt = in + off; off += salt_len;
    uint32_t rounds = read_be32(in + off); off += 4;
    uint32_t key_len = read_be32(in + off);
    if (!rounds || !key_len || key_len + 4 > sizeof(result)) return ACVP_STATUS_MALFORMED;
    if (!tls_pbkdf2((const char *)pw, pw_len, salt, salt_len, result + 4,
                    key_len, rounds, TLS_HASH_SHA256)) return ACVP_STATUS_INTERNAL;
    write_be32(result, key_len); *out_len = key_len + 4;
    return ACVP_STATUS_OK;
}

static uint8_t run_hkdf(const uint8_t *in, size_t in_len, size_t *out_len)
{
    size_t off = 0;
    if (in_len < 2) return ACVP_STATUS_MALFORMED;
    uint16_t z_len = read_be16(in + off); off += 2;
    if (off + z_len + 2 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *z = in + off; off += z_len;
    uint16_t salt_len = read_be16(in + off); off += 2;
    if (off + salt_len + 2 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *salt = in + off; off += salt_len;
    uint16_t info_len = read_be16(in + off); off += 2;
    if (off + info_len + 2 != in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *info = in + off; off += info_len;
    uint16_t length = read_be16(in + off);
    if (!length || length > 8160 || length + 2 > sizeof(result)) return ACVP_STATUS_MALFORMED;
    uint8_t prk[32];
    bool ok = tls_hkdf_extract(TLS_HASH_SHA256, salt, salt_len, z, z_len, prk) &&
              tls_hkdf_expand(TLS_HASH_SHA256, prk, sizeof(prk), info, info_len,
                              result + 2, length);
    tls_secure_memzero(prk, sizeof(prk));
    if (!ok) return ACVP_STATUS_INTERNAL;
    write_be16(result, length); *out_len = length + 2;
    return ACVP_STATUS_OK;
}

static uint8_t run_rsa_verify(bool pss, const uint8_t *in, size_t in_len,
                              size_t *out_len)
{
    size_t off = 0;
    if (in_len < 2) return ACVP_STATUS_MALFORMED;
    uint16_t n_len = read_be16(in + off); off += 2;
    if (n_len > RSA_MODULUS_MAX_SUPPORTED || off + n_len + 1 > in_len)
        return ACVP_STATUS_MALFORMED;
    const uint8_t *n = in + off; off += n_len;
    uint8_t e_len = in[off++];
    if (off + e_len + 2 > in_len || e_len != 3 || memcmp(in + off, "\x01\x00\x01", 3))
        return ACVP_STATUS_MALFORMED;
    off += e_len;
    uint16_t msg_len = read_be16(in + off); off += 2;
    if (off + msg_len + 2 > in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *msg = in + off; off += msg_len;
    uint16_t sig_len = read_be16(in + off); off += 2;
    if (off + sig_len != in_len) return ACVP_STATUS_MALFORMED;
    const uint8_t *sig = in + off;
    result[0] = 0; *out_len = 1;
    if (sig_len != n_len) return ACVP_STATUS_OK;
    uint8_t hash[32];
    if (!sha256(msg, msg_len, hash)) return ACVP_STATUS_INTERNAL;
    static const uint8_t exponent[] = {1, 0, 1};
    struct tls_rsa_key key = {sizeof(exponent), exponent, n_len, n};
    if (pss) {
        static uint8_t encoded[RSA_MODULUS_MAX_SUPPORTED];
        result[0] = tls_rsa_decrypt_signature(sig, sig_len, encoded, &key) &&
                    tls_rsa_pss_verify(encoded, n_len, hash, sizeof(hash), TLS_HASH_SHA256);
        tls_secure_memzero(encoded, sizeof(encoded));
    } else {
        result[0] = tls_rsa_pkcs1_v15_sha256_verify(sig, sig_len, hash, &key);
    }
    tls_secure_memzero(hash, sizeof(hash));
    return ACVP_STATUS_OK;
}

/* FIPS 202 fixed-length digest.  bits selects SHA3-256 or SHA3-512. */
static void sha3(uint16_t bits, const uint8_t *message, size_t message_len,
                 uint8_t *digest)
{
    struct tls_sha3_context ctx;
    if (bits == 256) {
        tls_sha3_256_init(&ctx);
        tls_sha3_256_update(&ctx, message, message_len);
        tls_sha3_256_digest(&ctx, digest);
    } else {
        tls_sha3_512_init(&ctx);
        tls_sha3_512_update(&ctx, message, message_len);
        tls_sha3_512_digest(&ctx, digest);
    }
}

/* ACVP SHA-3 MCT inner loop (1000 iterations) from a seed of any length.
 * standard:  MSG = MD[i-1].
 * alternate: MSG = MD[i-1] truncated, or zero-padded, to the seed length.
 * The working message lives in result past the 64-byte digest slot. */
static uint8_t run_sha3_mct(uint16_t bits, bool alternate, const uint8_t *seed,
                            size_t seed_len, size_t *out_len)
{
    size_t dlen = bits / 8;
    uint8_t *msg = result + 64;
    size_t msg_len = seed_len;
    if (seed_len > MAX_REQUEST - 64) return ACVP_STATUS_MALFORMED;
    memcpy(msg, seed, seed_len);
    for (unsigned i = 0; i < 1000; i++) {
        sha3(bits, msg, msg_len, result);
        if (alternate) {
            size_t n = dlen < seed_len ? dlen : seed_len;
            memcpy(msg, result, n);
            memset(msg + n, 0, seed_len - n);
        } else {
            memcpy(msg, result, dlen);
            msg_len = dlen;
        }
    }
    *out_len = dlen;
    return ACVP_STATUS_OK;
}

/* SHAKE request: be16 output length in bytes, then the message. */
static uint8_t run_shake(bool is128, const uint8_t *in, size_t in_len,
                         size_t *out_len)
{
    struct tls_sha3_context ctx;
    if (in_len < 2) return ACVP_STATUS_MALFORMED;
    size_t n = read_be16(in);
    if (n == 0 || n > MAX_REQUEST - HEADER_LEN) return ACVP_STATUS_MALFORMED;
    if (is128) {
        tls_shake128_init(&ctx);
        tls_shake128_update(&ctx, in + 2, in_len - 2);
        tls_shake128_squeeze(&ctx, result, n);
    } else {
        tls_shake256_init(&ctx);
        tls_shake256_update(&ctx, in + 2, in_len - 2);
        tls_shake256_squeeze(&ctx, result, n);
    }
    tls_sha3_clear(&ctx);
    *out_len = n;
    return ACVP_STATUS_OK;
}

/* ML-KEM (FIPS 203): set byte (0 = ML-KEM-512, 1 = ML-KEM-768), then dk || c
 * for decapsulation, or the key for the Section 7.2 / 7.3 checks. */
static uint8_t run_mlkem(uint8_t operation, const uint8_t *in, size_t in_len,
                         size_t *out_len)
{
    if (in_len < 1 || in[0] > 1) return ACVP_STATUS_MALFORMED;
    bool k3 = in[0] == 1;
    size_t ek_len = k3 ? TLS_MLKEM768_EK_LEN : TLS_MLKEM512_EK_LEN;
    size_t dk_len = k3 ? TLS_MLKEM768_DK_LEN : TLS_MLKEM512_DK_LEN;
    size_t ct_len = k3 ? TLS_MLKEM768_CT_LEN : TLS_MLKEM512_CT_LEN;
    const uint8_t *body = in + 1;
    size_t n = in_len - 1;
    if (operation == ACVP_OP_MLKEM_DECAPS) {
        if (n != dk_len + ct_len) return ACVP_STATUS_MALFORMED;
        bool ok = k3 ? tls_mlkem768_decaps(result, body + dk_len, body)
                     : tls_mlkem512_decaps(result, body + dk_len, body);
        if (!ok) return ACVP_STATUS_INTERNAL;
        *out_len = 32;
        return ACVP_STATUS_OK;
    }
    if (operation == ACVP_OP_MLKEM_EK_CHECK) {
        /* A wrong length fails the check (FIPS 203 7.2 input type check). */
        result[0] = n == ek_len && (k3 ? tls_mlkem768_check_ek(body) : tls_mlkem512_check_ek(body));
    } else {
        result[0] = n == dk_len && (k3 ? tls_mlkem768_check_dk(body) : tls_mlkem512_check_dk(body));
    }
    *out_len = 1;
    return ACVP_STATUS_OK;
}

/* ML-DSA-44 (FIPS 204), pure ML-DSA through the release API.
 * keyGen: seed xi (32)                          -> pk || sk
 * sigVer: ctxLen(1) || ctx || pkLen(2) || pk || sigLen(2) || sig || msg
 *                                               -> 1 byte (1 = valid)
 * Key and signature lengths are passed through, so a wrongly sized one is
 * rejected by the library like any other malformed input. */
static uint8_t run_mldsa(uint8_t operation, const uint8_t *in, size_t in_len,
                         size_t *out_len)
{
    if (operation == ACVP_OP_MLDSA44_KEYGEN) {
        if (in_len != TLS_MLDSA44_SEED_LEN) return ACVP_STATUS_MALFORMED;
        if (!tls_mldsa44_keygen_internal(result, result + TLS_MLDSA44_PK_LEN, in))
            return ACVP_STATUS_INTERNAL;
        *out_len = TLS_MLDSA44_PK_LEN + TLS_MLDSA44_SK_LEN;
        return ACVP_STATUS_OK;
    }
    size_t off = 0, ctx_len, pk_len, sig_len;
    if (in_len < 1) return ACVP_STATUS_MALFORMED;
    ctx_len = in[off++];
    if (operation == ACVP_OP_MLDSA44_SIGGEN) {
        /* ctxLen(1) || ctx || skLen(2) || sk || msg -> deterministic signature */
        size_t sk_len;
        const uint8_t *gctx = in + off;
        if (in_len - off < ctx_len + 2) return ACVP_STATUS_MALFORMED;
        off += ctx_len;
        sk_len = read_be16(in + off); off += 2;
        const uint8_t *sk = in + off;
        if (in_len - off < sk_len) return ACVP_STATUS_MALFORMED;
        off += sk_len;
        if (!tls_mldsa44_sign_deterministic(result, sk, sk_len, in + off, in_len - off,
                                            gctx, ctx_len))
            return ACVP_STATUS_INTERNAL;
        *out_len = TLS_MLDSA44_SIG_LEN;
        return ACVP_STATUS_OK;
    }
    const uint8_t *ctx = in + off;
    if (in_len - off < ctx_len + 2) return ACVP_STATUS_MALFORMED;
    off += ctx_len;
    pk_len = read_be16(in + off); off += 2;
    const uint8_t *pk = in + off;
    if (in_len - off < pk_len + 2) return ACVP_STATUS_MALFORMED;
    off += pk_len;
    sig_len = read_be16(in + off); off += 2;
    const uint8_t *sig = in + off;
    if (in_len - off < sig_len) return ACVP_STATUS_MALFORMED;
    off += sig_len;
    result[0] = tls_mldsa44_verify(pk, pk_len, sig, sig_len, ctx, ctx_len,
                                   in + off, in_len - off) ? 1 : 0;
    *out_len = 1;
    return ACVP_STATUS_OK;
}

/* Transcript-Hash over the concatenation of the first count messages. */
static void tls13_transcript(uint8_t algorithm, const uint8_t *const msg[4],
                             const size_t len[4], unsigned count, uint8_t *digest)
{
    struct tls_hash_context ctx;
    tls_hash_context_init(&ctx, algorithm);
    for (unsigned i = 0; i < count; i++)
        tls_hash_update(&ctx, msg[i], len[i]);
    tls_hash_digest(&ctx, digest);
    tls_hash_clear(&ctx);
}

/* TLS-v1.3 KDF (RFC 8446 7.1). Request: hash (0 = SHA-256, 1 = SHA-384),
 * flags (bit 0 psk present, bit 1 dhe present), then be16-prefixed psk, dhe,
 * ClientHello, ServerHello, server Finished, client Finished. The handshake
 * secret comes from tls_key_schedule_handshake_secret, the function the TLS
 * handshake itself uses (so a 64-byte hybrid dhe exercises that path). */
static uint8_t run_tls13_kdf(const uint8_t *in, size_t in_len, size_t *out_len)
{
    static const uint8_t zeros[48];
    static uint8_t early[48], handshake[48], master[48], derived[48], th[48];
    const uint8_t *field[6];
    size_t flen[6], off = 2;
    if (in_len < 2 + 12 || in[0] > 1 || in[1] > 3) return ACVP_STATUS_MALFORMED;
    for (unsigned i = 0; i < 6; i++) {
        if (off + 2 > in_len) return ACVP_STATUS_MALFORMED;
        flen[i] = read_be16(in + off);
        field[i] = in + off + 2;
        off += 2 + flen[i];
        if (off > in_len) return ACVP_STATUS_MALFORMED;
    }
    if (off != in_len) return ACVP_STATUS_MALFORMED;
    uint8_t alg = in[0] ? TLS_HASH_SHA384 : TLS_HASH_SHA256;
    size_t h = in[0] ? 48 : 32;
    const uint8_t *psk = (in[1] & 1) ? field[0] : NULL;
    const uint8_t *dhe = (in[1] & 2) ? field[1] : NULL;
    const uint8_t *const *msg = field + 2;
    const size_t *mlen = flen + 2;
    uint8_t *out = result;
    bool ok = tls_hkdf_extract(alg, NULL, 0, psk ? psk : zeros, psk ? flen[0] : h, early) &&
              tls_key_schedule_handshake_secret(alg, psk, flen[0], dhe, flen[1], handshake);
    tls13_transcript(alg, msg, mlen, 0, th);   /* Transcript-Hash("") */
    ok = ok && tls_derive_secret(alg, handshake, h, "derived", 7, th, h, derived) &&
         tls_hkdf_extract(alg, derived, h, zeros, h, master);
    static const struct { uint8_t secret; uint8_t count; const char *label; } plan[8] = {
        {0, 1, "c e traffic"}, {0, 1, "e exp master"},
        {1, 2, "c hs traffic"}, {1, 2, "s hs traffic"},
        {2, 3, "c ap traffic"}, {2, 3, "s ap traffic"},
        {2, 3, "exp master"}, {2, 4, "res master"},
    };
    const uint8_t *secrets[3] = {early, handshake, master};
    for (unsigned i = 0; i < 8 && ok; i++) {
        tls13_transcript(alg, msg, mlen, plan[i].count, th);
        ok = tls_derive_secret(alg, secrets[plan[i].secret], h, plan[i].label,
                               strlen(plan[i].label), th, h, out);
        out += h;
    }
    tls_secure_memzero(early, sizeof early);
    tls_secure_memzero(handshake, sizeof handshake);
    tls_secure_memzero(master, sizeof master);
    if (!ok) return ACVP_STATUS_INTERNAL;
    *out_len = 8 * h;
    return ACVP_STATUS_OK;
}

static uint8_t dispatch(uint8_t operation, const uint8_t *payload,
                        size_t payload_len, size_t *result_len)
{
    *result_len = 0;
    switch (operation) {
    case ACVP_OP_SHA2_256:
        if (!sha256(payload, payload_len, result)) return ACVP_STATUS_INTERNAL;
        *result_len = 32;
        return ACVP_STATUS_OK;

    case ACVP_OP_HMAC_SHA2_256: {
        struct tls_hmac_context ctx;
        if (payload_len < 4) return ACVP_STATUS_MALFORMED;
        size_t key_len = read_be16(payload);
        size_t mac_len = read_be16(payload + 2);
        if (!key_len || !mac_len || mac_len > 32 ||
            key_len > payload_len - 4) return ACVP_STATUS_MALFORMED;
        const uint8_t *key = payload + 4;
        const uint8_t *message = key + key_len;
        size_t message_len = payload_len - 4 - key_len;
        if (!tls_hmac_context_init(&ctx, TLS_HASH_SHA256, key, key_len))
            return ACVP_STATUS_INTERNAL;
        if (message_len) tls_hmac_update(&ctx, message, message_len);
        tls_hmac_digest(&ctx, result);
        tls_hmac_clear(&ctx);
        *result_len = mac_len;
        return ACVP_STATUS_OK;
    }

    case ACVP_OP_SHA2_256_MCT:
        if (payload_len != 32) return ACVP_STATUS_MALFORMED;
        if (!sha256_mct(payload, result)) return ACVP_STATUS_INTERNAL;
        *result_len = 32;
        return ACVP_STATUS_OK;

    case ACVP_OP_AES_CBC:
        return run_cbc(payload, payload_len, result_len);
    case ACVP_OP_AES_GCM:
        return run_aead(TLS_AES_GCM, payload, payload_len, result_len);
    case ACVP_OP_AES_CCM:
        return run_aead(TLS_AES_CCM, payload, payload_len, result_len);
    case ACVP_OP_PBKDF2_SHA2_256:
        return run_pbkdf2(payload, payload_len, result_len);
    case ACVP_OP_HKDF_SHA2_256:
        return run_hkdf(payload, payload_len, result_len);
    case ACVP_OP_RSA_PSS_SHA2_256_VERIFY:
        return run_rsa_verify(true, payload, payload_len, result_len);
    case ACVP_OP_RSA_PKCS1_SHA2_256_VERIFY:
        return run_rsa_verify(false, payload, payload_len, result_len);

    case ACVP_OP_X25519_PUBLIC:
        if (payload_len != 32) return ACVP_STATUS_MALFORMED;
        if (!tls_x25519_publickey(result, payload, NULL, NULL)) return ACVP_STATUS_INTERNAL;
        *result_len = 32; return ACVP_STATUS_OK;
    case ACVP_OP_X25519_SECRET:
        if (payload_len != 64) return ACVP_STATUS_MALFORMED;
        if (!tls_x25519_secret(result, payload, payload + 32, NULL, NULL))
            return ACVP_STATUS_INTERNAL;
        *result_len = 32; return ACVP_STATUS_OK;
    case ACVP_OP_P256_PUBLIC:
        if (payload_len != 32) return ACVP_STATUS_MALFORMED;
        if (!tls_p256_publickey(result, payload)) return ACVP_STATUS_INTERNAL;
        *result_len = 65; return ACVP_STATUS_OK;
    case ACVP_OP_P256_SECRET:
        if (payload_len != 97) return ACVP_STATUS_MALFORMED;
        if (!tls_p256_secret(result, payload, payload + 32)) return ACVP_STATUS_INTERNAL;
        *result_len = 32; return ACVP_STATUS_OK;
    case ACVP_OP_P256_SIGGEN:
        if (payload_len != 64) return ACVP_STATUS_MALFORMED;
        if (!tls_p256_sign(result, payload + 32, payload)) return ACVP_STATUS_INTERNAL;
        *result_len = 64; return ACVP_STATUS_OK;
    case ACVP_OP_P256_SIGVER:
        if (payload_len != 161) return ACVP_STATUS_MALFORMED;
        result[0] = tls_p256_verify(payload + 97, payload + 65, payload) ? 1 : 0;
        *result_len = 1; return ACVP_STATUS_OK;
    case ACVP_OP_X25519_SSC: {
        uint8_t private_key[32];
        if (payload_len != 32) return ACVP_STATUS_MALFORMED;
        if (!tls_random_bytes_ex(private_key, sizeof(private_key), TLS_RNG_STRENGTH_128) ||
            !tls_x25519_publickey(result, private_key, NULL, NULL) ||
            !tls_x25519_secret(result + 32, private_key, payload, NULL, NULL)) {
            tls_secure_memzero(private_key, sizeof(private_key));
            return ACVP_STATUS_INTERNAL;
        }
        tls_secure_memzero(private_key, sizeof(private_key));
        *result_len = 64; return ACVP_STATUS_OK;
    }
    case ACVP_OP_P256_CDH: {
        uint8_t private_key[32];
        if (payload_len != 65) return ACVP_STATUS_MALFORMED;
        for (uint8_t attempt = 0; attempt < 8; attempt++) {
            if (!tls_random_bytes_ex(private_key, sizeof(private_key), TLS_RNG_STRENGTH_128))
                break;
            if (tls_p256_publickey(result, private_key) &&
                tls_p256_secret(result + 65, private_key, payload)) {
                tls_secure_memzero(private_key, sizeof(private_key));
                *result_len = 97; return ACVP_STATUS_OK;
            }
        }
        tls_secure_memzero(private_key, sizeof(private_key));
        return ACVP_STATUS_INTERNAL;
    }
    case ACVP_OP_P256_SIGGEN_BEGIN:
        if (payload_len) return ACVP_STATUS_MALFORMED;
        p256_signing_key_ready = false;
        tls_secure_memzero(p256_signing_key, sizeof(p256_signing_key));
        for (uint8_t attempt = 0; attempt < 8; attempt++) {
            if (!tls_random_bytes_ex(p256_signing_key, sizeof(p256_signing_key),
                                     TLS_RNG_STRENGTH_128)) break;
            if (tls_p256_publickey(result, p256_signing_key)) {
                p256_signing_key_ready = true;
                *result_len = 65; return ACVP_STATUS_OK;
            }
        }
        tls_secure_memzero(p256_signing_key, sizeof(p256_signing_key));
        return ACVP_STATUS_INTERNAL;
    case ACVP_OP_P256_SIGGEN_ACTIVE:
        if (payload_len != 32 || !p256_signing_key_ready)
            return ACVP_STATUS_MALFORMED;
        if (!tls_p256_sign(result, payload, p256_signing_key))
            return ACVP_STATUS_INTERNAL;
        *result_len = 64; return ACVP_STATUS_OK;

    case ACVP_OP_P384_PUBLIC:
        if (payload_len != 48) return ACVP_STATUS_MALFORMED;
        if (!tls_p384_publickey(result, payload)) return ACVP_STATUS_INTERNAL;
        *result_len = 97; return ACVP_STATUS_OK;
    case ACVP_OP_P384_SECRET:
        if (payload_len != 145) return ACVP_STATUS_MALFORMED;
        if (!tls_p384_secret(result, payload, payload + 48)) return ACVP_STATUS_INTERNAL;
        *result_len = 48; return ACVP_STATUS_OK;
    case ACVP_OP_P384_SIGGEN:
        if (payload_len != 96) return ACVP_STATUS_MALFORMED;
        if (!tls_p384_sign(result, payload + 48, payload)) return ACVP_STATUS_INTERNAL;
        *result_len = 96; return ACVP_STATUS_OK;
    case ACVP_OP_P384_SIGVER:
        if (payload_len != 241) return ACVP_STATUS_MALFORMED;
        result[0] = tls_p384_verify(payload + 145, payload + 97, payload) ? 1 : 0;
        *result_len = 1; return ACVP_STATUS_OK;
    case ACVP_OP_P384_CDH: {
        uint8_t private_key[48];
        if (payload_len != 97) return ACVP_STATUS_MALFORMED;
        for (uint8_t attempt = 0; attempt < 8; attempt++) {
            if (!tls_random_bytes_ex(private_key, sizeof(private_key), TLS_RNG_STRENGTH_128))
                break;
            if (tls_p384_publickey(result, private_key) &&
                tls_p384_secret(result + 97, private_key, payload)) {
                tls_secure_memzero(private_key, sizeof(private_key));
                *result_len = 145; return ACVP_STATUS_OK;
            }
        }
        tls_secure_memzero(private_key, sizeof(private_key));
        return ACVP_STATUS_INTERNAL;
    }
    case ACVP_OP_P384_SIGGEN_BEGIN:
        if (payload_len) return ACVP_STATUS_MALFORMED;
        p384_signing_key_ready = false;
        tls_secure_memzero(p384_signing_key, sizeof(p384_signing_key));
        for (uint8_t attempt = 0; attempt < 8; attempt++) {
            if (!tls_random_bytes_ex(p384_signing_key, sizeof(p384_signing_key),
                                     TLS_RNG_STRENGTH_128)) break;
            if (tls_p384_publickey(result, p384_signing_key)) {
                p384_signing_key_ready = true;
                *result_len = 97; return ACVP_STATUS_OK;
            }
        }
        tls_secure_memzero(p384_signing_key, sizeof(p384_signing_key));
        return ACVP_STATUS_INTERNAL;
    case ACVP_OP_P384_SIGGEN_ACTIVE:
        if (payload_len != 48 || !p384_signing_key_ready)
            return ACVP_STATUS_MALFORMED;
        if (!tls_p384_sign(result, payload, p384_signing_key))
            return ACVP_STATUS_INTERNAL;
        *result_len = 96; return ACVP_STATUS_OK;

    case ACVP_OP_AES_CBC_MCT:
        return run_cbc_mct(payload, payload_len, result_len);

    case ACVP_OP_SHA2_384:
        if (!sha384(payload, payload_len, result)) return ACVP_STATUS_INTERNAL;
        *result_len = 48;
        return ACVP_STATUS_OK;

    case ACVP_OP_SHA2_384_MCT:
        if (payload_len != 48) return ACVP_STATUS_MALFORMED;
        if (!sha384_mct(payload, result)) return ACVP_STATUS_INTERNAL;
        *result_len = 48;
        return ACVP_STATUS_OK;

    case ACVP_OP_HMAC_SHA2_384: {
        struct tls_hmac_context ctx;
        if (payload_len < 4) return ACVP_STATUS_MALFORMED;
        size_t key_len = read_be16(payload);
        size_t mac_len = read_be16(payload + 2);
        if (!key_len || !mac_len || mac_len > 48 ||
            key_len > payload_len - 4) return ACVP_STATUS_MALFORMED;
        const uint8_t *key = payload + 4;
        const uint8_t *message = key + key_len;
        size_t message_len = payload_len - 4 - key_len;
        if (!tls_hmac_context_init(&ctx, TLS_HASH_SHA384, key, key_len))
            return ACVP_STATUS_INTERNAL;
        if (message_len) tls_hmac_update(&ctx, message, message_len);
        tls_hmac_digest(&ctx, result);
        tls_hmac_clear(&ctx);
        *result_len = mac_len;
        return ACVP_STATUS_OK;
    }

    case ACVP_OP_SHA2_512:
        if (!sha512(payload, payload_len, result)) return ACVP_STATUS_INTERNAL;
        *result_len = 64;
        return ACVP_STATUS_OK;

    case ACVP_OP_SHA3_256:
        sha3(256, payload, payload_len, result);
        *result_len = 32;
        return ACVP_STATUS_OK;
    case ACVP_OP_SHA3_512:
        sha3(512, payload, payload_len, result);
        *result_len = 64;
        return ACVP_STATUS_OK;
    case ACVP_OP_SHA3_256_MCT:
        return run_sha3_mct(256, false, payload, payload_len, result_len);
    case ACVP_OP_SHA3_512_MCT:
        return run_sha3_mct(512, false, payload, payload_len, result_len);
    case ACVP_OP_SHA3_256_MCT_ALT:
        return run_sha3_mct(256, true, payload, payload_len, result_len);
    case ACVP_OP_SHA3_512_MCT_ALT:
        return run_sha3_mct(512, true, payload, payload_len, result_len);
    case ACVP_OP_MLKEM_DECAPS:
    case ACVP_OP_MLKEM_EK_CHECK:
    case ACVP_OP_MLKEM_DK_CHECK:
        return run_mlkem(operation, payload, payload_len, result_len);
    case ACVP_OP_TLS13_KDF:
        return run_tls13_kdf(payload, payload_len, result_len);
    case ACVP_OP_MLDSA44_KEYGEN:
    case ACVP_OP_MLDSA44_SIGVER:
    case ACVP_OP_MLDSA44_SIGGEN:
        return run_mldsa(operation, payload, payload_len, result_len);
    case ACVP_OP_SHAKE128:
        return run_shake(true, payload, payload_len, result_len);
    case ACVP_OP_SHAKE256:
        return run_shake(false, payload, payload_len, result_len);

    case ACVP_OP_SHA2_512_MCT:
        if (payload_len != 64) return ACVP_STATUS_MALFORMED;
        if (!sha512_mct(payload, result)) return ACVP_STATUS_INTERNAL;
        *result_len = 64;
        return ACVP_STATUS_OK;

    case ACVP_OP_HMAC_SHA3_256:
    case ACVP_OP_HMAC_SHA3_512: {
        /* Through the generic HMAC front end, so this also covers the
         * SHA-3 hash front-end adapters (B = rate: 136 / 72 bytes). */
        struct tls_hmac_context ctx;
        bool wide = operation == ACVP_OP_HMAC_SHA3_512;
        if (payload_len < 4) return ACVP_STATUS_MALFORMED;
        size_t key_len = read_be16(payload);
        size_t mac_len = read_be16(payload + 2);
        if (!key_len || !mac_len || mac_len > (wide ? 64u : 32u) ||
            key_len > payload_len - 4) return ACVP_STATUS_MALFORMED;
        const uint8_t *key = payload + 4;
        const uint8_t *message = key + key_len;
        size_t message_len = payload_len - 4 - key_len;
        if (!tls_hmac_context_init(&ctx, wide ? TLS_HASH_SHA3_512 : TLS_HASH_SHA3_256,
                                   key, key_len))
            return ACVP_STATUS_INTERNAL;
        if (message_len) tls_hmac_update(&ctx, message, message_len);
        tls_hmac_digest(&ctx, result);
        tls_hmac_clear(&ctx);
        *result_len = mac_len;
        return ACVP_STATUS_OK;
    }

    case ACVP_OP_HMAC_SHA2_512: {
        struct tls_hmac_context ctx;
        if (payload_len < 4) return ACVP_STATUS_MALFORMED;
        size_t key_len = read_be16(payload);
        size_t mac_len = read_be16(payload + 2);
        if (!key_len || !mac_len || mac_len > 64 ||
            key_len > payload_len - 4) return ACVP_STATUS_MALFORMED;
        const uint8_t *key = payload + 4;
        const uint8_t *message = key + key_len;
        size_t message_len = payload_len - 4 - key_len;
        if (!tls_hmac_context_init(&ctx, TLS_HASH_SHA512, key, key_len))
            return ACVP_STATUS_INTERNAL;
        if (message_len) tls_hmac_update(&ctx, message, message_len);
        tls_hmac_digest(&ctx, result);
        tls_hmac_clear(&ctx);
        *result_len = mac_len;
        return ACVP_STATUS_OK;
    }

    default:
        return ACVP_STATUS_UNSUPPORTED;
    }
}

static bool send_response(struct lwip_socket *socket, uint8_t status,
                          uint16_t request_id, size_t result_len)
{
    uint8_t header[HEADER_LEN] = {'A', 'C', 'R', '1', status, 0, 0, 0, 0, 0, 0, 0};
    write_be16(header + 6, request_id);
    write_be32(header + 8, (uint32_t)result_len);
    return write_all(socket, header, sizeof(header)) &&
           (!result_len || write_all(socket, result, result_len));
}

static bool run_service(void)
{
    struct lwip_socket *socket = open_socket(LWIP_SOCKET_TCP, HOST, ACVP_PORT,
                                              NULL, 30000);
    uint8_t header[HEADER_LEN];
    bool ok = socket != NULL;
    check("ACVP host connection", ok);
    while (ok) {
        if (read_exact(socket, header, sizeof(header), 30000) != sizeof(header)) {
            ok = false;
            break;
        }
        if (memcmp(header, "ACV1", 4) || header[5] != 0) {
            ok = false;
            break;
        }
        uint8_t operation = header[4];
        uint16_t request_id = read_be16(header + 6);
        uint32_t payload_len = read_be32(header + 8);
        if (payload_len > sizeof(request)) {
            send_response(socket, ACVP_STATUS_MALFORMED, request_id, 0);
            ok = false;
            break;
        }
        if (payload_len && read_exact(socket, request, payload_len, 30000) != payload_len) {
            ok = false;
            break;
        }
        if (operation == ACVP_OP_STOP) {
            ok = payload_len == 0 && send_response(socket, ACVP_STATUS_OK,
                                                    request_id, 0);
            break;
        }
        size_t result_len = 0;
        uint8_t status = operation_allowed(operation)
            ? dispatch(operation, request, payload_len, &result_len)
            : ACVP_STATUS_UNSUPPORTED;
        if (!send_response(socket, status, request_id, result_len)) {
            ok = false;
            break;
        }
        tls_secure_memzero(request, payload_len);
        tls_secure_memzero(result, sizeof(result));
    }
    close_socket(socket);
    tls_secure_memzero(request, sizeof(request));
    tls_secure_memzero(result, sizeof(result));
    tls_secure_memzero(p256_signing_key, sizeof(p256_signing_key));
    p256_signing_key_ready = false;
    tls_secure_memzero(p384_signing_key, sizeof(p384_signing_key));
    p384_signing_key_ready = false;
    return ok;
}

static bool wait_rng_ready(uint32_t timeout_ms)
{
    uint32_t start = lwip_now_ms();
    while (tls_rng_available_strength() < TLS_RNG_STRENGTH_128) {
        tls_rng_state_t state = tls_rng_status();
        if (state == TLS_RNG_STOPPED || state == TLS_RNG_FAILED ||
            (uint32_t)(lwip_now_ms() - start) >= timeout_ms) return false;
        lwip_service_events();
    }
    return true;
}

int main(void)
{
    if (net_begin("acvp") &&
        check("ACVP RNG readiness", wait_rng_ready(30000u)))
        check("ACVP vector service", run_service());
    return net_end();
}
