#ifndef TLS_ACCEL_H
#define TLS_ACCEL_H


#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum
{
    TLS_ACCEL_UNAVAILABLE, /* not done: outputs are untouched */
    TLS_ACCEL_OK,
    TLS_ACCEL_REJECTED /* the inputs are invalid, or the signature is */
} tls_accel_t;

typedef struct
{
    uint8_t mode; /* ARMACCEL_AES_* */
    uint8_t key_len;
    const uint8_t *key;
    uint8_t *iv;             /* CBC IV or counter block; advanced */
    const uint8_t *hash_key; /* GHASH only */
    uint8_t *mac;            /* GHASH and CCM; updated */
} tls_accel_aes_t;

/* A piece of a message. */
typedef struct
{
    uint8_t *data;
    size_t len;
} tls_accel_part_t;

#define TLS_ACCEL_PARTS 12 /* the most pieces one call takes */

/* One TLS record under AES-GCM. */
typedef struct
{
    const uint8_t *key;
    const uint8_t *nonce; /* 12 bytes */
    const uint8_t *aad;
    uint8_t key_len;
    uint8_t aad_len;
} tls_accel_record_t;

#if defined(__ez80__) && !defined(LWIP_NO_ARMACCEL)

/* These take whole blocks off the front of the data, and say how many bytes they did. */
size_t tls_accel_sha256(uint32_t state[8], const uint8_t *data, size_t len);
size_t tls_accel_sha512(uint64_t state[8], const uint8_t *data, size_t len);
size_t tls_accel_keccak(uint8_t state[200], uint8_t rate, const uint8_t *data, size_t len);
/* False when the coprocessor failed while it returned data: `out`, which can be `in`, is damaged. */
bool tls_accel_aes(const tls_accel_aes_t *aes, const uint8_t *in, uint8_t *out, size_t len, size_t *done);

/* The longest text that tls_accel_gcm_open() and _seal() take, or 0 when they are not available. */
size_t tls_accel_gcm_max(size_t aad_len);
/* Decrypts the pieces in place. The coprocessor checks the tag first: REJECTED means that it was wrong, or that the
 * pieces are damaged. */
tls_accel_t tls_accel_gcm_open(const tls_accel_record_t *record, const tls_accel_part_t *parts, uint8_t count,
                               const uint8_t tag[16]);
/* REJECTED means that out, which can hold the pieces, is damaged. */
tls_accel_t tls_accel_gcm_seal(const tls_accel_record_t *record, const tls_accel_part_t *parts, uint8_t count,
                               uint8_t *out, uint8_t tag[16]);

/* ARMACCEL_AES_GCM_DECRYPT or _CCM_DECRYPT on the first len bytes of the pieces, in place. len is a multiple of 16, and
 * at most ARMACCEL_AES_MAX. The result has not been verified. REJECTED means that the pieces are damaged. */
tls_accel_t tls_accel_aes_parts(const tls_accel_aes_t *aes, const tls_accel_part_t *parts, uint8_t count, size_t len);

/* Returns how many of the PBKDF2 rounds it did. */
size_t tls_accel_pbkdf2(uint8_t algorithm, const uint8_t *password, size_t password_len, uint8_t *u, uint8_t *total,
                        size_t digest_len, size_t rounds);
/* UNAVAILABLE leaves base as it was; REJECTED means base is invalid or damaged. */
tls_accel_t tls_accel_rsa(uint8_t *base, size_t len, const uint8_t exponent[3], const uint8_t *modulus);

tls_accel_t tls_accel_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t *point);
/* curve_len is 32 for P-256 and 48 for P-384. */
tls_accel_t tls_accel_ec_public(uint8_t curve_len, uint8_t *pub, const uint8_t *priv);
tls_accel_t tls_accel_ec_secret(uint8_t curve_len, uint8_t *secret, const uint8_t *priv, const uint8_t *peer);
tls_accel_t tls_accel_ec_sign(uint8_t curve_len, uint8_t *sig, const uint8_t *hash, const uint8_t *priv);
tls_accel_t tls_accel_ec_verify(uint8_t curve_len, const uint8_t *sig, const uint8_t *hash, const uint8_t *pub);

/* k is 2 for ML-KEM-512 and 3 for ML-KEM-768. */
tls_accel_t tls_accel_mlkem_keygen(uint8_t k, uint8_t *ek, uint8_t *dk, const uint8_t *d, const uint8_t *z);
tls_accel_t tls_accel_mlkem_encaps(uint8_t k, uint8_t *ct, uint8_t *ss, const uint8_t *ek, const uint8_t *m);
tls_accel_t tls_accel_mlkem_decaps(uint8_t k, uint8_t *ss, const uint8_t *ct, const uint8_t *dk);
tls_accel_t tls_accel_mldsa44_keygen(uint8_t *pk, uint8_t *sk, const uint8_t *xi);
tls_accel_t tls_accel_mldsa44_sign(uint8_t *sig, const uint8_t *sk, const uint8_t *mu, const uint8_t *rnd);
tls_accel_t tls_accel_mldsa44_verify(const uint8_t *pk, const uint8_t *sig, const uint8_t *mu);

#else

#define tls_accel_sha512(state, data, len) ((size_t)0)
#define tls_accel_keccak(state, rate, data, len) ((size_t)0)
#define tls_accel_aes(aes, in, out, len, done) ((void)(aes), *(done) = 0, true)
#define tls_accel_gcm_max(aad_len) ((size_t)0)
#define tls_accel_gcm_open(record, parts, count, tag) ((void)(record), (void)(parts), TLS_ACCEL_UNAVAILABLE)
#define tls_accel_gcm_seal(record, parts, count, out, tag) ((void)(record), (void)(parts), TLS_ACCEL_UNAVAILABLE)
#define tls_accel_aes_parts(aes, parts, count, len) ((void)(aes), TLS_ACCEL_UNAVAILABLE)
#define tls_accel_pbkdf2(algorithm, password, password_len, u, total, digest_len, rounds) ((size_t)0)
#define tls_accel_rsa(base, len, exponent, modulus) ((void)(exponent), TLS_ACCEL_UNAVAILABLE)
#define tls_accel_ec_public(curve_len, pub, priv) TLS_ACCEL_UNAVAILABLE
#define tls_accel_ec_secret(curve_len, secret, priv, peer) TLS_ACCEL_UNAVAILABLE
#define tls_accel_ec_sign(curve_len, sig, hash, priv) TLS_ACCEL_UNAVAILABLE
#define tls_accel_ec_verify(curve_len, sig, hash, pub) TLS_ACCEL_UNAVAILABLE
#define tls_accel_mlkem_keygen(k, ek, dk, d, z) TLS_ACCEL_UNAVAILABLE
#define tls_accel_mlkem_encaps(k, ct, ss, ek, m) TLS_ACCEL_UNAVAILABLE
#define tls_accel_mlkem_decaps(k, ss, ct, dk) TLS_ACCEL_UNAVAILABLE
#define tls_accel_mldsa44_keygen(pk, sk, xi) TLS_ACCEL_UNAVAILABLE
#define tls_accel_mldsa44_sign(sig, sk, mu, rnd) TLS_ACCEL_UNAVAILABLE
#define tls_accel_mldsa44_verify(pk, sig, mu) TLS_ACCEL_UNAVAILABLE

#endif
#endif
