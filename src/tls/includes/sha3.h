/**
 * @file sha3.h
 * @author Anthony Cagliano
 * @brief Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202).
 *
 * All four functions share one sponge context. SHA3-256/SHA3-512 follow the
 * init/update/digest shape of the SHA-2 API in hash.h. SHAKE128/SHAKE256
 * are XOFs: absorb with update as many times as needed, then call squeeze
 * repeatedly. Squeezing in several calls returns exactly the same byte
 * stream as one large squeeze (ML-KEM's SampleNTT relies on this).
 */

#ifndef tls_sha3_h
#define tls_sha3_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Keccak-f[1600] state width in bytes (b = 1600 bits). */
#define TLS_KECCAK_STATE_LEN 200

#define TLS_SHA3_256_DIGEST_LEN 32
#define TLS_SHA3_256_RATE       136 /**< r = 1600 - 2*256 bits */
#define TLS_SHA3_512_DIGEST_LEN 64
#define TLS_SHA3_512_RATE       72  /**< r = 1600 - 2*512 bits */
#define TLS_SHAKE128_RATE       168 /**< r = 1600 - 2*128 bits */
#define TLS_SHAKE256_RATE       136 /**< r = 1600 - 2*256 bits */

/** @struct Sponge state shared by SHA3-256/512 and SHAKE128/256.
 *
 * state is the FIPS 202 byte string S (lane A[x,y] at offset 8*(x+5y),
 * least significant byte first). A plain value type: copying it forks the
 * hash, as with tls_hash_context_copy. */
struct tls_sha3_context
{
    uint8_t state[TLS_KECCAK_STATE_LEN];
    uint8_t rate;      /**< r/8, bytes absorbed/squeezed per permutation */
    uint8_t pos;       /**< byte position within the current rate block */
    uint8_t dsbyte;    /**< domain bits + first pad bit: 0x06 SHA3, 0x1F SHAKE */
    uint8_t squeezing; /**< non-zero once padded; further absorb is refused */
};

/***************************************************************************
 * @brief Keccak-f[1600] permutation (24 rounds of Keccak-p[1600]) in place.
 * @param state     200-byte state.
 * @note Runs from the 0xE30800 fast-RAM overlay; not reentrant and must not
 *       overlap another overlay user (SHA-2, AES, X25519, P-256, RSA).
 */
void tls_keccak_f1600(uint8_t state[TLS_KECCAK_STATE_LEN]);

/** Generic sponge. rate in bytes (1..199), dsbyte = suffix bits | pad bit. */
bool tls_keccak_init(struct tls_sha3_context *ctx, uint8_t rate, uint8_t dsbyte);
bool tls_keccak_absorb(struct tls_sha3_context *ctx, const uint8_t *data, size_t len);
bool tls_keccak_squeeze(struct tls_sha3_context *ctx, uint8_t *out, size_t len);

/* Every function below returns false on misuse instead of acting on it:
 * a NULL or uninitialised context, a NULL buffer with a non-zero length,
 * or (update) absorbing more input after squeeze/digest has started. */

/** SHA3-256: init, update, and digest. */
bool tls_sha3_256_init(struct tls_sha3_context *ctx);
bool tls_sha3_256_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len);
bool tls_sha3_256_digest(struct tls_sha3_context *ctx, uint8_t *digest);

/** SHA3-512: init, update, and digest. */
bool tls_sha3_512_init(struct tls_sha3_context *ctx);
bool tls_sha3_512_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len);
bool tls_sha3_512_digest(struct tls_sha3_context *ctx, uint8_t *digest);

/** SHAKE128: init, update (absorb, any number of times), squeeze (any number of times). */
bool tls_shake128_init(struct tls_sha3_context *ctx);
bool tls_shake128_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len);
bool tls_shake128_squeeze(struct tls_sha3_context *ctx, uint8_t *out, size_t len);

/** SHAKE256: init, update (absorb, any number of times), squeeze (any number of times). */
bool tls_shake256_init(struct tls_sha3_context *ctx);
bool tls_shake256_update(struct tls_sha3_context *ctx, const uint8_t *data, size_t len);
bool tls_shake256_squeeze(struct tls_sha3_context *ctx, uint8_t *out, size_t len);

/***************************************************************************
 * @brief Securely clears a SHA-3/SHAKE context. May be NULL.
 */
void tls_sha3_clear(struct tls_sha3_context *ctx);

#endif
