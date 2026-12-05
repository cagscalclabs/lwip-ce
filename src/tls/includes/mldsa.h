/**
 * @file mldsa.h
 * @author Anthony Cagliano
 * @brief ML-DSA-44 key generation, signing and verification (FIPS 204),
 *        pure ML-DSA only.
 *
 * ML-DSA.KeyGen / Sign / Verify (FIPS 204 Algorithms 1-3) over the internal
 * Algorithms 6-8 for the ML-DSA-44 parameter set (Table 1). HashML-DSA
 * (pre-hash) is not implemented.
 *
 * The message is streamed: init() binds the public key and context string,
 * update() absorbs message bytes any number of times, final() checks the
 * signature. A large message (e.g. a TBSCertificate) therefore never has to
 * be buffered. The caller owns the context (about 210 bytes) and must keep
 * pk valid and unchanged from init() until final() returns.
 *
 * Signing is streamed the same way (sign_init/update/final, with sk in
 * place of pk).
 *
 * Memory: no static buffers. keygen, sign final() and verify final() each
 * take one workspace (tls_mldsa44_workspace_size() bytes) from the lwIP heap
 * for the duration of the call, and wipe and free it before returning (see
 * docs/perf/mldsa44-ram.md). If the heap cannot supply it they fail closed.
 * The public matrix A is never stored; each row is regenerated from rho
 * with SHAKE128 while it is consumed. Those calls are not reentrant (a
 * nested call is refused). init()/update() touch only the caller's context.
 *
 * Every function fails closed: wrong lengths, NULL pointers, a context
 * string over 255 bytes, a non-canonical hint encoding, an out-of-bound z,
 * misuse of the streaming context, or an internal hash failure all give
 * false (reject).
 *
 * Side channels: this is the portable correctness baseline. Verification
 * handles public data only. Key generation and signing handle secrets but
 * are NOT constant time (64-bit `%`, Decompose's division, and the
 * rejection loop's data-dependent exits); do not rely on them where an
 * attacker can time the calculator.
 */

#ifndef tls_mldsa_h
#define tls_mldsa_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sha3.h"

#define TLS_MLDSA44_PK_LEN  1312  /**< 32 + 32k(bitlen(q-1) - d), Table 2 */
#define TLS_MLDSA44_SIG_LEN 2420  /**< lambda/4 + l*32*(1 + bitlen(gamma1-1)) + omega + k, Table 2 */
#define TLS_MLDSA44_SK_LEN  2560  /**< 32+32+64+32((k+l)bitlen(2eta)+dk), Table 2 */
#define TLS_MLDSA44_SEED_LEN 32   /**< xi, Algorithm 6 */
#define TLS_MLDSA_CTX_MAX   255   /**< Algorithm 3, step 1 */

/** @struct Streaming verification state (caller-owned, plain value). */
struct tls_mldsa44_verify_ctx
{
    struct tls_sha3_context mu;   /**< H(tr || M') being absorbed */
    const uint8_t *pk;            /**< caller's public key, read again in final() */
    uint8_t state;                /**< internal: unused / absorbing / failed */
};

/***************************************************************************
 * @brief Starts verifying a pure ML-DSA-44 signature.
 * @param ctx      Context to initialise (any prior content is discarded).
 * @param pk       Public key; must stay valid and unchanged until final().
 * @param pk_len   Must be TLS_MLDSA44_PK_LEN.
 * @param context  Context string (may be NULL if context_len is 0).
 * @param context_len  0..255.
 * @returns false on any bad argument; final() then rejects.
 */
bool tls_mldsa44_verify_init(struct tls_mldsa44_verify_ctx *ctx,
                             const uint8_t *pk, size_t pk_len,
                             const uint8_t *context, size_t context_len);

/***************************************************************************
 * @brief Absorbs the next len bytes of the message.
 * @returns false on misuse (the context is then poisoned: final() rejects).
 */
bool tls_mldsa44_verify_update(struct tls_mldsa44_verify_ctx *ctx,
                               const uint8_t *msg, size_t len);

/***************************************************************************
 * @brief Checks the signature over everything absorbed since init().
 * @param sig_len  Must be TLS_MLDSA44_SIG_LEN.
 * @returns true only for a valid signature. The context is wiped either way.
 */
bool tls_mldsa44_verify_final(struct tls_mldsa44_verify_ctx *ctx,
                              const uint8_t *sig, size_t sig_len);

/***************************************************************************
 * @brief One-shot ML-DSA.Verify(pk, M, sigma, ctx) (FIPS 204 Algorithm 3).
 */
bool tls_mldsa44_verify(const uint8_t *pk, size_t pk_len,
                        const uint8_t *sig, size_t sig_len,
                        const uint8_t *context, size_t context_len,
                        const uint8_t *msg, size_t msg_len);

/***************************************************************************
 * @brief ML-DSA.KeyGen (Algorithm 1): xi from the RNG at 192-bit strength
 *        (Section 3.6.1), then KeyGen_internal.
 * @returns false if the RNG fails; pk and sk are then zeroed.
 */
bool tls_mldsa44_keygen(uint8_t pk[TLS_MLDSA44_PK_LEN],
                        uint8_t sk[TLS_MLDSA44_SK_LEN]);

/***************************************************************************
 * @brief ML-DSA.KeyGen_internal (Algorithm 6) from a 32-byte seed xi.
 *        Storing only xi is a valid way to keep the private key.
 */
bool tls_mldsa44_keygen_internal(uint8_t pk[TLS_MLDSA44_PK_LEN],
                                 uint8_t sk[TLS_MLDSA44_SK_LEN],
                                 const uint8_t xi[TLS_MLDSA44_SEED_LEN]);

/** @struct Streaming signing state (caller-owned, plain value). */
struct tls_mldsa44_sign_ctx
{
    struct tls_sha3_context mu;   /**< H(tr || M') being absorbed */
    const uint8_t *sk;            /**< caller's private key, read again in final() */
    uint8_t state;                /**< internal */
};

/***************************************************************************
 * @brief Starts a hedged pure ML-DSA-44 signature (Algorithm 2).
 * @param sk       Private key; must stay valid and unchanged until final().
 * @param sk_len   Must be TLS_MLDSA44_SK_LEN.
 * @returns false on any bad argument; final() then fails.
 */
bool tls_mldsa44_sign_init(struct tls_mldsa44_sign_ctx *ctx,
                           const uint8_t *sk, size_t sk_len,
                           const uint8_t *context, size_t context_len);

/** Absorbs the next len bytes of the message (false poisons the context). */
bool tls_mldsa44_sign_update(struct tls_mldsa44_sign_ctx *ctx,
                             const uint8_t *msg, size_t len);

/***************************************************************************
 * @brief Produces the signature (rnd from the RNG, 128-bit strength).
 * @returns false on misuse, a malformed sk (s1/s2 coefficient outside
 *          [-eta, eta]) or an RNG failure; sig is then zeroed. The context
 *          is wiped either way.
 */
bool tls_mldsa44_sign_final(struct tls_mldsa44_sign_ctx *ctx,
                            uint8_t sig[TLS_MLDSA44_SIG_LEN]);

/** One-shot hedged ML-DSA.Sign(sk, M, ctx) (Algorithm 2). */
bool tls_mldsa44_sign(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                      const uint8_t *sk, size_t sk_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *context, size_t context_len);

/***************************************************************************
 * @brief One-shot deterministic ML-DSA.Sign(sk, M, ctx): FIPS 204
 *        Algorithm 2 with rnd = 0^32. The same (sk, M, ctx) always gives
 *        the same signature. Prefer the hedged tls_mldsa44_sign(); this
 *        exists for known-answer validation (ACVP sigGen) and for callers
 *        with no usable RNG. Same failure behaviour as tls_mldsa44_sign().
 */
bool tls_mldsa44_sign_deterministic(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                                    const uint8_t *sk, size_t sk_len,
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t *context, size_t context_len);

/** Bytes of heap workspace taken by keygen / sign final / verify final. */
size_t tls_mldsa44_workspace_size(void);

#ifdef TLS_MLDSA_TEST
/* Test-only entry points (host validation, ACVP internal/externalMu and
 * deterministic sigGen). Never in release builds. */

/** ML-DSA.Sign_internal (Algorithm 7) given mu = H(tr || M', 64) and rnd. */
bool tls_mldsa44_sign_mu(uint8_t sig[TLS_MLDSA44_SIG_LEN],
                         const uint8_t sk[TLS_MLDSA44_SK_LEN],
                         const uint8_t mu[64], const uint8_t rnd[32]);

/** ML-DSA.Verify_internal (Algorithm 8) given mu directly (ACVP externalMu). */
bool tls_mldsa44_verify_mu(const uint8_t *pk, size_t pk_len,
                           const uint8_t *sig, size_t sig_len,
                           const uint8_t mu[64]);

/** Streaming init for Verify_internal: M' is the raw message (no ctx prefix). */
bool tls_mldsa44_verify_init_internal(struct tls_mldsa44_verify_ctx *ctx,
                                      const uint8_t *pk, size_t pk_len);
#endif

#endif
