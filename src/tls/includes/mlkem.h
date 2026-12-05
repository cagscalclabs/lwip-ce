/**
 * @file mlkem.h
 * @author Anthony Cagliano
 * @brief ML-KEM-512 and ML-KEM-768 key encapsulation (FIPS 203).
 *
 * Keys and ciphertexts are the FIPS 203 byte encodings. All working state
 * lives in one workspace that each call takes from the lwIP heap and wipes
 * and frees before returning; the public matrix A is never stored, each
 * entry is regenerated from the seed when it is used. None of these
 * functions are reentrant: a call made while another holds the workspace,
 * or one the heap cannot serve, fails (outputs zeroed).
 */

#ifndef tls_mlkem_h
#define tls_mlkem_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TLS_MLKEM512_EK_LEN 800   /**< encapsulation key, 384k + 32 */
#define TLS_MLKEM512_DK_LEN 1632  /**< decapsulation key, 768k + 96 */
#define TLS_MLKEM512_CT_LEN 768   /**< ciphertext, 32(du*k + dv) */
#define TLS_MLKEM512_SS_LEN 32    /**< shared secret */

#define TLS_MLKEM768_EK_LEN 1184  /**< encapsulation key, 384k + 32 */
#define TLS_MLKEM768_DK_LEN 2400  /**< decapsulation key, 768k + 96 */
#define TLS_MLKEM768_CT_LEN 1088  /**< ciphertext, 32(du*k + dv) */
#define TLS_MLKEM768_SS_LEN 32    /**< shared secret */

/* The ML-KEM-512 functions are documented below; the ML-KEM-768 ones behave
 * identically with the 768 sizes (and a 192-bit RBG strength requirement). */

/***************************************************************************
 * @brief ML-KEM.KeyGen (FIPS 203 Algorithm 19), seeds d and z from the RNG.
 * @returns false if the RNG fails (nothing usable is written).
 */
bool tls_mlkem512_keygen(uint8_t ek[TLS_MLKEM512_EK_LEN],
                         uint8_t dk[TLS_MLKEM512_DK_LEN]);
/* TLS keeps the FIPS 203 d || z seed for optional host decapsulation;
 * the expanded dk remains available for local fallback. */
bool tls_mlkem512_keygen_seeded(uint8_t ek[TLS_MLKEM512_EK_LEN],
                                uint8_t dk[TLS_MLKEM512_DK_LEN], uint8_t seed[64]);

/***************************************************************************
 * @brief ML-KEM.Encaps (FIPS 203 Algorithm 20).
 * @returns false if ek fails the Section 7.2 modulus check or the RNG fails;
 *          ct and ss are then zeroed.
 */
bool tls_mlkem512_encaps(uint8_t ct[TLS_MLKEM512_CT_LEN],
                         uint8_t ss[TLS_MLKEM512_SS_LEN],
                         const uint8_t ek[TLS_MLKEM512_EK_LEN]);

/***************************************************************************
 * @brief ML-KEM.Decaps (FIPS 203 Algorithm 21) with implicit rejection.
 * @returns false only if dk fails the Section 7.3 hash check (ss zeroed).
 *          A ciphertext that does not re-encrypt yields the pseudorandom
 *          rejection key J(z || c) and still returns true, as FIPS 203
 *          requires; the choice is made in constant time.
 */
bool tls_mlkem512_decaps(uint8_t ss[TLS_MLKEM512_SS_LEN],
                         const uint8_t ct[TLS_MLKEM512_CT_LEN],
                         const uint8_t dk[TLS_MLKEM512_DK_LEN]);

/** FIPS 203 Section 7.2 encapsulation-key modulus check. */
bool tls_mlkem512_check_ek(const uint8_t ek[TLS_MLKEM512_EK_LEN]);

/** FIPS 203 Section 7.3 decapsulation-key hash check. */
bool tls_mlkem512_check_dk(const uint8_t dk[TLS_MLKEM512_DK_LEN]);

bool tls_mlkem768_keygen(uint8_t ek[TLS_MLKEM768_EK_LEN],
                         uint8_t dk[TLS_MLKEM768_DK_LEN]);
bool tls_mlkem768_encaps(uint8_t ct[TLS_MLKEM768_CT_LEN],
                         uint8_t ss[TLS_MLKEM768_SS_LEN],
                         const uint8_t ek[TLS_MLKEM768_EK_LEN]);
bool tls_mlkem768_decaps(uint8_t ss[TLS_MLKEM768_SS_LEN],
                         const uint8_t ct[TLS_MLKEM768_CT_LEN],
                         const uint8_t dk[TLS_MLKEM768_DK_LEN]);
bool tls_mlkem768_check_ek(const uint8_t ek[TLS_MLKEM768_EK_LEN]);
bool tls_mlkem768_check_dk(const uint8_t dk[TLS_MLKEM768_DK_LEN]);

#ifdef TLS_MLKEM_TEST
/* Deterministic variants for validation only (ACVP keyGen/encapsulation).
 * Compiled solely when TLS_MLKEM_TEST is defined; never in release builds. */
bool tls_mlkem512_keygen_derand(uint8_t ek[TLS_MLKEM512_EK_LEN],
                                uint8_t dk[TLS_MLKEM512_DK_LEN],
                                const uint8_t d[32], const uint8_t z[32]);
bool tls_mlkem512_encaps_derand(uint8_t ct[TLS_MLKEM512_CT_LEN],
                                uint8_t ss[TLS_MLKEM512_SS_LEN],
                                const uint8_t ek[TLS_MLKEM512_EK_LEN],
                                const uint8_t m[32]);
bool tls_mlkem768_keygen_derand(uint8_t ek[TLS_MLKEM768_EK_LEN],
                                uint8_t dk[TLS_MLKEM768_DK_LEN],
                                const uint8_t d[32], const uint8_t z[32]);
bool tls_mlkem768_encaps_derand(uint8_t ct[TLS_MLKEM768_CT_LEN],
                                uint8_t ss[TLS_MLKEM768_SS_LEN],
                                const uint8_t ek[TLS_MLKEM768_EK_LEN],
                                const uint8_t m[32]);
#endif

/** Bytes of heap workspace each ML-KEM call takes (for RAM accounting);
 *  both parameter sets use the same workspace, so both report the same size. */
size_t tls_mlkem512_workspace_size(void);
size_t tls_mlkem768_workspace_size(void);

#endif
