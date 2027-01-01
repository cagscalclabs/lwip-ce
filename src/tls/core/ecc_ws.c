/*
 * Heap workspace for the P-256 and P-384 engines (primitives/p256.s,
 * primitives/p384.s).
 *
 * The engines' large point and scalar arrays are not static: their labels
 * are offsets into one workspace that each public call takes with
 * tls_crypto_ws_acquire (zeroed; the handshake's reserved block or the lwIP
 * heap) and wipes and returns before it returns.
 * _tls_ecc_ws holds the block's base while a call is in progress; the asm
 * adds it to every workspace offset it loads. The small routine state and the
 * Montgomery-multiply working set stay in BSS (the crypto-scratch overlay) or
 * fast RAM, so the field arithmetic itself is unchanged.
 *
 * One call at a time: a call made while another holds the workspace is
 * refused (returns false), as is a call the heap cannot serve. Either way
 * the engine never runs, so a caller sees the same failure as for bad input.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../includes/accel.h"
#include "../includes/p256.h"
#include "../includes/p384.h"
#include "../includes/mlkem.h"
#include "../includes/rsa.h"
#include "../includes/scratch.h"

/* Read by the asm (see the pfx_ws* helpers in share/ecc_curve.inc). */
uint8_t *tls_ecc_ws;

/* Workspace sizes, from the layouts in the asm. */
extern const uint24_t tls_p256_ws_len;
extern const uint24_t tls_p384_ws_len;

bool tls_p256_publickey_core(uint8_t pub[65], const uint8_t priv[32]);
bool tls_p256_secret_core(uint8_t ss[32], const uint8_t priv[32], const uint8_t peer[65]);
bool tls_p256_sign_core(uint8_t sig[64], const uint8_t hash[32], const uint8_t priv[32]);
bool tls_p256_verify_core(const uint8_t sig[64], const uint8_t hash[32], const uint8_t pub[65]);
bool tls_p384_publickey_core(uint8_t pub[97], const uint8_t priv[48]);
bool tls_p384_secret_core(uint8_t ss[48], const uint8_t priv[48], const uint8_t peer[97]);
bool tls_p384_sign_core(uint8_t sig[96], const uint8_t hash[48], const uint8_t priv[48]);
bool tls_p384_verify_core(const uint8_t sig[96], const uint8_t hash[48], const uint8_t pub[97]);

/* Takes and zeroes the workspace; false if it is held or unavailable. */
static bool ecc_ws_acquire(size_t len)
{
    if (tls_ecc_ws != NULL)
        return false;
    tls_ecc_ws = tls_crypto_ws_acquire(len);
    return tls_ecc_ws != NULL;
}

/* Wipes and frees the workspace. */
static void ecc_ws_release(size_t len)
{
    tls_crypto_ws_release(tls_ecc_ws, len);
    tls_ecc_ws = NULL;
}

/* The block a TLS handshake reserves: big enough for any one of its crypto
 * calls (ECDH, ECDSA, ML-KEM, RSA powmod), which run one at a time. */
size_t tls_crypto_ws_handshake_size(void)
{
    size_t n = 2u * RSA_MODULUS_MAX_SUPPORTED;

    if (tls_p256_ws_len > n)
        n = tls_p256_ws_len;
    if (tls_p384_ws_len > n)
        n = tls_p384_ws_len;
    if (tls_mlkem512_workspace_size() > n)
        n = tls_mlkem512_workspace_size();
    if (tls_mlkem768_workspace_size() > n)
        n = tls_mlkem768_workspace_size();
    return n;
}

#define ECC_WS_CALL(len, accel, call)   \
    do {                                \
        tls_accel_t done_ = (accel);    \
        if (done_ != TLS_ACCEL_UNAVAILABLE) \
            return done_ == TLS_ACCEL_OK; \
        bool ok_ = ecc_ws_acquire(len); \
        if (ok_) {                      \
            ok_ = (call);               \
            ecc_ws_release(len);        \
        }                               \
        return ok_;                     \
    } while (0)

bool tls_p256_publickey(uint8_t pub[65], const uint8_t priv[32])
{
    ECC_WS_CALL(tls_p256_ws_len, tls_accel_ec_public(32, pub, priv), tls_p256_publickey_core(pub, priv));
}

bool tls_p256_secret(uint8_t ss[32], const uint8_t priv[32], const uint8_t peer[65])
{
    ECC_WS_CALL(tls_p256_ws_len, tls_accel_ec_secret(32, ss, priv, peer), tls_p256_secret_core(ss, priv, peer));
}

bool tls_p256_sign(uint8_t sig[64], const uint8_t hash[32], const uint8_t priv[32])
{
    ECC_WS_CALL(tls_p256_ws_len, tls_accel_ec_sign(32, sig, hash, priv), tls_p256_sign_core(sig, hash, priv));
}

bool tls_p256_verify(const uint8_t sig[64], const uint8_t hash[32], const uint8_t pub[65])
{
    ECC_WS_CALL(tls_p256_ws_len, tls_accel_ec_verify(32, sig, hash, pub), tls_p256_verify_core(sig, hash, pub));
}

/* The P-384 public key and signature use fixed-base tables here, which beats the coprocessor. */
bool tls_p384_publickey(uint8_t pub[97], const uint8_t priv[48])
{
    ECC_WS_CALL(tls_p384_ws_len, TLS_ACCEL_UNAVAILABLE, tls_p384_publickey_core(pub, priv));
}

bool tls_p384_secret(uint8_t ss[48], const uint8_t priv[48], const uint8_t peer[97])
{
    ECC_WS_CALL(tls_p384_ws_len, tls_accel_ec_secret(48, ss, priv, peer), tls_p384_secret_core(ss, priv, peer));
}

bool tls_p384_sign(uint8_t sig[96], const uint8_t hash[48], const uint8_t priv[48])
{
    ECC_WS_CALL(tls_p384_ws_len, TLS_ACCEL_UNAVAILABLE, tls_p384_sign_core(sig, hash, priv));
}

bool tls_p384_verify(const uint8_t sig[96], const uint8_t hash[48], const uint8_t pub[97])
{
    ECC_WS_CALL(tls_p384_ws_len, tls_accel_ec_verify(48, sig, hash, pub), tls_p384_verify_core(sig, hash, pub));
}
