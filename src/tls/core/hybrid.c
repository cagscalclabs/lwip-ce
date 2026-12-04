/*
 * X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem-05, docs/rfc/) key shares.
 *
 * Only the concatenations and checks live here; ML-KEM-768 is mlkem.c and
 * X25519 the contrib library. Nothing is allocated: callers own every buffer
 * (the TLS layer heap-allocates the 2400-byte client state for the life of
 * one handshake).
 */
#include <string.h>
#include "../includes/hybrid.h"
#include "../includes/hkdf.h"
#include "../includes/bytes.h"
#include "../contrib/x25519/src/x25519.h"

/* RFC 8446 6.2 alert descriptions. */
#define TLS_ALERT_ILLEGAL_PARAMETER 0x2F
#define TLS_ALERT_INTERNAL_ERROR    0x50

#define EK_OFFSET  (TLS_MLKEM768_DK_LEN - TLS_MLKEM768_EK_LEN - 64)  /* dk = dk_pke||ek||H||z */

/* Section 4.3: ML-KEM shared secret first, then X25519. */
static void combine(uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                    const uint8_t mlkem_ss[32], const uint8_t x25519_ss[32])
{
    memmove(secret + 32, x25519_ss, 32);
    memmove(secret, mlkem_ss, 32);
}

bool tls_x25519mlkem768_client_keygen(uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN])
{
    uint8_t ek[TLS_MLKEM768_EK_LEN];   /* not kept: it is also inside dk */
    bool ok = state != NULL && tls_mlkem768_keygen(ek, state);
    tls_secure_memzero(ek, sizeof ek);
    return ok;
}

void tls_x25519mlkem768_client_share(uint8_t share[TLS_X25519MLKEM768_CLIENT_SHARE_LEN],
                                     const uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN],
                                     const uint8_t x25519_public[32])
{
    /* Section 4.1: ek || X25519 share. */
    memcpy(share, state + EK_OFFSET, TLS_MLKEM768_EK_LEN);
    memcpy(share + TLS_MLKEM768_EK_LEN, x25519_public, 32);
}

uint8_t tls_x25519mlkem768_client_finish(uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                                         const uint8_t *server_share, size_t server_share_len,
                                         const uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN],
                                         const uint8_t x25519_private[32])
{
    uint8_t alert = 0, ss_k[32], ss_x[32];
    if (secret == NULL)
        return TLS_ALERT_INTERNAL_ERROR;
    /* Section 4.2: the ciphertext length must match the group. */
    if (server_share == NULL || server_share_len != TLS_X25519MLKEM768_SERVER_SHARE_LEN)
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Section 4.3 / RFC 8446 7.4.2: X25519 including the all-zero check
     * (tls_x25519_secret rejects an all-zero result). */
    else if (!tls_x25519_secret(ss_x, x25519_private,
                                server_share + TLS_MLKEM768_CT_LEN, NULL, NULL))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Any other decapsulation failure is internal_error. Decaps fails only
     * on our own dk's hash check; a bad ciphertext yields the implicit-
     * rejection key and the handshake then fails at Finished. */
    else if (!tls_mlkem768_decaps(ss_k, server_share, state))
        alert = TLS_ALERT_INTERNAL_ERROR;
    if (alert)
        tls_secure_memzero(secret, TLS_X25519MLKEM768_SECRET_LEN);
    else
        combine(secret, ss_k, ss_x);
    tls_secure_memzero(ss_k, sizeof ss_k);
    tls_secure_memzero(ss_x, sizeof ss_x);
    return alert;
}

uint8_t tls_x25519mlkem768_server_respond(uint8_t server_share[TLS_X25519MLKEM768_SERVER_SHARE_LEN],
                                          uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                                          const uint8_t *client_share, size_t client_share_len,
                                          const uint8_t x25519_private[32],
                                          const uint8_t x25519_public[32])
{
    uint8_t alert = 0, ss_k[32], ss_x[32];
    if (server_share == NULL || secret == NULL)
        return TLS_ALERT_INTERNAL_ERROR;
    if (client_share == NULL || client_share_len != TLS_X25519MLKEM768_CLIENT_SHARE_LEN)
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Section 4.2: FIPS 203 Section 7.2 check on the client's ek. */
    else if (!tls_mlkem768_check_ek(client_share))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    else if (!tls_x25519_secret(ss_x, x25519_private,
                                client_share + TLS_MLKEM768_EK_LEN, NULL, NULL))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    else if (!tls_mlkem768_encaps(server_share, ss_k, client_share))
        alert = TLS_ALERT_INTERNAL_ERROR;
    if (alert) {
        tls_secure_memzero(server_share, TLS_X25519MLKEM768_SERVER_SHARE_LEN);
        tls_secure_memzero(secret, TLS_X25519MLKEM768_SECRET_LEN);
    } else {
        combine(secret, ss_k, ss_x);
    }
    tls_secure_memzero(ss_k, sizeof ss_k);
    tls_secure_memzero(ss_x, sizeof ss_x);
    if (alert)
        return alert;
    /* Section 4.2: ct || X25519 share. */
    memcpy(server_share + TLS_MLKEM768_CT_LEN, x25519_public, 32);
    return 0;
}

#ifdef TLS_HYBRID_TEST
bool tls_x25519mlkem768_handshake_secret_derand(uint8_t *handshake_secret, uint8_t hash_algorithm,
                                                const uint8_t mlkem_ss[32],
                                                const uint8_t x25519_ss[32])
{
    uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN];
    combine(secret, mlkem_ss, x25519_ss);
    bool ok = tls_key_schedule_handshake_secret(hash_algorithm, NULL, 0, secret, sizeof secret,
                                                handshake_secret);
    tls_secure_memzero(secret, sizeof secret);
    return ok;
}
#endif
