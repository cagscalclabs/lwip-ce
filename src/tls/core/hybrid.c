/*
 * X25519MLKEM768 and SecP256r1MLKEM768 (draft-ietf-tls-ecdhe-mlkem-05,
 * docs/rfc/) key shares.
 *
 * Only the concatenations and checks live here; ML-KEM-768 is mlkem.c, X25519
 * the contrib library and P-256 p256.s. Both groups run through one
 * implementation driven by a small ROM descriptor (ECDH share length and
 * which half comes first). Nothing is allocated: callers own every buffer
 * (the TLS layer heap-allocates the 2400-byte client state for the life of
 * one handshake).
 */
#include <string.h>
#define TLS_HYBRID_INTERNAL
#include "../includes/hybrid.h"
#include "../includes/hkdf.h"
#include "../includes/bytes.h"
#include "../includes/p256.h"
#include "../contrib/x25519/src/x25519.h"

/* RFC 8446 6.2 alert descriptions. */
#define TLS_ALERT_ILLEGAL_PARAMETER 0x2F
#define TLS_ALERT_INTERNAL_ERROR    0x50

#define EK_OFFSET  (TLS_MLKEM768_DK_LEN - TLS_MLKEM768_EK_LEN - 64)  /* dk = dk_pke||ek||H||z */

struct hybrid_group {
    uint16_t group;
    uint8_t ecdh_len;     /* ECDH public share: 32 (X25519) or 65 (P-256) */
    uint8_t mlkem_first;  /* X25519MLKEM768 puts ML-KEM first everywhere */
};

static const struct hybrid_group hybrid_groups[] = {
    {TLS_NAMED_GROUP_X25519MLKEM768, 32, 1},
    {TLS_NAMED_GROUP_SECP256R1MLKEM768, 65, 0},
};

static const struct hybrid_group *lookup(uint16_t group)
{
    for (size_t i = 0; i < sizeof hybrid_groups / sizeof hybrid_groups[0]; i++)
        if (hybrid_groups[i].group == group)
            return &hybrid_groups[i];
    return NULL;
}

/* Offsets of the ML-KEM part and the ECDH part inside a share whose ML-KEM
 * part is mlkem_len bytes. */
static size_t mlkem_at(const struct hybrid_group *g)
{
    return g->mlkem_first ? 0 : g->ecdh_len;
}

static size_t ecdh_at(const struct hybrid_group *g, size_t mlkem_len)
{
    return g->mlkem_first ? mlkem_len : 0;
}

/* RFC 8446 7.4.2 ECDH. X25519 includes the all-zero check; P-256 validates
 * the uncompressed point (prefix, range, on the curve) and rejects the point
 * at infinity. */
static bool ecdh(const struct hybrid_group *g, uint8_t ss[32], const uint8_t *priv,
                 const uint8_t *peer)
{
    if (g->ecdh_len == 65)
        return tls_p256_secret(ss, priv, peer);
    return tls_x25519_secret(ss, priv, peer, NULL, NULL);
}

/* Section 4.3: ML-KEM ss || X25519 ss, or ECDH ss || ML-KEM ss for P-256. */
static void combine(const struct hybrid_group *g, uint8_t secret[TLS_HYBRID_SECRET_LEN],
                    const uint8_t mlkem_ss[32], const uint8_t ecdh_ss[32])
{
    memmove(secret + (g->mlkem_first ? 32 : 0), ecdh_ss, 32);
    memmove(secret + (g->mlkem_first ? 0 : 32), mlkem_ss, 32);
}

bool tls_hybrid_group_supported(uint16_t group)
{
    return lookup(group) != NULL;
}

size_t tls_hybrid_client_share_len(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? (size_t)g->ecdh_len + TLS_MLKEM768_EK_LEN : 0;
}

size_t tls_hybrid_server_share_len(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? (size_t)g->ecdh_len + TLS_MLKEM768_CT_LEN : 0;
}

bool tls_x25519mlkem768_client_keygen(uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN])
{
    uint8_t ek[TLS_MLKEM768_EK_LEN];   /* not kept: it is also inside dk */
    bool ok = state != NULL && tls_mlkem768_keygen(ek, state);
    tls_secure_memzero(ek, sizeof ek);
    return ok;
}

void tls_hybrid_client_share(uint16_t group, uint8_t *share, const uint8_t *state,
                             const uint8_t *ecdh_public)
{
    const struct hybrid_group *g = lookup(group);
    if (!g || !share || !state || !ecdh_public)
        return;
    /* Section 4.1: ek || X25519 share, or P-256 point || ek. */
    memcpy(share + mlkem_at(g), state + EK_OFFSET, TLS_MLKEM768_EK_LEN);
    memcpy(share + ecdh_at(g, TLS_MLKEM768_EK_LEN), ecdh_public, g->ecdh_len);
}

uint8_t tls_hybrid_client_finish(uint16_t group, uint8_t secret[TLS_HYBRID_SECRET_LEN],
                                 const uint8_t *server_share, size_t server_share_len,
                                 const uint8_t *state, const uint8_t *ecdh_private)
{
    const struct hybrid_group *g = lookup(group);
    uint8_t alert = 0, ss_k[32], ss_e[32];
    if (secret == NULL)
        return TLS_ALERT_INTERNAL_ERROR;
    if (!g || !state || !ecdh_private)
        alert = TLS_ALERT_INTERNAL_ERROR;
    /* Section 4.2: the ciphertext length must match the group. */
    else if (server_share == NULL ||
             server_share_len != (size_t)g->ecdh_len + TLS_MLKEM768_CT_LEN)
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Sections 4.2 / 4.3: ECDH with all RFC 8446 validity checks. */
    else if (!ecdh(g, ss_e, ecdh_private, server_share + ecdh_at(g, TLS_MLKEM768_CT_LEN)))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Any other decapsulation failure is internal_error. Decaps fails only
     * on our own dk's hash check; a bad ciphertext yields the implicit-
     * rejection key and the handshake then fails at Finished. */
    else if (!tls_mlkem768_decaps(ss_k, server_share + mlkem_at(g), state))
        alert = TLS_ALERT_INTERNAL_ERROR;
    if (alert)
        tls_secure_memzero(secret, TLS_HYBRID_SECRET_LEN);
    else
        combine(g, secret, ss_k, ss_e);
    tls_secure_memzero(ss_k, sizeof ss_k);
    tls_secure_memzero(ss_e, sizeof ss_e);
    return alert;
}

uint8_t tls_hybrid_server_respond(uint16_t group, uint8_t *server_share,
                                  uint8_t secret[TLS_HYBRID_SECRET_LEN],
                                  const uint8_t *client_share, size_t client_share_len,
                                  const uint8_t *ecdh_private, const uint8_t *ecdh_public)
{
    const struct hybrid_group *g = lookup(group);
    uint8_t alert = 0, ss_k[32], ss_e[32];
    if (!g || server_share == NULL || secret == NULL)
        return TLS_ALERT_INTERNAL_ERROR;
    size_t out_len = (size_t)g->ecdh_len + TLS_MLKEM768_CT_LEN;
    const uint8_t *ek = NULL;
    if (!ecdh_private || !ecdh_public)
        alert = TLS_ALERT_INTERNAL_ERROR;
    else if (client_share == NULL ||
             client_share_len != (size_t)g->ecdh_len + TLS_MLKEM768_EK_LEN)
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Section 4.2: FIPS 203 Section 7.2 check on the client's ek. */
    else if (!tls_mlkem768_check_ek(ek = client_share + mlkem_at(g)))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    else if (!ecdh(g, ss_e, ecdh_private, client_share + ecdh_at(g, TLS_MLKEM768_EK_LEN)))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    else if (!tls_mlkem768_encaps(server_share + mlkem_at(g), ss_k, ek))
        alert = TLS_ALERT_INTERNAL_ERROR;
    if (alert) {
        tls_secure_memzero(server_share, out_len);
        tls_secure_memzero(secret, TLS_HYBRID_SECRET_LEN);
    } else {
        combine(g, secret, ss_k, ss_e);
        /* Section 4.2: ct || X25519 share, or P-256 point || ct. */
        memcpy(server_share + ecdh_at(g, TLS_MLKEM768_CT_LEN), ecdh_public, g->ecdh_len);
    }
    tls_secure_memzero(ss_k, sizeof ss_k);
    tls_secure_memzero(ss_e, sizeof ss_e);
    return alert;
}

/* ---- per-group exported API ---------------------------------------------- */

void tls_x25519mlkem768_client_share(uint8_t share[TLS_X25519MLKEM768_CLIENT_SHARE_LEN],
                                     const uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN],
                                     const uint8_t x25519_public[32])
{
    tls_hybrid_client_share(TLS_NAMED_GROUP_X25519MLKEM768, share, state, x25519_public);
}

uint8_t tls_x25519mlkem768_client_finish(uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                                         const uint8_t *server_share, size_t server_share_len,
                                         const uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN],
                                         const uint8_t x25519_private[32])
{
    return tls_hybrid_client_finish(TLS_NAMED_GROUP_X25519MLKEM768, secret, server_share,
                                    server_share_len, state, x25519_private);
}

uint8_t tls_x25519mlkem768_server_respond(uint8_t server_share[TLS_X25519MLKEM768_SERVER_SHARE_LEN],
                                          uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                                          const uint8_t *client_share, size_t client_share_len,
                                          const uint8_t x25519_private[32],
                                          const uint8_t x25519_public[32])
{
    return tls_hybrid_server_respond(TLS_NAMED_GROUP_X25519MLKEM768, server_share, secret,
                                     client_share, client_share_len, x25519_private,
                                     x25519_public);
}

void tls_secp256r1mlkem768_client_share(uint8_t share[TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN],
                                        const uint8_t state[TLS_SECP256R1MLKEM768_CLIENT_STATE_LEN],
                                        const uint8_t p256_public[65])
{
    tls_hybrid_client_share(TLS_NAMED_GROUP_SECP256R1MLKEM768, share, state, p256_public);
}

uint8_t tls_secp256r1mlkem768_client_finish(uint8_t secret[TLS_SECP256R1MLKEM768_SECRET_LEN],
                                            const uint8_t *server_share, size_t server_share_len,
                                            const uint8_t state[TLS_SECP256R1MLKEM768_CLIENT_STATE_LEN],
                                            const uint8_t p256_private[32])
{
    return tls_hybrid_client_finish(TLS_NAMED_GROUP_SECP256R1MLKEM768, secret, server_share,
                                    server_share_len, state, p256_private);
}

uint8_t tls_secp256r1mlkem768_server_respond(uint8_t server_share[TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN],
                                             uint8_t secret[TLS_SECP256R1MLKEM768_SECRET_LEN],
                                             const uint8_t *client_share, size_t client_share_len,
                                             const uint8_t p256_private[32],
                                             const uint8_t p256_public[65])
{
    return tls_hybrid_server_respond(TLS_NAMED_GROUP_SECP256R1MLKEM768, server_share, secret,
                                     client_share, client_share_len, p256_private, p256_public);
}

#ifdef TLS_HYBRID_TEST
static bool handshake_secret_derand(uint16_t group, uint8_t *handshake_secret,
                                    uint8_t hash_algorithm, const uint8_t mlkem_ss[32],
                                    const uint8_t ecdh_ss[32])
{
    uint8_t secret[TLS_HYBRID_SECRET_LEN];
    combine(lookup(group), secret, mlkem_ss, ecdh_ss);
    bool ok = tls_key_schedule_handshake_secret(hash_algorithm, NULL, 0, secret, sizeof secret,
                                                handshake_secret);
    tls_secure_memzero(secret, sizeof secret);
    return ok;
}

bool tls_x25519mlkem768_handshake_secret_derand(uint8_t *handshake_secret, uint8_t hash_algorithm,
                                                const uint8_t mlkem_ss[32],
                                                const uint8_t x25519_ss[32])
{
    return handshake_secret_derand(TLS_NAMED_GROUP_X25519MLKEM768, handshake_secret,
                                   hash_algorithm, mlkem_ss, x25519_ss);
}

bool tls_secp256r1mlkem768_handshake_secret_derand(uint8_t *handshake_secret, uint8_t hash_algorithm,
                                                   const uint8_t ecdh_ss[32],
                                                   const uint8_t mlkem_ss[32])
{
    return handshake_secret_derand(TLS_NAMED_GROUP_SECP256R1MLKEM768, handshake_secret,
                                   hash_algorithm, mlkem_ss, ecdh_ss);
}
#endif
