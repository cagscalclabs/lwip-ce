/*
 * X25519MLKEM768 and SecP256r1MLKEM768 (draft-ietf-tls-ecdhe-mlkem-05,
 * docs/rfc/) and standalone MLKEM512 / MLKEM768 (draft-ietf-tls-mlkem-11,
 * compliance in docs/tls-specifications.xml) key shares.
 *
 * Only the concatenations and checks live here; ML-KEM is mlkem.c, X25519
 * the contrib library and P-256 p256.s. Every group runs through one
 * implementation driven by a small ROM descriptor (ECDH share length, 0 for
 * a standalone ML-KEM group; which half comes first; ML-KEM parameter set).
 * Nothing is allocated: callers own every buffer (the TLS layer heap-
 * allocates the client state for the life of one handshake).
 */
#include <string.h>
#define TLS_HYBRID_INTERNAL
#include "../includes/hybrid.h"
#include "../includes/hkdf.h"
#include "../includes/bytes.h"
#include "../includes/random.h"
#include "../includes/p256.h"
#include "../contrib/x25519/src/x25519.h"

extern bool tls_mlkem768_keygen_seeded(uint8_t ek[TLS_MLKEM768_EK_LEN],
                                       uint8_t dk[TLS_MLKEM768_DK_LEN], uint8_t seed[64]);

/* RFC 8446 6.2 alert descriptions. */
#define TLS_ALERT_ILLEGAL_PARAMETER 0x2F
#define TLS_ALERT_INTERNAL_ERROR    0x50

/* One ML-KEM parameter set (FIPS 203 Table 3) and its entry points. */
struct mlkem_set {
    uint16_t name;        /* 512 or 768 */
    uint16_t ek_len, ct_len, dk_len;
    uint16_t rng_strength;
    bool (*keygen)(uint8_t *ek, uint8_t *dk);
    bool (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *ek);
    bool (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *dk);
    bool (*check_ek)(const uint8_t *ek);
};

enum { SET_512, SET_768 };

static const struct mlkem_set mlkem_sets[] = {
    [SET_512] = {512, TLS_MLKEM512_EK_LEN, TLS_MLKEM512_CT_LEN, TLS_MLKEM512_DK_LEN,
                 TLS_RNG_STRENGTH_128, tls_mlkem512_keygen, tls_mlkem512_encaps,
                 tls_mlkem512_decaps, tls_mlkem512_check_ek},
    [SET_768] = {768, TLS_MLKEM768_EK_LEN, TLS_MLKEM768_CT_LEN, TLS_MLKEM768_DK_LEN,
                 TLS_RNG_STRENGTH_192, tls_mlkem768_keygen, tls_mlkem768_encaps,
                 tls_mlkem768_decaps, tls_mlkem768_check_ek},
};

struct hybrid_group {
    uint16_t group;
    uint8_t ecdh_len;     /* ECDH public share: 32 (X25519), 65 (P-256), 0 (none) */
    uint8_t mlkem_first;  /* X25519MLKEM768 puts ML-KEM first everywhere */
    uint8_t set;          /* SET_512 / SET_768 */
};

/* Hybrid entries first: tls_hybrid_group_supported() covers exactly those. */
#define HYBRID_GROUP_COUNT 2
static const struct hybrid_group hybrid_groups[] = {
    {TLS_NAMED_GROUP_X25519MLKEM768, 32, 1, SET_768},
    {TLS_NAMED_GROUP_SECP256R1MLKEM768, 65, 0, SET_768},
    /* draft-ietf-tls-mlkem 4.2: the key_exchange is the bare ek / ct. */
    {TLS_NAMED_GROUP_MLKEM768, 0, 1, SET_768},
    {TLS_NAMED_GROUP_MLKEM512, 0, 1, SET_512},
};

static const struct hybrid_group *lookup(uint16_t group)
{
    for (size_t i = 0; i < sizeof hybrid_groups / sizeof hybrid_groups[0]; i++)
        if (hybrid_groups[i].group == group)
            return &hybrid_groups[i];
    return NULL;
}

static const struct mlkem_set *set_of(const struct hybrid_group *g)
{
    return &mlkem_sets[g->set];
}

/* dk = dk_pke || ek || H(ek) || z (FIPS 203 Algorithm 16). */
static size_t ek_offset(const struct mlkem_set *k)
{
    return (size_t)k->dk_len - k->ek_len - 64;
}

static size_t secret_len(const struct hybrid_group *g)
{
    return g->ecdh_len ? TLS_HYBRID_SECRET_LEN : TLS_MLKEM_GROUP_SECRET_LEN;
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
 * at infinity. A standalone ML-KEM group has no ECDH part. */
static bool ecdh(const struct hybrid_group *g, uint8_t ss[32], const uint8_t *priv,
                 const uint8_t *peer)
{
    if (g->ecdh_len == 0)
        return true;
    if (g->ecdh_len == 65)
        return tls_p256_secret(ss, priv, peer);
    return tls_x25519_secret(ss, priv, peer, NULL, NULL);
}

/* Section 4.3: ML-KEM ss || X25519 ss, or ECDH ss || ML-KEM ss for P-256;
 * draft-ietf-tls-mlkem 4.3: the ML-KEM ss alone for a standalone group. */
static void combine(const struct hybrid_group *g, uint8_t secret[TLS_HYBRID_SECRET_LEN],
                    const uint8_t mlkem_ss[32], const uint8_t ecdh_ss[32])
{
    if (g->ecdh_len)
        memmove(secret + (g->mlkem_first ? 32 : 0), ecdh_ss, 32);
    memmove(secret + (g->mlkem_first ? 0 : 32), mlkem_ss, 32);
}

bool tls_kem_group_supported(uint16_t group)
{
    return lookup(group) != NULL;
}

bool tls_hybrid_group_supported(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g != NULL && g < hybrid_groups + HYBRID_GROUP_COUNT;
}

bool tls_mlkem_group_supported(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g != NULL && g->ecdh_len == 0;
}

size_t tls_hybrid_client_share_len(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? (size_t)g->ecdh_len + set_of(g)->ek_len : 0;
}

size_t tls_hybrid_server_share_len(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? (size_t)g->ecdh_len + set_of(g)->ct_len : 0;
}

size_t tls_kem_secret_len(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? secret_len(g) : 0;
}

uint16_t tls_kem_mlkem_set(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? set_of(g)->name : 0;
}

uint16_t tls_kem_rng_strength(uint16_t group)
{
    const struct hybrid_group *g = lookup(group);
    return g ? set_of(g)->rng_strength : TLS_RNG_STRENGTH_192;
}

bool tls_kem_client_keygen(uint16_t group, uint8_t state[TLS_HYBRID_CLIENT_STATE_LEN])
{
    const struct hybrid_group *g = lookup(group);
    uint8_t ek[TLS_MLKEM768_EK_LEN];   /* not kept: it is also inside dk */
    bool ok = false;
    if (g && state) {
        const struct mlkem_set *k = set_of(g);
#ifndef TLS_HYBRID_GROUP_API
        if (k->name == 768)
            ok = tls_mlkem768_keygen_seeded(ek, state, state + k->dk_len);
        else if (k->name == 512)
            ok = tls_mlkem512_keygen_seeded(ek, state, state + k->dk_len);
        else
            ok = k->keygen(ek, state);
#else
        /* Built into a calculator test program (tests/unit/tls_hybrid,
         * tests/profiling/primitives_bench) and linked against lwip.lib,
         * which does not export the seeded keygen. Use the exported
         * randomized keygen and leave the seed slot zeroed: only the Wi-Fi
         * bridge offload reads the seed, and those programs never use it.
         * (A zero seed offloaded by mistake decapsulates to the wrong
         * secret, so the handshake fails closed.) */
        ok = k->keygen(ek, state);
        tls_secure_memzero(state + k->dk_len, 64);
#endif
    }
    tls_secure_memzero(ek, sizeof ek);
    return ok;
}

void tls_hybrid_client_share(uint16_t group, uint8_t *share, const uint8_t *state,
                             const uint8_t *ecdh_public)
{
    const struct hybrid_group *g = lookup(group);
    if (!g || !share || !state || (g->ecdh_len && !ecdh_public))
        return;
    const struct mlkem_set *k = set_of(g);
    /* Section 4.1: ek || X25519 share, or P-256 point || ek;
     * draft-ietf-tls-mlkem 4.2: ek alone. */
    memcpy(share + mlkem_at(g), state + ek_offset(k), k->ek_len);
    if (g->ecdh_len)
        memcpy(share + ecdh_at(g, k->ek_len), ecdh_public, g->ecdh_len);
}

uint8_t tls_hybrid_client_finish(uint16_t group, uint8_t secret[TLS_HYBRID_SECRET_LEN],
                                 const uint8_t *server_share, size_t server_share_len,
                                 const uint8_t *state, const uint8_t *ecdh_private)
{
    const struct hybrid_group *g = lookup(group);
    const struct mlkem_set *k = g ? set_of(g) : NULL;
    if (secret == NULL)
        return TLS_ALERT_INTERNAL_ERROR;
    if (!g || !state || (g->ecdh_len && !ecdh_private))
    {
        tls_secure_memzero(secret, g ? secret_len(g) : TLS_HYBRID_SECRET_LEN);
        return TLS_ALERT_INTERNAL_ERROR;
    }
    /* Section 4.2 (and draft-ietf-tls-mlkem 4.2): the ciphertext length must
     * match the group's parameter set. */
    else if (server_share == NULL ||
             server_share_len != (size_t)g->ecdh_len + k->ct_len)
    {
        tls_secure_memzero(secret, secret_len(g));
        return TLS_ALERT_ILLEGAL_PARAMETER;
    }
    return tls_hybrid_client_finish_parts(group, secret,
        server_share + mlkem_at(g),
        g->ecdh_len ? server_share + ecdh_at(g, k->ct_len) : NULL,
        state, ecdh_private, NULL);
}

uint8_t tls_hybrid_client_finish_parts(uint16_t group, uint8_t secret[TLS_HYBRID_SECRET_LEN],
                                      const uint8_t *kem_ciphertext,
                                      const uint8_t *ecdh_peer,
                                      const uint8_t *state,
                                      const uint8_t *ecdh_private,
                                      const uint8_t *offloaded_mlkem_secret)
{
    const struct hybrid_group *g = lookup(group);
    const struct mlkem_set *k = g ? set_of(g) : NULL;
    uint8_t ss_k[32] = {0}, ss_e[32] = {0};
    uint8_t alert = 0;

    if (!secret)
        return TLS_ALERT_INTERNAL_ERROR;
    if (!g || !state || !kem_ciphertext || (g->ecdh_len && (!ecdh_private || !ecdh_peer)))
        alert = TLS_ALERT_INTERNAL_ERROR;
    else if (g->ecdh_len && !ecdh(g, ss_e, ecdh_private, ecdh_peer))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    else if (offloaded_mlkem_secret)
        memcpy(ss_k, offloaded_mlkem_secret, sizeof ss_k);
    /* A failed bridge job falls back to this FIPS 203 local decapsulation. */
    else if (!k->decaps(ss_k, kem_ciphertext, state))
        alert = TLS_ALERT_INTERNAL_ERROR;
    if (alert)
        tls_secure_memzero(secret, g ? secret_len(g) : TLS_HYBRID_SECRET_LEN);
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
    const struct mlkem_set *k = set_of(g);
    size_t out_len = (size_t)g->ecdh_len + k->ct_len;
    const uint8_t *ek = NULL;
    if (g->ecdh_len && (!ecdh_private || !ecdh_public))
        alert = TLS_ALERT_INTERNAL_ERROR;
    else if (client_share == NULL ||
             client_share_len != (size_t)g->ecdh_len + k->ek_len)
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Section 4.2 (and draft-ietf-tls-mlkem 4.2): FIPS 203 Section 7.2
     * check on the client's ek. */
    else if (!k->check_ek(ek = client_share + mlkem_at(g)))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    else if (!ecdh(g, ss_e, ecdh_private, client_share + ecdh_at(g, k->ek_len)))
        alert = TLS_ALERT_ILLEGAL_PARAMETER;
    /* Fresh 32-byte m from the DRBG on every call (mlkem.c encaps): the
     * randomness, and so the ciphertext, is never reused. */
    else if (!k->encaps(server_share + mlkem_at(g), ss_k, ek))
        alert = TLS_ALERT_INTERNAL_ERROR;
    if (alert) {
        tls_secure_memzero(server_share, out_len);
        tls_secure_memzero(secret, secret_len(g));
    } else {
        combine(g, secret, ss_k, ss_e);
        /* Section 4.2: ct || X25519 share, or P-256 point || ct. */
        if (g->ecdh_len)
            memcpy(server_share + ecdh_at(g, k->ct_len), ecdh_public, g->ecdh_len);
    }
    tls_secure_memzero(ss_k, sizeof ss_k);
    tls_secure_memzero(ss_e, sizeof ss_e);
    return alert;
}

/* ---- per-group API: test and benchmark builds only (see hybrid.h) -------- */

#if defined(TLS_HYBRID_GROUP_API) || defined(TLS_HYBRID_TEST)
bool tls_x25519mlkem768_client_keygen(uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN])
{
    return tls_kem_client_keygen(TLS_NAMED_GROUP_X25519MLKEM768, state);
}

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
#endif /* TLS_HYBRID_GROUP_API || TLS_HYBRID_TEST */

#ifdef TLS_HYBRID_TEST
static bool handshake_secret_derand(uint16_t group, uint8_t *handshake_secret,
                                    uint8_t hash_algorithm, const uint8_t mlkem_ss[32],
                                    const uint8_t ecdh_ss[32])
{
    uint8_t secret[TLS_HYBRID_SECRET_LEN];
    const struct hybrid_group *g = lookup(group);
    combine(g, secret, mlkem_ss, ecdh_ss);
    bool ok = tls_key_schedule_handshake_secret(hash_algorithm, NULL, 0, secret, secret_len(g),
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

bool tls_mlkem_group_handshake_secret_derand(uint16_t group, uint8_t *handshake_secret,
                                             uint8_t hash_algorithm, const uint8_t mlkem_ss[32])
{
    if (!tls_mlkem_group_supported(group))
        return false;
    return handshake_secret_derand(group, handshake_secret, hash_algorithm, mlkem_ss, NULL);
}
#endif
