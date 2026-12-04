/* Standalone MLKEM512 (0x0200) and MLKEM768 (0x0201) key shares and key
 * schedule (draft-ietf-tls-mlkem-11) against the real hybrid.c, mlkem.c,
 * sha3.c, hkdf.c, hmac.c and hash.c.
 * argv: expected handshake secrets (hex) from run.py for the fixed 32-byte
 * ML-KEM test secret: SHA-256, then SHA-384 (RFC 8446 7.1, no PSK). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define TLS_HYBRID_INTERNAL
#include "../../../src/tls/includes/hybrid.h"
#include "../../../src/tls/includes/hkdf.h"
#include "../../../src/tls/includes/hash.h"
#include "../../../src/tls/includes/random.h"

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
#define IP 0x2F  /* illegal_parameter */
#define IE 0x50  /* internal_error */
#define ROUNDTRIPS 25

static void unhex(uint8_t *o, const char *h)
{
    for (size_t i = 0; h[2 * i]; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; }
}

/* Buffers carry a sentinel tail so an overrun past the exact length shows. */
#define TAIL 16
static uint8_t state[TLS_HYBRID_CLIENT_STATE_LEN];
static uint8_t cshare[TLS_HYBRID_CLIENT_SHARE_MAX + TAIL], sshare[TLS_HYBRID_SERVER_SHARE_MAX + TAIL];
static uint8_t sshare2[TLS_HYBRID_SERVER_SHARE_MAX];
static uint8_t csec[64], ssec[64], ssec2[64];

static bool tail_ok(const uint8_t *p, size_t from, size_t to)
{
    for (size_t i = from; i < to; i++) if (p[i] != 0xA5) return false;
    return true;
}

struct set {
    const char *name;
    uint16_t group, other;
    size_t ek, ct, dk;
};

static const struct set sets[2] = {
    {"MLKEM512", TLS_NAMED_GROUP_MLKEM512, TLS_NAMED_GROUP_MLKEM768, 800, 768, 1632},
    {"MLKEM768", TLS_NAMED_GROUP_MLKEM768, TLS_NAMED_GROUP_MLKEM512, 1184, 1088, 2400},
};

static void run_set(const struct set *s, const uint8_t *want256, const uint8_t *want384)
{
    unsigned ok = 0;
    size_t ek_at = s->dk - s->ek - 64;

    /* ---- exact lengths and roundtrips */
    CHECK(tls_hybrid_client_share_len(s->group) == s->ek && tls_hybrid_server_share_len(s->group) == s->ct &&
          tls_kem_secret_len(s->group) == 32 && tls_kem_mlkem_set(s->group) == (s->ek == 800 ? 512 : 768) &&
          tls_kem_rng_strength(s->group) == (s->ek == 800 ? 128u : 192u),
          "%s length table", s->name);
    for (int i = 0; i < ROUNDTRIPS; i++) {
        memset(cshare, 0xA5, sizeof cshare); memset(sshare, 0xA5, sizeof sshare);
        memset(csec, 0xA5, sizeof csec); memset(ssec, 0xA5, sizeof ssec);
        bool g = tls_kem_client_keygen(s->group, state);
        tls_hybrid_client_share(s->group, cshare, state, NULL);
        uint8_t a = tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL);
        uint8_t b = tls_hybrid_client_finish(s->group, csec, sshare, s->ct, state, NULL);
        bool exact = !memcmp(cshare, state + ek_at, s->ek) && tail_ok(cshare, s->ek, s->ek + TAIL) &&
                     tail_ok(sshare, s->ct, s->ct + TAIL) &&
                     tail_ok(csec, 32, 64) && tail_ok(ssec, 32, 64);
        ok += g && !a && !b && exact && !memcmp(csec, ssec, 32);
    }
    printf("%s: client key_exchange %zu B (bare ek), server key_exchange %zu B (bare ct), secret 32 B; "
           "roundtrips with exact lengths and agreeing secrets %u/%d\n", s->name, s->ek, s->ct, ok, ROUNDTRIPS);
    CHECK(ok == ROUNDTRIPS, "%s roundtrips", s->name);

    /* ---- wrong-length shares: illegal_parameter (draft 4.2) */
    const size_t bad_c[] = {0, 1, s->ek - 1, s->ek + 1, s->ek == 800 ? 1184 : 800, s->ek + 32, s->ek + 65};
    const size_t bad_s[] = {0, 1, s->ct - 1, s->ct + 1, s->ct == 768 ? 1088 : 768, s->ct + 32, s->ct + 65};
    unsigned rej = 0, n = 0;
    uint8_t zero[TLS_HYBRID_SERVER_SHARE_MAX] = {0};
    tls_hybrid_client_share(s->group, cshare, state, NULL);
    for (size_t i = 0; i < sizeof bad_c / sizeof bad_c[0]; i++) {
        memset(sshare, 0xA5, sizeof sshare); memset(ssec, 0xA5, sizeof ssec);
        rej += tls_hybrid_server_respond(s->group, sshare, ssec, cshare, bad_c[i], NULL, NULL) == IP &&
               !memcmp(sshare, zero, s->ct) && !memcmp(ssec, zero, 32) && tail_ok(ssec, 32, 64);
        n++;
    }
    tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL);
    for (size_t i = 0; i < sizeof bad_s / sizeof bad_s[0]; i++) {
        memset(csec, 0xA5, sizeof csec);
        rej += tls_hybrid_client_finish(s->group, csec, sshare, bad_s[i], state, NULL) == IP &&
               !memcmp(csec, zero, 32);
        n++;
    }
    /* NULL share pointer with a plausible length */
    rej += tls_hybrid_server_respond(s->group, sshare, ssec, NULL, s->ek, NULL, NULL) == IP; n++;
    rej += tls_hybrid_client_finish(s->group, csec, NULL, s->ct, state, NULL) == IP; n++;
    printf("%s wrong-length / missing shares rejected with illegal_parameter, outputs zeroed: %u/%u\n", s->name, rej, n);
    CHECK(rej == n, "%s length rejections", s->name);

    /* ---- malformed ek (FIPS 203 7.2 modulus check): illegal_parameter
     * (draft 4.2: server MUST check the client's encapsulation key). Each
     * 12-bit coefficient >= q = 3329 fails; try the first, a middle and the
     * last coefficient of t-hat. */
    rej = 0; n = 0;
    const size_t at[3] = {0, (s->ek - 32) / 2 - ((s->ek - 32) / 2) % 3, s->ek - 32 - 3};
    for (int i = 0; i < 3; i++) {
        tls_hybrid_client_share(s->group, cshare, state, NULL);
        cshare[at[i]] = 0xFF; cshare[at[i] + 1] |= 0x0F;   /* coefficient 4095 */
        rej += tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL) == IP; n++;
        tls_hybrid_client_share(s->group, cshare, state, NULL);
        cshare[at[i]] = 0x01; cshare[at[i] + 1] = (uint8_t)((cshare[at[i] + 1] & 0xF0) | 0x0D); /* 3329 = q */
        rej += tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL) == IP; n++;
    }
    /* the other parameter set's ek under this group's codepoint */
    {
        static uint8_t other_state[TLS_HYBRID_CLIENT_STATE_LEN], other_share[TLS_HYBRID_CLIENT_SHARE_MAX];
        tls_kem_client_keygen(s->other, other_state);
        tls_hybrid_client_share(s->other, other_share, other_state, NULL);
        rej += tls_hybrid_server_respond(s->group, sshare, ssec, other_share,
                                         tls_hybrid_client_share_len(s->other), NULL, NULL) == IP; n++;
    }
    printf("%s malformed ek (coefficient 4095 / q at three positions, other set's ek) -> illegal_parameter: %u/%u\n",
           s->name, rej, n);
    CHECK(rej == n, "%s malformed ek", s->name);

    /* ---- decapsulation failure "for any other reason" (draft 4.2):
     * internal_error. Decaps fails when the client's own dk fails its
     * FIPS 203 7.3 hash check, i.e. a corrupted decapsulation key. */
    tls_kem_client_keygen(s->group, state);
    tls_hybrid_client_share(s->group, cshare, state, NULL);
    tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL);
    state[ek_at + 5] ^= 0x01;                        /* ek inside dk no longer matches H(ek) */
    memset(csec, 0xA5, sizeof csec);
    uint8_t dec = tls_hybrid_client_finish(s->group, csec, sshare, s->ct, state, NULL);
    printf("%s corrupted decapsulation key -> alert 0x%02X (internal_error), secret zeroed: %s\n",
           s->name, dec, !memcmp(csec, zero, 32) ? "yes" : "NO");
    CHECK(dec == IE && !memcmp(csec, zero, 32), "%s decaps failure", s->name);

    /* ---- tampered ciphertext: implicit rejection (no alert; the secrets
     * differ so the handshake then fails at Finished) */
    tls_kem_client_keygen(s->group, state);
    tls_hybrid_client_share(s->group, cshare, state, NULL);
    tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL);
    sshare[7] ^= 1;
    bool implicit = tls_hybrid_client_finish(s->group, csec, sshare, s->ct, state, NULL) == 0 &&
                    memcmp(csec, ssec, 32) != 0;
    printf("%s tampered ciphertext: no alert, secret differs (FIPS 203 implicit rejection): %s\n",
           s->name, implicit ? "yes" : "NO");
    CHECK(implicit, "%s implicit rejection", s->name);

    /* ---- two encapsulations to the same ek: fresh DRBG randomness each
     * time, so the ciphertexts (and secrets) differ (draft 4.2) */
    unsigned distinct = 0;
    tls_hybrid_client_share(s->group, cshare, state, NULL);
    for (int i = 0; i < ROUNDTRIPS; i++) {
        tls_hybrid_server_respond(s->group, sshare, ssec, cshare, s->ek, NULL, NULL);
        tls_hybrid_server_respond(s->group, sshare2, ssec2, cshare, s->ek, NULL, NULL);
        distinct += memcmp(sshare, sshare2, s->ct) != 0 && memcmp(ssec, ssec2, 32) != 0;
    }
    printf("%s two encapsulations to the same ek: different ciphertexts and secrets %u/%d\n",
           s->name, distinct, ROUNDTRIPS);
    CHECK(distinct == ROUNDTRIPS, "%s encapsulation randomness reused", s->name);

    /* ---- key schedule from a fixed ML-KEM secret (test build only): the
     * 32-byte ss is the whole (EC)DHE input (draft 4.3) */
    uint8_t k[32], out[48];
    for (int i = 0; i < 32; i++) k[i] = (uint8_t)(i + 1);
    bool k256 = tls_mlkem_group_handshake_secret_derand(s->group, out, TLS_HASH_SHA256, k) &&
                !memcmp(out, want256, 32);
    bool k384 = tls_mlkem_group_handshake_secret_derand(s->group, out, TLS_HASH_SHA384, k) &&
                !memcmp(out, want384, 48);
    printf("%s handshake_secret from fixed ML-KEM ss matches RFC 8446 7.1 reference: SHA-256 %s, SHA-384 %s\n",
           s->name, k256 ? "yes" : "NO", k384 ? "yes" : "NO");
    CHECK(k256 && k384, "%s key schedule", s->name);
}

int main(int argc, char **argv)
{
    uint8_t w256[32], w384[48], out[48], k[32] = {0};
    if (argc != 3) return 2;
    unhex(w256, argv[1]);
    unhex(w384, argv[2]);

    printf("codepoints: MLKEM512 0x%04X, MLKEM768 0x%04X\n", TLS_NAMED_GROUP_MLKEM512, TLS_NAMED_GROUP_MLKEM768);
    CHECK(TLS_NAMED_GROUP_MLKEM512 == 0x0200 && TLS_NAMED_GROUP_MLKEM768 == 0x0201 &&
          TLS_MLKEM512_CLIENT_SHARE_LEN == 800 && TLS_MLKEM512_SERVER_SHARE_LEN == 768 &&
          TLS_MLKEM768_CLIENT_SHARE_LEN == 1184 && TLS_MLKEM768_SERVER_SHARE_LEN == 1088 &&
          TLS_MLKEM_GROUP_SECRET_LEN == 32, "constants");
    /* group classification: standalone and hybrid are disjoint; MLKEM1024
     * (0x0202) is not implemented and must not be recognised */
    CHECK(tls_mlkem_group_supported(0x0200) && tls_mlkem_group_supported(0x0201) &&
          !tls_hybrid_group_supported(0x0200) && !tls_hybrid_group_supported(0x0201) &&
          !tls_mlkem_group_supported(0x11EC) && !tls_mlkem_group_supported(0x11EB) &&
          tls_hybrid_group_supported(0x11EC) && tls_hybrid_group_supported(0x11EB) &&
          tls_kem_group_supported(0x0200) && tls_kem_group_supported(0x11EC) &&
          !tls_kem_group_supported(0x0202) && !tls_kem_group_supported(0x001D) &&
          tls_hybrid_client_share_len(0x0202) == 0 && tls_kem_secret_len(0x0202) == 0 &&
          tls_kem_secret_len(0x11EC) == 64,
          "classification");
    /* the hybrid derand helper path is unchanged; the standalone one
     * refuses a hybrid codepoint */
    CHECK(!tls_mlkem_group_handshake_secret_derand(0x11EC, out, TLS_HASH_SHA256, k), "derand refuses hybrid");

    run_set(&sets[0], w256, w384);
    run_set(&sets[1], w256, w384);

    printf("RAM: ML-KEM static workspace %zu B (shared, no heap); client state buffer %d B (caller-owned)\n",
           tls_mlkem768_workspace_size(), TLS_HYBRID_CLIENT_STATE_LEN);
    printf("%s\n", failures ? "TLS standalone ML-KEM primitives: FAIL" : "TLS standalone ML-KEM primitives: PASS");
    return failures != 0;
}
