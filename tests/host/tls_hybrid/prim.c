/* X25519MLKEM768 key shares and key schedule (draft-ietf-tls-ecdhe-mlkem-05)
 * against real hybrid.c, mlkem.c, sha3.c, hkdf.c, hmac.c and hash.c.
 * argv: expected handshake secrets (hex) from run.py for SHA-256 and SHA-384
 * with fixed component secrets, and for a classical 32-byte X25519 input. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../../src/tls/includes/hybrid.h"
#include "../../../src/tls/includes/hkdf.h"
#include "../../../src/tls/includes/hash.h"
#include "../../../src/tls/includes/random.h"

void ref_x25519_public(uint8_t pub[32], const uint8_t priv[32]);
bool tls_x25519_secret(uint8_t *, const uint8_t *, const uint8_t *, void (*)(void *), void *);

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static void unhex(uint8_t *o, const char *h) { for (size_t i = 0; h[2*i]; i++) { unsigned v; sscanf(h + 2*i, "%2x", &v); o[i] = (uint8_t)v; } }

static uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN];
static uint8_t cshare[TLS_X25519MLKEM768_CLIENT_SHARE_LEN + 1], sshare[TLS_X25519MLKEM768_SERVER_SHARE_LEN + 1];
static uint8_t csec[64], ssec[64];

int main(int argc, char **argv)
{
    uint8_t cpriv[32], spriv[32], cpub[32], spub[32], xs[32];
    if (argc != 4) return 2;
    printf("sizes: group 0x%04X, client share %d, server share %d, secret %d\n", TLS_NAMED_GROUP_X25519MLKEM768,
           TLS_X25519MLKEM768_CLIENT_SHARE_LEN, TLS_X25519MLKEM768_SERVER_SHARE_LEN, TLS_X25519MLKEM768_SECRET_LEN);
    CHECK(TLS_NAMED_GROUP_X25519MLKEM768 == 4588 && TLS_X25519MLKEM768_CLIENT_SHARE_LEN == 1184 + 32 &&
          TLS_X25519MLKEM768_SERVER_SHARE_LEN == 1088 + 32 && TLS_X25519MLKEM768_SECRET_LEN == 64, "sizes");

    unsigned ok = 0;
    for (int i = 0; i < 50; i++) {
        tls_random_bytes(cpriv, 32); tls_random_bytes(spriv, 32);
        ref_x25519_public(cpub, cpriv); ref_x25519_public(spub, spriv);
        bool g = tls_x25519mlkem768_client_keygen(state);
        tls_x25519mlkem768_client_share(cshare, state, cpub);
        uint8_t a = tls_x25519mlkem768_server_respond(sshare, ssec, cshare, TLS_X25519MLKEM768_CLIENT_SHARE_LEN, spriv, spub);
        uint8_t b = tls_x25519mlkem768_client_finish(csec, sshare, TLS_X25519MLKEM768_SERVER_SHARE_LEN, state, cpriv);
        tls_x25519_secret(xs, cpriv, spub, NULL, NULL);
        /* layout: client = ek || X25519; server = ct || X25519; secret = ML-KEM ss || X25519 ss */
        bool layout = !memcmp(cshare, state + 1152, 1184) && !memcmp(cshare + 1184, cpub, 32) &&
                      !memcmp(sshare + 1088, spub, 32) && !memcmp(csec + 32, xs, 32);
        ok += g && !a && !b && !memcmp(csec, ssec, 64) && layout;
    }
    printf("hybrid roundtrips (share layout ek||x25519, ct||x25519, secret mlkem||x25519): %u/50\n", ok);
    CHECK(ok == 50, "roundtrips");

    /* wrong lengths, malformed ek, low-order X25519 -> illegal_parameter (0x2F) */
    static const size_t bad_c[] = {0, 1184, 1215, 1217, 1248}, bad_s[] = {0, 1088, 1119, 1121, 1152};
    unsigned rej = 0, n = 0;
    for (size_t i = 0; i < 5; i++, n += 2) {
        rej += tls_x25519mlkem768_server_respond(sshare, ssec, cshare, bad_c[i], spriv, spub) == 0x2F;
        rej += tls_x25519mlkem768_client_finish(csec, sshare, bad_s[i], state, cpriv) == 0x2F;
    }
    tls_x25519mlkem768_client_share(cshare, state, cpub);
    cshare[0] = 0xFF; cshare[1] |= 0x0F;            /* ek coefficient 4095 >= q */
    rej += tls_x25519mlkem768_server_respond(sshare, ssec, cshare, 1216, spriv, spub) == 0x2F; n++;
    tls_x25519mlkem768_client_share(cshare, state, cpub);
    memset(cshare + 1184, 0, 32);                   /* X25519 u = 0: all-zero secret */
    rej += tls_x25519mlkem768_server_respond(sshare, ssec, cshare, 1216, spriv, spub) == 0x2F; n++;
    tls_x25519mlkem768_client_share(cshare, state, cpub);
    tls_x25519mlkem768_server_respond(sshare, ssec, cshare, 1216, spriv, spub);
    memset(sshare + 1088, 0, 32);
    rej += tls_x25519mlkem768_client_finish(csec, sshare, 1120, state, cpriv) == 0x2F; n++;
    uint8_t zero[64] = {0};
    CHECK(!memcmp(csec, zero, 64), "secret not zeroed on error");
    printf("malformed/wrong-length shares rejected with illegal_parameter: %u/%u\n", rej, n);
    CHECK(rej == n, "rejections");
    /* tampered ciphertext: implicit rejection, secret differs (fails at Finished) */
    tls_x25519mlkem768_server_respond(sshare, ssec, cshare, 1216, spriv, spub);
    sshare[5] ^= 1;
    bool implicit = tls_x25519mlkem768_client_finish(csec, sshare, 1120, state, cpriv) == 0 &&
                    memcmp(csec, ssec, 32) != 0 && memcmp(csec + 32, ssec + 32, 32) == 0;
    printf("tampered ciphertext: no alert, ML-KEM half differs (implicit rejection): %s\n", implicit ? "yes" : "NO");
    CHECK(implicit, "implicit rejection");

    /* key schedule from fixed component secrets (test build only) */
    uint8_t k[32], x[32], out[48], want[48], cls[64];
    for (int i = 0; i < 32; i++) { k[i] = (uint8_t)(i + 1); x[i] = (uint8_t)(0x21 + i); }
    tls_x25519mlkem768_handshake_secret_derand(out, TLS_HASH_SHA256, k, x);
    unhex(want, argv[1]);
    printf("handshake_secret SHA-256 (fixed mlkem/x25519 secrets) matches RFC 8446 7.1 reference: %s\n", memcmp(out, want, 32) ? "NO" : "yes");
    CHECK(!memcmp(out, want, 32), "ks sha256");
    tls_x25519mlkem768_handshake_secret_derand(out, TLS_HASH_SHA384, k, x);
    unhex(want, argv[2]);
    printf("handshake_secret SHA-384 (fixed mlkem/x25519 secrets) matches RFC 8446 7.1 reference: %s\n", memcmp(out, want, 48) ? "NO" : "yes");
    CHECK(!memcmp(out, want, 48), "ks sha384");
    memcpy(cls, x, 32);
    tls_key_schedule_handshake_secret(TLS_HASH_SHA256, NULL, 0, cls, 32, out);
    unhex(want, argv[3]);
    printf("handshake_secret SHA-256 classical 32-byte X25519 input unchanged: %s\n", memcmp(out, want, 32) ? "NO" : "yes");
    CHECK(!memcmp(out, want, 32), "ks classical");

    printf("%s\n", failures ? "TLS hybrid primitives: FAIL" : "TLS hybrid primitives: PASS");
    return failures != 0;
}
