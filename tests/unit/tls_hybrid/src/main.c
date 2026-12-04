#include <ti/screen.h>
#include <ti/getkey.h>
#include <sys/timers.h>
#include <stdio.h>
#include <string.h>

#include "../../../../src/tls/includes/hybrid.h" /* not in the public headers */
#include <lwip/cryptography/x25519.h>
#include <lwip/cryptography/p256.h>
#include <lwip/cryptography/random.h>
#include <lwip.h>

/*
 * TLS 1.3 hybrid key shares (draft-ietf-tls-ecdhe-mlkem-05) on the
 * calculator through the exported API, for X25519MLKEM768 (0x11EC) and
 * SecP256r1MLKEM768 (0x11EB):
 *  - exact share and secret sizes;
 *  - client/server roundtrips: the share layout (ek / ct and the ECDH key in
 *    the draft's order), both 64-byte secrets equal, and the ECDH half equal
 *    to an independent X25519 / P-256 computation;
 *  - rejections with illegal_parameter: wrong client and server share
 *    lengths, a malformed ek (FIPS 203 7.2), a low-order X25519 key, an
 *    off-curve or compressed P-256 point;
 *  - a tampered ciphertext gives no alert but a different ML-KEM half;
 *  - CPU cycles per step and peak stack.
 */

#define ROUNDTRIPS 2
#define STACK_PAINT 3072
#define IP 0x2F /* illegal_parameter */

static uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN];
static uint8_t cshare[TLS_HYBRID_CLIENT_SHARE_MAX + 1], sshare[TLS_HYBRID_SERVER_SHARE_MAX + 1];
static uint8_t csec[64], ssec[64], ecdh[32];
static uint8_t cpriv[32], spriv[32], cpub[65], spub[65];
static unsigned pass, fail, peak;
static uint8_t *stack_ref;

static void tally(bool ok) { if (ok) pass++; else fail++; }

static bool wait_rng_ready(uint32_t timeout_ms)
{
    uint32_t start = lwip_now_ms();
    while (tls_rng_available_strength() < TLS_RNG_STRENGTH_192) {
        tls_rng_state_t st = tls_rng_status();
        if (st == TLS_RNG_STOPPED || st == TLS_RNG_FAILED ||
            (uint32_t)(lwip_now_ms() - start) >= timeout_ms) return false;
        lwip_service_events();
    }
    return true;
}

static void meter_start(void)
{
    timer_Disable(1);
    timer_Set(1, 0);
    timer_Enable(1, TIMER_CPU, TIMER_NOINT, TIMER_UP);
}

static uint32_t meter_stop(void)
{
    timer_Disable(1);
    return *TIMER_COUNT_ADDR(1);
}

static void __attribute__((noinline)) stack_paint(void)
{
    volatile uint8_t here;
    stack_ref = (uint8_t *)&here - 32;
    memset(stack_ref - STACK_PAINT, 0x5A, STACK_PAINT);
}

static void track(void)
{
    uint8_t *p = stack_ref - STACK_PAINT;
    while (p < stack_ref && (*p == 0x5A || *p == 0x00)) p++;
    if ((unsigned)(stack_ref - p) > peak) peak = (unsigned)(stack_ref - p);
}

/* Fresh ECDH key pairs for the group (P-256 or X25519). */
static void keypairs(bool p256)
{
    if (p256) {
        do tls_random_bytes(cpriv, 32); while (!tls_p256_publickey(cpub, cpriv));
        do tls_random_bytes(spriv, 32); while (!tls_p256_publickey(spub, spriv));
    } else {
        tls_random_bytes(cpriv, 32);
        tls_random_bytes(spriv, 32);
        tls_x25519_publickey(cpub, cpriv, NULL, NULL);
        tls_x25519_publickey(spub, spriv, NULL, NULL);
    }
}

struct group {
    const char *name;
    bool p256;
    unsigned c_len, s_len, ecdh_len, ek_at, ecdh_c_at, ecdh_s_at, mlkem_ss_at, ecdh_ss_at;
    void (*share)(uint8_t *, const uint8_t *, const uint8_t *);
    uint8_t (*finish)(uint8_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
    uint8_t (*respond)(uint8_t *, uint8_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
};

static const struct group groups[2] = {
    {"X25519MLKEM768", false, 1216, 1120, 32, 0, 1184, 1088, 0, 32,
     tls_x25519mlkem768_client_share, tls_x25519mlkem768_client_finish,
     tls_x25519mlkem768_server_respond},
    {"P256MLKEM768", true, 1249, 1153, 65, 65, 0, 0, 32, 0,
     tls_secp256r1mlkem768_client_share, tls_secp256r1mlkem768_client_finish,
     tls_secp256r1mlkem768_server_respond},
};

static void run_group(const struct group *g)
{
    unsigned rt = 0, rej = 0, n = 0;
    uint32_t c_kg = 0, c_resp = 0, c_fin = 0;
    peak = 0;
    for (unsigned i = 0; i < ROUNDTRIPS; i++) {
        keypairs(g->p256);
        stack_paint(); meter_start();
        bool kg = tls_x25519mlkem768_client_keygen(state);
        c_kg = meter_stop(); track();
        g->share(cshare, state, cpub);
        stack_paint(); meter_start();
        uint8_t a = g->respond(sshare, ssec, cshare, g->c_len, spriv, spub);
        c_resp = meter_stop(); track();
        stack_paint(); meter_start();
        uint8_t b = g->finish(csec, sshare, g->s_len, state, cpriv);
        c_fin = meter_stop(); track();
        bool e = g->p256 ? tls_p256_secret(ecdh, cpriv, spub)
                         : tls_x25519_secret(ecdh, cpriv, spub, NULL, NULL);
        bool layout = !memcmp(cshare + g->ek_at, state + 1152, 1184) &&
                      !memcmp(cshare + g->ecdh_c_at, cpub, g->ecdh_len) &&
                      !memcmp(sshare + g->ecdh_s_at, spub, g->ecdh_len) &&
                      !memcmp(csec + g->ecdh_ss_at, ecdh, 32);
        rt += kg && !a && !b && e && layout && !memcmp(csec, ssec, 64);
    }
    tally(rt == ROUNDTRIPS);

    /* wrong lengths (one byte short/long, and the other group's size) */
    const unsigned other_c = g->p256 ? 1216 : 1249, other_s = g->p256 ? 1120 : 1153;
    const unsigned bad_c[3] = {g->c_len - 1, g->c_len + 1, other_c};
    const unsigned bad_s[3] = {g->s_len - 1, g->s_len + 1, other_s};
    g->share(cshare, state, cpub);
    for (unsigned i = 0; i < 3; i++, n += 2) {
        rej += g->respond(sshare, ssec, cshare, bad_c[i], spriv, spub) == IP;
        rej += g->finish(csec, sshare, bad_s[i], state, cpriv) == IP;
    }
    /* malformed ek: first coefficient 4095 >= q */
    g->share(cshare, state, cpub);
    cshare[g->ek_at] = 0xFF; cshare[g->ek_at + 1] |= 0x0F;
    rej += g->respond(sshare, ssec, cshare, g->c_len, spriv, spub) == IP; n++;
    /* invalid ECDH key: X25519 u = 0 (all-zero secret); P-256 off curve and
     * compressed form */
    g->share(cshare, state, cpub);
    if (g->p256) cshare[64] ^= 1; else memset(cshare + g->ecdh_c_at, 0, 32);
    rej += g->respond(sshare, ssec, cshare, g->c_len, spriv, spub) == IP; n++;
    if (g->p256) {
        g->share(cshare, state, cpub);
        cshare[0] = 0x02;
        rej += g->respond(sshare, ssec, cshare, g->c_len, spriv, spub) == IP; n++;
    }
    g->share(cshare, state, cpub);
    g->respond(sshare, ssec, cshare, g->c_len, spriv, spub);
    if (g->p256) sshare[64] ^= 1; else memset(sshare + g->ecdh_s_at, 0, 32);
    rej += g->finish(csec, sshare, g->s_len, state, cpriv) == IP; n++;
    tally(rej == n);

    /* tampered ciphertext: implicit rejection, ML-KEM half differs */
    g->share(cshare, state, cpub);
    g->respond(sshare, ssec, cshare, g->c_len, spriv, spub);
    sshare[g->p256 ? 200 : 5] ^= 1;
    bool imp = g->finish(csec, sshare, g->s_len, state, cpriv) == 0 &&
               memcmp(csec + g->mlkem_ss_at, ssec + g->mlkem_ss_at, 32) != 0 &&
               memcmp(csec + g->ecdh_ss_at, ssec + g->ecdh_ss_at, 32) == 0;
    tally(imp);

    printf("%s %u/%u rt%u/%u rej%u/%u\n", g->name, g->c_len, g->s_len, rt, ROUNDTRIPS, rej, n);
    printf(" imp%c stack %u\n", imp ? 'y' : 'N', peak);
    printf(" kc kg%lu rsp%lu fin%lu\n", (unsigned long)(c_kg / 1000),
           (unsigned long)(c_resp / 1000), (unsigned long)(c_fin / 1000));
}

int main(void)
{
    os_ClrHome();
    if (!lwip_start()) return 1;
    bool rng = wait_rng_ready(60000);
    tally(rng);
    tally(TLS_NAMED_GROUP_X25519MLKEM768 == 0x11EC && TLS_NAMED_GROUP_SECP256R1MLKEM768 == 0x11EB &&
          TLS_X25519MLKEM768_CLIENT_SHARE_LEN == 1216 && TLS_X25519MLKEM768_SERVER_SHARE_LEN == 1120 &&
          TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN == 1249 && TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN == 1153 &&
          TLS_X25519MLKEM768_SECRET_LEN == 64 && TLS_SECP256R1MLKEM768_SECRET_LEN == 64);
    printf("hybrid shares RNG %s\n", rng ? "ok" : "NO");
    if (rng) {
        run_group(&groups[0]);
        run_group(&groups[1]);
    }
    printf("%s %u/%u\n", fail ? "FAILED" : "ALL PASS", pass, pass + fail);
    os_GetKey();
    lwip_stop();
    return 0;
}
