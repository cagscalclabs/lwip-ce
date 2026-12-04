#include <ti/screen.h>
#include <ti/getkey.h>
#include <sys/timers.h>
#include <stdio.h>
#include <string.h>

#include <lwip/cryptography/mlkem.h>
#include <lwip/cryptography/sha3.h>
#include <lwip/cryptography/random.h>
#include <lwip.h>

/*
 * ML-KEM-512 and ML-KEM-768 (FIPS 203) on the calculator through the public
 * API, for each parameter set: NIST ACVP decapsulation vectors (valid and
 * invalid ciphertexts) and key-check vectors, random roundtrips,
 * malformed-ek rejection, tampered ciphertext -> implicit-rejection key
 * J(z||c), corrupted-dk rejection, CPU cycles per operation, and peak RAM
 * (shared workspace + stack high water).
 */
#include "vectors.h"

#define RAM_BUDGET 4096
#define STACK_PAINT 3072
#define ROUNDTRIPS 10

struct set {
    const char *name;
    unsigned ek_len, dk_len, ct_len;
    bool (*keygen)(uint8_t *, uint8_t *);
    bool (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    bool (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
    bool (*check_ek)(const uint8_t *);
    bool (*check_dk)(const uint8_t *);
    const struct dec_kat *dec; unsigned n_dec;
    const struct key_kat *dkc, *ekc; unsigned n_chk;
};
#define SET(N) { #N, TLS_MLKEM##N##_EK_LEN, TLS_MLKEM##N##_DK_LEN, TLS_MLKEM##N##_CT_LEN,          \
                 tls_mlkem##N##_keygen, tls_mlkem##N##_encaps, tls_mlkem##N##_decaps,             \
                 tls_mlkem##N##_check_ek, tls_mlkem##N##_check_dk,                                \
                 decaps##N, sizeof decaps##N / sizeof *decaps##N,                                 \
                 dkcheck##N, ekcheck##N, sizeof dkcheck##N / sizeof *dkcheck##N }
static const struct set sets[2] = { SET(512), SET(768) };

static uint8_t ek[TLS_MLKEM768_EK_LEN], dk[TLS_MLKEM768_DK_LEN], ek2[TLS_MLKEM768_EK_LEN];
static uint8_t ct[TLS_MLKEM768_CT_LEN], ct2[TLS_MLKEM768_CT_LEN];
static uint8_t ss[32], ss2[32], want[32];
static struct tls_sha3_context j;
static unsigned pass, fail;
static uint8_t *stack_ref;

/* ML-KEM-768 needs a 192-bit RBG (FIPS 203 Section 3.3). */
static bool wait_rng_ready(uint32_t timeout_ms)
{
    uint32_t start = lwip_now_ms();
    while (tls_rng_available_strength() < TLS_RNG_STRENGTH_192) {
        tls_rng_state_t state = tls_rng_status();
        if (state == TLS_RNG_STOPPED || state == TLS_RNG_FAILED ||
            (uint32_t)(lwip_now_ms() - start) >= timeout_ms) return false;
        lwip_service_events();
    }
    return true;
}

static void tally(bool ok) { if (ok) pass++; else fail++; }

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

/* Paint the free stack below the caller, then report how deep it was used. */
static void __attribute__((noinline)) stack_paint(void)
{
    volatile uint8_t here;
    stack_ref = (uint8_t *)&here - 32;
    memset(stack_ref - STACK_PAINT, 0x5A, STACK_PAINT);
}

/* Lowest byte that is neither paint (0x5A) nor zero. The RNG's crypto guard
 * scrubs all free stack with zeros on exit, so zero means "scrubbed", not
 * "used"; this can undercount a frame whose deepest bytes are zero. */
static unsigned stack_used(void)
{
    uint8_t *p = stack_ref - STACK_PAINT;
    while (p < stack_ref && (*p == 0x5A || *p == 0x00)) p++;
    return (unsigned)(stack_ref - p);
}

static unsigned peak;
static void track(void) { unsigned u = stack_used(); if (u > peak) peak = u; }

static void run_set(const struct set *t)
{
    unsigned r_dec = 0, r_chk = 0, r_rt = 0;
    uint32_t c_kg = 0, c_enc = 0, c_dec = 0;
    peak = 0;

    for (unsigned i = 0; i < t->n_dec; i++)
        r_dec += t->decaps(ss, t->dec[i].c, t->dec[i].dk) && !memcmp(ss, t->dec[i].k, 32);
    tally(r_dec == t->n_dec);
    for (unsigned i = 0; i < t->n_chk; i++) {
        r_chk += t->check_dk(t->dkc[i].key) == t->dkc[i].pass;
        r_chk += t->check_ek(t->ekc[i].key) == t->ekc[i].pass;
    }
    tally(r_chk == 2 * t->n_chk);

    for (unsigned i = 0; i < ROUNDTRIPS; i++) {
        stack_paint(); meter_start();
        bool g = t->keygen(ek, dk);
        c_kg = meter_stop(); track();
        stack_paint(); meter_start();
        bool e = t->encaps(ct, ss, ek);
        c_enc = meter_stop(); track();
        stack_paint(); meter_start();
        bool d = t->decaps(ss2, ct, dk);
        c_dec = meter_stop(); track();
        r_rt += g && e && d && !memcmp(ss, ss2, 32);
    }
    tally(r_rt == ROUNDTRIPS);

    memcpy(ek2, ek, t->ek_len);              /* malformed ek: coefficient 4095 */
    ek2[0] = 0xFF; ek2[1] |= 0x0F;
    bool r_ek = !t->check_ek(ek2) && !t->encaps(ct, ss, ek2);
    memcpy(ek2, ek, t->ek_len);              /* ... and in the last t-hat coefficient */
    ek2[t->ek_len - 33] = 0xFF;
    r_ek = r_ek && !t->check_ek(ek2);
    tally(r_ek);

    t->encaps(ct, ss, ek);                   /* tampered ciphertext (in v) */
    memcpy(ct2, ct, t->ct_len);
    ct2[t->ct_len - 60] ^= 0x40;
    bool d = t->decaps(ss2, ct2, dk);
    tls_shake256_init(&j);
    tls_shake256_update(&j, dk + t->dk_len - 32, 32);
    tls_shake256_update(&j, ct2, t->ct_len);
    tls_shake256_squeeze(&j, want, 32);
    bool r_tamper = d && !memcmp(ss2, want, 32) && memcmp(ss2, ss, 32);
    tally(r_tamper);

    dk[t->dk_len - 40] ^= 1;                 /* corrupt the stored H(ek) */
    bool r_dk = !t->decaps(ss2, ct, dk);
    tally(r_dk);

    unsigned ws_size = (unsigned)tls_mlkem768_workspace_size();
    tally(ws_size + peak <= RAM_BUDGET);

    printf("%s dec%u/%u chk%u/%u rt%u/%u\n", t->name, r_dec, t->n_dec, r_chk, 2 * t->n_chk, r_rt, ROUNDTRIPS);
    printf(" ek%c tamp%c dk%c RAM %u+%u\n", r_ek ? 'y' : 'N', r_tamper ? 'y' : 'N', r_dk ? 'y' : 'N', ws_size, peak);
    printf(" kc %lu %lu %lu\n", (unsigned long)(c_kg / 1000), (unsigned long)(c_enc / 1000),
           (unsigned long)(c_dec / 1000));
}

int main(void)
{
    if (!lwip_start()) return 1;
    os_ClrHome();
    bool r_rng = wait_rng_ready(30000u); tally(r_rng);
    printf("RNG %s  RAM budget %u\n", r_rng ? "ok" : "NO", RAM_BUDGET);
    printf("kc = kcycles kg/enc/dec\n");
    run_set(&sets[0]);
    run_set(&sets[1]);
    printf("%s %u/%u\n", fail ? "FAILED" : "ALL PASS", pass, pass + fail);
    os_GetKey();
    lwip_stop();
    return 0;
}
