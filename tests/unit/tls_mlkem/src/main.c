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
 * ML-KEM-512 (FIPS 203) on the calculator through the public API:
 *   NIST ACVP decapsulation vectors (valid and invalid ciphertexts) and
 *   key-check vectors, random roundtrips, malformed-ek rejection, tampered
 *   ciphertext -> implicit-rejection key J(z||c), corrupted-dk rejection,
 *   CPU cycles per operation, and peak RAM (workspace + stack high water).
 */
#include "vectors.h"

#define RAM_BUDGET 4096
#define STACK_PAINT 3072

static uint8_t ek[TLS_MLKEM512_EK_LEN], dk[TLS_MLKEM512_DK_LEN];
static uint8_t ct[TLS_MLKEM512_CT_LEN], ct2[TLS_MLKEM512_CT_LEN], ek2[TLS_MLKEM512_EK_LEN];
static uint8_t ss[32], ss2[32], want[32];
static struct tls_sha3_context j;
static unsigned pass, fail;
static uint8_t *stack_ref;

/* The RNG must reach 128-bit strength before keygen/encaps can draw seeds. */
static bool wait_rng_ready(uint32_t timeout_ms)
{
    uint32_t start = lwip_now_ms();
    while (tls_rng_available_strength() < TLS_RNG_STRENGTH_128) {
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

int main(void)
{
    unsigned n, peak = 0, r_dec, r_chk, r_rt;
    bool r_rng, r_ek, r_tamper, r_dk;
    uint32_t c_kg = 0, c_enc = 0, c_dec = 0;
    if (!lwip_start()) return 1;
    os_ClrHome();
    r_rng = wait_rng_ready(30000u); tally(r_rng);

    n = sizeof decaps_kat / sizeof *decaps_kat;
    r_dec = 0;
    for (unsigned i = 0; i < n; i++)
        r_dec += tls_mlkem512_decaps(ss, decaps_kat[i].c, decaps_kat[i].dk) &&
                 !memcmp(ss, decaps_kat[i].k, 32);
    tally(r_dec == n);

    r_chk = 0;
    for (unsigned i = 0; i < 4; i++) r_chk += tls_mlkem512_check_dk(dk_check[i].dk) == dk_check[i].pass;
    for (unsigned i = 0; i < 4; i++) r_chk += tls_mlkem512_check_ek(ek_check[i].ek) == ek_check[i].pass;
    tally(r_chk == 8);

    r_rt = 0;
    for (unsigned i = 0; i < 10; i++) {
        stack_paint();
        meter_start();
        bool g = tls_mlkem512_keygen(ek, dk);
        c_kg = meter_stop();
        if (stack_used() > peak) peak = stack_used();
        stack_paint();
        meter_start();
        bool e = tls_mlkem512_encaps(ct, ss, ek);
        c_enc = meter_stop();
        if (stack_used() > peak) peak = stack_used();
        stack_paint();
        meter_start();
        bool d = tls_mlkem512_decaps(ss2, ct, dk);
        c_dec = meter_stop();
        if (stack_used() > peak) peak = stack_used();
        r_rt += g && e && d && !memcmp(ss, ss2, 32);
    }
    tally(r_rt == 10);

    memcpy(ek2, ek, sizeof ek);             /* malformed ek: coefficient 4095 */
    ek2[0] = 0xFF; ek2[1] |= 0x0F;
    r_ek = !tls_mlkem512_check_ek(ek2) && !tls_mlkem512_encaps(ct, ss, ek2);
    tally(r_ek);

    tls_mlkem512_encaps(ct, ss, ek);        /* tampered ciphertext */
    memcpy(ct2, ct, sizeof ct);
    ct2[700] ^= 0x40;
    bool d = tls_mlkem512_decaps(ss2, ct2, dk);
    tls_shake256_init(&j);
    tls_shake256_update(&j, dk + TLS_MLKEM512_DK_LEN - 32, 32);
    tls_shake256_update(&j, ct2, sizeof ct2);
    tls_shake256_squeeze(&j, want, 32);
    r_tamper = d && !memcmp(ss2, want, 32) && memcmp(ss2, ss, 32);
    tally(r_tamper);

    dk[TLS_MLKEM512_DK_LEN - 40] ^= 1;      /* corrupt the stored H(ek) */
    r_dk = !tls_mlkem512_decaps(ss2, ct, dk);
    tally(r_dk);

    unsigned ws_size = (unsigned)tls_mlkem512_workspace_size();
    unsigned ram = ws_size + peak;
    tally(ram <= RAM_BUDGET);

    printf("RNG %s  ACVP dec %u/%u\n", r_rng ? "ok" : "NO", r_dec, n);
    printf("ACVP keycheck %u/8\n", r_chk);
    printf("roundtrip %u/10\n", r_rt);
    printf("badek %c tamper %c baddk %c\n", r_ek ? 'y' : 'N', r_tamper ? 'y' : 'N', r_dk ? 'y' : 'N');
    printf("kg  %9lu cyc\n", (unsigned long)c_kg);
    printf("enc %9lu cyc\n", (unsigned long)c_enc);
    printf("dec %9lu cyc\n", (unsigned long)c_dec);
    printf("RAM %u+%u=%u<=%u\n", ws_size, peak, ram, RAM_BUDGET);
    printf("%s %u/%u\n", fail ? "FAILED" : "ALL PASS", pass, pass + fail);
    os_GetKey();
    lwip_stop();
    return 0;
}
