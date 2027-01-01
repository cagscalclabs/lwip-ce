/* Host test for ML-KEM-512 (FIPS 203): NIST ACVP vectors (read from stdin,
 * prepared by run.py), exhaustive arithmetic checks, 1000 random roundtrips,
 * malformed-ek rejection and tampered-ciphertext implicit rejection. */
#define TLS_MLKEM_TEST
#include "../../../src/tls/core/mlkem.c"
#include <stdio.h>
#include <stdlib.h>

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); } } while (0)

static size_t unhex(uint8_t *out, const char *hex)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); out[i] = (uint8_t)v; }
    return n;
}

static void arithmetic_checks(void)
{
    for (uint32_t x = 0; x < (uint32_t)MLKEM_Q * MLKEM_Q + MLKEM_Q; x++)
        if (reduce24(x) != x % MLKEM_Q || divq(x) != x / MLKEM_Q) { CHECK(0, "reduce24/divq(%u)", x); return; }
    for (uint32_t x = 0; x < MLKEM_Q; x++) {
        uint32_t e1 = (((x << 2) + MLKEM_Q) / (2 * MLKEM_Q)) & 1;
        uint32_t e4 = (((x << 5) + MLKEM_Q) / (2 * MLKEM_Q)) & 0x0F;
        uint32_t e10 = (((x << 11) + MLKEM_Q) / (2 * MLKEM_Q)) & 0x3FF;
        CHECK(compress1((uint16_t)x) == e1 && compress4((uint16_t)x) == e4 &&
              compress10((uint16_t)x) == e10, "compress(%u)", x);
    }
    printf("arithmetic: reduce24/divq exhaustive over [0,q^2+q), Compress_1/4/10 exhaustive over [0,q): ok\n");
}

static uint8_t ek[TLS_MLKEM512_EK_LEN], dk[TLS_MLKEM512_DK_LEN], ct[TLS_MLKEM512_CT_LEN];
static uint8_t ek2[TLS_MLKEM512_EK_LEN], dk2[TLS_MLKEM512_DK_LEN], ct2[TLS_MLKEM512_CT_LEN];
static uint8_t ss[32], ss2[32], want[32], seed1[32], seed2[32];
static char line[16384];

static void acvp_vectors(void)
{
    unsigned counts[5] = {0}, passes[5] = {0};
    while (fgets(line, sizeof line, stdin)) {
        char *f[6] = {0}; int nf = 0;
        for (char *tok = strtok(line, " \n"); tok && nf < 6; tok = strtok(NULL, " \n")) f[nf++] = tok;
        if (nf == 0) continue;
        if (!strcmp(f[0], "KG")) {            /* d z ek dk */
            unhex(seed1, f[1]); unhex(seed2, f[2]); unhex(ek2, f[3]); unhex(dk2, f[4]);
            tls_mlkem512_keygen_derand(ek, dk, seed1, seed2);
            counts[0]++; passes[0] += !memcmp(ek, ek2, sizeof ek) && !memcmp(dk, dk2, sizeof dk);
        } else if (!strcmp(f[0], "EN")) {     /* ek m c k */
            unhex(ek2, f[1]); unhex(seed1, f[2]); unhex(ct2, f[3]); unhex(want, f[4]);
            bool ok = tls_mlkem512_encaps_derand(ct, ss, ek2, seed1);
            counts[1]++; passes[1] += ok && !memcmp(ct, ct2, sizeof ct) && !memcmp(ss, want, 32);
        } else if (!strcmp(f[0], "DE")) {     /* dk c k */
            unhex(dk2, f[1]); unhex(ct2, f[2]); unhex(want, f[3]);
            bool ok = tls_mlkem512_decaps(ss, ct2, dk2);
            counts[2]++; passes[2] += ok && !memcmp(ss, want, 32);
        } else if (!strcmp(f[0], "DK")) {     /* dk expected */
            unhex(dk2, f[1]);
            counts[3]++; passes[3] += tls_mlkem512_check_dk(dk2) == (f[2][0] == '1');
        } else if (!strcmp(f[0], "EK")) {     /* ek expected */
            unhex(ek2, f[1]);
            bool expect = f[2][0] == '1';
            bool enc = tls_mlkem512_encaps(ct, ss, ek2);
            counts[4]++; passes[4] += tls_mlkem512_check_ek(ek2) == expect && enc == expect;
        }
    }
    const char *names[5] = {"keyGen", "encapsulation", "decapsulation", "decapsulationKeyCheck", "encapsulationKeyCheck"};
    for (int i = 0; i < 5; i++) {
        printf("ACVP ML-KEM-512 %-22s %2u/%-2u\n", names[i], passes[i], counts[i]);
        CHECK(counts[i] > 0 && passes[i] == counts[i], "ACVP %s", names[i]);
    }
}

static void roundtrips_and_negative(void)
{
    unsigned ok = 0;
    for (int i = 0; i < 1000; i++) {
        bool g = tls_mlkem512_keygen(ek, dk);
        bool e = tls_mlkem512_encaps(ct, ss, ek);
        bool d = tls_mlkem512_decaps(ss2, ct, dk);
        ok += g && e && d && !memcmp(ss, ss2, 32);
    }
    printf("random encaps->decaps roundtrips: %u/1000\n", ok);
    CHECK(ok == 1000, "roundtrips");

    /* Malformed ek: a 12-bit coefficient >= q must be rejected (Section 7.2). */
    memcpy(ek2, ek, sizeof ek);
    ek2[0] = 0xFF; ek2[1] |= 0x0F;           /* first coefficient = 4095 */
    memset(ct, 0xAA, sizeof ct); memset(ss, 0xAA, 32);
    bool rej = !tls_mlkem512_check_ek(ek2) && !tls_mlkem512_encaps(ct, ss, ek2);
    uint8_t zero[TLS_MLKEM512_CT_LEN] = {0};
    rej = rej && !memcmp(ct, zero, sizeof ct) && !memcmp(ss, zero, 32);
    ek2[0] = (uint8_t)0x01; ek2[1] = (uint8_t)((ek[1] & 0xF0) | 0x0D);  /* 3329 = 0xD01 */
    rej = rej && !tls_mlkem512_check_ek(ek2);
    printf("malformed encapsulation key (coefficient 4095, then exactly q) rejected: %s\n", rej ? "yes" : "NO");
    CHECK(rej, "malformed ek accepted");

    /* Tampered ciphertext: decaps must return J(z || c'), the implicit-rejection key. */
    tls_mlkem512_encaps(ct, ss, ek);
    memcpy(ct2, ct, sizeof ct);
    ct2[100] ^= 0x01;
    bool dec = tls_mlkem512_decaps(ss2, ct2, dk);
    struct tls_sha3_context j;
    tls_shake256_init(&j);
    tls_shake256_update(&j, dk + TLS_MLKEM512_DK_LEN - 32, 32);
    tls_shake256_update(&j, ct2, sizeof ct2);
    tls_shake256_squeeze(&j, want, 32);
    bool implicit = dec && !memcmp(ss2, want, 32) && memcmp(ss2, ss, 32);
    printf("tampered ciphertext returns implicit-rejection key J(z||c): %s\n", implicit ? "yes" : "NO");
    CHECK(implicit, "tampered ciphertext");

    /* Corrupted dk fails the Section 7.3 hash check. */
    memcpy(dk2, dk, sizeof dk);
    dk2[DK_PKE_BYTES + 5] ^= 1;
    CHECK(!tls_mlkem512_check_dk(dk2) && !tls_mlkem512_decaps(ss2, ct, dk2), "corrupted dk accepted");
    printf("corrupted decapsulation key rejected by hash check: yes\n");
}

/* The SHA-3/SHAKE wrappers report misuse instead of silently ignoring it. */
static void sha3_misuse(void)
{
    struct tls_sha3_context c;
    uint8_t out[64], msg[3] = {'a', 'b', 'c'};
    bool ok = tls_shake128_init(&c) && tls_shake128_update(&c, msg, sizeof msg) &&
              tls_shake128_squeeze(&c, out, 16);
    ok = ok && !tls_shake128_update(&c, msg, 1);       /* absorb after squeeze */
    ok = ok && tls_shake128_squeeze(&c, out, 16);      /* stream still usable */
    ok = ok && tls_sha3_256_init(&c) && tls_sha3_256_update(&c, msg, sizeof msg) &&
         tls_sha3_256_digest(&c, out);
    ok = ok && !tls_sha3_256_update(&c, msg, 1);       /* digest wiped the context */
    ok = ok && !tls_sha3_256_digest(&c, out);
    ok = ok && tls_sha3_512_init(&c) && !tls_sha3_512_update(&c, NULL, 1) &&
         !tls_sha3_512_digest(&c, NULL) && !tls_shake256_squeeze(NULL, out, 1) &&
         !tls_shake256_update(NULL, msg, 1);
    tls_sha3_clear(&c);
    printf("SHA-3/SHAKE misuse reported (absorb after squeeze, wiped ctx, NULLs): %s\n", ok ? "yes" : "NO");
    CHECK(ok, "SHA-3 misuse not reported");
}

/* The workspace is a one-shot heap allocation (heap_shim.c counts them). */
extern size_t heap_shim_live, heap_shim_peak_request, heap_shim_calls, heap_shim_tls_used;
extern int heap_shim_fail_next;
extern int heap_shim_accel_loaded;

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    while (n--) acc |= *p++;
    return acc == 0;
}

static void heap_checks(void)
{
    static uint8_t ek[TLS_MLKEM512_EK_LEN], dk[TLS_MLKEM512_DK_LEN], ct[TLS_MLKEM512_CT_LEN];
    uint8_t ss[32], ss2[32];
    CHECK(heap_shim_live == 0, "workspace leaked (%zu live)", heap_shim_live);
    CHECK(heap_shim_peak_request == sizeof(struct mlkem_ws), "largest request %zu", heap_shim_peak_request);
    bool ok = tls_mlkem512_keygen(ek, dk) && tls_mlkem512_encaps(ct, ss, ek);
    CHECK(ok, "keygen/encaps");
    heap_shim_fail_next = 1;
    bool f1 = !tls_mlkem512_decaps(ss2, ct, dk) && all_zero(ss2, 32);
    heap_shim_fail_next = 1;
    bool f2 = !tls_mlkem512_encaps(ct, ss2, ek) && all_zero(ct, sizeof ct) && all_zero(ss2, 32);
    bool valid = tls_mlkem512_check_ek(ek) && tls_mlkem512_check_dk(dk);
    heap_shim_fail_next = 2;                       /* same valid keys, no workspace */
    bool f4 = valid && !tls_mlkem512_check_ek(ek) && !tls_mlkem512_check_dk(dk);
    heap_shim_fail_next = 1;
    bool f3 = !tls_mlkem512_keygen(ek, dk) && all_zero(ek, sizeof ek) && all_zero(dk, sizeof dk);
    heap_shim_fail_next = 0;
    printf("allocation failure fails closed (decaps, encaps, keygen, checks): %s\n",
           f1 && f2 && f3 && f4 ? "yes" : "NO");
    CHECK(f1 && f2 && f3 && f4, "allocation failure not fail-closed");
    CHECK(heap_shim_live == 0, "workspace leaked after failures");
    printf("workspace heap allocations outstanding after all calls: %zu\n", heap_shim_live);
}

/* The handshake's reserved workspace (crypto_ws.c): while reserved, ML-KEM
 * calls borrow it and allocate nothing; a nested or oversized acquire falls
 * back to the heap; everything is counted as TLS memory and freed once the
 * last reservation is dropped, even if that happens while it is lent out. */
static void reserved_ws_checks(void)
{
    static uint8_t ek[TLS_MLKEM512_EK_LEN], dk[TLS_MLKEM512_DK_LEN], ct[TLS_MLKEM512_CT_LEN];
    uint8_t ss[32], ss2[32];
    size_t cap = sizeof(struct mlkem_ws);

    CHECK(heap_shim_tls_used == 0, "TLS accounting not zero before reserve");
    heap_shim_fail_next = 1;
    CHECK(!tls_crypto_ws_reserve(cap) && heap_shim_live == 0, "failed reserve left something behind");
    heap_shim_fail_next = 1;
    heap_shim_accel_loaded = 1;
    CHECK(tls_crypto_ws_reserve(cap) && !heap_shim_accel_loaded, "reserve did not take the library's memory");
    CHECK(tls_crypto_ws_reserve(cap), "second reservation");
    CHECK(heap_shim_live == 1 && heap_shim_tls_used == cap, "reserve: %zu live, T %zu", heap_shim_live, heap_shim_tls_used);

    size_t calls = heap_shim_calls;
    heap_shim_fail_next = 1000;                    /* any heap use would now fail */
    bool ok = tls_mlkem512_keygen(ek, dk) && tls_mlkem512_encaps(ct, ss, ek) &&
              tls_mlkem512_decaps(ss2, ct, dk) && memcmp(ss, ss2, 32) == 0;
    heap_shim_fail_next = 0;
    CHECK(ok && heap_shim_calls == calls, "reserved workspace not used (%zu heap calls)", heap_shim_calls - calls);

    uint8_t *a = tls_crypto_ws_acquire(cap);
    uint8_t *b = tls_crypto_ws_acquire(16);        /* block is lent: heap fallback */
    uint8_t *c = tls_crypto_ws_acquire(cap + 1);
    CHECK(a && b && c && b != a && c != a && all_zero(a, cap) && all_zero(b, 16),
          "lent block / fallback");
    CHECK(heap_shim_tls_used == cap + 16 + cap + 1, "T while lent: %zu", heap_shim_tls_used);
    memset(a, 0xA5, cap);
    tls_crypto_ws_release(b, 16);
    tls_crypto_ws_release(c, cap + 1);
    tls_crypto_ws_unreserve();
    tls_crypto_ws_unreserve();                     /* last one, while a is lent */
    CHECK(heap_shim_live == 1, "block freed while lent");
    tls_crypto_ws_release(a, cap);
    CHECK(heap_shim_live == 0 && heap_shim_tls_used == 0, "after release: %zu live, T %zu",
          heap_shim_live, heap_shim_tls_used);
    tls_crypto_ws_unreserve();                     /* unbalanced: ignored */
    CHECK(heap_shim_live == 0, "unbalanced unreserve");
    printf("reserved workspace: borrowed with no heap calls, fallback when lent, T accounting balanced: %s\n",
           failures ? "see failures" : "yes");
}

int main(void)
{
    sha3_misuse();
    arithmetic_checks();
    acvp_vectors();
    roundtrips_and_negative();
    heap_checks();
    reserved_ws_checks();
    printf("workspace: %zu bytes\n", tls_mlkem512_workspace_size());
    if (failures) { printf("ML-KEM host test: %d FAILURE(S)\n", failures); return 1; }
    printf("ML-KEM host test: PASS\n");
    return 0;
}
