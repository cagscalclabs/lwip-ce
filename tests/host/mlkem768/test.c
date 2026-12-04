/* Host test for ML-KEM-512 and ML-KEM-768 (FIPS 203): NIST ACVP vectors (read
 * from stdin, prepared by run.py), exhaustive arithmetic checks, parameter
 * set sizes, 1000 random roundtrips per set, malformed-ek rejection,
 * tampered-ciphertext implicit rejection and corrupted-dk rejection. */
#define TLS_MLKEM_TEST
#include "../../../src/tls/core/mlkem.c"
#include <stdio.h>
#include <stdlib.h>

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); } } while (0)

/* One parameter set, bound through its public entry points. */
struct set {
    const char *name;
    const struct mlkem_params *p;
    size_t ek_len, dk_len, ct_len;
    bool (*keygen)(uint8_t *, uint8_t *);
    bool (*encaps)(uint8_t *, uint8_t *, const uint8_t *);
    bool (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
    bool (*check_ek)(const uint8_t *);
    bool (*check_dk)(const uint8_t *);
    bool (*keygen_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
    bool (*encaps_derand)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
};
#define SET(N) { "ML-KEM-" #N, &mlkem##N, TLS_MLKEM##N##_EK_LEN, TLS_MLKEM##N##_DK_LEN,   \
                 TLS_MLKEM##N##_CT_LEN, tls_mlkem##N##_keygen, tls_mlkem##N##_encaps,     \
                 tls_mlkem##N##_decaps, tls_mlkem##N##_check_ek, tls_mlkem##N##_check_dk, \
                 tls_mlkem##N##_keygen_derand, tls_mlkem##N##_encaps_derand }
static const struct set sets[2] = { SET(512), SET(768) };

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
    static const unsigned ds[] = {1, 4, 5, 10, 11};
    for (uint32_t x = 0; x < MLKEM_Q; x++)
        for (unsigned i = 0; i < 5; i++) {
            unsigned d = ds[i];
            uint32_t e = (((x << (d + 1)) + MLKEM_Q) / (2 * MLKEM_Q)) & ((1u << d) - 1);
            CHECK(compress((uint16_t)x, d) == e, "compress_%u(%u)", d, x);
        }
    printf("arithmetic: reduce24/divq exhaustive over [0,q^2+q), Compress_1/4/5/10/11 exhaustive over [0,q): ok\n");
}

static void size_checks(void)
{
    for (int i = 0; i < 2; i++) {
        const struct set *t = &sets[i];
        printf("%s sizes: ek %u, dk %u, ct %u bytes (k=%u eta1=%u du=%u dv=%u)\n", t->name,
               t->p->ek_len, t->p->dk_len, t->p->ct_len, t->p->k, t->p->eta1, t->p->du, t->p->dv);
        CHECK(t->p->ek_len == t->ek_len && t->p->dk_len == t->dk_len && t->p->ct_len == t->ct_len,
              "%s params vs header", t->name);
    }
    CHECK(TLS_MLKEM768_EK_LEN == 1184 && TLS_MLKEM768_DK_LEN == 2400 && TLS_MLKEM768_CT_LEN == 1088 &&
          mlkem768.ek_len == 1184 && mlkem768.dk_len == 2400 && mlkem768.ct_len == 1088, "ML-KEM-768 sizes");
    CHECK(TLS_MLKEM512_EK_LEN == 800 && TLS_MLKEM512_DK_LEN == 1632 && TLS_MLKEM512_CT_LEN == 768 &&
          mlkem512.ek_len == 800 && mlkem512.dk_len == 1632 && mlkem512.ct_len == 768, "ML-KEM-512 sizes");
    printf("ML-KEM-768 sizes ek=1184 dk=2400 ct=1088 asserted: %s\n",
           mlkem768.ek_len == 1184 && mlkem768.dk_len == 2400 && mlkem768.ct_len == 1088 ? "ok" : "NO");
}

#define EKMAX TLS_MLKEM768_EK_LEN
#define DKMAX TLS_MLKEM768_DK_LEN
#define CTMAX TLS_MLKEM768_CT_LEN
static uint8_t ek[EKMAX], dk[DKMAX], ct[CTMAX], ek2[EKMAX], dk2[DKMAX], ct2[CTMAX];
static uint8_t ss[32], ss2[32], want[32], seed1[32], seed2[32];
static char line[16384];

static void acvp_vectors(void)
{
    unsigned counts[2][5] = {{0}}, passes[2][5] = {{0}};
    while (fgets(line, sizeof line, stdin)) {
        char *f[7] = {0}; int nf = 0;
        for (char *tok = strtok(line, " \n"); tok && nf < 7; tok = strtok(NULL, " \n")) f[nf++] = tok;
        if (nf < 2) continue;
        int si = !strcmp(f[0], "768");
        const struct set *t = &sets[si];
        unsigned *c = counts[si], *ps = passes[si];
        char **a = f + 1;
        if (!strcmp(a[0], "KG")) {            /* d z ek dk */
            unhex(seed1, a[1]); unhex(seed2, a[2]); unhex(ek2, a[3]); unhex(dk2, a[4]);
            t->keygen_derand(ek, dk, seed1, seed2);
            c[0]++; ps[0] += !memcmp(ek, ek2, t->ek_len) && !memcmp(dk, dk2, t->dk_len);
        } else if (!strcmp(a[0], "EN")) {     /* ek m c k */
            unhex(ek2, a[1]); unhex(seed1, a[2]); unhex(ct2, a[3]); unhex(want, a[4]);
            bool ok = t->encaps_derand(ct, ss, ek2, seed1);
            c[1]++; ps[1] += ok && !memcmp(ct, ct2, t->ct_len) && !memcmp(ss, want, 32);
        } else if (!strcmp(a[0], "DE")) {     /* dk c k */
            unhex(dk2, a[1]); unhex(ct2, a[2]); unhex(want, a[3]);
            bool ok = t->decaps(ss, ct2, dk2);
            c[2]++; ps[2] += ok && !memcmp(ss, want, 32);
        } else if (!strcmp(a[0], "DK")) {     /* dk expected */
            unhex(dk2, a[1]);
            c[3]++; ps[3] += t->check_dk(dk2) == (a[2][0] == '1');
        } else if (!strcmp(a[0], "EK")) {     /* ek expected */
            unhex(ek2, a[1]);
            bool expect = a[2][0] == '1';
            bool enc = t->encaps(ct, ss, ek2);
            c[4]++; ps[4] += t->check_ek(ek2) == expect && enc == expect;
        }
    }
    const char *names[5] = {"keyGen", "encapsulation", "decapsulation", "decapsulationKeyCheck", "encapsulationKeyCheck"};
    for (int s = 0; s < 2; s++)
        for (int i = 0; i < 5; i++) {
            printf("ACVP %s %-22s %2u/%-2u\n", sets[s].name, names[i], passes[s][i], counts[s][i]);
            CHECK(counts[s][i] > 0 && passes[s][i] == counts[s][i], "ACVP %s %s", sets[s].name, names[i]);
        }
}

static void roundtrips_and_negative(const struct set *t)
{
    unsigned ok = 0;
    for (int i = 0; i < 1000; i++) {
        bool g = t->keygen(ek, dk);
        bool e = t->encaps(ct, ss, ek);
        bool d = t->decaps(ss2, ct, dk);
        ok += g && e && d && !memcmp(ss, ss2, 32);
    }
    printf("%s random encaps->decaps roundtrips: %u/1000\n", t->name, ok);
    CHECK(ok == 1000, "%s roundtrips", t->name);

    /* Malformed ek: a 12-bit coefficient >= q must be rejected (Section 7.2).
     * Tried in the first and the last polynomial of t-hat. */
    static const uint8_t zero[CTMAX];
    bool rej = true;
    for (size_t off = 0; off <= t->ek_len - 32 - POLY12_BYTES; off += t->ek_len - 32 - POLY12_BYTES) {
        memcpy(ek2, ek, t->ek_len);
        ek2[off] = 0xFF; ek2[off + 1] |= 0x0F;            /* coefficient = 4095 */
        memset(ct, 0xAA, sizeof ct); memset(ss, 0xAA, 32);
        rej = rej && !t->check_ek(ek2) && !t->encaps(ct, ss, ek2);
        rej = rej && !memcmp(ct, zero, t->ct_len) && !memcmp(ss, zero, 32);
        ek2[off] = 0x01; ek2[off + 1] = (uint8_t)((ek[off + 1] & 0xF0) | 0x0D);  /* 3329 = 0xD01 */
        rej = rej && !t->check_ek(ek2);
        memcpy(ek2, ek, t->ek_len);
        ek2[t->ek_len - 33] = 0xFF;                       /* last coefficient >= 0xFF0 */
        rej = rej && !t->check_ek(ek2);
    }
    printf("%s malformed encapsulation key (coefficient 4095, exactly q, last coefficient) rejected: %s\n",
           t->name, rej ? "yes" : "NO");
    CHECK(rej, "%s malformed ek accepted", t->name);

    /* Tampered ciphertext (in u and in v): decaps returns J(z || c'). */
    bool implicit = true;
    size_t spots[2] = { 100, t->ct_len - 1 };
    t->encaps(ct, ss, ek);
    for (int i = 0; i < 2; i++) {
        memcpy(ct2, ct, t->ct_len);
        ct2[spots[i]] ^= 0x01;
        bool dec = t->decaps(ss2, ct2, dk);
        struct tls_sha3_context j;
        tls_shake256_init(&j);
        tls_shake256_update(&j, dk + t->dk_len - 32, 32);
        tls_shake256_update(&j, ct2, t->ct_len);
        tls_shake256_squeeze(&j, want, 32);
        implicit = implicit && dec && !memcmp(ss2, want, 32) && memcmp(ss2, ss, 32);
    }
    printf("%s tampered ciphertext returns implicit-rejection key J(z||c): %s\n", t->name, implicit ? "yes" : "NO");
    CHECK(implicit, "%s tampered ciphertext", t->name);

    /* Corrupted dk fails the Section 7.3 hash check. */
    memcpy(dk2, dk, t->dk_len);
    dk2[(size_t)t->p->k * POLY12_BYTES + 5] ^= 1;
    bool baddk = !t->check_dk(dk2) && !t->decaps(ss2, ct, dk2);
    printf("%s corrupted decapsulation key rejected by hash check: %s\n", t->name, baddk ? "yes" : "NO");
    CHECK(baddk, "%s corrupted dk accepted", t->name);
}

int main(void)
{
    arithmetic_checks();
    size_checks();
    acvp_vectors();
    for (int i = 0; i < 2; i++)
        roundtrips_and_negative(&sets[i]);
    printf("workspace: %zu bytes\n", tls_mlkem768_workspace_size());
    if (failures) { printf("ML-KEM host test: %d FAILURE(S)\n", failures); return 1; }
    printf("ML-KEM host test: PASS\n");
    return 0;
}
