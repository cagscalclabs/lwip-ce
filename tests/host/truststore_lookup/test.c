#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The headers that truststore.c would pull in for the calculator. */
#define LWIP_IMPORTS_H
#define MEM_BUFFER_H
#define TLS_SCRATCH_H
#define tls_h
#define LWIP_LOGGING_H
#define LWIP_MIN(a, b) ((a) < (b) ? (a) : (b))
#define RSA_MODULUS_MAX_SUPPORTED 512
typedef uint32_t uint24_t;
#include "truststore.h"
#include "hash.h"

static struct
{
    bool initialized;
    bool network_up;
    struct tls_truststore_state truststore;
} tls_ctx;

static uint8_t *store;
static uint16_t store_len;
static int open_files;
static size_t hashed;

static uint8_t mock_open(const char *name, const char *mode) { (void)name, (void)mode; open_files++; return 1; }
static void mock_close(uint8_t h) { (void)h; open_files--; }
static uint16_t mock_size(uint8_t h) { (void)h; return store_len; }
static void *mock_data(uint8_t h) { (void)h; return store; }
static const struct
{
    uint8_t (*ti_open)(const char *, const char *);
    void (*ti_close)(uint8_t);
    uint16_t (*ti_getsize)(uint8_t);
    void *(*ti_getdataptr)(uint8_t);
} file_fn = {mock_open, mock_close, mock_size, mock_data};

static void *tls_scratch_alloc(size_t n) { return malloc(n); }
static void tls_scratch_free(void *p, size_t n) { if (p) { memset(p, 0xA5, n); free(p); } }
static uint32_t lwip_sntp_get_unix_time(void) { return 1000; }
bool tls_bytes_compare(const void *a, const void *b, size_t n) { return memcmp(a, b, n) == 0; }
void tls_secure_memzero(void *p, size_t n) { memset(p, 0, n); }

/* FIPS 180-4, in the calculator's context layout. */
static uint32_t rotate(uint32_t x, int n) { return x >> n | x << (32 - n); }
static uint32_t root_bits(int prime, int cube)
{
    /* The first 32 bits of the fraction of the square or cube root. */
    unsigned __int128 low = 0, high = (unsigned __int128)32 << 32;
    while (high - low > 1)
    {
        unsigned __int128 mid = (low + high) / 2;
        bool above = cube ? mid * mid * mid > (unsigned __int128)prime << 96 : mid * mid > (unsigned __int128)prime << 64;
        if (above) high = mid;
        else low = mid;
    }
    return (uint32_t)low;
}
static uint32_t initial[8], k[64];
static void constants(void)
{
    for (int n = 2, i = 0; i < 64; n++)
    {
        int d = 2;
        while (d * d <= n && n % d) d++;
        if (d * d <= n) continue;
        if (i < 8) initial[i] = root_bits(n, 0);
        k[i++] = root_bits(n, 1);
    }
}
static void block(uint32_t *state, const uint8_t *p)
{
    uint32_t w[64], s[8];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7] + (rotate(w[i - 15], 7) ^ rotate(w[i - 15], 18) ^ w[i - 15] >> 3) +
               (rotate(w[i - 2], 17) ^ rotate(w[i - 2], 19) ^ w[i - 2] >> 10);
    memcpy(s, state, sizeof s);
    for (int i = 0; i < 64; i++)
    {
        uint32_t t = s[7] + (rotate(s[4], 6) ^ rotate(s[4], 11) ^ rotate(s[4], 25)) + ((s[4] & s[5]) ^ (~s[4] & s[6])) + k[i] + w[i];
        uint32_t u = (rotate(s[0], 2) ^ rotate(s[0], 13) ^ rotate(s[0], 22)) + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        memmove(s + 1, s, 7 * sizeof *s);
        s[4] += t;
        s[0] = t + u;
    }
    for (int i = 0; i < 8; i++) state[i] += s[i];
}
bool tls_hash_context_init(struct tls_hash_context *c, uint8_t algorithm)
{
    assert(algorithm == TLS_HASH_SHA256);
    memset(c, 0, sizeof *c);
    c->digestlen = 32;
    memcpy(c->_private.sha256.state, initial, sizeof initial);
    return true;
}
void tls_hash_update(struct tls_hash_context *c, const uint8_t *data, size_t len)
{
    struct tls_sha256_context *s = &c->_private.sha256;
    hashed += len;
    while (len--)
    {
        s->data[s->datalen++] = *data++;
        if (s->datalen == 64)
        {
            block(s->state, s->data);
            s->bitlen += 512;
            s->datalen = 0;
        }
    }
}
void tls_hash_digest(struct tls_hash_context *c, uint8_t *digest)
{
    struct tls_sha256_context s = c->_private.sha256;
    uint64_t bits = s.bitlen + 8u * s.datalen;
    s.data[s.datalen++] = 0x80;
    if (s.datalen > 56)
    {
        memset(s.data + s.datalen, 0, 64 - s.datalen);
        block(s.state, s.data);
        s.datalen = 0;
    }
    memset(s.data + s.datalen, 0, 64 - s.datalen);
    for (int i = 0; i < 8; i++) s.data[63 - i] = (uint8_t)(bits >> 8 * i);
    block(s.state, s.data);
    for (int i = 0; i < 32; i++) digest[i] = (uint8_t)(s.state[i / 4] >> (24 - 8 * (i % 4)));
}

struct tls_rsa_key { size_t exp_len; const uint8_t *exponent; size_t mod_len; const uint8_t *modulus; };
#define RSA_H
#define tls_rsa_h
#define tls_mldsa_h
#define TLS_MLDSA44_PK_LEN 1312u
static bool tls_rsa_decrypt_signature(const uint8_t *s, size_t n, uint8_t *o, const struct tls_rsa_key *key)
{ (void)s, (void)n, (void)o, (void)key; return true; }
static bool tls_rsa_pss_verify(const uint8_t *em, size_t n, const uint8_t *hash, size_t hash_len, uint8_t alg)
{ (void)em, (void)n, (void)hash, (void)hash_len, (void)alg; return true; }
#define ERROR_CODE(...) ((void)0)
#define WARN_CODE(...) ((void)0)
#define INFO(...) ((void)0)
#include "truststore_under_test.c"

#define ROOTS 130

static int compare(const void *a, const void *b) { return memcmp(a, b, 32); }

/* Roots with random names and key sizes; some share their name. */
static void build(void)
{
    static uint8_t ski[ROOTS][32], index[2][ROOTS][34];
    struct tls_truststore_header *header;
    size_t at = 0;

    store = calloc(1, 65535);
    header = (struct tls_truststore_header *)store;
    header->version = TLS_TRUSTSTORE_VERSION;
    header->created_timestamp = 500;
    header->entry_count = ROOTS;
    for (int i = 0; i < ROOTS; i++)
        for (int j = 0; j < 32; j++) ski[i][j] = (uint8_t)rand();
    qsort(ski, ROOTS, 32, compare);
    uint8_t *metadata = store + sizeof *header + 2 * ROOTS * 34;
    for (int i = 0; i < ROOTS; i++)
    {
        size_t key_len = i % 3 == 0 ? 97 : i % 3 == 1 ? 259 : 515;
        struct tls_truststore_entry *e = (struct tls_truststore_entry *)(metadata + at);
        uint32_t len = sizeof *e + key_len;
        len = (len + 3) & ~3u; /* only so that the host may read it aligned */
        e->len = len;
        memset(e->subject, i % 10 == 0 ? 7 : i, 32);
        memcpy(e->ski, ski[i], 32);
        e->expiry_end = 2000;
        e->alg_id = (uint8_t)i;
        for (size_t j = 0; j < key_len; j++) e->key[j] = (uint8_t)rand();
        memcpy(index[0][i], e->ski, 32);
        memcpy(index[1][i], e->subject, 32);
        index[0][i][32] = index[1][i][32] = (uint8_t)at;
        index[0][i][33] = index[1][i][33] = (uint8_t)(at >> 8);
        at += len;
    }
    qsort(index[1], ROOTS, 34, compare);
    memcpy(store + sizeof *header, index, sizeof index);
    store_len = (uint16_t)(sizeof *header + sizeof index + at);
}

int main(void)
{
    struct tls_truststore_entry *found;
    size_t lookups = 0, refused = 0, most = 0;

    constants();
    srand(1);
    build();
    struct tls_hash_context c;
    uint8_t digest[32];
    static const uint8_t abc[] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea};
    tls_hash_context_init(&c, TLS_HASH_SHA256);
    tls_hash_update(&c, (const uint8_t *)"abc", 3);
    tls_hash_digest(&c, digest);
    assert(!memcmp(digest, abc, sizeof abc));

    uint8_t *good = malloc(store_len);
    memcpy(good, store, store_len);
    const uint8_t *metadata = good + sizeof(struct tls_truststore_header) + 2 * ROOTS * 34;

    /* -1: nothing changes. Otherwise one byte changes after startup. */
    for (int at = -1; at < store_len; at = at < 0 ? 0 : at + 331)
    {
        size_t offset = 0;
        for (int i = 0; i < ROOTS; i++)
        {
            const struct tls_truststore_entry *want = (const struct tls_truststore_entry *)(metadata + offset);
            offset += want->len;
            if (at >= 0 && i % 9 != at % 9) continue;
            for (int by_subject = 0; by_subject < 2; by_subject++)
            {
                memcpy(store, good, store_len);
                assert(tls_truststore_init() == TLS_STORE_OK);
                if (at >= 0) store[at] ^= 1u << (at % 8);
                hashed = 0;
                bool ok = by_subject ? tls_truststore_lookup_by_subject(want->subject, 32, &found)
                                     : tls_truststore_lookup(want->ski, &found);
                if (hashed > most) most = hashed;
                lookups++;
                if (ok)
                {
                    /* Roots that share a name: any one of them, as long as it is unchanged. */
                    const uint8_t *from = metadata;
                    bool same = false;
                    for (int j = 0; j < ROOTS; j++)
                    {
                        const struct tls_truststore_entry *e = (const struct tls_truststore_entry *)from;
                        same |= e->len == found->len && !memcmp(e, found, e->len) && !memcmp(e->subject, want->subject, 32) &&
                                (by_subject || e == want);
                        from += e->len;
                    }
                    assert(same);
                    assert(truststore_valid_for_session);
                }
                else
                {
                    assert(at >= 0);
                    refused++;
                    assert(!truststore_valid_for_session && truststore_entry_copy == NULL);
                    assert(!tls_truststore_lookup(want->ski, &found));
                }
                assert(open_files == 0);
            }
        }
    }
    uint8_t unknown[32] = {1};
    memcpy(store, good, store_len);
    assert(tls_truststore_init() == TLS_STORE_OK);
    assert(!tls_truststore_lookup(unknown, &found) && truststore_valid_for_session);
    tls_truststore_cleanup();
    assert(refused > 0 && most < store_len);
    printf("truststore: %zu lookups in %u bytes, %zu refused after a change, at most %zu bytes hashed\n", lookups,
           store_len, refused, most);
    free(good);
    free(store);
    return 0;
}
