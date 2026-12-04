/* Host stand-ins for the eZ80-only pieces ML-KEM links against:
 * Keccak-f[1600] (primitives/keccak.s), bytes.s helpers and the RNG. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint64_t rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const unsigned rotc[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const unsigned piln[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
#define ROL(x, s) (((x) << (s)) | ((x) >> (64 - (s))))

void tls_keccak_f1600(uint8_t state[200])
{
    uint64_t st[25], bc[5], t;
    for (int i = 0; i < 25; i++) {          /* lanes are little-endian */
        st[i] = 0;
        for (int b = 7; b >= 0; b--) st[i] = (st[i] << 8) | state[8 * i + b];
    }
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROL(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = piln[i];
            bc[0] = st[j];
            st[j] = ROL(t, rotc[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= rc[r];
    }
    for (int i = 0; i < 25; i++)
        for (int b = 0; b < 8; b++) state[8 * i + b] = (uint8_t)(st[i] >> (8 * b));
}

void tls_secure_memzero(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

bool tls_bytes_compare(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}

void *tls_random_bytes(void *buffer, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return NULL;
    size_t got = fread(buffer, 1, len, f);
    fclose(f);
    return got == len ? buffer : NULL;
}

void *tls_random_bytes_ex(void *buffer, size_t len, uint16_t strength_bits)
{
    (void)strength_bits;
    return tls_random_bytes(buffer, len);
}
