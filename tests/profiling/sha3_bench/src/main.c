/*
 * SHA-3 / SHAKE cycle benchmark (see README.md).
 */
#include <ti/screen.h>
#include <ti/getkey.h>
#include <sys/timers.h>
#include <stdio.h>
#include <string.h>

#include <lwip/cryptography/sha3.h>
#include <lwip/cryptography/hash.h>
#include <lwip.h>

static struct tls_sha3_context ctx;
static struct tls_hash_context hctx;
static uint8_t msg[1024];
static uint8_t out[840];

static void meter_start(void)
{
    __asm__ volatile("di");
    timer_Disable(1);
    timer_Set(1, 0);
    timer_Enable(1, TIMER_CPU, TIMER_NOINT, TIMER_UP);
}

static uint32_t meter_stop(void)
{
    timer_Disable(1);
    uint32_t c = *TIMER_COUNT_ADDR(1);
    __asm__ volatile("ei");
    return c;
}

static void row(const char *name, uint32_t total, unsigned reps, unsigned bytes)
{
    uint32_t avg = total / reps;
    unsigned long us = avg / 48u;              /* 48 cycles per us */
    if (bytes)
        printf("%-9s%8lu %3lu.%lu\n", name, (unsigned long)avg,
               (unsigned long)(avg / bytes), (unsigned long)((avg % bytes) * 10 / bytes));
    else
        printf("%-9s%8lu%4lu.%lu\n", name, (unsigned long)avg, us / 1000, (us % 1000) / 100);
}

enum { SHA3_256, SHA3_512, SHAKE128, SHAKE256 };

static uint32_t run(int alg, size_t inlen, size_t outlen, unsigned reps)
{
    uint32_t c;
    meter_start();
    for (unsigned r = 0; r < reps; r++) {
        switch (alg) {
        case SHA3_256: tls_sha3_256_init(&ctx); tls_sha3_256_update(&ctx, msg, inlen);
                       tls_sha3_256_digest(&ctx, out); break;
        case SHA3_512: tls_sha3_512_init(&ctx); tls_sha3_512_update(&ctx, msg, inlen);
                       tls_sha3_512_digest(&ctx, out); break;
        case SHAKE128: tls_shake128_init(&ctx); tls_shake128_update(&ctx, msg, inlen);
                       tls_shake128_squeeze(&ctx, out, outlen); break;
        case SHAKE256: tls_shake256_init(&ctx); tls_shake256_update(&ctx, msg, inlen);
                       tls_shake256_squeeze(&ctx, out, outlen); break;
        }
    }
    c = meter_stop();
    return c;
}

int main(void)
{
    uint32_t c;
    if (!lwip_start()) return 1;
    for (unsigned i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7 + 1);

    os_ClrHome();
    printf("op         cycles    ms\n");
    meter_start();
    for (unsigned r = 0; r < 16; r++) tls_keccak_f1600(ctx.state);
    c = meter_stop();
    row("f1600", c, 16, 0);
    row("S3-256 0", run(SHA3_256, 0, 0, 8), 8, 0);
    row("S3-256 64", run(SHA3_256, 64, 0, 8), 8, 0);
    row("S3-512 64", run(SHA3_512, 64, 0, 8), 8, 0);
    row("SHK128 1b", run(SHAKE128, 32, 168, 8), 8, 0);   /* one XOF block */
    row("SHK128 5b", run(SHAKE128, 34, 840, 4), 4, 0);   /* SampleNTT-sized */
    row("SHK256 1b", run(SHAKE256, 33, 128, 8), 8, 0);  /* ML-KEM PRF eta=2 */
    /* SHA-256 reference through the generic API */
    meter_start();
    for (unsigned r = 0; r < 8; r++) {
        tls_hash_context_init(&hctx, TLS_HASH_SHA256);
        tls_hash_update(&hctx, msg, 64);
        tls_hash_digest(&hctx, out);
    }
    c = meter_stop();
    row("SHA256 64", c, 8, 0);
    os_GetKey();

    os_ClrHome();
    printf("1 KiB     cycles  cyc/B\n");
    row("S3-256", run(SHA3_256, 1024, 0, 4), 4, 1024);
    row("S3-512", run(SHA3_512, 1024, 0, 4), 4, 1024);
    row("SHAKE128", run(SHAKE128, 1024, 32, 4), 4, 1024);
    row("SHAKE256", run(SHAKE256, 1024, 64, 4), 4, 1024);
    row("SHK128 sq", run(SHAKE128, 0, 840, 4), 4, 840);
    meter_start();
    for (unsigned r = 0; r < 4; r++) {
        tls_hash_context_init(&hctx, TLS_HASH_SHA256);
        tls_hash_update(&hctx, msg, 1024);
        tls_hash_digest(&hctx, out);
    }
    c = meter_stop();
    row("SHA256", c, 4, 1024);
    printf("ctx %u B\n", (unsigned)sizeof(struct tls_sha3_context));
    os_GetKey();
    tls_sha3_clear(&ctx);
    tls_hash_clear(&hctx);
    lwip_stop();
    return 0;
}
