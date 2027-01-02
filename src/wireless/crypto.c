#include <string.h>

#include "lwip/app_config.h"
#include "lwip/mem.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include "apps/altcp_tls/altcp_tls_ce.h"
#include "../tls/includes/bytes.h"
#include "../tls/includes/random.h"
#include "../tls/includes/scratch.h"
#include "armaccel/armaccel.h"
#include "wireless/crypto.h"
#include "wireless/wifi_hook.h"
#include "wireless/wifi_proto.h"

#define CRYPTO_JOBS 8
#define CRYPTO_TIMEOUT_MS 2000
#define CRYPTO_TICK_MS 250
#define CRYPTO_INSTANTIATE_BYTES 48
#define CRYPTO_RESEED_BYTES 24
#define ACCEL_TICK_MS 10
#define ACCEL_SEED_TICK_MS 250
#define ACCEL_RANDOM_TIMEOUT_MS 1000
#define ACCEL_RANDOM_BYTES 24

enum
{
    JOB_FREE,
    JOB_SENT,
    JOB_ACCEL, /* at the coprocessor, not the bridge */
    JOB_DONE
};

typedef struct
{
    lwip_crypto_job_t id;
    uint8_t state : 4;
    uint8_t status : 4; /* lwip_crypto_status_t */
    uint8_t op;
    uint8_t seq;
    unsigned int sent; /* low 24 bits of sys_now() */
    uint8_t *out; /* result; the owner cancels the job before freeing it */
    uint8_t out_len;
} job_t;

static job_t g_jobs[CRYPTO_JOBS];
static lwip_crypto_job_t g_next_id;
static uint8_t g_caps;
static uint8_t g_info_seq;
static uint8_t g_random_seq;
static uint8_t g_random_len;
static bool g_trng;

static bool g_tick_armed;
static bool g_ready_armed;

/* X25519 and ECDSA checks on the ARM coprocessor of Python models, through the ARMACCEL library. It runs one job at a
 * time; a second one goes to the bridge or to local code. */
typedef struct
{
    job_t *job;
    uint8_t ticket;    /* the coprocessor took the input */
    bool keygen;
    uint8_t function;
    uint8_t input_len;
    uint8_t input[]; /* until then */
} accel_job_t;

static accel_job_t *g_accel_job; /* on the heap: .bss has no room */

typedef struct
{
    uint8_t ticket;
    bool ready;
    unsigned int sent;
    uint8_t bytes[ACCEL_RANDOM_BYTES];
} accel_random_t;

static accel_random_t *g_accel_random;

static void ready(void *arg)
{
    (void)arg;
    g_ready_armed = false;
    altcp_tls_ce_offload_ready();
}

static void finish(job_t *job, uint8_t status)
{
    job->status = status;
    job->state = JOB_DONE;
    if (!g_ready_armed)
    {
        g_ready_armed = true;
        sys_timeout(0, ready, NULL);
    }
}

static void tick(void *arg)
{
    bool waiting = false;

    (void)arg;
    g_tick_armed = false;
    for (uint8_t i = 0; i < CRYPTO_JOBS; i++)
    {
        if (g_jobs[i].state != JOB_SENT)
            continue;
        if ((unsigned int)sys_now() - g_jobs[i].sent >= CRYPTO_TIMEOUT_MS)
            finish(&g_jobs[i], LWIP_CRYPTO_FAILED);
        else
            waiting = true;
    }
    if (waiting)
    {
        g_tick_armed = true;
        sys_timeout(CRYPTO_TICK_MS, tick, NULL);
    }
}

/* Claims a slot and a frame; the caller fills the body and calls send(). */
static job_t *allocate_job(void)
{
    for (uint8_t i = 0; i < CRYPTO_JOBS; i++)
    {
        job_t *job = &g_jobs[i];

        if (job->state != JOB_FREE)
            continue;
        if (++g_next_id == 0)
            g_next_id = 1;
        job->id = g_next_id;
        return job;
    }
    return NULL;
}

static job_t *start(uint8_t cap, uint8_t op, uint16_t body_len, struct pbuf **p)
{
    if (!(g_caps & cap))
        return NULL;
    job_t *job = allocate_job();
    if (!job)
        return NULL;
    *p = lwip_wifi_frame(op, body_len, &job->seq);
    if (!*p)
        return NULL;
    job->op = op;
    return job;
}

static lwip_crypto_job_t send(job_t *job, struct pbuf *p)
{
    if (lwip_wifi_frame_send(p) != ERR_OK)
        return 0;
    job->state = JOB_SENT;
    job->sent = (unsigned int)sys_now();
    if (!g_tick_armed)
    {
        g_tick_armed = true;
        sys_timeout(CRYPTO_TICK_MS, tick, NULL);
    }
    return job->id;
}

static job_t *find(lwip_crypto_job_t id)
{
    for (uint8_t i = 0; id && i < CRYPTO_JOBS; i++)
    {
        if (g_jobs[i].state != JOB_FREE && g_jobs[i].id == id)
            return &g_jobs[i];
    }
    return NULL;
}

static void accel_tick(void *arg);

static void accel_forget(void)
{
    sys_untimeout(accel_tick, NULL);
    tls_secure_memzero(g_accel_job, sizeof *g_accel_job + g_accel_job->input_len);
    mem_free(g_accel_job);
    g_accel_job = NULL;
}

static void release(job_t *job)
{
    if (g_accel_job && job == g_accel_job->job)
        accel_forget();
    tls_secure_memzero(job, sizeof *job);
}

static void accel_finish(uint8_t status)
{
    job_t *job = g_accel_job->job;

    accel_forget();
    finish(job, status);
}

static void accel_random_tick(void *arg);

static bool accel_random_running(void)
{
    return g_accel_random && !g_accel_random->ready;
}

static void accel_random_forget(void)
{
    sys_untimeout(accel_random_tick, NULL);
    if (!g_accel_random)
        return;
    tls_secure_memzero(g_accel_random, sizeof *g_accel_random);
    mem_free(g_accel_random);
    g_accel_random = NULL;
}

static void accel_random_poll(void)
{
    const lwip_armaccel_output_t output = {g_accel_random->bytes, sizeof g_accel_random->bytes};
    uint8_t status = lwip_armaccel_take(g_accel_random->ticket, &output, 1);

    if (status == ARMACCEL_JOB_OK)
        g_accel_random->ready = true;
    else if (status != ARMACCEL_JOB_NONE ||
             ((unsigned int)sys_now() - g_accel_random->sent) >= ACCEL_RANDOM_TIMEOUT_MS)
        accel_random_forget();
}

static void accel_random_mix(void)
{
    uint8_t bytes[ACCEL_RANDOM_BYTES];

    memcpy(bytes, g_accel_random->bytes, sizeof bytes);
    accel_random_forget();
    tls_random_add_input(bytes, sizeof bytes);
    tls_secure_memzero(bytes, sizeof bytes);
}

static void accel_random_start(void)
{
    static const uint8_t length[] = {ACCEL_RANDOM_BYTES, 0};
    const lwip_armaccel_input_t input = {length, sizeof length};

    g_accel_random = mem_malloc(sizeof *g_accel_random);
    if (!g_accel_random)
        return;
    memset(g_accel_random, 0, sizeof *g_accel_random);
    g_accel_random->sent = (unsigned int)sys_now();
    g_accel_random->ticket = lwip_armaccel_start(ARMACCEL_RANDOM, &input, 1);
    if (!g_accel_random->ticket)
        accel_random_forget();
}

static void accel_random_tick(void *arg)
{
    tls_rng_state_t state = tls_rng_status();

    (void)arg;
    if (!lwip_armaccel_active())
        return;
    if (accel_random_running())
        accel_random_poll();
    else if (g_accel_random)
        accel_random_mix();
    else if (state != TLS_RNG_DRBG_READY_128 && state != TLS_RNG_DRBG_READY_192)
        sys_timeout(ACCEL_SEED_TICK_MS, accel_random_tick, NULL);
    else if (g_accel_job)
        sys_timeout(ACCEL_TICK_MS, accel_random_tick, NULL);
    else
        accel_random_start();
    if (g_accel_random)
        sys_timeout(ACCEL_TICK_MS, accel_random_tick, NULL);
}

void lwip_crypto_accel_random(void)
{
    if (!lwip_armaccel_active() || g_accel_random)
        return;
    sys_untimeout(accel_random_tick, NULL);
    sys_timeout(0, accel_random_tick, NULL);
}

static void accel_poll(void)
{
    job_t *job = g_accel_job->job;

    if (accel_random_running())
    {
        accel_random_poll();
    }
    else if (!g_accel_job->ticket)
    {
        const lwip_armaccel_input_t input = {g_accel_job->input, g_accel_job->input_len};

        /* Refused while the program's own work is running on the chip: ask again. */
        g_accel_job->ticket = lwip_armaccel_start(g_accel_job->function, &input, 1);
        if (g_accel_job->ticket)
            tls_secure_memzero(g_accel_job->input, g_accel_job->input_len);
    }
    else
    {
        const lwip_armaccel_output_t output = {job->out, job->out_len};
        uint8_t status = lwip_armaccel_take(g_accel_job->ticket, &output, job->out != NULL);

        if (status != ARMACCEL_JOB_NONE)
        {
            bool keygen = g_accel_job->keygen;

            accel_finish(status == ARMACCEL_JOB_OK ? LWIP_CRYPTO_OK
                         : status == ARMACCEL_JOB_REJECTED ? LWIP_CRYPTO_REJECTED
                                                           : LWIP_CRYPTO_FAILED);
            if (keygen)
                lwip_crypto_accel_random();
            return;
        }
    }
    if (((unsigned int)sys_now() - job->sent) >= CRYPTO_TIMEOUT_MS)
        accel_finish(LWIP_CRYPTO_FAILED);
}

static void accel_tick(void *arg)
{
    (void)arg;
    if (!g_accel_job)
        return;
    accel_poll();
    if (g_accel_job)
        sys_timeout(ACCEL_TICK_MS, accel_tick, NULL);
}

bool lwip_crypto_accel_busy(void)
{
    return g_accel_job != NULL;
}

void lwip_crypto_accel_settle(void)
{
    while (g_accel_job)
        accel_poll();
    while (accel_random_running())
        accel_random_poll();
}

void lwip_crypto_accel_drop(void)
{
    if (g_accel_job)
        accel_finish(LWIP_CRYPTO_FAILED);
    accel_random_forget();
}

/* Queues a job whose input the caller then writes to g_accel_job->input. */
static lwip_crypto_job_t accel_start(uint8_t function, uint8_t input_len, uint8_t *out, uint8_t out_len)
{
    if (!lwip_armaccel_active() || g_accel_job)
        return 0;
    job_t *job = allocate_job();
    if (!job)
        return 0;
    g_accel_job = mem_malloc(sizeof *g_accel_job + input_len);
    if (!g_accel_job)
        return 0;
    memset(g_accel_job, 0, sizeof *g_accel_job + input_len);
    g_accel_job->job = job;
    g_accel_job->function = function;
    g_accel_job->input_len = input_len;
    job->state = JOB_ACCEL;
    job->sent = (unsigned int)sys_now();
    job->out = out;
    job->out_len = out_len;
    sys_timeout(0, accel_tick, NULL);
    return job->id;
}

static lwip_crypto_job_t accel_x25519(const uint8_t scalar[32], const uint8_t *point, uint8_t out[32])
{
    lwip_crypto_job_t id = accel_start(ARMACCEL_X25519, 64, out, 32);

    if (!id)
        return 0;
    g_accel_job->keygen = point == NULL;
    memcpy(g_accel_job->input, scalar, 32);
    if (point)
        memcpy(g_accel_job->input + 32, point, 32);
    else
        g_accel_job->input[32] = 9;
    return id;
}

static lwip_crypto_job_t accel_verify(uint8_t function, uint8_t curve_len, const uint8_t *digest, const uint8_t *pub,
                                      const uint8_t *rs)
{
    lwip_crypto_job_t id = accel_start(function, 5 * curve_len + 1, NULL, 0);

    if (!id)
        return 0;
    memcpy(g_accel_job->input, rs, 2 * curve_len);
    memcpy(g_accel_job->input + 2 * curve_len, digest, curve_len);
    memcpy(g_accel_job->input + 3 * curve_len, pub, 2 * curve_len + 1);
    return id;
}

lwip_crypto_job_t lwip_crypto_x25519(const uint8_t scalar[32], const uint8_t *point, uint8_t out[32])
{
    lwip_crypto_job_t accel = accel_x25519(scalar, point, out);

    if (accel)
        return accel;

    struct pbuf *p;
    uint8_t *body;
    job_t *job = start(CTL_CAP_X25519, CTL_OP_X25519, 64, &p);

    if (!job)
        return 0;
    job->out = out;
    job->out_len = 32;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, scalar, 32);
    if (point)
    {
        memcpy(body + 32, point, 32);
    }
    else
    {
        memset(body + 32, 0, 32);
        body[32] = 9;
    }
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_rsa_verify(uint8_t alg, const uint8_t digest[32],
                                         const uint8_t *modulus, size_t mod_len,
                                         const uint8_t *exponent, size_t exp_len,
                                         const uint8_t *sig)
{
    struct pbuf *p;
    job_t *job;
    uint8_t *body;

    if (mod_len > 512 || exp_len > 255)
        return 0;
    job = start(CTL_CAP_RSA, CTL_OP_RSA_VERIFY, (uint16_t)(36 + 2 * mod_len + exp_len), &p);
    if (!job)
        return 0;
    job->out = NULL;
    job->out_len = 0;
    body = (uint8_t *)p->payload + CTL_HEADER;
    body[0] = alg;
    memcpy(body + 1, digest, 32);
    body[33] = (uint8_t)mod_len;
    body[34] = (uint8_t)(mod_len >> 8);
    body[35] = (uint8_t)exp_len;
    memcpy(body + 36, modulus, mod_len);
    memcpy(body + 36 + mod_len, exponent, exp_len);
    memcpy(body + 36 + mod_len + exp_len, sig, mod_len);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_p256(const uint8_t scalar[32], const uint8_t *point, uint8_t *out)
{
    struct pbuf *p;
    job_t *job = start(CTL_CAP_P256, CTL_OP_P256, point ? 97 : 32, &p);
    uint8_t *body;

    if (!job)
        return 0;
    job->out = out;
    job->out_len = point ? 32 : 65;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, scalar, 32);
    if (point)
        memcpy(body + 32, point, 65);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_p256_verify(const uint8_t digest[32], const uint8_t pub[65],
                                          const uint8_t rs[64])
{
    lwip_crypto_job_t accel = accel_verify(ARMACCEL_P256_VERIFY, 32, digest, pub, rs);

    if (accel)
        return accel;

    struct pbuf *p;
    job_t *job = start(CTL_CAP_P256, CTL_OP_ECDSA_VERIFY, 161, &p);
    uint8_t *body;

    if (!job)
        return 0;
    job->out = NULL;
    job->out_len = 0;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, digest, 32);
    memcpy(body + 32, pub, 65);
    memcpy(body + 97, rs, 64);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_p384_verify(const uint8_t digest[48], const uint8_t pub[97],
                                          const uint8_t rs[96])
{
    lwip_crypto_job_t accel = 0;

    /* Older firmware takes longer than a job may. */
    if (lwip_armaccel_features() & ARMACCEL_FEATURE_FAST_P384)
        accel = accel_verify(ARMACCEL_P384_VERIFY, 48, digest, pub, rs);
    if (accel)
        return accel;

    struct pbuf *p;
    job_t *job = start(CTL_CAP_P384, CTL_OP_ECDSA_P384_VERIFY, 241, &p);
    uint8_t *body;

    if (!job)
        return 0;
    job->out = NULL;
    job->out_len = 0;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, digest, 48);
    memcpy(body + 48, pub, 97);
    memcpy(body + 145, rs, 96);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_sha(uint8_t alg, const uint8_t *data, size_t len, uint8_t *out)
{
    struct pbuf *p;
    job_t *job;
    uint8_t *body;

    if ((alg != CTL_SHA384 && alg != CTL_SHA512) || len > CTL_SHA_MAX)
        return 0;
    job = start(CTL_CAP_SHA512, CTL_OP_SHA, (uint16_t)(1 + len), &p);
    if (!job)
        return 0;
    job->out = out;
    job->out_len = alg == CTL_SHA384 ? 48 : 64;
    body = (uint8_t *)p->payload + CTL_HEADER;
    body[0] = alg;
    if (len)
        memcpy(body + 1, data, len);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_random(uint8_t *out, uint8_t len)
{
    struct pbuf *p;
    job_t *job;

    if (len == 0 || len > CTL_RANDOM_MAX)
        return 0;
    job = start(CTL_CAP_RANDOM, CTL_OP_RANDOM, 1, &p);
    if (!job)
        return 0;
    job->out = out;
    job->out_len = len;
    ((uint8_t *)p->payload)[CTL_HEADER] = len;
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_mldsa44_verify(const uint8_t public_key[1312],
                                              const uint8_t signature[2420],
                                              const uint8_t *message, size_t message_len)
{
    struct pbuf *p;
    job_t *job;
    uint8_t *body;
    size_t body_len = 3734 + message_len;

    if (!public_key || !signature || (!message && message_len) ||
        message_len > CTL_MLDSA44_MAX_MESSAGE || body_len > LWIP_WIFI_CONTROL_FRAME_MAX - CTL_HEADER)
        return 0;
    job = start(CTL_CAP_MLDSA44, CTL_OP_MLDSA44_VERIFY, (uint16_t)body_len, &p);
    if (!job)
        return 0;
    job->out = NULL;
    job->out_len = 0;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, public_key, 1312);
    memcpy(body + 1312, signature, 2420);
    body[3732] = (uint8_t)message_len;
    body[3733] = (uint8_t)(message_len >> 8);
    if (message_len)
        memcpy(body + 3734, message, message_len);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_mlkem512_decaps(const uint8_t seed[64],
                                              const uint8_t ciphertext[768],
                                              uint8_t shared_secret[32])
{
    struct pbuf *p;
    job_t *job;
    uint8_t *body;

    if (!seed || !ciphertext || !shared_secret)
        return 0;
    job = start(CTL_CAP_MLKEM, CTL_OP_MLKEM512_DECAPS, 64 + 768, &p);
    if (!job)
        return 0;
    job->out = shared_secret;
    job->out_len = 32;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, seed, 64);
    memcpy(body + 64, ciphertext, 768);
    return send(job, p);
}

lwip_crypto_job_t lwip_crypto_mlkem768_decaps(const uint8_t seed[64],
                                              const uint8_t ciphertext[1088],
                                              uint8_t shared_secret[32])
{
    struct pbuf *p;
    job_t *job;
    uint8_t *body;

    if (!seed || !ciphertext || !shared_secret)
        return 0;
    job = start(CTL_CAP_MLKEM, CTL_OP_MLKEM768_DECAPS, 64 + 1088, &p);
    if (!job)
        return 0;
    job->out = shared_secret;
    job->out_len = 32;
    body = (uint8_t *)p->payload + CTL_HEADER;
    memcpy(body, seed, 64);
    memcpy(body + 64, ciphertext, 1088);
    return send(job, p);
}

uint8_t lwip_crypto_caps(void)
{
    return g_caps;
}

lwip_crypto_status_t lwip_crypto_take(lwip_crypto_job_t id)
{
    job_t *job = find(id);
    lwip_crypto_status_t status;

    if (!job)
        return LWIP_CRYPTO_FAILED;
    if (job->state == JOB_SENT || job->state == JOB_ACCEL)
        return LWIP_CRYPTO_PENDING;
    status = (lwip_crypto_status_t)job->status;
    release(job);
    return status;
}

void lwip_crypto_cancel(lwip_crypto_job_t id)
{
    job_t *job = find(id);

    if (job)
        release(job);
}

static void request_random(uint8_t count)
{
    struct pbuf *p = lwip_wifi_frame(CTL_OP_RANDOM, 1, &g_random_seq);

    if (!p)
        return;
    ((uint8_t *)p->payload)[CTL_HEADER] = count;
    g_random_len = count;
    if (lwip_wifi_frame_send(p) != ERR_OK)
        g_random_len = 0;
}

void lwip_crypto_reseed(void)
{
    if (g_trng)
        request_random(CRYPTO_RESEED_BYTES);
    else if (g_caps & CTL_CAP_RANDOM)
        request_random(CRYPTO_INSTANTIATE_BYTES);
}

static void on_info(const uint8_t *header, struct pbuf *p)
{
    const lwip_app_config_t *cfg = lwip_app_config_get();
    uint8_t caps = 0;
    uint8_t wanted = 0;

    if (header[16] != g_info_seq || header[17] != CTL_ST_OK ||
        pbuf_copy_partial(p, &caps, 1, CTL_HEADER) != 1)
        return;
    if (cfg->crypto_offload)
        wanted |= CTL_CAP_X25519 | CTL_CAP_RSA | CTL_CAP_P256 | CTL_CAP_P384 | CTL_CAP_SHA512 |
                  CTL_CAP_MLKEM | CTL_CAP_MLDSA44;
    if (cfg->bridge_rng)
        wanted |= CTL_CAP_RANDOM;
    g_caps = caps & wanted;
    if (g_caps & CTL_CAP_RANDOM)
        request_random(CRYPTO_INSTANTIATE_BYTES);
}

/* The first answer is mixed with the calculator's own DRBG output into a fresh
 * instance, so a faulty bridge cannot make random bytes predictable; later
 * answers reseed it. Before the calculator's DRBG is seeded the answer is
 * dropped, and the next handshake asks again. */
static void on_random(const uint8_t *header, struct pbuf *p)
{
    uint8_t *bytes;
    uint8_t len = g_random_len;

    if (header[17] != CTL_ST_OK || !(g_caps & CTL_CAP_RANDOM))
        return;
    bytes = tls_scratch_alloc(CTL_RANDOM_MAX);
    if (!bytes)
        return;
    if (pbuf_copy_partial(p, bytes, len, CTL_HEADER) == len)
    {
        g_random_len = 0;
        if (tls_random_add_entropy(bytes, len) && len == CRYPTO_INSTANTIATE_BYTES)
        {
            g_trng = true;
            tls_random_set_external(true);
        }
    }
    tls_scratch_free(bytes, CTL_RANDOM_MAX);
}

bool lwip_crypto_reply(const uint8_t *header, struct pbuf *p)
{
    uint8_t op = header[15] & (uint8_t)~CTL_REPLY;

    if (header[14] != CTL_VERSION || !(header[15] & CTL_REPLY) || op < CTL_OP_INFO ||
        op > CTL_OP_MLKEM512_DECAPS || op == CTL_OP_SERVICE)
        return false;

    /* Other Info requests are a program's, waiting in wifi.c. */
    if (op == CTL_OP_INFO)
    {
        if (header[16] != g_info_seq)
            return false;
        on_info(header, p);
        return true;
    }
    /* The DRBG's own requests; a program's go through the job table. */
    if (op == CTL_OP_RANDOM && g_random_len && header[16] == g_random_seq)
    {
        on_random(header, p);
        return true;
    }
    for (uint8_t i = 0; i < CRYPTO_JOBS; i++)
    {
        job_t *job = &g_jobs[i];

        if (job->state != JOB_SENT || job->op != op || job->seq != header[16])
            continue;
        if (header[17] == CTL_ST_REJECTED)
            finish(job, LWIP_CRYPTO_REJECTED);
        else if (header[17] != CTL_ST_OK ||
                 (job->out && pbuf_copy_partial(p, job->out, job->out_len, CTL_HEADER) != job->out_len))
            finish(job, LWIP_CRYPTO_FAILED);
        else
            finish(job, LWIP_CRYPTO_OK);
        break;
    }
    return true;
}

static void forget(void)
{
    g_caps = 0;
    g_random_len = 0;
    if (g_trng)
        tls_random_set_external(false);
    g_trng = false;
}

void lwip_crypto_link(bool up)
{
    const lwip_app_config_t *cfg = lwip_app_config_get();
    struct pbuf *p;

    forget();
    for (uint8_t i = 0; i < CRYPTO_JOBS; i++)
    {
        if (g_jobs[i].state == JOB_SENT)
            finish(&g_jobs[i], LWIP_CRYPTO_FAILED);
    }
    if (up && (cfg->crypto_offload || cfg->bridge_rng) &&
        (p = lwip_wifi_frame(CTL_OP_INFO, 0, &g_info_seq)) != NULL)
        lwip_wifi_frame_send(p);
}

void lwip_crypto_reset(void)
{
    forget();
    lwip_armaccel_close();
    tls_secure_memzero(g_jobs, sizeof g_jobs);
    g_tick_armed = false;
    g_ready_armed = false;
}
