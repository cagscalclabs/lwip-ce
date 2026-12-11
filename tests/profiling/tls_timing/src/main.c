#include <fileioc.h>
#include <ti/getkey.h>
#include <ti/screen.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/power.h>
#include <time.h>
#include <sys/timers.h>

#include <lwip/cryptography/aes.h>
#include <lwip/cryptography/bytes.h>
#include <lwip/cryptography/x25519.h>
#include <lwip/cryptography/p256.h>
#include <lwip/cryptography/p384.h>
#include <lwip/cryptography/mlkem.h>
#include <lwip/cryptography/mldsa.h>
#include "../../../../src/tls/includes/hybrid.h" /* not in the public headers */
#include <lwip/cryptography/sha3.h>
#include <lwip/cryptography/random.h>
#include <lwip.h>

/* Dyload call overhead is far higher than the old statically-linked path
 * (every primitive call now goes through a dylib trampoline), so reps are
 * cut well below the static-link tuning to keep the full suite inside CI's
 * wall-clock budget. TIMING_SAMPLES is kept high enough for MAD/sigma to
 * stay meaningful. */
#define TIMING_SAMPLES 32u
/* One call per sample: every row counts CPU cycles, so repetitions are no
 * longer needed to rise above clock()'s ~1465-cycle tick. */
#define TIMING_REPS 1u

#define STABILITY_MAX_PCT_X100 100u
#define MAD_SIGMA_SCALE_X10000 14826u
#define MAD_ACCEPT_C 6u
#define MAD_ACCEPT_C_RIGOROUS 4u
#define DIFF_CONSISTENCY_NUM 3u
#define DIFF_CONSISTENCY_DEN 4u
#define TIMING_LOG_APPVAR "TLSTMLOG"
#define TIMING_CALIB_CLASS TIMING_CLASS_BEST

/* Side-channel comparison of each class against the `best` baseline: a
 * two-sided permutation test on the difference of means and a
 * permutation-calibrated two-sample Kolmogorov-Smirnov test (exact for the
 * tied integer timings), sharing the same random label permutations. (A
 * difference-of-medians permutation test is not used: with deterministic,
 * heavily tied cycle counts a random relabelling usually splits the two
 * medians across the clusters too, so it misses gross differences; the
 * median difference is still reported as the effect size.) Each p-value is
 * a Besag-Clifford sequential estimate: a statistic stops once
 * CMP_PERM_HITS permutations reach the observed value (p = hits / perms), or
 * after CMP_PERM_MAX permutations (p = (hits + 1) / (perms + 1), resolution
 * 1/20000). Null rows stop after a few dozen permutations; only flagged rows
 * run the full count. */
#define CMP_PERM_MAX 19999u
#define CMP_PERM_HITS 20u
#define CMP_ALPHA_X1E6 50000u      /* 0.05, Holm family-wise */
#define CMP_POOL (2u * TIMING_SAMPLES)
#define CMP_MAX_ROWS 40u

enum timing_input_class
{
    TIMING_CLASS_BEST = 0,
    TIMING_CLASS_WORST = 1,
    TIMING_CLASS_RANDOM = 2,
    TIMING_CLASS_EDGE = 3,
    TIMING_CLASS_COUNT = 4
};

static volatile uint8_t timing_sink;
static uint32_t timing_prng_state = 0x12345678u;
static uint8_t timing_log_handle;
static bool timing_log_enabled;
static bool timing_log_error_reported;

struct primitive_result
{
    uint32_t stability_mean;
    uint32_t stability_stddev;
    uint32_t stability_pct_x100;
    uint32_t stability_median;
    uint32_t stability_mad;
    uint32_t stability_sigma_x10000;
    uint32_t accepted_deviation;
    uint32_t accepted_deviation_rigorous;
    bool stability_pass;

    uint32_t class_means[TIMING_CLASS_COUNT];
    uint32_t class_medians[TIMING_CLASS_COUNT];
    uint32_t class_over_thresh_pct_x100[TIMING_CLASS_COUNT];
    uint32_t class_over_thresh_pct_x100_rigorous[TIMING_CLASS_COUNT];
    uint32_t max_pair_diff;
    bool differential_pass;
    bool differential_pass_rigorous;

    bool fail;

    /* Per class against the baseline (index TIMING_CALIB_CLASS unused). */
    uint32_t class_mads[TIMING_CLASS_COUNT];
    uint8_t ks_dn[TIMING_CLASS_COUNT];              /* KS D x samples */
    uint16_t mean_ge[TIMING_CLASS_COUNT], mean_n[TIMING_CLASS_COUNT];
    uint16_t ks_ge[TIMING_CLASS_COUNT], ks_n[TIMING_CLASS_COUNT];
    uint32_t p_x1e6[TIMING_CLASS_COUNT], ks_p_x1e6[TIMING_CLASS_COUNT];
};

static void show_progress(const char *name, uint16_t step, uint16_t total)
{
    uint8_t filled;
    uint8_t bar_width = 24u;
    uint8_t i;
    uint32_t pct_x100 = (total != 0) ? (uint32_t)(((uint32_t)step * 10000u) / total) : 0;

    if (total == 0)
    {
        total = 1;
    }

    filled = (uint8_t)((uint32_t)bar_width * step / total);

    os_ClrHome();
    printf("Running %s...\n", name);
    putchar('(');
    for (i = 0; i < bar_width; i++)
    {
        putchar((i < filled) ? '#' : '.');
    }
    putchar(')');
    printf("\n%lu.%02lu%%\n", (unsigned long)(pct_x100 / 100u), (unsigned long)(pct_x100 % 100u));
    printf("sample %u/%u", step, total);
}

static uint32_t prng_next(void)
{
    uint32_t x = timing_prng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    timing_prng_state = x;
    return x;
}

static uint32_t abs_u32_diff(uint32_t a, uint32_t b)
{
    return (a >= b) ? (a - b) : (b - a);
}

static uint32_t mean_u32(const uint32_t *samples, uint16_t count)
{
    uint64_t sum = 0;
    uint16_t i;

    for (i = 0; i < count; i++)
    {
        sum += samples[i];
    }

    return (count != 0) ? (uint32_t)(sum / count) : 0;
}

static void sort_u32(uint32_t *values, uint16_t count)
{
    uint16_t i;

    for (i = 1; i < count; i++)
    {
        uint32_t key = values[i];
        uint16_t j = i;
        while (j > 0 && values[j - 1] > key)
        {
            values[j] = values[j - 1];
            j--;
        }
        values[j] = key;
    }
}

static uint32_t median_u32(const uint32_t *samples, uint16_t count)
{
    uint32_t work[TIMING_SAMPLES];
    uint16_t i;

    if (count == 0)
    {
        return 0;
    }

    for (i = 0; i < count; i++)
    {
        work[i] = samples[i];
    }
    sort_u32(work, count);

    if ((count & 1u) != 0u)
    {
        return work[count / 2u];
    }

    return (uint32_t)(((uint64_t)work[(count / 2u) - 1u] + (uint64_t)work[count / 2u]) / 2u);
}

static uint32_t isqrt_u64(uint64_t x)
{
    uint64_t op = x;
    uint64_t res = 0;
    uint64_t one = (uint64_t)1 << 62;

    while (one > op)
    {
        one >>= 2;
    }

    while (one != 0)
    {
        if (op >= res + one)
        {
            op -= res + one;
            res = (res >> 1) + one;
        }
        else
        {
            res >>= 1;
        }
        one >>= 2;
    }

    return (uint32_t)res;
}

static void compute_stats(const uint32_t *samples, uint16_t count,
                          uint32_t *mean, uint32_t *stddev, uint32_t *pct_x100)
{
    uint32_t local_mean;
    uint64_t var_sum = 0;
    uint16_t i;

    local_mean = mean_u32(samples, count);

    for (i = 0; i < count; i++)
    {
        int64_t diff = (int64_t)samples[i] - (int64_t)local_mean;
        var_sum += (uint64_t)(diff * diff);
    }

    *mean = local_mean;
    *stddev = (count != 0) ? isqrt_u64(var_sum / count) : 0;
    *pct_x100 = (local_mean != 0) ? (uint32_t)(((uint64_t)(*stddev) * 10000u) / local_mean) : 0;
}

static void compute_robust_stats(const uint32_t *samples, uint16_t count,
                                 uint32_t *median, uint32_t *mad, uint32_t *sigma_x10000)
{
    uint32_t abs_dev[TIMING_SAMPLES];
    uint16_t i;

    *median = median_u32(samples, count);
    for (i = 0; i < count; i++)
    {
        abs_dev[i] = abs_u32_diff(samples[i], *median);
    }
    *mad = median_u32(abs_dev, count);
    *sigma_x10000 = (uint32_t)(((uint64_t)(*mad) * MAD_SIGMA_SCALE_X10000) / 1u);
}

static uint32_t robust_accept_deviation(uint32_t sigma_x10000, uint32_t c_factor)
{
    uint32_t threshold = (uint32_t)(((uint64_t)sigma_x10000 * c_factor + 5000u) / 10000u);
    if (threshold < c_factor)
    {
        threshold = c_factor;
    }
    return threshold;
}

static const char *class_name(uint16_t class_id)
{
    switch (class_id)
    {
    case TIMING_CLASS_BEST:
        return "best";
    case TIMING_CLASS_WORST:
        return "worst";
    case TIMING_CLASS_RANDOM:
        return "random";
    case TIMING_CLASS_EDGE:
        return "edge";
    default:
        return "unknown";
    }
}

/* Label-permutation workspace for one baseline-vs-class comparison: the two
 * classes' samples pooled and sorted once; a permutation only shuffles which
 * pooled positions count as the baseline, so each statistic is one pass. */
static uint32_t cmp_pool[CMP_POOL];
static uint8_t cmp_label[CMP_POOL];   /* 1 = baseline sample */
static uint8_t cmp_break[CMP_POOL];   /* 1 = last of a run of equal values */
static uint32_t cmp_prng_state;

static unsigned int cmp_rand16(void)
{
    static uint8_t spare;
    static uint16_t half;
    uint32_t x;
    if (spare)
    {
        spare = 0;
        return half;
    }
    x = cmp_prng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    cmp_prng_state = x;
    half = (uint16_t)(x >> 16);
    spare = 1;
    return (uint16_t)x;
}

/* |2 x baseline sum - pooled sum| (the mean difference times the class
 * size, as the classes are equal-sized) and KS D x samples, for the current
 * labels. cmp_pool holds offset (and if needed scaled) values here, so the
 * sums fit in 32 bits; cmp_break was taken from the raw values. */
static uint32_t cmp_total;

static void cmp_scan(uint32_t *mean_stat, uint8_t *ks_stat)
{
    uint8_t ca = 0, cb = 0, d, max_d = 0, k;
    uint32_t a = 0, twice;
    for (k = 0; k < CMP_POOL; k++)
    {
        if (cmp_label[k])
        {
            ca++;
            a += cmp_pool[k];
        }
        else
            cb++;
        if (cmp_break[k])
        {
            d = (ca > cb) ? (uint8_t)(ca - cb) : (uint8_t)(cb - ca);
            if (d > max_d)
                max_d = d;
        }
    }
    twice = a << 1;
    *mean_stat = (twice > cmp_total) ? twice - cmp_total : cmp_total - twice;
    *ks_stat = max_d;
}

static uint32_t cmp_p_x1e6(uint16_t ge, uint16_t n)
{
    uint32_t num = ge, den = n;
    if (ge < CMP_PERM_HITS)
    {
        num++;
        den++;
    }
    return (uint32_t)(((uint64_t)num * 1000000u + den / 2u) / den);
}

static void compare_classes(const uint32_t *base, const uint32_t *other, uint16_t class_id,
                            struct primitive_result *out)
{
    uint32_t obs_mean, mean, base_value;
    uint8_t obs_ks, ks, shift = 0;
    uint16_t i, j, perm;
    uint16_t mean_ge = 0, ks_ge = 0, mean_n = 0, ks_n = 0;

    for (i = 0; i < TIMING_SAMPLES; i++)
    {
        cmp_pool[i] = base[i];
        cmp_label[i] = 1;
        cmp_pool[TIMING_SAMPLES + i] = other[i];
        cmp_label[TIMING_SAMPLES + i] = 0;
    }
    for (i = 1; i < CMP_POOL; i++)        /* insertion sort, labels follow */
    {
        uint32_t v = cmp_pool[i];
        uint8_t l = cmp_label[i];
        j = i;
        while (j > 0 && cmp_pool[j - 1] > v)
        {
            cmp_pool[j] = cmp_pool[j - 1];
            cmp_label[j] = cmp_label[j - 1];
            j--;
        }
        cmp_pool[j] = v;
        cmp_label[j] = l;
    }
    for (i = 0; i < CMP_POOL; i++)
        cmp_break[i] = (i + 1u == CMP_POOL) || cmp_pool[i + 1u] != cmp_pool[i];
    /* Offset by the pool minimum, and scale down only if the range is so
     * wide (genuinely different classes) that 64 values could reach 2^31. */
    base_value = cmp_pool[0];
    while (((cmp_pool[CMP_POOL - 1u] - base_value) >> shift) >= (1ul << 25))
        shift++;
    cmp_total = 0;
    for (i = 0; i < CMP_POOL; i++)
    {
        cmp_pool[i] = (cmp_pool[i] - base_value) >> shift;
        cmp_total += cmp_pool[i];
    }

    cmp_scan(&obs_mean, &obs_ks);
    cmp_prng_state = 0x9E3779B9u ^ ((uint32_t)class_id << 24);
    for (perm = 1; perm <= CMP_PERM_MAX && (mean_n == 0 || ks_n == 0); perm++)
    {
        for (i = CMP_POOL - 1u; i > 0; i--)   /* Fisher-Yates, in place */
        {
            unsigned int r = (cmp_rand16() * (unsigned int)(i + 1u)) >> 16;
            uint8_t t = cmp_label[i];
            cmp_label[i] = cmp_label[r];
            cmp_label[r] = t;
        }
        cmp_scan(&mean, &ks);
        if (mean_n == 0 && mean >= obs_mean && ++mean_ge == CMP_PERM_HITS)
            mean_n = perm;
        if (ks_n == 0 && ks >= obs_ks && ++ks_ge == CMP_PERM_HITS)
            ks_n = perm;
    }
    out->ks_dn[class_id] = obs_ks;
    out->mean_ge[class_id] = mean_ge;
    out->mean_n[class_id] = mean_n ? mean_n : CMP_PERM_MAX;
    out->ks_ge[class_id] = ks_ge;
    out->ks_n[class_id] = ks_n ? ks_n : CMP_PERM_MAX;
    out->p_x1e6[class_id] = cmp_p_x1e6(mean_ge, out->mean_n[class_id]);
    out->ks_p_x1e6[class_id] = cmp_p_x1e6(ks_ge, out->ks_n[class_id]);
}

/* Rows kept for the end-of-run Holm summary. */
enum cmp_role { CMP_GRADED, CMP_CONTROL, CMP_INFORMATIONAL };
static struct
{
    const char *name;
    uint8_t role;
    uint32_t p[2u * (TIMING_CLASS_COUNT - 1u)];
} cmp_rows[CMP_MAX_ROWS];
static uint8_t cmp_row_count;

static void cmp_record(const char *name, const struct primitive_result *result)
{
    uint8_t c, k = 0;
    if (cmp_row_count >= CMP_MAX_ROWS)
        return;
    cmp_rows[cmp_row_count].name = name;
    cmp_rows[cmp_row_count].role = !strcmp(name, "LEAKCTL-CYC") ? CMP_CONTROL :
                                   !strcmp(name, "MLDSA44-KG-CYC") ? CMP_INFORMATIONAL : CMP_GRADED;
    for (c = 0; c < TIMING_CLASS_COUNT; c++)
    {
        if (c == TIMING_CALIB_CLASS)
            continue;
        cmp_rows[cmp_row_count].p[k++] = result->p_x1e6[c];
        cmp_rows[cmp_row_count].p[k++] = result->ks_p_x1e6[c];
    }
    cmp_row_count++;
}

/* Holm step-down over every test of the rows with `role`: marks a row
 * flagged[] when any of its tests is rejected at CMP_ALPHA_X1E6. */
static uint8_t cmp_holm(uint8_t role, bool *flagged)
{
    static uint16_t order[CMP_MAX_ROWS * 2u * (TIMING_CLASS_COUNT - 1u)];
    const uint8_t per_row = 2u * (TIMING_CLASS_COUNT - 1u);
    uint16_t m = 0, i, j;
    uint8_t rows = 0;
    for (i = 0; i < cmp_row_count; i++)
    {
        flagged[i] = false;
        if (cmp_rows[i].role != role)
            continue;
        for (j = 0; j < per_row; j++)
            order[m++] = (uint16_t)(i * per_row + j);
    }
    for (i = 1; i < m; i++)           /* ascending p */
    {
        uint16_t key = order[i];
        uint32_t pk = cmp_rows[key / per_row].p[key % per_row];
        j = i;
        while (j > 0 && cmp_rows[order[j - 1] / per_row].p[order[j - 1] % per_row] > pk)
        {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = key;
    }
    for (i = 0; i < m; i++)           /* reject while p(i) * (m - i) < alpha */
    {
        uint16_t key = order[i];
        if ((uint64_t)cmp_rows[key / per_row].p[key % per_row] * (m - i) >= CMP_ALPHA_X1E6)
            break;
        if (!flagged[key / per_row])
        {
            flagged[key / per_row] = true;
            rows++;
        }
    }
    return rows;
}

/* p in exactly 5 characters: "1.000", ".0421", "<1e-4". */
static void print_p(uint32_t p_x1e6)
{
    uint32_t q = (p_x1e6 + 50u) / 100u;   /* p x 10^4, rounded */
    if (p_x1e6 < 100u)
        printf("<1e-4");
    else if (q >= 10000u)
        printf("1.000");
    else
        printf(".%04lu", (unsigned long)q);
}

static bool timing_log_begin(void)
{
    (void)ti_Delete(TIMING_LOG_APPVAR);
    timing_log_handle = ti_Open(TIMING_LOG_APPVAR, "w");
    if (!timing_log_handle)
    {
        timing_log_enabled = false;
        timing_log_error_reported = true;
        os_ClrHome();
        printf("Log open failed\n");
        printf("%s\n", TIMING_LOG_APPVAR);
        printf("Press any key");
        os_GetKey();
        return false;
    }

    timing_log_enabled = true;
    timing_log_error_reported = false;
    if (!ti_SetArchiveStatus(false, timing_log_handle))
    {
        timing_log_error_reported = true;
        os_ClrHome();
        printf("Log RAM move failed\n");
        printf("%s\n", TIMING_LOG_APPVAR);
        printf("Press any key");
        os_GetKey();
    }
    return true;
}

static void timing_log_end(void)
{
    if (!timing_log_handle)
    {
        return;
    }

    if (timing_log_enabled)
    {
        if (!ti_SetArchiveStatus(true, timing_log_handle) && !timing_log_error_reported)
        {
            timing_log_error_reported = true;
            os_ClrHome();
            printf("Log archive failed\n");
            printf("%s\n", TIMING_LOG_APPVAR);
            printf("Press any key");
            os_GetKey();
        }
    }
    if (!ti_Close(timing_log_handle) && !timing_log_error_reported)
    {
        timing_log_error_reported = true;
        os_ClrHome();
        printf("Log close failed\n");
        printf("%s\n", TIMING_LOG_APPVAR);
        printf("Press any key");
        os_GetKey();
    }
    timing_log_handle = 0;
    timing_log_enabled = false;
}

static void timing_logf(const char *fmt, ...)
{
    /* Longest line is a cmp line with every field at its maximum width
     * (about 260 bytes); a truncated line loses its newline and corrupts
     * the log, so leave headroom. */
    char line[320];
    int written;
    va_list args;

    if (!timing_log_enabled || !timing_log_handle)
    {
        return;
    }

    va_start(args, fmt);
    written = vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);

    if (written <= 0)
    {
        return;
    }
    if ((size_t)written >= sizeof(line))
    {
        written = (int)(sizeof(line) - 1u);
    }

    if (ti_Write(line, (size_t)written, 1, timing_log_handle) != 1)
    {
        timing_log_enabled = false;
        timing_log_error_reported = true;
        os_ClrHome();
        printf("Log write failed\n");
        printf("%s bytes=%u\n", TIMING_LOG_APPVAR, (unsigned int)written);
        printf("Press any key");
        os_GetKey();
    }
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t input_class)
{
    size_t i;
    uint32_t r;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:
        memset(buf, 0x00, len);
        break;
    case TIMING_CLASS_WORST:
        memset(buf, 0xFF, len);
        break;
    case TIMING_CLASS_RANDOM:
        for (i = 0; i < len; i++)
        {
            r = prng_next();
            buf[i] = (uint8_t)r;
        }
        break;
    case TIMING_CLASS_EDGE:
    {
        size_t boundary = len / 2u;
        for (i = 0; i < len; i++)
        {
            if (i < boundary)
            {
                buf[i] = 0x00;
            }
            else
            {
                buf[i] = 0xFF;
            }
        }
        if (len > 0)
        {
            buf[len / 2u] ^= 0x7F;
        }
        break;
    }
    default:
        memset(buf, 0xAA, len);
        break;
    }
}

/* Every row counts CPU cycles on general-purpose timer 3, which nothing else
 * here uses (timer 1 is clock()/sys_now, timer 2 belongs to usbdrvce once
 * the network is up), with no interrupt. Every timed case calls meter_now()
 * exactly twice: the first call zeroes and starts the timer and returns 0,
 * the second stops it and returns the count, so the counter is only ever
 * read while stopped (timers.h: no timer_Get on a running CPU-clocked
 * timer). call_metered() disables interrupts around each call, so OS
 * interrupts add no noise and an emulator run is cycle-exact. The 32-bit
 * counter wraps after about 89 s at 48 MHz; the slowest call (P-384) takes
 * a few seconds. meter_now() falls back to clock() only while
 * g_meter_cycles is false, i.e. before the counter has been checked. */
#define CYCLE_TIMER 3
static bool g_meter_cycles;
static bool g_cycle_timer_running;

/* The -CYC rows reprogram timer 3 (CPU clock, counting up from 0, so it can
 * run past its match values and latch match status). Returning to the OS
 * with it left that way froze the calculator on hardware, so every exit puts
 * it back to its power-on defaults: disabled, CPU clock, no interrupt,
 * counting down, all four registers zero, and its status flags
 * acknowledged. */
#define TIMER3_CTRL_BITS (TIMER3_ENABLE | TIMER3_32K | TIMER3_0INT | TIMER3_UP)
#define TIMER3_STATUS_BITS (TIMER3_MATCH1 | TIMER3_MATCH2 | TIMER3_RELOADED)

static void cycle_timer_defaults(void)
{
    timer_Control = (uint16_t)(timer_Control & ~TIMER3_CTRL_BITS);
    timer_3_Counter = 0;
    timer_3_ReloadValue = 0;
    timer_3_MatchValue_1 = 0;
    timer_3_MatchValue_2 = 0;
    timer_IntAcknowledge = TIMER3_STATUS_BITS;
}

/* Every exit from main(): timer 3 back to defaults, then lwip_stop(). Call it
 * BEFORE the exit screen's key wait, never after: if the calculator powers
 * down (APD) on that screen, TI-OS resumes at the home screen without
 * returning to main(), and anything after the wait never runs. Safe even when
 * lwip_start() failed: after a failed load every export is a no-op
 * (docs/developing.rst), and for a stack that never started lwip_stop()
 * does nothing. */
static void timing_shutdown(void)
{
    cycle_timer_defaults();
    lwip_stop();
}

static void cycle_timer_reset(void)
{
    timer_Disable(CYCLE_TIMER);
    g_cycle_timer_running = false;
}

static uint32_t meter_now(void)
{
    if (!g_meter_cycles)
        return (uint32_t)clock();
    if (!g_cycle_timer_running)
    {
        g_cycle_timer_running = true;
        timer_Disable(CYCLE_TIMER);
        timer_Set(CYCLE_TIMER, 0);
        timer_Enable(CYCLE_TIMER, TIMER_CPU, TIMER_NOINT, TIMER_UP);
        return 0;
    }
    timer_Disable(CYCLE_TIMER);
    g_cycle_timer_running = false;
    return *TIMER_COUNT_ADDR(CYCLE_TIMER);
}

static uint32_t time_bytes_compare_case(uint8_t input_class)
{
    uint8_t a[64];
    uint8_t b[64];
    bool eq;
    uint8_t mismatch_idx;
    uint32_t start;

    fill_pattern(a, sizeof(a), TIMING_CLASS_EDGE);
    memcpy(b, a, sizeof(a));

    switch (input_class)
    {
    case TIMING_CLASS_BEST:
        break;
    case TIMING_CLASS_WORST:
        b[0] ^= 0x01;
        break;
    case TIMING_CLASS_RANDOM:
        mismatch_idx = (uint8_t)(prng_next() % sizeof(a));
        b[mismatch_idx] ^= 0x01;
        break;
    case TIMING_CLASS_EDGE:
        b[sizeof(a) - 1] ^= 0x01;
        break;
    default:
        break;
    }

    start = meter_now();
    eq = tls_bytes_compare(a, b, sizeof(a));
    timing_sink ^= (uint8_t)eq;
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_aes_gcm_encrypt_case(uint8_t input_class)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    static const uint8_t iv[12] = {
        0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B};
    static const uint8_t aad[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE};
    uint8_t pt[64];
    uint8_t ct[64];
    uint8_t tag[TLS_AES_AUTH_TAG_SIZE];
    struct tls_aes_context ctx;
    bool ok;
    uint32_t start;

    fill_pattern(pt, sizeof(pt), input_class);

    start = meter_now();
    ok = tls_aes_init(&ctx, TLS_AES_GCM, key, sizeof(key), iv, sizeof(iv));
    ok = ok && tls_aes_update_aad(&ctx, aad, sizeof(aad));
    ok = ok && tls_aes_encrypt(&ctx, pt, sizeof(pt), ct);
    ok = ok && tls_aes_digest(&ctx, tag);
    if (!ok)
    {
        timing_sink ^= 0xA5;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= ct[0] ^ tag[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_aes_gcm_decrypt_verify_case(uint8_t input_class)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    static const uint8_t iv[12] = {
        0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B};
    static const uint8_t aad[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE};
    uint8_t pt[64];
    uint8_t recovered[64];
    uint8_t ct[64];
    uint8_t tag[TLS_AES_AUTH_TAG_SIZE];
    struct tls_aes_context enc;
    struct tls_aes_context dec;
    bool ok;
    uint32_t start;

    fill_pattern(pt, sizeof(pt), input_class);

    ok = tls_aes_init(&enc, TLS_AES_GCM, key, sizeof(key), iv, sizeof(iv));
    ok = ok && tls_aes_update_aad(&enc, aad, sizeof(aad));
    ok = ok && tls_aes_encrypt(&enc, pt, sizeof(pt), ct);
    ok = ok && tls_aes_digest(&enc, tag);
    if (!ok)
    {
        timing_sink ^= 0xA6;
        return 0;
    }

    start = meter_now();
    ok = tls_aes_init(&dec, TLS_AES_GCM, key, sizeof(key), iv, sizeof(iv));
    ok = ok && tls_aes_verify(&dec, aad, sizeof(aad), ct, sizeof(ct), tag);
    if (ok)
        ok = ok && tls_aes_decrypt(&dec, ct, sizeof(ct), recovered);
    if (!ok)
    {
        timing_sink ^= 0xA7;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= recovered[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_aes_cbc_encrypt_case(uint8_t input_class)
{
    static const uint8_t key[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x10};
    static const uint8_t iv[16] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
        0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01};
    uint8_t pt[64];
    uint8_t ct[64];
    struct tls_aes_context ctx;
    bool ok;
    uint32_t start;

    fill_pattern(pt, sizeof(pt), input_class);

    start = meter_now();
    ok = tls_aes_init(&ctx, TLS_AES_CBC, key, sizeof(key), iv, sizeof(iv));
    ok = ok && tls_aes_encrypt(&ctx, pt, sizeof(pt), ct);
    if (!ok)
    {
        timing_sink ^= 0xA8;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= ct[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_aes_cbc_decrypt_case(uint8_t input_class)
{
    static const uint8_t key[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x10};
    static const uint8_t iv[16] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
        0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01};
    uint8_t pt[64];
    uint8_t ct[64];
    uint8_t recovered[64];
    struct tls_aes_context enc;
    struct tls_aes_context dec;
    bool ok;
    uint32_t start;

    fill_pattern(pt, sizeof(pt), input_class);

    ok = tls_aes_init(&enc, TLS_AES_CBC, key, sizeof(key), iv, sizeof(iv));
    ok = ok && tls_aes_encrypt(&enc, pt, sizeof(pt), ct);
    if (!ok)
    {
        timing_sink ^= 0xA9;
        return 0;
    }

    start = meter_now();
    ok = tls_aes_init(&dec, TLS_AES_CBC, key, sizeof(key), iv, sizeof(iv));
    ok = ok && tls_aes_decrypt(&dec, ct, sizeof(ct), recovered);
    if (!ok)
    {
        timing_sink ^= 0xAA;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= recovered[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_aes_ccm_encrypt_case(uint8_t input_class)
{
    static const uint8_t key[16] = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F};
    static const uint8_t nonce[12] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B};
    static const uint8_t aad[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    uint8_t pt[64];
    uint8_t ct[64];
    uint8_t tag[TLS_AES_AUTH_TAG_SIZE];
    struct tls_aes_context ctx;
    bool ok;
    uint32_t start;

    fill_pattern(pt, sizeof(pt), input_class);

    start = meter_now();
    ok = tls_aes_ccm_init(&ctx, key, sizeof(key), nonce, sizeof(nonce),
                          TLS_AES_AUTH_TAG_SIZE, sizeof(pt), sizeof(aad));
    ok = ok && tls_aes_update_aad(&ctx, aad, sizeof(aad));
    ok = ok && tls_aes_encrypt(&ctx, pt, sizeof(pt), ct);
    ok = ok && tls_aes_digest(&ctx, tag);
    tls_aes_destroy_ctx(&ctx);
    if (!ok)
    {
        timing_sink ^= 0xAC;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= ct[0] ^ tag[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_aes_ccm_decrypt_case(uint8_t input_class)
{
    static const uint8_t key[16] = {
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F};
    static const uint8_t nonce[12] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B};
    static const uint8_t aad[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    uint8_t pt[64];
    uint8_t recovered[64];
    uint8_t ct[64];
    uint8_t tag[TLS_AES_AUTH_TAG_SIZE];
    struct tls_aes_context ctx;
    bool ok;
    uint32_t start;

    fill_pattern(pt, sizeof(pt), input_class);

    ok = tls_aes_ccm_init(&ctx, key, sizeof(key), nonce, sizeof(nonce),
                          TLS_AES_AUTH_TAG_SIZE, sizeof(pt), sizeof(aad));
    ok = ok && tls_aes_update_aad(&ctx, aad, sizeof(aad));
    ok = ok && tls_aes_encrypt(&ctx, pt, sizeof(pt), ct);
    ok = ok && tls_aes_digest(&ctx, tag);
    tls_aes_destroy_ctx(&ctx);
    if (!ok)
    {
        timing_sink ^= 0xAD;
        return 0;
    }

    start = meter_now();
    ok = tls_aes_ccm_init(&ctx, key, sizeof(key), nonce, sizeof(nonce),
                          TLS_AES_AUTH_TAG_SIZE, sizeof(ct), sizeof(aad));
    ok = ok && tls_aes_verify(&ctx, aad, sizeof(aad), ct, sizeof(ct), tag);
    ok = ok && tls_aes_decrypt(&ctx, ct, sizeof(ct), recovered);
    tls_aes_destroy_ctx(&ctx);
    if (!ok)
    {
        timing_sink ^= 0xAE;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= recovered[0];
    return (uint32_t)(meter_now() - start);
}

/* --- Tag-verification timing (cycle-metered rows) -------------------------
 * A rejected record's validity is public (the peer sees the alert), so every
 * class here is an INVALID tag and only the position of the first mismatch
 * differs: byte 0 (best, the baseline), byte 15 (worst), a random byte
 * (random), every byte (edge). An early-exit compare is fastest for byte 0
 * and slowest for byte 15; a constant-time one cannot tell them apart. */
static void corrupt_tag(uint8_t tag[16], uint8_t input_class)
{
    switch (input_class)
    {
    case TIMING_CLASS_BEST:
        tag[0] ^= 0x01;
        break;
    case TIMING_CLASS_WORST:
        tag[15] ^= 0x01;
        break;
    case TIMING_CLASS_RANDOM:
        tag[prng_next() % 16u] ^= 0x01;
        break;
    default:
        for (uint8_t i = 0; i < 16u; i++)
            tag[i] ^= 0xFF;
        break;
    }
}

static const uint8_t tag_reference[16] = {
    0x3A, 0x91, 0x5C, 0xE7, 0x08, 0x6D, 0xB2, 0x44,
    0xF1, 0x1E, 0x83, 0x29, 0xC6, 0x7B, 0x50, 0x9F};

/* 16-byte tls_bytes_compare, the routine tls_aes_verify uses for the tag. */
static uint32_t time_tag16_compare_case(uint8_t input_class)
{
    uint8_t b[16];
    uint32_t start;
    bool eq;

    memcpy(b, tag_reference, sizeof(b));
    corrupt_tag(b, input_class);
    start = meter_now();
    eq = tls_bytes_compare(tag_reference, b, sizeof(b));
    start = meter_now() - start;
    timing_sink ^= (uint8_t)eq;
    return start;
}

/* POSITIVE CONTROL, test program only (never in the library): a deliberately
 * leaky early-exit compare. The harness must flag this row; if it does not,
 * its passes on the real rows say nothing. The volatile accesses keep the
 * compiler from rewriting the loop. */
static bool __attribute__((noinline)) leaky_compare(const volatile uint8_t *a,
                                                    const volatile uint8_t *b, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

static uint32_t time_leaky16_compare_case(uint8_t input_class)
{
    uint8_t b[16];
    uint32_t start;
    bool eq;

    memcpy(b, tag_reference, sizeof(b));
    corrupt_tag(b, input_class);
    start = meter_now();
    eq = leaky_compare(tag_reference, b, sizeof(b));
    start = meter_now() - start;
    timing_sink ^= (uint8_t)eq;
    return start;
}

static const uint8_t tagv_key[16] = {
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
    0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F};
static const uint8_t tagv_nonce[12] = {
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B};
static const uint8_t tagv_aad[5] = {0x17, 0x03, 0x03, 0x00, 0x17};
/* A TLS 1.3 "probe\n" response: 6 bytes of text + inner content type. */
static const uint8_t tagv_pt[7] = {'e', 'b', 'o', 'r', 'p', '\n', 0x17};

/* Full AEAD verification of a 7-byte record with an invalid tag. Context
 * setup and the reference encryption run outside the timed window. */
static uint32_t time_tag_verify_case(uint8_t mode, uint8_t input_class)
{
    struct tls_aes_context ctx;
    uint8_t ct[sizeof(tagv_pt)];
    uint8_t tag[TLS_AES_AUTH_TAG_SIZE];
    uint32_t start;
    bool ok;

#define TAGV_INIT(c) ((mode == TLS_AES_GCM) \
        ? tls_aes_init((c), TLS_AES_GCM, tagv_key, sizeof(tagv_key), tagv_nonce, sizeof(tagv_nonce)) \
        : tls_aes_ccm_init((c), tagv_key, sizeof(tagv_key), tagv_nonce, sizeof(tagv_nonce), \
                           TLS_AES_AUTH_TAG_SIZE, sizeof(tagv_pt), sizeof(tagv_aad)))
    ok = TAGV_INIT(&ctx);
    ok = ok && tls_aes_update_aad(&ctx, tagv_aad, sizeof(tagv_aad));
    ok = ok && tls_aes_encrypt(&ctx, tagv_pt, sizeof(tagv_pt), ct);
    ok = ok && tls_aes_digest(&ctx, tag);
    tls_aes_destroy_ctx(&ctx);
    ok = ok && TAGV_INIT(&ctx);
#undef TAGV_INIT
    if (!ok)
    {
        timing_sink ^= 0xB1;
        return 0;
    }
    corrupt_tag(tag, input_class);

    start = meter_now();
    ok = tls_aes_verify(&ctx, tagv_aad, sizeof(tagv_aad), ct, sizeof(ct), tag);
    start = meter_now() - start;
    tls_aes_destroy_ctx(&ctx);
    timing_sink ^= (uint8_t)ok;   /* always false: every class is invalid */
    return start;
}

static uint32_t time_gcm_tag_verify_case(uint8_t input_class)
{
    return time_tag_verify_case(TLS_AES_GCM, input_class);
}

static uint32_t time_ccm_tag_verify_case(uint8_t input_class)
{
    return time_tag_verify_case(TLS_AES_CCM, input_class);
}

static uint32_t time_x25519_case(uint8_t input_class)
{
    static const uint8_t private_best[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const uint8_t private_worst[32] = {
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
        0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
        0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
        0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb};
    static const uint8_t peer_public[32] = {
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
        0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
        0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
        0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f};
    uint8_t private_random[32];
    uint8_t private_edge[32];
    uint8_t secret[32];
    const uint8_t *priv;
    bool ok;
    uint32_t start;

    fill_pattern(private_random, sizeof(private_random), TIMING_CLASS_RANDOM);
    fill_pattern(private_edge, sizeof(private_edge), TIMING_CLASS_EDGE);

    switch (input_class)
    {
    case TIMING_CLASS_BEST:
        priv = private_best;
        break;
    case TIMING_CLASS_WORST:
        priv = private_worst;
        break;
    case TIMING_CLASS_RANDOM:
        priv = private_random;
        break;
    case TIMING_CLASS_EDGE:
        priv = private_edge;
        break;
    default:
        priv = private_best;
        break;
    }

    start = meter_now();
    ok = tls_x25519_secret(secret, priv, peer_public, NULL, NULL);
    if (!ok)
    {
        timing_sink ^= 0xAB;
        return (uint32_t)(meter_now() - start);
    }

    timing_sink ^= secret[0];
    return (uint32_t)(meter_now() - start);
}

/* ---------------------------------------------------------------------------
 * P-256 timing entries.
 *
 * KG (keygen) and DH (ECDH secret): input_class selects the private scalar.
 *   best  = low Hamming-weight scalar (only bit 0 set)
 *   worst = n-1 (high Hamming weight; n = FFFFFFFF00000000FFFFFFFFFFFFFFFF
 *                BCE6FAADA7179E84F3B9CAC2FC632551)
 *   random = prng scalar (sampled fresh each call)
 *   edge  = scalar with leading zero bytes (0x00 0x00 0x01 0x00 ... 0x00)
 * The peer public key is fixed (RFC 5903 §8.1 responder) for KG/DH; the
 * private scalar is the secret we are testing for CT leakage.
 *
 * SG (sign): input_class selects the message hash fed to RFC 6979.
 * Because k = HMAC-DRBG(d, h), changing h changes k, so hash-class variation
 * exercises different nonces through the private-key scalar multiply.
 *   best  = SHA-256("") (all-zero hash preimage)
 *   worst = SHA-256(0xFF x 32) (all-ones hash preimage)
 *   random = fresh prng bytes each call
 *   edge  = SHA-256("test") (boundary-value preimage)
 * The signing key is fixed (RFC 6979 A.2.5 P-256 key) so the private scalar
 * is identical across classes, isolating the k path.
 *
 * VF (verify): all inputs are public; intentionally variable-time.
 * No differential test — mean wall-clock only via run_slow_op.
 * --------------------------------------------------------------------------*/

/* P-256 order n minus 1 (big-endian). */
static const uint8_t p256_scalar_worst[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x50
};
/* Low Hamming-weight: bit 0 set only. */
static const uint8_t p256_scalar_best[32] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01
};
/* Edge: leading zero bytes then 0x01 at byte 2 (tests leading-zero handling). */
static const uint8_t p256_scalar_edge[32] = {
    0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
};

/* RFC 5903 section 8.1, responder public key — fixed peer for KG/DH. */
static const uint8_t p256_peer_pub[65] = {
    0x04,0xd1,0x2d,0xfb,0x52,0x89,0xc8,0xd4,0xf8,0x12,0x08,0xb7,0x02,0x70,0x39,0x8c,
    0x34,0x22,0x96,0x97,0x0a,0x0b,0xcc,0xb7,0x4c,0x73,0x6f,0xc7,0x55,0x44,0x94,0xbf,
    0x63,0x56,0xfb,0xf3,0xca,0x36,0x6c,0xc2,0x3e,0x81,0x57,0x85,0x4c,0x13,0xc5,0x8d,
    0x6a,0xac,0x23,0xf0,0x46,0xad,0xa3,0x0f,0x83,0x53,0xe7,0x4f,0x33,0x03,0x98,0x72,0xab
};

/* RFC 6979 A.2.5 P-256 signing key (fixed across all sign classes). */
static const uint8_t p256_sign_priv[32] = {
    0xc9,0xaf,0xa9,0xd8,0x45,0xba,0x75,0x16,0x6b,0x5c,0x21,0x57,0x67,0xb1,0xd6,0x93,
    0x4e,0x50,0xc3,0xdb,0x36,0xe8,0x9b,0x12,0x7b,0x8a,0x62,0x2b,0x12,0x0f,0x67,0x21
};
/* SHA-256("") */
static const uint8_t p256_hash_best[32] = {
    0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
    0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
};
/* SHA-256(0xFF x 32) */
static const uint8_t p256_hash_worst[32] = {
    0x76,0xbe,0x8b,0x52,0x8d,0x00,0x75,0xf7,0xaa,0xe9,0x8d,0x6f,0xa5,0x7a,0x6d,0x3c,
    0x83,0xae,0x48,0x0a,0x87,0x86,0xb5,0x47,0xbb,0x24,0x7e,0x25,0x54,0x71,0x5f,0xad
};
/* SHA-256("test") */
static const uint8_t p256_hash_edge[32] = {
    0x9f,0x86,0xd0,0x81,0x88,0x4c,0x7d,0x65,0x9a,0x2f,0xea,0xa0,0xc5,0x5a,0xd0,0x15,
    0xa3,0xbf,0x4f,0x1b,0x2b,0x0b,0x82,0x2c,0xd1,0x5d,0x6c,0x15,0xb0,0xf0,0x0a,0x08
};

static uint8_t p256_pub_scratch[65];
static uint8_t p256_ss_scratch[32];
static uint8_t p256_sig_scratch[64];
static uint8_t p256_random_scalar[32];
static uint8_t p256_random_hash[32];

/* ---------------------------------------------------------------------------
 * P-384 timing entries.
 *
 * Same structure as P-256: KG (keygen), DH (ECDH), SG (sign).
 * Scalars and hashes are 48 bytes; public keys 97 bytes; signatures 96 bytes.
 *
 * Scalar classes:
 *   best  = low Hamming-weight (only bit 0 set)
 *   worst = n-1 (P-384 order minus 1, high Hamming weight)
 *   random = prng scalar (sampled fresh each call)
 *   edge  = leading-zero scalar (0x00 0x00 0x01 0x00 ... 0x00)
 *
 * Hash classes for sign (same rationale as P-256):
 *   best  = SHA-384("")
 *   worst = SHA-384(0xFF x 48)
 *   random = fresh prng bytes each call
 *   edge  = SHA-384("test")
 *
 * VF (verify) is variable-time; not included here.
 * --------------------------------------------------------------------------*/

/* P-384 order n minus 1 (big-endian, 48 bytes). */
static const uint8_t p384_scalar_worst[48] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xc7,0x63,0x4d,0x81,0xf4,0x37,0x2d,0xdf,
    0x58,0x1a,0x0d,0xb2,0x48,0xb0,0xa7,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x72
};
/* Low Hamming-weight: bit 0 set only. */
static const uint8_t p384_scalar_best[48] = {
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01
};
/* Edge: leading zeros then 0x01 at byte 2. */
static const uint8_t p384_scalar_edge[48] = {
    0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
};

/* Fixed peer public key: P-384 point derived from RFC 5903 §8.2 initiator X
 * coordinate (E558DBEF...EEF9DAD), with Y solved on-curve.  Only the X
 * coordinate is from the RFC; Y was computed to satisfy the curve equation
 * (the original constant had several transposed bytes in X and was one byte
 * short in Y, causing p384_point_import to reject it and DH to fast-exit). */
static const uint8_t p384_peer_pub[97] = {
    0x04,0xe5,0x58,0xdb,0xef,0x53,0xee,0xcd,0xe3,0xd3,0xfc,0xfc,0xc1,0xae,0xe0,0xa3,
    0xc8,0xf1,0x45,0x05,0x3d,0x6c,0x26,0xb4,0x0f,0x88,0xef,0x02,0x2d,0x91,0xfe,0xaa,
    0x4d,0x86,0x48,0x4b,0xae,0xff,0x14,0x33,0x82,0xef,0x9a,0x9d,0xa4,0x1e,0xef,0x9d,
    0xad,0x1f,0x5f,0xbf,0xca,0x89,0x4e,0xd6,0x58,0x92,0xb5,0xc4,0xc9,0x67,0xf4,0x8d,
    0x1b,0x15,0x12,0xd6,0x38,0xf8,0x85,0xa5,0x1c,0xeb,0xda,0xd2,0x59,0x0c,0x4e,0xce,
    0x18,0x6b,0x76,0xc7,0xe0,0x55,0x95,0x17,0xca,0x16,0xc0,0x32,0x50,0x56,0x32,0xc2,
    0xa0
};

/* P-384 signing key (arbitrary fixed key for CT-leakage testing). */
static const uint8_t p384_sign_priv[48] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,
    0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30
};
/* SHA-384("") */
static const uint8_t p384_hash_best[48] = {
    0x38,0xb0,0x60,0xa7,0x51,0xac,0x96,0x38,0x4c,0xd9,0x32,0x7e,0xb1,0xb1,0xe3,0x6a,
    0x21,0xfd,0xb7,0x11,0x14,0xbe,0x07,0x43,0x4c,0x0c,0xc7,0xbf,0x63,0xf6,0xe1,0xda,
    0x27,0x4e,0xde,0xbf,0xe7,0x6f,0x65,0xfb,0xd5,0x1a,0xd2,0xf1,0x48,0x98,0xb9,0x5b
};
/* SHA-384(0xFF x 48) */
static const uint8_t p384_hash_worst[48] = {
    0x54,0x96,0xb9,0x98,0x54,0xdc,0x5c,0xcf,0xa2,0x5f,0x68,0x1e,0xf8,0xbe,0xb3,0x1d,
    0x4f,0xc5,0x4c,0x77,0x48,0x83,0xf1,0xf5,0x0a,0x21,0x78,0xb8,0x64,0xc0,0x55,0x6d,
    0x85,0xe8,0xea,0x6f,0x28,0xb4,0x25,0x39,0x03,0x4d,0x61,0xa1,0x1b,0x60,0x4c,0x26
};
/* SHA-384("test") */
static const uint8_t p384_hash_edge[48] = {
    0x76,0x84,0x12,0x32,0x0f,0x7b,0x0a,0xa5,0x81,0x2f,0xce,0x42,0x8d,0xc4,0x70,0x6b,
    0x3c,0xae,0x50,0xe0,0x2a,0x64,0xca,0xa1,0x6a,0x78,0x22,0x49,0xbf,0xe8,0xef,0xc4,
    0xb7,0xef,0x1c,0xcb,0x12,0x62,0x55,0xd1,0x96,0x04,0x7d,0xfe,0xdf,0x17,0xa0,0xa9
};

static uint8_t p384_pub_scratch[97];
static uint8_t p384_ss_scratch[48];
static uint8_t p384_sig_scratch[96];
static uint8_t p384_random_scalar[48];
static uint8_t p384_random_hash[48];

static uint32_t time_p384_keygen(uint8_t input_class)
{
    const uint8_t *priv;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:   priv = p384_scalar_best;   break;
    case TIMING_CLASS_WORST:  priv = p384_scalar_worst;  break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(p384_random_scalar, sizeof(p384_random_scalar), TIMING_CLASS_RANDOM);
        if (p384_random_scalar[47] == 0) p384_random_scalar[47] = 0x01;
        priv = p384_random_scalar;
        break;
    case TIMING_CLASS_EDGE:   priv = p384_scalar_edge;   break;
    default:                  priv = p384_scalar_best;   break;
    }

    start = meter_now();
    ok = tls_p384_publickey(p384_pub_scratch, priv);
    timing_sink ^= (uint8_t)ok ^ p384_pub_scratch[1];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_p384_secret(uint8_t input_class)
{
    const uint8_t *priv;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:   priv = p384_scalar_best;   break;
    case TIMING_CLASS_WORST:  priv = p384_scalar_worst;  break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(p384_random_scalar, sizeof(p384_random_scalar), TIMING_CLASS_RANDOM);
        if (p384_random_scalar[47] == 0) p384_random_scalar[47] = 0x01;
        priv = p384_random_scalar;
        break;
    case TIMING_CLASS_EDGE:   priv = p384_scalar_edge;   break;
    default:                  priv = p384_scalar_best;   break;
    }

    start = meter_now();
    ok = tls_p384_secret(p384_ss_scratch, priv, p384_peer_pub);
    timing_sink ^= (uint8_t)ok ^ p384_ss_scratch[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_p384_sign(uint8_t input_class)
{
    const uint8_t *hash;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:   hash = p384_hash_best;   break;
    case TIMING_CLASS_WORST:  hash = p384_hash_worst;  break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(p384_random_hash, sizeof(p384_random_hash), TIMING_CLASS_RANDOM);
        hash = p384_random_hash;
        break;
    case TIMING_CLASS_EDGE:   hash = p384_hash_edge;   break;
    default:                  hash = p384_hash_best;   break;
    }

    start = meter_now();
    ok = tls_p384_sign(p384_sig_scratch, hash, p384_sign_priv);
    timing_sink ^= (uint8_t)ok ^ p384_sig_scratch[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_p256_keygen(uint8_t input_class)
{
    const uint8_t *priv;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:   priv = p256_scalar_best;   break;
    case TIMING_CLASS_WORST:  priv = p256_scalar_worst;  break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(p256_random_scalar, sizeof(p256_random_scalar), TIMING_CLASS_RANDOM);
        /* Clamp to [1, n-1]: ensure non-zero (set bit 0 if all-zero). */
        if (p256_random_scalar[31] == 0) p256_random_scalar[31] = 0x01;
        priv = p256_random_scalar;
        break;
    case TIMING_CLASS_EDGE:   priv = p256_scalar_edge;   break;
    default:                  priv = p256_scalar_best;   break;
    }

    start = meter_now();
    ok = tls_p256_publickey(p256_pub_scratch, priv);
    timing_sink ^= (uint8_t)ok ^ p256_pub_scratch[1];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_p256_secret(uint8_t input_class)
{
    const uint8_t *priv;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:   priv = p256_scalar_best;   break;
    case TIMING_CLASS_WORST:  priv = p256_scalar_worst;  break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(p256_random_scalar, sizeof(p256_random_scalar), TIMING_CLASS_RANDOM);
        if (p256_random_scalar[31] == 0) p256_random_scalar[31] = 0x01;
        priv = p256_random_scalar;
        break;
    case TIMING_CLASS_EDGE:   priv = p256_scalar_edge;   break;
    default:                  priv = p256_scalar_best;   break;
    }

    start = meter_now();
    ok = tls_p256_secret(p256_ss_scratch, priv, p256_peer_pub);
    timing_sink ^= (uint8_t)ok ^ p256_ss_scratch[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_p256_sign(uint8_t input_class)
{
    const uint8_t *hash;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_BEST:   hash = p256_hash_best;   break;
    case TIMING_CLASS_WORST:  hash = p256_hash_worst;  break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(p256_random_hash, sizeof(p256_random_hash), TIMING_CLASS_RANDOM);
        hash = p256_random_hash;
        break;
    case TIMING_CLASS_EDGE:   hash = p256_hash_edge;   break;
    default:                  hash = p256_hash_best;   break;
    }

    start = meter_now();
    ok = tls_p256_sign(p256_sig_scratch, hash, p256_sign_priv);
    timing_sink ^= (uint8_t)ok ^ p256_sig_scratch[0];
    return (uint32_t)(meter_now() - start);
}

/* --- Post-quantum: ML-KEM-768 and ML-KEM-512 decapsulation (the latter is
 * also the standalone MLKEM512 group's client finish) and the X25519MLKEM768 client
 * finish (draft-ietf-tls-ecdhe-mlkem). The hybrid client state is the
 * ML-KEM-768 dk (ek at offset 1152), so one key pair and one server share
 * serve both primitives. The classes separate a valid ciphertext from
 * implicit-rejection paths, which FIPS 203 requires to be indistinguishable:
 *   best   valid ciphertext
 *   worst  first ciphertext byte flipped (re-encryption differs at once)
 *   random random ciphertext bytes
 *   edge   last ciphertext byte flipped (differs only in the final compare)
 * The X25519 half of the server share is the same in every class. */
static uint8_t pq_state[TLS_X25519MLKEM768_CLIENT_STATE_LEN];
static uint8_t pq_cshare[TLS_X25519MLKEM768_CLIENT_SHARE_LEN];
static uint8_t pq_sshare[TLS_X25519MLKEM768_SERVER_SHARE_LEN];
static uint8_t pq_test[TLS_X25519MLKEM768_SERVER_SHARE_LEN];
static uint8_t pq_secret[TLS_X25519MLKEM768_SECRET_LEN];
static uint8_t pq_cpriv[32], pq_cpub[32], pq_spriv[32], pq_spub[32];
static bool pq_ready;
/* ML-KEM-512 (also the standalone MLKEM512 TLS group, whose client finish
 * is the length check plus this decapsulation): its own key pair and a valid
 * ciphertext, classed the same way as ML-KEM-768. */
static uint8_t pq512_ek[TLS_MLKEM512_EK_LEN], pq512_dk[TLS_MLKEM512_DK_LEN];
static uint8_t pq512_ct[TLS_MLKEM512_CT_LEN];

static bool pq_setup(void)
{
    uint32_t start = lwip_now_ms();

    while (tls_rng_available_strength() < TLS_RNG_STRENGTH_192)
    {
        tls_rng_state_t st = tls_rng_status();
        if (st == TLS_RNG_STOPPED || st == TLS_RNG_FAILED ||
            (uint32_t)(lwip_now_ms() - start) >= 120000u)
            return false;
        lwip_service_events();
    }
    if (!tls_random_bytes(pq_cpriv, 32) || !tls_random_bytes(pq_spriv, 32))
        return false;
    tls_x25519_publickey(pq_cpub, pq_cpriv, NULL, NULL);
    tls_x25519_publickey(pq_spub, pq_spriv, NULL, NULL);
    if (!tls_x25519mlkem768_client_keygen(pq_state))
        return false;
    tls_x25519mlkem768_client_share(pq_cshare, pq_state, pq_cpub);
    if (!tls_mlkem512_keygen(pq512_ek, pq512_dk) ||
        !tls_mlkem512_encaps(pq512_ct, pq_secret, pq512_ek))
        return false;
    return tls_x25519mlkem768_server_respond(pq_sshare, pq_secret, pq_cshare,
                                             sizeof(pq_cshare), pq_spriv, pq_spub) == 0;
}

/* Apply the class to the ct_len-byte ciphertext at the start of pq_test. */
static void pq_classify(size_t ct_len, uint8_t input_class)
{
    switch (input_class)
    {
    case TIMING_CLASS_WORST:
        pq_test[0] ^= 0x01;
        break;
    case TIMING_CLASS_RANDOM:
        fill_pattern(pq_test, ct_len, TIMING_CLASS_RANDOM);
        break;
    case TIMING_CLASS_EDGE:
        pq_test[ct_len - 1] ^= 0x01;
        break;
    default:
        break;
    }
}

/* Ciphertext for the class in pq_test[0..CT_LEN) (rest copied unchanged). */
static void pq_ciphertext(uint8_t input_class)
{
    memcpy(pq_test, pq_sshare, sizeof(pq_test));
    pq_classify(TLS_MLKEM768_CT_LEN, input_class);
}

static uint32_t time_mlkem512_decaps(uint8_t input_class)
{
    uint32_t start;
    bool ok;

    memcpy(pq_test, pq512_ct, sizeof(pq512_ct));
    pq_classify(TLS_MLKEM512_CT_LEN, input_class);
    start = meter_now();
    ok = tls_mlkem512_decaps(pq_secret, pq_test, pq512_dk);
    timing_sink ^= (uint8_t)ok ^ pq_secret[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_mlkem768_decaps(uint8_t input_class)
{
    uint32_t start;
    bool ok;

    pq_ciphertext(input_class);
    start = meter_now();
    ok = tls_mlkem768_decaps(pq_secret, pq_test, pq_state);
    timing_sink ^= (uint8_t)ok ^ pq_secret[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t time_hybrid_finish(uint8_t input_class)
{
    uint32_t start;
    uint8_t alert;

    pq_ciphertext(input_class);
    start = meter_now();
    alert = tls_x25519mlkem768_client_finish(pq_secret, pq_test, sizeof(pq_test),
                                             pq_state, pq_cpriv);
    timing_sink ^= alert ^ pq_secret[0];
    return (uint32_t)(meter_now() - start);
}

/* --- Post-quantum: ML-DSA-44 key generation (FIPS 204) ---
 * KeyGen_internal(xi) from one fixed 32-byte seed per class:
 *   best   00..00
 *   worst  FF..FF
 *   random a fixed patterned seed (the same every call)
 *   edge   00..00 with its last byte flipped
 * INFORMATIONAL, not gated: ExpandA and ExpandS reject out-of-range samples,
 * so the number of SHAKE blocks they squeeze depends on the seed. FIPS 204
 * permits that (the rejected bytes are discarded), and each class here is a
 * different seed, so the classes differ by design. The row records how large
 * the spread is. Signing is not timed: its rejection loop draws fresh
 * randomness per call, so run time varies by design. Verification takes only
 * public inputs. */
/* pk||sk (3.9 KB) lives on the heap only while this row runs: as BSS it
 * shifted every later allocation and the earlier rows' layout. */
static uint8_t *dsa_keys;
static bool dsa_ok;

static uint32_t time_mldsa44_keygen(uint8_t input_class)
{
    uint8_t seed[TLS_MLDSA44_SEED_LEN];
    uint8_t i;
    uint32_t start;
    bool ok;

    switch (input_class)
    {
    case TIMING_CLASS_WORST:
        memset(seed, 0xFF, sizeof(seed));
        break;
    case TIMING_CLASS_RANDOM:
        for (i = 0; i < sizeof(seed); i++)
            seed[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 37u));
        break;
    case TIMING_CLASS_EDGE:
        memset(seed, 0x00, sizeof(seed));
        seed[sizeof(seed) - 1] ^= 0x01;
        break;
    default:
        memset(seed, 0x00, sizeof(seed));
        break;
    }

    start = meter_now();
    ok = tls_mldsa44_keygen_internal(dsa_keys, dsa_keys + TLS_MLDSA44_PK_LEN, seed);
    timing_sink ^= (uint8_t)ok ^ dsa_keys[0];
    if (!ok)
        dsa_ok = false;
    return (uint32_t)(meter_now() - start);
}

/* SHA3-256 over two rate blocks (272 bytes) of class-patterned data. */
static uint32_t time_sha3_256_case(uint8_t input_class)
{
    struct tls_sha3_context ctx;
    uint32_t start;

    fill_pattern(pq_test, 272, input_class);
    start = meter_now();
    tls_sha3_256_init(&ctx);
    tls_sha3_256_update(&ctx, pq_test, 272);
    tls_sha3_256_digest(&ctx, pq_secret);
    timing_sink ^= pq_secret[0];
    return (uint32_t)(meter_now() - start);
}

static uint32_t call_metered(uint32_t (*fn)(uint8_t), uint8_t class_id)
{
    uint32_t t;
    if (!g_meter_cycles)
        return fn(class_id);
    __asm__ volatile("di");
    cycle_timer_reset();
    t = fn(class_id);
    cycle_timer_reset();
    __asm__ volatile("ei");
    return t;
}

static void show_analysis(const char *name)
{
    os_ClrHome();
    printf("%s\nAnalysing...", name);
}

static void run_primitive(const char *name, uint32_t (*fn)(uint8_t), uint16_t reps,
                          struct primitive_result *out)
{
    uint32_t samples[TIMING_CLASS_COUNT][TIMING_SAMPLES];
    uint16_t class_id;
    uint16_t i;
    uint16_t r;
    uint32_t acc;
    uint16_t total_steps = (uint16_t)(TIMING_CLASS_COUNT * TIMING_SAMPLES);
    uint16_t step = 0;

    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        (void)call_metered(fn, (uint8_t)class_id);
        (void)call_metered(fn, (uint8_t)class_id);
    }
    show_progress(name, 0, total_steps);
    timing_logf("primitive=%s,reps=%u,samples=%u\n", name, (unsigned int)reps, (unsigned int)TIMING_SAMPLES);

    for (i = 0; i < TIMING_SAMPLES; i++)
    {
        for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
        {
            acc = 0;
            for (r = 0; r < reps; r++)
            {
                acc += call_metered(fn, (uint8_t)class_id);
            }
            samples[class_id][i] = acc;
            step++;
            show_progress(name, step, total_steps);
        }
    }

    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        out->class_means[class_id] = mean_u32(samples[class_id], TIMING_SAMPLES);
        out->class_medians[class_id] = median_u32(samples[class_id], TIMING_SAMPLES);
        out->class_over_thresh_pct_x100[class_id] = 0;
        out->class_over_thresh_pct_x100_rigorous[class_id] = 0;
    }

    compute_stats(samples[TIMING_CALIB_CLASS], TIMING_SAMPLES,
                  &out->stability_mean, &out->stability_stddev, &out->stability_pct_x100);
    compute_robust_stats(samples[TIMING_CALIB_CLASS], TIMING_SAMPLES,
                         &out->stability_median, &out->stability_mad, &out->stability_sigma_x10000);
    out->accepted_deviation = robust_accept_deviation(out->stability_sigma_x10000, MAD_ACCEPT_C);
    out->accepted_deviation_rigorous = robust_accept_deviation(out->stability_sigma_x10000, MAD_ACCEPT_C_RIGOROUS);
    out->stability_pass = true;

    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        uint16_t over_pos = 0;
        uint16_t over_neg = 0;
        uint16_t over_pos_rigorous = 0;
        uint16_t over_neg_rigorous = 0;
        for (i = 0; i < TIMING_SAMPLES; i++)
        {
            int32_t sample_delta = (int32_t)samples[class_id][i] - (int32_t)out->stability_median;
            if (sample_delta > (int32_t)out->accepted_deviation)
            {
                over_pos++;
            }
            else if (sample_delta < -(int32_t)out->accepted_deviation)
            {
                over_neg++;
            }
            if (sample_delta > (int32_t)out->accepted_deviation_rigorous)
            {
                over_pos_rigorous++;
            }
            else if (sample_delta < -(int32_t)out->accepted_deviation_rigorous)
            {
                over_neg_rigorous++;
            }
        }
        out->class_over_thresh_pct_x100[class_id] =
            (uint32_t)(((uint32_t)((over_pos > over_neg) ? over_pos : over_neg) * 10000u) / TIMING_SAMPLES);
        out->class_over_thresh_pct_x100_rigorous[class_id] =
            (uint32_t)(((uint32_t)((over_pos_rigorous > over_neg_rigorous) ? over_pos_rigorous : over_neg_rigorous) * 10000u) / TIMING_SAMPLES);
    }

    out->max_pair_diff = 0;
    out->differential_pass = true;
    out->differential_pass_rigorous = true;

    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        uint16_t other;
        for (other = class_id + 1; other < TIMING_CLASS_COUNT; other++)
        {
            uint32_t m1 = out->class_medians[class_id];
            uint32_t m2 = out->class_medians[other];
            uint32_t diff = abs_u32_diff(m1, m2);

            if (diff > out->max_pair_diff)
            {
                out->max_pair_diff = diff;
            }

            if ((class_id == TIMING_CALIB_CLASS || other == TIMING_CALIB_CLASS) &&
                diff > out->accepted_deviation)
            {
                uint16_t test = (class_id == TIMING_CALIB_CLASS) ? other : class_id;
                bool high = (out->class_medians[test] >= out->stability_median);
                uint16_t consistent = 0;

                for (i = 0; i < TIMING_SAMPLES; i++)
                {
                    int32_t sample_delta = (int32_t)samples[test][i] - (int32_t)out->stability_median;
                    if ((high && sample_delta > (int32_t)out->accepted_deviation) ||
                        (!high && sample_delta < -(int32_t)out->accepted_deviation))
                    {
                        consistent++;
                    }
                }

                if ((uint32_t)consistent * DIFF_CONSISTENCY_DEN >= (uint32_t)TIMING_SAMPLES * DIFF_CONSISTENCY_NUM)
                {
                    out->differential_pass = false;
                }
            }

            if ((class_id == TIMING_CALIB_CLASS || other == TIMING_CALIB_CLASS) &&
                diff > out->accepted_deviation_rigorous)
            {
                uint16_t test = (class_id == TIMING_CALIB_CLASS) ? other : class_id;
                bool high = (out->class_medians[test] >= out->stability_median);
                uint16_t consistent = 0;

                for (i = 0; i < TIMING_SAMPLES; i++)
                {
                    int32_t sample_delta = (int32_t)samples[test][i] - (int32_t)out->stability_median;
                    if ((high && sample_delta > (int32_t)out->accepted_deviation_rigorous) ||
                        (!high && sample_delta < -(int32_t)out->accepted_deviation_rigorous))
                    {
                        consistent++;
                    }
                }

                if ((uint32_t)consistent * DIFF_CONSISTENCY_DEN >= (uint32_t)TIMING_SAMPLES * DIFF_CONSISTENCY_NUM)
                {
                    out->differential_pass_rigorous = false;
                }
            }
        }
    }

    out->fail = !out->differential_pass;
    timing_logf("robust,%s,median=%lu,mad=%lu,sigma=%lu.%04lu,c=%u,accept=%lu,dpass=%u\n",
                name,
                (unsigned long)out->stability_median,
                (unsigned long)out->stability_mad,
                (unsigned long)(out->stability_sigma_x10000 / 10000u),
                (unsigned long)(out->stability_sigma_x10000 % 10000u),
                (unsigned int)MAD_ACCEPT_C,
                (unsigned long)out->accepted_deviation,
                out->differential_pass ? 1u : 0u);
    timing_logf("robust4,%s,median=%lu,mad=%lu,sigma=%lu.%04lu,c=%u,accept=%lu,dpass=%u\n",
                name,
                (unsigned long)out->stability_median,
                (unsigned long)out->stability_mad,
                (unsigned long)(out->stability_sigma_x10000 / 10000u),
                (unsigned long)(out->stability_sigma_x10000 % 10000u),
                (unsigned int)MAD_ACCEPT_C_RIGOROUS,
                (unsigned long)out->accepted_deviation_rigorous,
                out->differential_pass_rigorous ? 1u : 0u);
    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        const int32_t trend = (int32_t)out->class_medians[class_id] - (int32_t)out->stability_median;
        const char trend_symbol = (trend > 0) ? '+' : ((trend < 0) ? '-' : '=');
        timing_logf("class,%s,%s,mean=%lu,median=%lu,trend=%c,over=%lu.%02lu%%\n",
                    name,
                    class_name(class_id),
                    (unsigned long)out->class_means[class_id],
                    (unsigned long)out->class_medians[class_id],
                    trend_symbol,
                    (unsigned long)(out->class_over_thresh_pct_x100[class_id] / 100u),
                    (unsigned long)(out->class_over_thresh_pct_x100[class_id] % 100u));
        timing_logf("class4,%s,%s,mean=%lu,median=%lu,trend=%c,over=%lu.%02lu%%\n",
                    name,
                    class_name(class_id),
                    (unsigned long)out->class_means[class_id],
                    (unsigned long)out->class_medians[class_id],
                    trend_symbol,
                    (unsigned long)(out->class_over_thresh_pct_x100_rigorous[class_id] / 100u),
                    (unsigned long)(out->class_over_thresh_pct_x100_rigorous[class_id] % 100u));
    }

    /* Side-channel comparison against the baseline. One self-describing
     * key=value line per pair, so a new row or class needs no schema change:
     *   cmp,<row>,<class A>,<class B>,mean_a=,mean_b=,median_a=,median_b=,
     *   mad_a=,mad_b=,ks_dn=,mean_ge=,mean_n=,ks_ge=,ks_n=,p=,ks_p=
     * p is the difference-of-means permutation test, ks_p the KS test;
     * ks_dn is the KS statistic D times the per-class sample count (the
     * row's samples=); mean_ge/ks_ge permutations reached the observed
     * statistic out of mean_n/ks_n run (the start line gives perm_max and
     * perm_h). */
    show_analysis(name);
    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        uint32_t median_unused, sigma_unused;
        compute_robust_stats(samples[class_id], TIMING_SAMPLES, &median_unused,
                             &out->class_mads[class_id], &sigma_unused);
    }
    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        if (class_id == TIMING_CALIB_CLASS)
            continue;
        compare_classes(samples[TIMING_CALIB_CLASS], samples[class_id], class_id, out);
        timing_logf("cmp,%s,%s,%s,mean_a=%lu,mean_b=%lu,median_a=%lu,median_b=%lu,mad_a=%lu,"
                    "mad_b=%lu,ks_dn=%u,mean_ge=%u,mean_n=%u,ks_ge=%u,ks_n=%u,p=%lu.%06lu,"
                    "ks_p=%lu.%06lu\n",
                    name, class_name(TIMING_CALIB_CLASS), class_name(class_id),
                    (unsigned long)out->class_means[TIMING_CALIB_CLASS],
                    (unsigned long)out->class_means[class_id],
                    (unsigned long)out->class_medians[TIMING_CALIB_CLASS],
                    (unsigned long)out->class_medians[class_id],
                    (unsigned long)out->class_mads[TIMING_CALIB_CLASS],
                    (unsigned long)out->class_mads[class_id],
                    (unsigned int)out->ks_dn[class_id],
                    (unsigned int)out->mean_ge[class_id], (unsigned int)out->mean_n[class_id],
                    (unsigned int)out->ks_ge[class_id], (unsigned int)out->ks_n[class_id],
                    (unsigned long)(out->p_x1e6[class_id] / 1000000u),
                    (unsigned long)(out->p_x1e6[class_id] % 1000000u),
                    (unsigned long)(out->ks_p_x1e6[class_id] / 1000000u),
                    (unsigned long)(out->ks_p_x1e6[class_id] % 1000000u));
    }
    cmp_record(name, out);
}

/* The home screen is 26 columns in the large font (printf ignores
 * os_FontSelect), so every line here stays within 26 characters. */
static void show_result(const char *name, const struct primitive_result *result)
{
    uint16_t c;
    os_ClrHome();
    printf("%s", name);
    printf("\nbest %lu cyc", (unsigned long)result->class_medians[TIMING_CALIB_CLASS]);
    printf("\nMAD %lu", (unsigned long)result->class_mads[TIMING_CALIB_CLASS]);
    printf("\ncls  dmedian    p   KS p");
    for (c = 0; c < TIMING_CLASS_COUNT; c++)
    {
        if (c == TIMING_CALIB_CLASS)
            continue;
        printf("\n%.3s%+9ld ", class_name(c),
               (long)result->class_medians[c] - (long)result->class_medians[TIMING_CALIB_CLASS]);
        print_p(result->p_x1e6[c]);
        printf(" ");
        print_p(result->ks_p_x1e6[c]);
    }
    printf("\nHolm verdict at the end");
#ifdef TLS_TIMING_VERBOSE
    /* Legacy c=6 / c=4 detail (still logged for historical comparison). */
    uint16_t class_id;
    os_GetKey();
    os_ClrHome();
    os_FontSelect(os_LargeFont);
    printf("%s:%s", name, result->differential_pass ? "PASS" : "FAIL");
    os_FontSelect(os_SmallFont);
    printf("\nc=%u sig=%lu.%04lu max_delta=%lu",
           (unsigned int)MAD_ACCEPT_C,
           (unsigned long)(result->stability_sigma_x10000 / 10000u),
           (unsigned long)(result->stability_sigma_x10000 % 10000u),
           (unsigned long)result->accepted_deviation);
    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        const int32_t median_dev = (int32_t)result->class_medians[class_id] - (int32_t)result->stability_median;
        printf("\n%s median_dev=%+ld occur=%lu.%02lu%%",
               class_name(class_id),
               (long)median_dev,
               (unsigned long)(result->class_over_thresh_pct_x100[class_id] / 100u),
               (unsigned long)(result->class_over_thresh_pct_x100[class_id] % 100u));
    }
    os_GetKey();
    os_ClrHome();
    os_FontSelect(os_LargeFont);
    printf("%s:%s",
           name,
           result->differential_pass ? "PASS" : "FAIL");
    os_FontSelect(os_SmallFont);
    printf("\nc=%u sig=%lu.%04lu max_delta=%lu",
           (unsigned int)MAD_ACCEPT_C_RIGOROUS,
           (unsigned long)(result->stability_sigma_x10000 / 10000u),
           (unsigned long)(result->stability_sigma_x10000 % 10000u),
           (unsigned long)result->accepted_deviation_rigorous);
    for (class_id = 0; class_id < TIMING_CLASS_COUNT; class_id++)
    {
        const int32_t median_dev = (int32_t)result->class_medians[class_id] - (int32_t)result->stability_median;
        printf("\n%s median_dev=%+ld occur=%lu.%02lu%%",
               class_name(class_id),
               (long)median_dev,
               (unsigned long)(result->class_over_thresh_pct_x100_rigorous[class_id] / 100u),
               (unsigned long)(result->class_over_thresh_pct_x100_rigorous[class_id] % 100u));
    }
#endif
}

int main(void)
{
    /* Static, not stack: a result is ~200 bytes, and the eZ80 stack is ~4 KB
     * shared with the deepest crypto calls (one more on-stack result crashed
     * the AESGCM-E row with RAM Cleared). */
    static struct primitive_result r_row;

    if (!lwip_start())
    {
        const char *start_error = lwip_get_start_errstring();

        os_ClrHome();
        printf("ERROR: lwip_start failed\n");
        printf("Loader %u: %s\n",
               (unsigned int)lwip_get_start_errno(),
               start_error ? start_error : "unknown");
        printf("Runtime: %u\n", (unsigned int)lwip_start_last_error());
        timing_shutdown();
        printf("Press any key");
        os_GetKey();
        return 1;
    }

    /* This unattended hardware profile can run for well beyond TI-OS's APD
     * window. Keep the calculator awake while measurements are in progress;
     * restore normal APD behavior before waiting at the final screen. */
    os_DisableAPD();

    /* The RNG reaches 192-bit strength while the calculator is otherwise
     * idle; the long CPU-bound sweeps below starve its entropy sampling.
     * Generate the PQ key pair and server share now, measure at the end. */
#ifndef TLS_TIMING_CYC_ONLY
    pq_ready = pq_setup();
#endif

    (void)timing_log_begin();
    timing_logf("tls_timing,start,c=%u,c_rig=%u,sigma_scale=%u,unit=cycles,perm_max=%u,perm_h=%u\n",
                (unsigned int)MAD_ACCEPT_C,
                (unsigned int)MAD_ACCEPT_C_RIGOROUS,
                (unsigned int)MAD_SIGMA_SCALE_X10000,
                (unsigned int)CMP_PERM_MAX, (unsigned int)CMP_PERM_HITS);

    /* Every row is metered in CPU cycles (named -CYC, so captures from the
     * clock() era stay separate rows). Check the counter runs first. */
    {
        uint32_t c1;
        g_meter_cycles = true;
        (void)meter_now();
        for (volatile uint16_t spin = 0; spin < 1000u; spin++)
            ;
        c1 = meter_now();
        if (c1 == 0)
        {
            g_meter_cycles = false;
            timing_logf("tls_timing,error,cycle_counter\n");
            timing_logf("tls_timing,end\n");
            timing_log_end();
            os_EnableAPD();
            os_ClrHome();
            printf("Cycle counter stopped\n");
            timing_shutdown();
            printf("Press any key");
            os_GetKey();
            return 1;
        }
    }

#ifndef TLS_TIMING_CYC_ONLY
    {
        static const struct
        {
            const char *name;
            uint32_t (*fn)(uint8_t);
        } sym_rows[] = {
            {"BYTES-CYC", time_bytes_compare_case},
            {"AESGCM-E-CYC", time_aes_gcm_encrypt_case},
            {"AESGCM-DV-CYC", time_aes_gcm_decrypt_verify_case},
            {"AESCBC-E-CYC", time_aes_cbc_encrypt_case},
            {"AESCBC-D-CYC", time_aes_cbc_decrypt_case},
            {"AESCCM-E-CYC", time_aes_ccm_encrypt_case},
            {"AESCCM-D-CYC", time_aes_ccm_decrypt_case},
            {"X25519-CYC", time_x25519_case},
        };
        for (uint8_t i = 0; i < sizeof(sym_rows) / sizeof(sym_rows[0]); i++)
        {
            run_primitive(sym_rows[i].name, sym_rows[i].fn, TIMING_REPS, &r_row);
            show_result(sym_rows[i].name, &r_row);
        }
    }

    /* --- P256 --- */
    timing_logf("tls_timing,section,P256\n");
    os_ClrHome();
    os_FontSelect(os_LargeFont);
    printf("--- P256 ---\n");
    run_primitive("P256-KG-CYC", time_p256_keygen, TIMING_REPS, &r_row);
    show_result("P256-KG-CYC", &r_row);

    run_primitive("P256-DH-CYC", time_p256_secret, TIMING_REPS, &r_row);
    show_result("P256-DH-CYC", &r_row);

    run_primitive("P256-SG-CYC", time_p256_sign, TIMING_REPS, &r_row);
    show_result("P256-SG-CYC", &r_row);

    /* --- P384 --- */
    timing_logf("tls_timing,section,P384\n");
    os_ClrHome();
    os_FontSelect(os_LargeFont);
    printf("--- P384 ---\n");
    run_primitive("P384-KG-CYC", time_p384_keygen, TIMING_REPS, &r_row);
    show_result("P384-KG-CYC", &r_row);

    run_primitive("P384-DH-CYC", time_p384_secret, TIMING_REPS, &r_row);
    show_result("P384-DH-CYC", &r_row);

    run_primitive("P384-SG-CYC", time_p384_sign, TIMING_REPS, &r_row);
    show_result("P384-SG-CYC", &r_row);

    /* --- Post-quantum --- */
    timing_logf("tls_timing,section,PQ\n");
    os_ClrHome();
    os_FontSelect(os_LargeFont);
    printf("--- PQ ---\n");
    if (!pq_ready)
    {
        timing_logf("tls_timing,error,pq_setup\n");
        printf("PQ setup FAILED\n");
    }
    else
    {
        run_primitive("MLKEM768-D-CYC", time_mlkem768_decaps, TIMING_REPS, &r_row);
        show_result("MLKEM768-D-CYC", &r_row);

        run_primitive("HYB-FIN-CYC", time_hybrid_finish, TIMING_REPS, &r_row);
        show_result("HYB-FIN-CYC", &r_row);
    }

    run_primitive("SHA3-256-CYC", time_sha3_256_case, TIMING_REPS, &r_row);
    show_result("SHA3-256-CYC", &r_row);

    if (pq_ready)
    {
        run_primitive("MLKEM512-D-CYC", time_mlkem512_decaps, TIMING_REPS, &r_row);
        show_result("MLKEM512-D-CYC", &r_row);
    }

    /* ML-DSA-44 key generation (informational: seed-dependent by design). */
    dsa_ok = true;
    dsa_keys = malloc(TLS_MLDSA44_PK_LEN + TLS_MLDSA44_SK_LEN);
    if (dsa_keys)
    {
        run_primitive("MLDSA44-KG-CYC", time_mldsa44_keygen, TIMING_REPS, &r_row);
        show_result("MLDSA44-KG-CYC", &r_row);
        free(dsa_keys);
        dsa_keys = NULL;
    }
    else
    {
        dsa_ok = false;
    }
    if (!dsa_ok)
    {
        timing_logf("tls_timing,error,mldsa_keygen\n");
    }
#endif /* TLS_TIMING_CYC_ONLY */

    /* --- Tag and compare rows. LEAKCTL-CYC is the positive control and
     * MUST be flagged. `make CYC_ONLY=1` builds only this section. */
    timing_logf("tls_timing,section,TAG\n");
    {
        static const struct
        {
            const char *name;
            uint32_t (*fn)(uint8_t);
        } tag_rows[] = {
            {"BYTES16-CYC", time_tag16_compare_case},
            {"LEAKCTL-CYC", time_leaky16_compare_case},
            {"GCMTAG-CYC", time_gcm_tag_verify_case},
            {"CCMTAG-CYC", time_ccm_tag_verify_case},
        };
        for (uint8_t i = 0; i < sizeof(tag_rows) / sizeof(tag_rows[0]); i++)
        {
            run_primitive(tag_rows[i].name, tag_rows[i].fn, TIMING_REPS, &r_row);
            show_result(tag_rows[i].name, &r_row);
        }
    }
    g_meter_cycles = false;

    timing_logf("tls_timing,end\n");
    timing_log_end();
    os_EnableAPD();
    /* Measurements are over and the log is closed: stop the stack before the
     * summary screen, which may sit until APD (see timing_shutdown). */
    timing_shutdown();

    {
        /* Holm across every test of the graded rows (two per class pair);
         * the control is tested in its own family and must be flagged. The
         * host report repeats this per capture and marks a row reproducible
         * only when a second capture flags it the same way. */
        static bool flagged[CMP_MAX_ROWS];
        static bool control_flagged[CMP_MAX_ROWS];
        uint8_t i, shown = 0, n = cmp_holm(CMP_GRADED, flagged);
        bool control_seen = false, control_ok = true;
        (void)cmp_holm(CMP_CONTROL, control_flagged);
        for (i = 0; i < cmp_row_count; i++)
        {
            if (cmp_rows[i].role == CMP_CONTROL)
            {
                control_seen = true;
                control_ok &= control_flagged[i];
            }
        }
        os_ClrHome();
        printf("TLS Timing done");
        printf("\nHolm, alpha 0.05:");
        if (!n)
            printf("\nNo difference detected");
        else
            printf("\nInvestigate %u row(s):", (unsigned int)n);
        for (i = 0; i < cmp_row_count && shown < 5u; i++)
        {
            if (flagged[i])
            {
                printf("\n %s", cmp_rows[i].name);
                shown++;
            }
        }
        if (n > shown)
            printf("\n +%u more in TLSTMLOG", (unsigned int)(n - shown));
        if (control_seen)
            printf("\nControl: %s", control_ok ? "detected" : "NOT DETECTED");
        /* The run's only wait: this is its summary, and TLSTMLOG is already
         * closed and archived. The stack is stopped first (timing_shutdown). */
        printf("\nPress any key");
        os_GetKey();
    }

    return 0;
}
