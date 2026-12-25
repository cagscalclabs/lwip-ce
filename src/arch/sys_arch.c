#include "lwip/arch.h"
#include <sys/timers.h>
#include <sys/util.h>
#include <sys/rtc.h>
#include <stdlib.h>
#include <time.h>
#include <usbdrvce.h>

#if CLOCKS_PER_SEC != 32768UL
#error "sys_now requires the CE 32768 Hz monotonic clock"
#endif

u32_t sys_jiffies(void)
{
    return clock();
}

/* clock() * 1000 overflows 32 bits after 131 s, which made the ms count wrap at
 * 131072 instead of 2^32 and broke every lwIP timer. Accumulate modular elapsed
 * ticks and the fractional remainder instead. This spans the raw clock() wrap
 * and makes the returned millisecond count wrap at 2^32 as lwIP expects. */
struct sys_now_state
{
    u32_t last_ticks;
    u32_t ms;
    u32_t remainder; /* ticks * 1000 not yet counted, below 32768 */
};
struct sys_now_state sys_now_state;

/* sys_now.s: the usual case, less than 0.5 s since the last call, where
 * elapsed * 1000 fits in 24 bits. Longer gaps come here. */
u32_t sys_now_slow(u32_t elapsed)
{
    struct sys_now_state *s = &sys_now_state;

    s->ms += elapsed / CLOCKS_PER_SEC * 1000;
    s->remainder += elapsed % CLOCKS_PER_SEC * 1000;
    s->ms += s->remainder / CLOCKS_PER_SEC;
    s->remainder %= CLOCKS_PER_SEC;
    return s->ms;
}

void sys_init(void)
{
    srandom(rtc_Time() ^ (unsigned long)clock());
    timer_Enable(1, TIMER_32K, TIMER_NOINT, TIMER_UP);
}

u32_t lwip_ce_rand(void)
{
    return (u32_t)random();
}
