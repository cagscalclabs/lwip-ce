/* Server failover, backoff and reply validation of src/apps/sntp/sntp.c. */
#include "lwip/apps/sntp.h"
#include "lwip/dhcp.h"
#include "lwip/dns.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"

#include <stdio.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
        fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, scenario, #x); exit(1); } } while (0)

#define NTP_UNIX_OFFSET 2208988800UL
#define GOOD_TIME 1800000000UL
#define BAD_TIME 1000000000UL

static const char *scenario;

/* ---- timers ---- */
struct timer { u32_t at; sys_timeout_handler fn; void *arg; };
static struct timer timers[8];
static u32_t now;

void sys_timeout(u32_t ms, sys_timeout_handler fn, void *arg)
{
    for (unsigned i = 0; i < 8; i++)
        if (!timers[i].fn) { timers[i] = (struct timer){now + ms, fn, arg}; return; }
    abort();
}

void sys_untimeout(sys_timeout_handler fn, void *arg)
{
    for (unsigned i = 0; i < 8; i++)
        if (timers[i].fn == fn && timers[i].arg == arg) { timers[i].fn = NULL; return; }
}

static unsigned timer_count(void)
{
    unsigned n = 0;
    for (unsigned i = 0; i < 8; i++) n += timers[i].fn != NULL;
    return n;
}

static void run_until(u32_t end)
{
    for (;;)
    {
        struct timer *next = NULL;
        for (unsigned i = 0; i < 8; i++)
            if (timers[i].fn && timers[i].at <= end && (!next || timers[i].at < next->at)) next = &timers[i];
        if (!next) break;
        struct timer t = *next;
        next->fn = NULL;
        now = t.at;
        t.fn(t.arg);
    }
    now = end;
}

/* ---- pbuf, udp ---- */
const ip_addr_t ip_addr_any = IPADDR4_INIT(IPADDR_ANY);
const ip_addr_t ip_addr_any_type = IPADDR_ANY_TYPE_INIT;
static struct udp_pcb the_pcb;
static udp_recv_fn on_recv;

struct sent { u32_t at; ip_addr_t to; u8_t msg[48]; };
static struct sent sent[64];
static unsigned nsent;
static bool alloc_fails;

struct pbuf *pbuf_alloc(pbuf_layer layer, u16_t len, pbuf_type type)
{
    struct pbuf *p;
    (void)layer; (void)type;
    if (alloc_fails) return NULL;
    p = calloc(1, sizeof(*p) + len);
    p->payload = p + 1;
    p->len = p->tot_len = len;
    return p;
}
u8_t pbuf_free(struct pbuf *p) { free(p); return 1; }
u8_t pbuf_get_at(const struct pbuf *p, u16_t at) { return ((u8_t *)p->payload)[at]; }
u16_t pbuf_copy_partial(const struct pbuf *p, void *to, u16_t len, u16_t at)
{
    memcpy(to, (u8_t *)p->payload + at, len);
    return len;
}
struct udp_pcb *udp_new_ip_type(u8_t type) { (void)type; return &the_pcb; }
void udp_recv(struct udp_pcb *pcb, udp_recv_fn fn, void *arg) { (void)pcb; (void)arg; on_recv = fn; }
void udp_remove(struct udp_pcb *pcb) { (void)pcb; }
err_t udp_bind(struct udp_pcb *pcb, const ip_addr_t *ip, u16_t port)
{ (void)pcb; (void)ip; (void)port; return ERR_OK; }
err_t udp_sendto(struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *to, u16_t port)
{
    CHECK(pcb == &the_pcb && port == 123 && p->tot_len == 48 && nsent < 64);
    sent[nsent].at = now;
    sent[nsent].to = *to;
    memcpy(sent[nsent++].msg, p->payload, 48);
    return ERR_OK;
}
u32_t lwip_htonl(u32_t x) { return PP_HTONL(x); }
u16_t lwip_htons(u16_t x) { return PP_HTONS(x); }

/* ---- dns: "N.pool.ntp.org" is 10.0.0.N ---- */
static enum { DNS_CACHED, DNS_DEFERRED, DNS_FAILS, DNS_FULL } dns_mode;
static dns_found_callback dns_cb;
static char dns_name[32];

static ip_addr_t server_ip(unsigned n)
{
    ip_addr_t a;
    IP_ADDR4(&a, 10, 0, 0, n);
    return a;
}

err_t dns_gethostbyname(const char *name, ip_addr_t *ip, dns_found_callback fn, void *arg)
{
    (void)arg;
    CHECK(name[0] >= '0' && name[0] <= '3' && !strcmp(name + 1, ".pool.ntp.org"));
    if (dns_mode == DNS_FULL) return ERR_MEM;
    if (dns_mode == DNS_CACHED) { *ip = server_ip(name[0] - '0'); return ERR_OK; }
    strcpy(dns_name, name);
    dns_cb = fn;
    return ERR_INPROGRESS;
}

static void dns_answer(bool found)
{
    dns_found_callback fn = dns_cb;
    ip_addr_t ip = server_ip(dns_name[0] - '0');
    dns_cb = NULL;
    fn(dns_name, found ? &ip : NULL, NULL);
}

/* ---- port hooks ---- */
void lwip_log_fatal_at(uint16_t module, uint16_t state, uint16_t line)
{
    fprintf(stderr, "%s: LWIP_ASSERT at line %u (%u/%u)\n", scenario, line, module, state);
    abort();
}
static u32_t nonce_seed;
static unsigned times_set;
static u32_t time_value;
u32_t lwip_ce_rand(void) { return ++nonce_seed; }
void lwip_ce_sntp_nonce(uint32_t nonce[2]) { nonce[0] = ++nonce_seed * 2654435761u; nonce[1] = nonce_seed | 1; }
void lwip_sntp_set_time(uint32_t s) { times_set++; time_value = s; }

/* ---- replies ---- */
struct reply { u8_t li_vn_mode, stratum; u32_t time; bool wrong_orig, wrong_ip, wrong_port, zero_time; u16_t len; };
static const struct reply good = {0x24, 2, GOOD_TIME, .len = 48};
static const struct reply stale = {0x24, 2, BAD_TIME, .len = 48};
static const struct reply kod = {0x24, 0, GOOD_TIME, .len = 48};

static void reply_to(unsigned request, struct reply r)
{
    const struct sent *s = &sent[request];
    struct pbuf *p = pbuf_alloc(PBUF_RAW, r.len, PBUF_RAM);
    u8_t *m = p->payload;
    ip_addr_t from = s->to;
    u32_t ntp = PP_HTONL((u32_t)(r.time + NTP_UNIX_OFFSET));
    if (r.len >= 48)
    {
        m[0] = r.li_vn_mode;
        m[1] = r.stratum;
        memcpy(m + 24, s->msg + 40, 8);
        m[31] ^= r.wrong_orig;
        if (!r.zero_time) memcpy(m + 40, &ntp, 4);
    }
    if (r.wrong_ip) from = server_ip(99);
    on_recv(NULL, &the_pcb, p, &from, r.wrong_port ? 124 : 123);
}

static bool sent_to(unsigned request, unsigned server)
{
    ip_addr_t a = server_ip(server);
    return ip_addr_eq(&sent[request].to, &a);
}

/* The current server survives a restart: see first_server(). */
static void begin(const char *name)
{
    scenario = name;
    nsent = times_set = 0;
    now = 0;
    dns_mode = DNS_CACHED;
    alloc_fails = false;
    sntp_setoperatingmode(SNTP_OPMODE_POLL);
    sntp_init();
}

static void end(void)
{
    sntp_stop();
    CHECK(timer_count() == 0);
}

static unsigned first_server(void)
{
    for (unsigned i = 0; i < 4; i++) if (sent_to(0, i)) return i;
    abort();
}

int main(void)
{
    static const struct reply bad[] = {
        {0x24, 2, BAD_TIME, .wrong_orig = true, .len = 48},
        {0x24, 2, BAD_TIME, .wrong_ip = true, .len = 48},
        {0x24, 2, BAD_TIME, .wrong_port = true, .len = 48},
        {0x24, 0, BAD_TIME, .wrong_orig = true, .len = 48}, /* forged Kiss-of-Death */
        {0x24, 0, BAD_TIME, .wrong_ip = true, .len = 48},
        {0xE4, 2, BAD_TIME, .len = 48},                      /* LI: not synchronized */
        {0x24, 16, BAD_TIME, .len = 48},
        {0x04, 2, BAD_TIME, .len = 48},                      /* version 0 */
        {0x24, 2, BAD_TIME, .zero_time = true, .len = 48},
        {0x23, 2, BAD_TIME, .len = 48},                      /* client mode */
        {0x25, 2, BAD_TIME, .len = 48},                      /* broadcast mode */
        {0x24, 2, BAD_TIME, .len = 47},
        {0x24, 2, BAD_TIME, .len = 0},
    };
    unsigned s;

    begin("healthy server");
    CHECK(nsent == 1 && sent_to(0, 0) && sent[0].msg[0] == 0x23);
    reply_to(0, good);
    CHECK(times_set == 1 && time_value == GOOD_TIME);
    reply_to(0, stale); /* replay */
    CHECK(times_set == 1);
    run_until(3599999);
    CHECK(nsent == 1);
    run_until(3600000);
    CHECK(nsent == 2 && sent_to(1, 0));
    CHECK(memcmp(sent[0].msg + 40, sent[1].msg + 40, 8)); /* fresh nonce */
    reply_to(0, stale); /* answer to the previous request */
    CHECK(times_set == 1);
    reply_to(1, good);
    CHECK(times_set == 2);
    end();

    begin("bad replies are ignored");
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) reply_to(0, bad[i]);
    CHECK(times_set == 0 && nsent == 1 && timer_count() == 1);
    reply_to(0, good); /* the genuine answer still counts */
    CHECK(times_set == 1 && time_value == GOOD_TIME);
    end();

    begin("silent server");
    run_until(14999);
    CHECK(nsent == 1);
    run_until(15000);
    CHECK(nsent == 2 && sent_to(1, 1));
    reply_to(0, stale); /* too late */
    CHECK(times_set == 0);
    reply_to(1, good);
    CHECK(times_set == 1);
    end();

    begin("dead network");
    s = first_server();
    run_until(3600000);
    /* one round 15 s apart, then waits of 15, 30, 60, 120 and 150 s on top of the
     * 15 s receive timeout, still rotating */
    static const u32_t gap[] = {15, 15, 15, 30, 45, 75, 135, 165, 165, 165};
    for (unsigned i = 0; i < 10; i++)
    {
        CHECK(sent[i + 1].at - sent[i].at == gap[i] * 1000);
        CHECK(sent_to(i + 1, (s + i + 1) % 4));
    }
    CHECK(nsent < 30 && timer_count() == 1);
    /* recovery resets the backoff and the quick round */
    while (nsent < 30 && timer_count() == 1 && sent[nsent - 1].at != now) run_until(now + 1000);
    reply_to(nsent - 1, good);
    CHECK(times_set == 1);
    s = nsent;
    run_until(now + 3600000 + 15000);
    CHECK(nsent == s + 2 && sent[s + 1].at - sent[s].at == 15000);
    end();

    begin("kiss of death");
    s = first_server();
    reply_to(0, kod);
    CHECK(times_set == 0 && nsent == 2 && sent_to(1, (s + 1) % 4) && timer_count() == 1);
    reply_to(1, kod);
    reply_to(2, kod);
    CHECK(nsent == 4);
    reply_to(3, kod); /* nobody left: back off, never flood */
    CHECK(nsent == 4 && timer_count() == 1);
    run_until(3600000);
    for (unsigned i = 4; i < nsent; i++) CHECK(sent[i].at - sent[i - 1].at >= 15000);
    CHECK(nsent < 30);
    end();
    begin("kiss of death is forgotten on restart");
    CHECK(nsent == 1);
    run_until(15000);
    CHECK(nsent == 2);
    end();

    begin("dns down");
    dns_mode = DNS_DEFERRED;
    s = nsent;
    run_until(15000);
    for (unsigned i = 0; i < 50 && dns_cb; i++) dns_answer(false); /* immediate failures */
    CHECK(!dns_cb && timer_count() == 1 && nsent == s);
    run_until(60000);
    CHECK(dns_cb);
    dns_answer(true);
    CHECK(nsent == s + 1);
    reply_to(nsent - 1, good);
    CHECK(times_set == 1);
    end();

    begin("dns answers after stop");
    dns_mode = DNS_DEFERRED;
    run_until(15000);
    CHECK(dns_cb);
    s = nsent;
    sntp_stop();
    dns_answer(true);
    CHECK(nsent == s);
    end();

    begin("dns table full");
    dns_mode = DNS_FULL;
    run_until(40000);
    dns_mode = DNS_CACHED;
    s = nsent;
    run_until(120000);
    CHECK(nsent > s);
    end();

    begin("out of memory");
    s = nsent;
    alloc_fails = true;
    run_until(15000);
    alloc_fails = false;
    run_until(30000);
    CHECK(nsent == s + 1);
    end();

    begin("dhcp server replaces the defaults");
    sntp_servermode_dhcp(1);
    {
        ip4_addr_t a;
        IP4_ADDR(&a, 10, 0, 0, 42);
        dhcp_set_ntp_servers(1, &a);
    }
    run_until(200000);
    CHECK(sent_to(nsent - 1, 42) && sent_to(nsent - 2, 42));
    for (unsigned i = 1; i < nsent; i++) CHECK(sent[i].at - sent[i - 1].at >= 15000);
    reply_to(nsent - 1, good);
    end();

    puts("sntp: ok");
    return 0;
}
