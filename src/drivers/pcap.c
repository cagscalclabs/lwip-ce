#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <ti/vars.h> /* os_MemChk */
#include "lwip/netif.h"
#include "lwip/debug.h"
#include "lwip/app_config.h"
#include "lwip/dispatch.h"
#include "usb_ethernet.h"
#include "mem.h"
#include "pcap.h"
#include "pcap_record.h"
#include "lwip/sys.h"
#include "../lwip-imports.h"

#include <sys/rtc.h>
#include "rtc_tod.h"

_Static_assert(sizeof(struct pcap) == PCAP_REC_HDR_LEN, "struct pcap must match pcap_record.h");
_Static_assert(offsetof(struct pcap, ts) == PCAP_REC_OFF_TS, "pcap ts offset");
_Static_assert(offsetof(struct pcap, ifname) == PCAP_REC_OFF_IFNAME, "pcap ifname offset");
_Static_assert(offsetof(struct pcap, ifnum) == PCAP_REC_OFF_IFNUM, "pcap ifnum offset");
_Static_assert(offsetof(struct pcap, direction) == PCAP_REC_OFF_DIR, "pcap direction offset");
_Static_assert(offsetof(struct pcap, len) == PCAP_REC_OFF_LEN, "pcap len offset");

/* Flush staged records to the appvar every 5 seconds so data isn't lost if
 * the application exits without going through orderly netif teardown. */
#define PCAP_FLUSH_INTERVAL_MS 5000u

#define LWIP_DBG_MODULE  LWIP_DBG_MOD_DRIVER

const char *pcap_file = "lwIPPCAP";

/* Pool the per-interface capture buffers are carved out of. Created lazily on
 * the first enable and torn down when the last capture is disabled, so a build
 * that never captures pays nothing for it. */
static struct mem_buffer *pcap_pool;
static uint8_t pcap_pool_refs;

typedef enum
{
    PCAP_APPEND_OK,
    PCAP_APPEND_FULL,
    PCAP_APPEND_ERROR
} pcap_append_result_t;

/* Hand a capture buffer back to the pool, tearing the pool down once the last
 * one is returned. Safe on an interface that isn't capturing. */
static void pcap_free_buffer(eth_device_t *eth)
{
    if (eth == NULL || eth->pcap.buf == NULL)
        return;

    mem_buffer_free(pcap_pool, eth->pcap.buf);
    eth->pcap.buf = NULL;
    eth->pcap.offset = 0;

    if (pcap_pool_refs > 0 && --pcap_pool_refs == 0)
    {
        mem_buffer_destroy(pcap_pool);
        pcap_pool = NULL;
    }
}

static pcap_err_t pcap_enable_on_netif(struct netif *netif)
{
    if (netif == NULL)
        return PCAP_ERR_ARG;

    eth_device_t *eth = netif->state;
    if (eth == NULL)
        return PCAP_ERR_ARG;

    /* Already capturing on this interface: keep the existing buffer. */
    if (eth->pcap.buf != NULL)
        return PCAP_OK;

    if (pcap_pool == NULL)
    {
        pcap_pool = mem_buffer_create(MEM_BUFFER_POOL,
                                      PCAP_POOL_INIT_SIZE,
                                      PCAP_POOL_MAX_SIZE,
                                      PCAP_POOL_STEP_SIZE,
                                      0);
        if (pcap_pool == NULL)
        {
            LWIP_DEBUGF(LWIP_DBG_LEVEL_SEVERE,
                        ("pcap: capture pool allocation failed\n"));
            return PCAP_ERR_MEM;
        }
    }

    uint8_t *buf_candidate = mem_buffer_malloc(pcap_pool, PCAP_BUFFER_LEN);
    if (buf_candidate == NULL)
    {
        LWIP_DEBUGF(LWIP_DBG_LEVEL_SEVERE,
                    ("pcap: capture buffer allocation failed\n"));
        /* Nothing else is using the pool we just created — don't leave it. */
        if (pcap_pool_refs == 0)
        {
            mem_buffer_destroy(pcap_pool);
            pcap_pool = NULL;
        }
        return PCAP_ERR_MEM;
    }

    eth->pcap.buf = buf_candidate;
    eth->pcap.offset = 0;
    pcap_pool_refs++;
    return PCAP_OK;
}

/* Internal fail-closed path: stop capturing when a write can't be completed. */
static void pcap_disable_netif(struct netif *netif)
{
    if (netif)
        pcap_free_buffer((eth_device_t *)netif->state);
}

static size_t pcap_prefix_within_limit(const uint8_t *src, size_t nbytes,
                                       size_t remaining)
{
    size_t offset = 0, next = 0;
    while (pcap_record_next(src, nbytes, &next, NULL, NULL, NULL) && next <= remaining)
        offset = next;
    return offset;
}

/* Packed time of day for a new record (format in pcap_record.h). The RTC has
 * whole seconds; the fraction is sys_now() time since the first frame seen in
 * the current RTC second, so frames within a second stay ordered and spaced. */
static uint32_t pcap_timestamp(void)
{
    static uint32_t cur_sec = UINT32_MAX;
    static u32_t sec_anchor_ms;
    uint32_t sec = rtc_tod_seconds();
    u32_t now = sys_now();
    if (sec != cur_sec)
    {
        cur_sec = sec;
        sec_anchor_ms = now;
    }
    u32_t ms = now - sec_anchor_ms;
    if (ms > 999u)
        ms = 999u;
    return pcap_ts_pack(sec, (uint32_t)(ms * PCAP_TS_FRAC_PER_SEC / 1000u));
}

/* Append complete records from `src` to the capture AppVar without crossing
 * the configured file ceiling. The caller disables capture on FULL or ERROR. */
static pcap_append_result_t pcap_append_appvar(const uint8_t *src, size_t nbytes)
{
    uint8_t h = file_fn.ti_open(pcap_file, "r+");
    if (!h)
    {
        h = file_fn.ti_open(pcap_file, "w");
    }
    if (!h)
    {
        LWIP_DEBUGF(LWIP_DBG_LEVEL_SEVERE, ("pcap: ti_open failed\n"));
        return PCAP_APPEND_ERROR;
    }

    size_t current_size = file_fn.ti_getsize(h);
    size_t max_size = lwip_app_config_get()->pcap_max_bytes;
    if (current_size >= max_size)
    {
        file_fn.ti_close(h);
        return PCAP_APPEND_FULL;
    }

    size_t write_len = pcap_prefix_within_limit(
        src, nbytes, max_size - current_size);
    void *free_start;
    if (os_MemChk(&free_start) < write_len + LWIP_APPVAR_RAM_FLOOR)
    {
        /* RAM is nearly gone: end the capture rather than take the rest. */
        file_fn.ti_close(h);
        return PCAP_APPEND_FULL;
    }
    file_fn.ti_seek(0, SEEK_END, h);
    size_t written = write_len ? file_fn.ti_write(src, 1, write_len, h) : 0;
    file_fn.ti_close(h);
    if (written != write_len)
    {
        LWIP_DEBUGF(LWIP_DBG_LEVEL_SEVERE, ("pcap: ti_write short\n"));
        return PCAP_APPEND_ERROR;
    }
    return (write_len < nbytes || current_size + write_len >= max_size)
               ? PCAP_APPEND_FULL
               : PCAP_APPEND_OK;
}

bool pcap_flush(struct netif *netif)
{
    if (netif == NULL)
        return false;

    eth_device_t *eth = netif->state;
    if (eth == NULL || eth->pcap.buf == NULL)
        return false;

    if (eth->pcap.offset == 0)
        return true; /* nothing staged */

    pcap_append_result_t result =
        pcap_append_appvar(eth->pcap.buf, eth->pcap.offset);
    if (result != PCAP_APPEND_OK)
    {
        if (result == PCAP_APPEND_ERROR)
            LWIP_DEBUGF(LWIP_DBG_LEVEL_SEVERE,
                        ("pcap: flush failed, disabling capture\n"));
        else
            LWIP_DEBUGF(LWIP_DBG_LEVEL_WARNING,
                        ("pcap: capture limit reached\n"));
        /* A full capture may have accepted a prefix of complete records. Drop
         * the remaining staged records before turning capture off. An I/O
         * failure drops all staged bytes for the same reason. */
        eth->pcap.offset = 0;
        pcap_disable_netif(netif);
        return false;
    }

    eth->pcap.offset = 0;
    return true;
}

static bool pcap_disable_on_netif(struct netif *netif)
{
    if (netif == NULL)
        return false;

    eth_device_t *eth = netif->state;
    if (eth == NULL)
        return false;

    /* Don't lose the tail of the capture. If the flush fails it has already
     * dropped the staged bytes, so the release below is still correct. */
    pcap_flush(netif);
    pcap_free_buffer(eth);
    return true;
}

static void pcap_flush_dispatch(void)
{
    struct netif *netif;
    NETIF_FOREACH(netif)
        pcap_flush(netif);
}

void pcap_apply_config(void)
{
    bool enabled = lwip_app_config_get()->pcap_enabled;
    struct netif *netif;

    NETIF_FOREACH(netif)
    {
        if (enabled)
            pcap_enable_on_netif(netif);
        else
            pcap_disable_on_netif(netif);
    }

    lwip_dispatch_attach(LWIP_DISPATCH_PCAP_FLUSH, pcap_flush_dispatch);
    lwip_dispatch_set_period(LWIP_DISPATCH_PCAP_FLUSH,
                             enabled ? lwip_dispatch_period_from_ms(PCAP_FLUSH_INTERVAL_MS) : 0);
}

void pcap_release_on_teardown(struct netif *netif)
{
    if (netif == NULL)
        return;

    eth_device_t *eth = netif->state;
    if (eth == NULL || eth->pcap.buf == NULL)
        return;

    /* netif_remove() normally flushes via eth_netif_remove_callback, so by the
     * time we get here offset is usually 0 and this is a no-op backstop for a
     * device freed without going through netif_remove. Skip it on a dead
     * device: flushing runs OS appvar routines (InsertMem) that move the heap,
     * and this can run from the deferred reap path rather than a normal stack. */
    if (!eth->dead)
        pcap_flush(netif);

    pcap_free_buffer(eth);
}

bool pcap_write(struct netif *netif, pcap_direction_t dir, const uint8_t *data, uint16_t len)
{
    if (netif == NULL || (data == NULL && len != 0))
        return false;

    eth_device_t *eth = netif->state;
    if (eth == NULL || eth->pcap.buf == NULL)
        return false; /* capture not enabled */

    size_t rec_size = sizeof(struct pcap) + len;

    /* PCAP_BUFFER_LEN is sized so a full-MTU record always fits in an empty
     * buffer; anything larger is a malformed length we refuse rather than
     * stage past the end of the buffer. */
    if (rec_size > PCAP_BUFFER_LEN)
    {
        LWIP_DEBUGF(LWIP_DBG_LEVEL_SERIOUS,
                    ("pcap: record too large (%u), dropping\n", (unsigned)rec_size));
        return false;
    }

    /* Not enough room for this record: flush what's staged and start over. */
    if (eth->pcap.offset + rec_size > PCAP_BUFFER_LEN)
    {
        if (!pcap_flush(netif))
            return false; /* pcap_flush already disabled capture */
    }

    struct pcap rec;
    memset(&rec, 0, sizeof(rec));
    rec.ifname[0] = (char)(unsigned char)netif->name[0];
    rec.ifname[1] = (char)(unsigned char)netif->name[1];
    rec.ifnum     = netif->num;
    rec.direction = (uint8_t)(unsigned int)dir;
    rec.len       = len;
    pcap_rec_set_ts((uint8_t *)&rec, pcap_timestamp());

    uint8_t *dest = eth->pcap.buf + eth->pcap.offset;
    memcpy(dest, &rec, sizeof(struct pcap));
    if (len)
        memcpy(dest + sizeof(struct pcap), data, len);
    eth->pcap.offset += rec_size;
    return true;
}

bool pcap_init_reader_ctx(struct pcap_reader_ctx *ctx)
{
    if (!ctx)
        return false;

    /* Checkpoint every capturing interface so the reader sees everything
     * captured up to now, not just what happened to be flushed already. */
    for (struct netif *nif = netif_list; nif != NULL; nif = nif->next)
    {
        eth_device_t *eth = nif->state;
        if (eth && eth->pcap.buf && eth->pcap.offset)
            pcap_flush(nif);
    }

    ctx->ifname_filter[0] = 0;
    ctx->ifname_filter[1] = 0;
    ctx->ifnum_filter = 0xFF; /* 0xFF = no filter, match all */
    ctx->offset = 0;
    ctx->handle = file_fn.ti_open(pcap_file, "r");
    return ctx->handle != 0;
}

void pcap_close_reader_ctx(struct pcap_reader_ctx *ctx)
{
    if (!ctx || !ctx->handle)
        return;
    file_fn.ti_close(ctx->handle);
    ctx->handle = 0;
}

bool pcap_set_filter_netif(struct pcap_reader_ctx *ctx, struct netif *netif)
{
    if (!ctx || !netif)
        return false;
    ctx->ifname_filter[0] = netif->name[0];
    ctx->ifname_filter[1] = netif->name[1];
    ctx->ifnum_filter = netif->num;
    return true;
}

bool pcap_set_filter_name_num(struct pcap_reader_ctx *ctx, char ifname[2], uint8_t ifnum)
{
    if (!ctx || !ifname)
        return false;
    ctx->ifname_filter[0] = ifname[0];
    ctx->ifname_filter[1] = ifname[1];
    ctx->ifnum_filter = ifnum;
    return true;
}

bool pcap_read_next(struct pcap_reader_ctx *ctx, struct pcap **hdr, const uint8_t **data)
{
    if (!ctx || !hdr || !data || !ctx->handle)
        return false;

    uint16_t total = file_fn.ti_getsize(ctx->handle);
    uint8_t *base = (uint8_t *)file_fn.ti_getdataptr(ctx->handle);
    const uint8_t *h;
    size_t next = ctx->offset;

    /* pcap_record_next stops at a record whose frame would overrun the appvar. */
    while (pcap_record_next(base, total, &next, &h, NULL, NULL))
    {
        struct pcap *rec = (struct pcap *)h;
        ctx->offset = next;

        /* Apply filter: skip if ifnum_filter is set and doesn't match. */
        if (ctx->ifnum_filter != 0xFF)
        {
            if (rec->ifname[0] != ctx->ifname_filter[0] ||
                rec->ifname[1] != ctx->ifname_filter[1] ||
                rec->ifnum     != ctx->ifnum_filter)
                continue;
        }

        *hdr  = rec;
        *data = (const uint8_t *)rec + sizeof(struct pcap);
        return true;
    }

    return false; /* no more records */
}
