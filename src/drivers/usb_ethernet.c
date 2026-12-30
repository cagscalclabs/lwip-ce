/****************************************************************************
 * Code for Communications Data Class (CDC)
 * for USB-Ethernet devices
 * Includes Callbacks, USB Event handlers, and netif initialization
 */

#include <string.h>
#include <sys/util.h>
#include <sys/power.h>
#include <stddef.h>
#include <usbdrvce.h>

/**
 * LWIP headers for handing link layer to stack,
 * managing NETIF in USB callbacks,
 * managing packet buffers,
 * and tracking link stats
 */
#include "lwip/opt.h"
#include "lwip/debug.h"
#include "lwip/netif.h"
#include "lwip/ethip6.h"
#include "lwip/etharp.h"
#include "lwip/stats.h"
#include "lwip/snmp.h"
#include "lwip/pbuf.h"
#include "lwip/mem.h"
#include "lwip/dhcp.h"
#include "lwip/prot/dhcp.h"
#include "wireless/wifi_proto.h"
#include "usb_ethernet.h" /* Communications Data Class header file */
#include "pcap.h"
#include "lwip-imports.h" /* fn_imports_table / usb_fn dispatch table */
#include "mem.h"
#include "lwip/netif.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
#include "lwip/app_config.h"
#include "lwip/teardown.h"
#include "lwip/dispatch.h"

#define LWIP_DBG_FILE_ID LWIP_FILE_USB_ETHERNET
#define LWIP_DBG_MODULE  LWIP_DBG_MOD_USB
#include "lwip/logging.h"
#include "wireless/crypto.h"
#include "wireless/wifi_proto.h"
#include "../tls/includes/bytes.h"

#define ETH_USB_MAX_RETRIES 5
#define ETH_DO_RESTART_ON_ERROR true
static uint8_t ifnums_used = 0;
static bool eth_driver_shutting_down = false;

static bool device_dtr;
/* The bridge's Wi-Fi MAC, kept until the netif exists to take it. */
static bool device_mac_valid;

static void log_usb_transfer_status(usb_transfer_status_t status)
{
    if (status & USB_TRANSFER_NO_DEVICE)
    {
        WARN_CODE(LWIP_E00F7, status);
    }
    if (status & USB_TRANSFER_STALLED)
    {
        WARN_CODE(LWIP_E00F8, status);
    }
    if (status & (USB_TRANSFER_ERROR | USB_TRANSFER_HOST_ERROR | USB_TRANSFER_BUS_ERROR |
                  USB_TRANSFER_OVERFLOW | USB_TRANSFER_FAILED))
    {
        ERROR_CODE(LWIP_E00F9, status);
    }
}
/* RX cadence (milliseconds). The dispatch layer quantizes these to
 * master ticks. There is no longer any pressure-driven slowdown — TCP's
 * own backpressure (window updates via tcp_recved) is the right way for
 * an overloaded receiver to ask the remote to slow down. Slowing our
 * own ingress just caused frame loss when the ring filled. */
#define ETH_RX_RING_INIT_SIZE 512u
#define ETH_RX_RING_MAX_SIZE 2048u
#define ETH_RX_RING_STEP_SIZE 512u

/* The MTU still applies to ordinary Ethernet traffic. The private crypto
 * control protocol may carry an ML-DSA certificate verification request up
 * to its separately bounded frame limit. */
static bool usb_eth_frame_size_ok(const struct pbuf *p)
{
    uint8_t header[CTL_HEADER];

    if (p->tot_len <= ETHERNET_MTU)
        return true;
    if (p->tot_len > LWIP_WIFI_CONTROL_FRAME_MAX || p->tot_len < CTL_HEADER ||
        pbuf_copy_partial(p, header, CTL_HEADER, 0) != CTL_HEADER)
        return false;
    return header[12] == (CTL_ETHERTYPE >> 8) &&
           header[13] == (CTL_ETHERTYPE & 0xff) &&
           header[14] == CTL_VERSION && header[15] == CTL_OP_MLDSA44_VERIFY;
}
#define ETH_RX_DRAIN_INTERVAL_MS 10u
#define ETH_RX_SCHED_INTERVAL_MS 20u
#define ETH_RX_DRAIN_BUDGET 8u
/* Consecutive RX-drain invariant failures tolerated before the netif is
 * aborted. A drain-short failure means pbuf_alloc returned a chain too
 * small for a queued frame — an allocator/pool invariant violation that
 * should never happen. We drop the offending frame and resync the ring
 * (one frame lost, stream survives); if it recurs across this many
 * distinct frames the situation is systemic and we give up on the netif. */
#define ETH_RX_DRAIN_MAX_ERRORS 5u

/* Defined below; forward-declared so eth_rx_ring_drain can abort the
 * netif on repeated drain-short failures. */
static void eth_abort_netif(eth_device_t *dev);
static bool eth_netif_is_default_candidate(const struct netif *netif);
static void eth_promote_default_if_needed(struct netif *netif);
static void eth_arm_dhcp_once(eth_device_t *dev);
/* Overflow-ring drain timer + its arm helper (defined with the RX path).
 * Declared here so eth_free_device_storage can sys_untimeout it on teardown. */
static void eth_rx_ring_drain_timer(void *arg);
static void eth_rx_ring_arm_drain(eth_device_t *dev);

/* True if netif is one of our ethernet interfaces (named "en*") with a
 * backing eth_device_t. Centralizes the guard used by every netif walk
 * and the public netif_is_link_error accessor. */
static inline bool eth_is_eth_netif(const struct netif *netif)
{
    return netif && netif->name[0] == 'e' && netif->name[1] == 'n' && netif->state;
}

static inline bool eth_is_shutting_down(const eth_device_t *dev)
{
    return eth_driver_shutting_down || (dev && (dev->shutting_down || dev->dead));
}

/* Bump the in-flight transfer count when a schedule_transfer succeeds. */
static inline void eth_transfer_began(eth_device_t *dev)
{
    if (dev && dev->pending_transfers != 0xFFFFu)
    {
        dev->pending_transfers++;
    }
}

/* Drop the in-flight transfer count at the top of a completion callback. */
static inline void eth_transfer_ended(eth_device_t *dev)
{
    if (dev && dev->pending_transfers != 0)
    {
        dev->pending_transfers--;
    }
}

/* Reap any dead devices whose in-flight transfers have fully drained. Called
 * from the RX dispatch tick (a safe, non-callback context). Walks the netif
 * list; a dead device has already been netif_remove()'d, so we instead reap
 * from a small intrusive list of dead-pending devices. */
static eth_device_t *g_dead_devices = NULL; /* singly-linked via ->dead_next */

/* Chain of caller-attached USB event listeners, invoked after lwIP's own
 * handling in eth_usb_event_callback. Node storage is internal (lwIP owns
 * it via mem_malloc) -- the caller only ever deals in plain
 * usb_event_callback_t function pointers, never a node struct. Intrusive
 * singly-linked list, same attach/detach/invoke shape as
 * netif_ext_callback_t (src/core/netif.c), adapted to own its own nodes. */
struct lwip_usb_callback_node
{
    usb_event_callback_t callback_fn;
    struct lwip_usb_callback_node *next;
};

static struct lwip_usb_callback_node *g_usb_callback_chain = NULL;

bool lwip_attach_usb_callback(usb_event_callback_t fn)
{
    LWIP_ASSERT("fn must be != NULL", fn != NULL);

    for (struct lwip_usb_callback_node *iter = g_usb_callback_chain; iter != NULL; iter = iter->next)
    {
        if (iter->callback_fn == fn)
        {
            return false;
        }
    }

    struct lwip_usb_callback_node *node = mem_malloc(sizeof(*node));
    if (!node)
    {
        return false;
    }
    node->callback_fn    = fn;
    node->next           = g_usb_callback_chain;
    g_usb_callback_chain = node;
    return true;
}

void lwip_detach_usb_callback(usb_event_callback_t fn)
{
    struct lwip_usb_callback_node *last = NULL;

    LWIP_ASSERT("fn must be != NULL", fn != NULL);

    for (struct lwip_usb_callback_node *iter = g_usb_callback_chain; iter != NULL; last = iter, iter = iter->next)
    {
        if (iter->callback_fn == fn)
        {
            if (last)
            {
                last->next = iter->next;
            }
            else
            {
                g_usb_callback_chain = iter->next;
            }
            mem_free(iter);
            return;
        }
    }
}

/* Invoke every attached listener in turn, caching `next` before each call
 * so a listener that detaches itself mid-walk doesn't break iteration
 * (same safeguard as netif_invoke_ext_callback). */
static void lwip_invoke_usb_callback_chain(usb_event_t event, void *event_data,
                                           usb_callback_data_t *callback_data)
{
    struct lwip_usb_callback_node *callback = g_usb_callback_chain;

    while (callback != NULL)
    {
        struct lwip_usb_callback_node *next = callback->next;
        callback->callback_fn(event, event_data, callback_data);
        callback = next;
    }
}

void lwip_usb_callback_chain_clear(void)
{
    struct lwip_usb_callback_node *callback = g_usb_callback_chain;

    while (callback != NULL)
    {
        struct lwip_usb_callback_node *next = callback->next;
        mem_free(callback);
        callback = next;
    }
    g_usb_callback_chain = NULL;
}

static void eth_free_device_storage(eth_device_t *dev)
{
    if (!dev)
    {
        return;
    }
    /* Cancel any pending overflow-drain timer before the device memory goes
     * away, so a queued sys_timeout can't fire against a freed dev. */
    sys_untimeout(eth_rx_ring_drain_timer, dev);
    dev->rx_drain_timer_armed = false;
    if (dev->rx_ring)
    {
        mem_buffer_destroy(dev->rx_ring);
        dev->rx_ring = NULL;
    }
    /* Return the capture buffer before the device goes away, so unplugging a
     * capturing interface doesn't leak it or pin the pcap pool alive. This
     * flushes any staged records first — see pcap_release_on_teardown. */
    pcap_release_on_teardown(&dev->iface);
    mem_free(dev);
}

static void eth_cleanup_failed_init(usb_device_t device,
                                    eth_device_t *dev,
                                    bool new_eth,
                                    bool netif_registered,
                                    bool device_data_set,
                                    bool rx_ring_created)
{
    if (!dev)
    {
        return;
    }

    dev->shutting_down = true;
    dev->rx_transfer_active = false;

    if (device_data_set)
    {
        usb_fn.set_device_data(device, NULL);
    }

    if (new_eth)
    {
        if (netif_registered)
        {
            if (netif_is_up(&dev->iface))
            {
                netif_set_down(&dev->iface);
            }
            ifnums_used &= ~(1 << dev->ifslot);
            netif_remove(&dev->iface);
        }
        eth_free_device_storage(dev);
    }
    else if (rx_ring_created && dev->rx_ring)
    {
        mem_buffer_destroy(dev->rx_ring);
        dev->rx_ring = NULL;
    }
}

static void eth_reap_dead_devices(void)
{
    eth_device_t **pp = &g_dead_devices;
    while (*pp)
    {
        eth_device_t *dev = *pp;
        if (dev->pending_transfers == 0)
        {
            *pp = dev->dead_next;
            eth_free_device_storage(dev);
        }
        else
        {
            pp = &dev->dead_next;
        }
    }
}

static void eth_schedule_rx_for_netifs(void)
{
    struct netif *netif = NULL;
    NETIF_FOREACH(netif)
    {
        if (!eth_is_eth_netif(netif))
        {
            continue;
        }
        eth_device_t *dev = (eth_device_t *)netif->state;
        /* Gate bulk RX on link-up: issuing a bulk-IN before the device's
         * link is up can error (vs. NAK-pending) and, via the rx_retries
         * fatal threshold, disable RX before the link ever comes up. The
         * interrupt endpoint (armed at init) carries the link-up notify; we
         * only start listening for data frames once link is up. */
        if (eth_is_shutting_down(dev) || !dev->rx.callback ||
            dev->rx_transfer_active || (!netif_is_link_up(netif) && !dev->device_mode))
        {
            continue;
        }
        size_t len = (dev->type == USB_NCM_SUBCLASS) ? NCM_RX_NTB_MAX_SIZE : ECM_RX_SIZE;
        if (usb_fn.schedule_transfer(dev->rx.endpoint, dev->rx.buf, len, dev->rx.callback, dev) == USB_SUCCESS)
        {
            dev->rx_transfer_active = true;
            eth_transfer_began(dev);
        }
    }
}

/* Dispatcher entry: re-arm RX transfers for every eth netif that
 * doesn't already have one in flight, then reap any unplugged devices whose
 * in-flight transfers have drained (safe, non-callback context). */
static void eth_rx_schedule_dispatch(void)
{
    eth_schedule_rx_for_netifs();
    eth_reap_dead_devices();
}

/* Hand one raw ethernet frame straight to lwIP: allocate a pooled pbuf, copy
 * the frame in, and run netif->input. Returns false only if no pbuf could be
 * allocated (the pbuf pool is full) — the caller then queues the frame in the
 * overflow ring instead. A pbuf the input path rejects is freed here.
 *
 * RX completion callbacks run from usb_HandleEvents(), which is driven
 * synchronously from the app's poll loop (lwip_service_events) — never
 * from an interrupt — so calling netif->input() directly from this context is
 * safe and is the same context the old ring-drain dispatcher used. */
static bool eth_input_frame(struct netif *netif, const uint8_t *data, uint16_t len)
{
    struct pbuf *p;
    size_t remaining;

    if (!netif || !data || len == 0)
    {
        return false;
    }

    p = pbuf_alloc(PBUF_RAW, len, PBUF_POOL);
    if (!p)
    {
        return false; /* pool exhausted — caller falls back to the ring */
    }

    remaining = len;
    for (struct pbuf *q = p; q != NULL && remaining > 0; q = q->next)
    {
        size_t chunk = q->len;
        if (chunk > remaining)
        {
            chunk = remaining;
        }
        memcpy(q->payload, data + (len - remaining), chunk);
        remaining -= chunk;
    }
    if (remaining != 0)
    {
        /* pbuf_alloc reported success but the chain couldn't hold len bytes.
         * Should never happen; drop rather than deliver a truncated frame. */
        pbuf_free(p);
        LINK_STATS_INC(link.drop);
        return true; /* "handled" — do NOT ring-queue a frame we can't hold */
    }

    eth_device_t *dev = (eth_device_t *)netif->state;
    if (dev->pcap.buf)
        pcap_write(netif, PCAP_DIR_RX, data, len);

    if (netif->input(p, netif) != ERR_OK)
    {
        pbuf_free(p);
    }
    return true;
}

/* Append one frame to the overflow ring (length-prefixed). Only used when the
 * pbuf pool is full or the ring already holds earlier frames (strict ordering:
 * a new frame must not jump ahead of queued ones). */
static bool eth_ring_push_frame(eth_device_t *dev, const uint8_t *data, uint16_t len)
{
    if (!dev || !dev->rx_ring || !data || len == 0)
    {
        return false;
    }
    size_t needed = (size_t)len + 2u;
    if (!mem_buffer_reserve(dev->rx_ring, needed))
    {
        return false;
    }
    uint8_t hdr[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xff)};
    if (!mem_buffer_push(dev->rx_ring, hdr, sizeof(hdr)))
    {
        return false;
    }
    if (!mem_buffer_push(dev->rx_ring, data, len))
    {
        return false;
    }
    return true;
}

/* Timestamp (sys_now ms) of the last frame we received from the wire. Updated
 * on every inbound frame — even one we end up dropping — because the signal we
 * want is "the network is responding," not "we successfully buffered it." The
 * connection layer uses this as an inactivity watchdog: a connect/handshake is
 * only timed out when the LINE has gone quiet, never while packets are still
 * flowing (so a slow-but-progressing TLS handshake is never killed). TX is
 * deliberately NOT counted here — our own DHCP/SYN retransmits into a dead
 * network must not look like activity, or a dead line would never time out. */
static volatile uint32_t g_eth_last_rx_activity_ms = 0;

uint32_t eth_last_rx_activity_ms(void)
{
    return g_eth_last_rx_activity_ms;
}

/* Primary RX entry: deliver a received frame to lwIP.
 *
 * Fast path (the overwhelming common case): the overflow ring is empty and the
 * pbuf pool has room, so the frame goes straight into netif->input — no ring,
 * no dispatcher hop, delivered in the same poll iteration it arrived.
 *
 * Overflow path: if the ring already holds frames (we must preserve arrival
 * order) OR the pbuf pool is momentarily full, the frame is queued in the
 * growable overflow ring and a drain timer is armed to retry delivery once the
 * pool frees up. The ring shrinks back (with hysteresis) as it empties. A frame
 * that fits neither pool nor ring is dropped (TCP/IP will retransmit). */
static void eth_rx_deliver(eth_device_t *dev, const uint8_t *data, uint16_t len)
{
    struct netif *netif;

    if (!dev || !data || len == 0)
    {
        return;
    }
    /* Line activity: stamp before any pool/ring decision (see note above). */
    g_eth_last_rx_activity_ms = sys_now();
    netif = &dev->iface;

    /* Strict ordering: only deliver directly when nothing is queued ahead. */
    if (!dev->rx_ring || mem_buffer_len(dev->rx_ring) == 0)
    {
        if (eth_input_frame(netif, data, len))
        {
            LINK_STATS_INC(link.recv);
            MIB2_STATS_NETIF_ADD(netif, ifinoctets, len);
            return;
        }
        /* Pool full: fall through and queue in the ring. */
    }

    if (dev->rx_ring && eth_ring_push_frame(dev, data, len))
    {
        LINK_STATS_INC(link.recv);
        MIB2_STATS_NETIF_ADD(netif, ifinoctets, len);
        eth_rx_ring_arm_drain(dev);
        return;
    }

    /* Neither pool nor ring could take it. Drop; the peer will retransmit. */
    LINK_STATS_INC(link.drop);
}

static size_t eth_rx_ring_drain(struct mem_buffer *rb, void *user, size_t budget)
{
    struct netif *netif = (struct netif *)user;
    if (!rb || !netif || !netif->state)
    {
        return 0;
    }
    eth_device_t *dev = (eth_device_t *)netif->state;
    size_t drained = 0;
    while (budget > 0 && mem_buffer_len(rb) >= 2)
    {
        uint8_t hdr[2];
        if (!mem_buffer_peek(rb, 0, hdr, sizeof(hdr)))
        {
            break;
        }
        uint16_t len = (uint16_t)((hdr[0] << 8) | hdr[1]);
        if (mem_buffer_len(rb) < (size_t)len + 2u)
        {
            break;
        }
        struct pbuf *p = pbuf_alloc(PBUF_RAW, len, PBUF_POOL);
        if (!p)
        {
            break;
        }
        mem_buffer_pop(rb, hdr, sizeof(hdr));
        size_t remaining = len;
        for (struct pbuf *q = p; q != NULL && remaining > 0; q = q->next)
        {
            size_t chunk = q->len;
            if (chunk > remaining)
            {
                chunk = remaining;
            }
            mem_buffer_pop(rb, (uint8_t *)q->payload, chunk);
            remaining -= chunk;
        }
        if (remaining != 0)
        {
            /* Invariant violation: pbuf_alloc reported success but the
             * chain couldn't hold all `len` bytes. This should never
             * happen (see eth_rx_ring_drain notes / pbuf_alloc contract).
             * Fail closed but keep the stack alive: record the event for
             * diagnosis, then drop this frame and resync the ring past it
             * so the *next* frame's length header stays aligned — the
             * 2-byte header and `len - remaining` payload bytes were
             * already popped, so we discard the rest of the payload here.
             * Deliberately NOT LWIP_ASSERT: in this port that halts the
             * program (lwip_log_fatal_at), which would defeat the
             * recover-and-continue behavior below. */
            WARN_CODE(LWIP_E00FA, remaining > 0xFFFF ? 0xFFFF : remaining);
            uint8_t skip[16];
            while (remaining > 0)
            {
                size_t n = remaining < sizeof(skip) ? remaining : sizeof(skip);
                if (mem_buffer_pop(rb, skip, n) != n)
                {
                    break;
                }
                remaining -= n;
            }
            pbuf_free(p);
            LINK_STATS_INC(link.drop);
            if (++dev->rx_drain_errors >= ETH_RX_DRAIN_MAX_ERRORS)
            {
                ERROR_CODE(LWIP_E00FB, dev->rx_drain_errors);
                eth_abort_netif(dev);
            }
            break;
        }
        if (netif->input(p, netif) != ERR_OK)
        {
            pbuf_free(p);
        }
        /* A frame made it through cleanly: the drain-short condition (if
         * any) was transient, so clear the consecutive-error counter. */
        dev->rx_drain_errors = 0;
        budget--;
        drained++;
    }
    return drained;
}

/* Overflow-recovery timer.
 *
 * Unlike the old always-on RX-drain dispatcher, this fires ONLY while the
 * overflow ring has frames waiting, and it re-arms ITSELF only if frames
 * remain after a drain pass. When the ring empties it stops — there is no
 * perpetual self-re-arming chain that can wedge the whole stack if one tick
 * fails. The common RX path never touches this; it exists purely to retry
 * delivery of frames that were ring-queued because the pbuf pool was full. */
static void eth_rx_ring_drain_timer(void *arg)
{
    eth_device_t *dev = (eth_device_t *)arg;

    if (!dev || eth_is_shutting_down(dev) || !dev->rx_ring)
    {
        return;
    }

    dev->rx_drain_timer_armed = false;

    (void)eth_rx_ring_drain(dev->rx_ring, &dev->iface, ETH_RX_DRAIN_BUDGET);

    /* Still backlogged? Try again shortly. The pbuf pool needs time to free
     * up (application consuming, TCP acking), so a short retry interval lets
     * the ring drain as room appears without busy-spinning. */
    if (mem_buffer_len(dev->rx_ring) >= 2)
    {
        eth_rx_ring_arm_drain(dev);
    }
}

/* Arm the overflow drain timer if it is not already pending. Idempotent. */
static void eth_rx_ring_arm_drain(eth_device_t *dev)
{
    if (!dev || dev->rx_drain_timer_armed || eth_is_shutting_down(dev))
    {
        return;
    }
    dev->rx_drain_timer_armed = true;
    sys_timeout(ETH_RX_DRAIN_INTERVAL_MS, eth_rx_ring_drain_timer, dev);
}

void eth_halt_all_endpoints(void)
{
    struct netif *netif = NULL;
    NETIF_FOREACH(netif)
    {
        if (!eth_is_eth_netif(netif))
        {
            continue;
        }
        eth_device_t *dev = (eth_device_t *)netif->state;
        if (dev->rx.endpoint)
        {
            usb_fn.set_endpoint_flags(dev->rx.endpoint, USB_MANUAL_TERMINATE);
            usb_fn.set_endpoint_halt(dev->rx.endpoint);
        }
        if (dev->tx.endpoint)
        {
            usb_fn.set_endpoint_flags(dev->tx.endpoint, USB_MANUAL_TERMINATE);
            usb_fn.set_endpoint_halt(dev->tx.endpoint);
        }
        if (dev->interrupt.endpoint)
        {
            usb_fn.set_endpoint_flags(dev->interrupt.endpoint, USB_MANUAL_TERMINATE);
            usb_fn.set_endpoint_halt(dev->interrupt.endpoint);
        }
    }
}

void eth_prepare_shutdown(void)
{
    struct netif *netif = NULL;
    eth_driver_shutting_down = true;
    NETIF_FOREACH(netif)
    {
        if (!eth_is_eth_netif(netif))
        {
            continue;
        }
        eth_device_t *dev = (eth_device_t *)netif->state;
        dev->shutting_down = true;
        dev->rx_transfer_active = false;
        dev->rx_retries = 0;
        dev->tx_retries = 0;
        dev->int_retries = 0;
    }
}

void eth_finish_shutdown(void)
{
    struct netif *netif = netif_list;
    while (netif)
    {
        struct netif *next = netif->next;
        if (!eth_is_eth_netif(netif))
        {
            netif = next;
            continue;
        }
        eth_device_t *dev = (eth_device_t *)netif->state;
        dev->shutting_down = true;
        dev->rx_transfer_active = false;
        usb_fn.set_device_data(dev->device, NULL);
        ifnums_used &= ~(1 << dev->ifslot);
        netif_remove(netif);
        /* Cancels any pending drain timer, destroys the ring, frees dev. */
        eth_free_device_storage(dev);
        netif = next;
    }

    /* The dispatcher normally reaps disconnected devices once transfer
     * callbacks drain. During lwip_stop the dispatcher is stopped before USB
     * cleanup; after usb_Cleanup returns no callbacks can fire, so force-free
     * anything still sitting on the dead list. */
    while (g_dead_devices)
    {
        eth_device_t *dev = g_dead_devices;
        g_dead_devices = dev->dead_next;
        eth_free_device_storage(dev);
    }
}

void eth_reset_shutdown(void)
{
    eth_driver_shutting_down = false;
    device_dtr = false;
    device_mac_valid = false;
}

/// UTF-16 -> hex conversion
static uint8_t
nibble(uint16_t c)
{
    c -= '0';
    if (c < 10)
        return c;
    c -= 'A' - '0';
    if (c < 6)
        return c + 10;
    c -= 'a' - 'A';
    if (c < 6)
        return c + 10;
    return 0xff;
}

/* Abort a netif that has hit an unrecoverable fault. Brings the netif
 * down (link + admin) so consumers can react via the link callback
 * before USB tears the device down asynchronously, then disables the
 * device. The per-device disabled_with_error flag is what the disconnect
 * handler later consults to decide between "reset and resume" and "drop
 * the netif entirely." Callers emit ERROR() themselves before calling this,
 * so the event's file:line still distinguishes the fatal reason. */
static void eth_abort_netif(eth_device_t *dev)
{
    if (!dev || eth_is_shutting_down(dev))
    {
        return;
    }

    LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SEVERE,
                ("eth: fatal fault, giving up on netif"));
    /* Surface the failure to lwIP first. Apps with a registered netif
     * link callback will see the down transition before the device
     * disappears, and any PCBs bound to this netif can be torn down via
     * the link callback's own walk (see eth_netif_link_callback in this
     * file). */
    netif_set_link_down(&dev->iface);
    netif_set_down(&dev->iface);
    dev->disabled_with_error = true;
    usb_fn.disable_device(dev->device);
}

/* Mark a USB endpoint as having exhausted its retry budget. */
static bool eth_xmit_fatal_error(eth_device_t *dev, uint8_t retries)
{
    if (retries == ETH_USB_MAX_RETRIES)
    {
        ERROR_CODE(LWIP_E00FC, retries);
        eth_abort_netif(dev);
        return true;
    }
    return false;
}

struct eth_tx_ctx
{
    eth_device_t *dev;
    struct pbuf *p;
    bool wipe;
};

static bool eth_is_control_frame(const struct pbuf *p)
{
    return p->tot_len >= CTL_HEADER &&
           ((pbuf_get_at(p, 12) << 8) | pbuf_get_at(p, 13)) == CTL_ETHERTYPE;
}

/* Wi-Fi control frames can carry a password or key material, so wipe the
 * buffer before freeing it. ctx->p is always a single PBUF_RAM pbuf. */
static void eth_tx_release(struct eth_tx_ctx *ctx)
{
    struct pbuf *p = ctx->p;

    if (p)
    {
        if (ctx->wipe)
            tls_secure_memzero(p->payload, p->len);
        pbuf_free(p);
    }
    mem_free(ctx);
}

///---------------------------------------------------
/// @brief interrupt transfer callback function
static usb_error_t
interrupt_receive_callback(__attribute__((unused)) usb_endpoint_t endpoint,
                           usb_transfer_status_t status,
                           size_t transferred,
                           usb_transfer_data_t *data)
{
    eth_device_t *dev = (eth_device_t *)data;
    /* This transfer just completed; drop the in-flight count BEFORE any early
     * return so a dead device can still be reaped (count must reach 0). The
     * count invariant guarantees dev is not yet freed here. */
    eth_transfer_ended(dev);
    if (!dev || eth_is_shutting_down(dev))
    {
        return USB_SUCCESS;
    }

    uint8_t *ibuf = dev->interrupt.buf;
    if (status)
    {
        log_usb_transfer_status(status);
        /* Per-device retry counter (not function-static). With multiple
         * USB-ethernet adapters, a function-static would interleave
         * across devices and trip a fatal threshold on the wrong one. */
        if (eth_xmit_fatal_error(dev, dev->int_retries))
            return USB_ERROR_FAILED;
        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SERIOUS,
                    ("int: endpoint failure, retry=%u", dev->int_retries));
        dev->int_retries++;
    }
    else if ((status == USB_TRANSFER_COMPLETED) && transferred)
    {
        usb_control_setup_t *notify;
        size_t bytes_parsed = 0;
        do
        {
            if (transferred - bytes_parsed < sizeof(usb_control_setup_t))
            {
                break;
            }
            notify = (usb_control_setup_t *)&ibuf[bytes_parsed];
            if ((size_t)notify->wLength > transferred - bytes_parsed - sizeof(usb_control_setup_t))
            {
                break;
            }
            if (notify->bmRequestType == 0b10100001)
            {
                switch (notify->bRequest)
                {
                case NOTIFY_NETWORK_CONNECTION:
                    if (notify->wValue)
                    {
                        /* netif_set_link_up triggers eth_link_callback, which
                         * handles promotion and DHCP starting. */
                        netif_set_link_up(&dev->iface);
                    }
                    else
                    {
                        netif_set_link_down(&dev->iface);
                        if (netif_default == &dev->iface)
                        {
                            /* Promote only a candidate that is BOTH admin-up
                             * (netif_is_up) AND link-up (netif_is_link_up).
                             * Promoting an admin-down netif as default would
                             * black-hole outbound traffic. */
                            struct netif *candidate = netif_list;
                            struct netif *new_default = NULL;
                            while (candidate)
                            {
                                if (candidate != &dev->iface &&
                                    eth_netif_is_default_candidate(candidate))
                                {
                                    new_default = candidate;
                                    break;
                                }
                                candidate = candidate->next;
                            }
                            netif_set_default(new_default);
                        }
                    }
                    break;
                case NOTIFY_CONNECTION_SPEED_CHANGE:
                    // this will have no effect - calc too slow
                    break;
                }
            }
            bytes_parsed += sizeof(usb_control_setup_t) + notify->wLength;
        } while (bytes_parsed < transferred);
        dev->int_retries = 0;
    }
    if (!eth_is_shutting_down(dev))
    {
        if (usb_fn.schedule_transfer(dev->interrupt.endpoint, dev->interrupt.buf,
                                     INTERRUPT_RX_MAX, interrupt_receive_callback,
                                     data) != USB_SUCCESS)
        {
            (void)eth_xmit_fatal_error(dev, ETH_USB_MAX_RETRIES);
            return USB_ERROR_FAILED;
        }
        eth_transfer_began(dev);
    }
    return USB_SUCCESS;
}

/* Device-mode bulk endpoint max packet size (0x40 in device_configuration). */
#define DEVICE_BULK_MPS 64

/* Device-mode RX reassembly: consume `length` bytes from `data`, extracting
 * complete length-prefixed frames and delivering each via eth_rx_deliver.
 * Partial frames are saved in dev->rx_frame_buf across calls.
 *
 * Called once per completed receive transfer, so `length` is the whole
 * transfer. Hosts (the Wi-Fi bridge firmware, the ACM bridge) append one zero
 * pad byte when prefix + frame is an exact multiple of DEVICE_BULK_MPS, so the
 * transfer ends on a short packet instead of needing a ZLP. That byte is not
 * part of any frame; taken as a header byte it would desync reassembly and
 * cost the next frame. */
static void ecm_device_rx(eth_device_t *dev, const uint8_t *data, size_t length)
{
    const size_t transfer_len = length;

    while (length > 0)
    {
        if (dev->rx_frame_len == 0)
        {
            /* Waiting for the 2-byte length header. */
            size_t need = (size_t)(2 - dev->rx_frame_pos);
            size_t take = need < length ? need : length;
            memcpy(dev->rx_frame_buf + dev->rx_frame_pos, data, take);
            dev->rx_frame_pos += (uint16_t)take;
            data += take;
            length -= take;
            if (dev->rx_frame_pos < 2)
                break;
            dev->rx_frame_len = (uint16_t)((dev->rx_frame_buf[0] << 8) | dev->rx_frame_buf[1]);
            dev->rx_frame_pos = 0;
            if (dev->rx_frame_len < 14 || dev->rx_frame_len > ETHERNET_MTU)
            {
                /* Invalid length — discard and lose sync. Drop the connection. */
                dev->rx_frame_len = 0;
                return;
            }
        }
        else
        {
            /* Accumulating frame payload. */
            size_t need = (size_t)(dev->rx_frame_len - dev->rx_frame_pos);
            size_t take = need < length ? need : length;
            memcpy(dev->rx_frame_buf + dev->rx_frame_pos, data, take);
            dev->rx_frame_pos += (uint16_t)take;
            data += take;
            length -= take;
            if (dev->rx_frame_pos == dev->rx_frame_len)
            {
                eth_rx_deliver(dev, dev->rx_frame_buf, dev->rx_frame_len);
                dev->rx_frame_len = 0;
                dev->rx_frame_pos = 0;
                /* Pad byte: the last byte of the transfer, zero, and exactly
                 * what made the transfer one past an MPS multiple. */
                if (length == 1 && *data == 0 &&
                    transfer_len % DEVICE_BULK_MPS == 1)
                    break;
            }
        }
    }
}

///---------------------------------------------------
/// @brief bulk out callback function
static usb_error_t bulk_transmit_callback(__attribute__((unused)) usb_endpoint_t endpoint,
                                          usb_transfer_status_t status,
                                          __attribute__((unused)) size_t transferred,
                                          usb_transfer_data_t *data)
{
    // Handle completion or error of the transfer, if needed
    struct eth_tx_ctx *ctx = (struct eth_tx_ctx *)data;
    if (!ctx)
    {
        return USB_ERROR_FAILED;
    }
    eth_device_t *dev = ctx->dev;
    struct pbuf *tbuf = ctx->p;
    /* TX transfer completed — drop the in-flight count before any early return
     * so a dead device can be reaped. */
    eth_transfer_ended(dev);
    if (eth_is_shutting_down(dev))
    {
        eth_tx_release(ctx);
        return USB_SUCCESS;
    }

    if (status)
    {
        log_usb_transfer_status(status);
        if (eth_xmit_fatal_error(dev, dev->tx_retries))
        {
            eth_tx_release(ctx);
            dev->tx_retries = 0;
            return USB_ERROR_FAILED;
        }
        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SERIOUS,
                    ("tx: endpoint failure, retry=%u", dev->tx_retries));
        dev->tx_retries++;
        /* Same pbuf, same ctx — re-arm the OUT transfer. On schedule
         * failure the ctx + pbuf would leak; we treat a hard schedule
         * failure as another fatal endpoint failure so the per-device
         * counter eventually exhausts and we tear down cleanly. */
        if (usb_fn.schedule_transfer(dev->tx.endpoint, tbuf->payload,
                                     tbuf->tot_len, bulk_transmit_callback,
                                     ctx) != USB_SUCCESS)
        {
            eth_tx_release(ctx);
            (void)eth_xmit_fatal_error(dev, ETH_USB_MAX_RETRIES);
            return USB_ERROR_FAILED;
        }
        eth_transfer_began(dev);
        return USB_SUCCESS;
    }

    /* Successful transmission - reset retry counter */
    dev->tx_retries = 0;

    eth_tx_release(ctx);

    return USB_SUCCESS;
}

///------------------------------------------------------------------------
/// @brief linkinput callback function for @b Ethernet_Control_Model (ECM)
static usb_error_t ecm_receive_callback(__attribute__((unused)) usb_endpoint_t endpoint,
                                        usb_transfer_status_t status,
                                        size_t transferred,
                                        usb_transfer_data_t *data)
{
    eth_device_t *dev = (eth_device_t *)data;
    if (!dev)
    {
        return USB_ERROR_FAILED;
    }
    eth_transfer_ended(dev);
    dev->rx_transfer_active = false;
    if (eth_is_shutting_down(dev))
    {
        return USB_SUCCESS;
    }

    uint8_t *recvbuf = dev->rx.buf;
    if (status)
    {
        log_usb_transfer_status(status);
        if (eth_xmit_fatal_error(dev, dev->rx_retries))
            return USB_ERROR_FAILED;

        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SERIOUS,
                    ("ecm_rx: endpoint failure, retry=%u", dev->rx_retries));
        dev->rx_retries++;
        /* Re-arm immediately on transient errors so the next packet
         * doesn't wait for the dispatcher's RX-schedule slot to come
         * around. The dispatcher remains the safety net if this
         * synchronous re-arm fails. */
        if (usb_fn.schedule_transfer(dev->rx.endpoint, dev->rx.buf,
                                     ECM_RX_SIZE, ecm_receive_callback,
                                     dev) == USB_SUCCESS)
        {
            dev->rx_transfer_active = true;
            eth_transfer_began(dev);
        }
        return USB_SUCCESS;
    }
    else if (transferred)
    {
        dev->rx_retries = 0;
        if (dev->device_mode)
            ecm_device_rx(dev, recvbuf, transferred);
        else
            eth_rx_deliver(dev, recvbuf, (uint16_t)transferred);
    }
    /* Self-re-arm on every successful receive so the dispatcher is a
     * safety net rather than the sole continuity path. */
    if (!eth_is_shutting_down(dev) &&
        !dev->rx_transfer_active &&
        usb_fn.schedule_transfer(dev->rx.endpoint, dev->rx.buf,
                                 ECM_RX_SIZE, ecm_receive_callback,
                                 dev) == USB_SUCCESS)
    {
        dev->rx_transfer_active = true;
        eth_transfer_began(dev);
    }
    return USB_SUCCESS;
}

///----------------------------------------------------------------
/// @brief linkoutput function for @b Ethernet_Control_Model (ECM)
static err_t ecm_bulk_transmit(struct netif *netif, struct pbuf *p)
{
    eth_device_t *dev = (eth_device_t *)netif->state;
    if (eth_is_shutting_down(dev))
        LWIP_TRACE_RETURN(LWIP_E00FD, ERR_IF);
    if (!usb_eth_frame_size_ok(p))
        LWIP_TRACE_RETURN(LWIP_E00FE, ERR_MEM);
    /* Device mode: prepend a 2-byte big-endian length prefix so the host's
     * ACM/tty driver can reassemble frames from the byte stream. */
    u16_t prefix = dev->device_mode ? ETH_ACM_PREFIX_LEN : 0;
    u16_t frame_len = p->tot_len;
    bool control = eth_is_control_frame(p);
    struct eth_tx_ctx *ctx = mem_malloc(sizeof(*ctx));
    if (ctx == NULL)
        LWIP_TRACE_RETURN(LWIP_E0100, ERR_MEM);
    struct pbuf *tbuf;
    uint8_t *out;
    /* A control frame from lwip_wifi_frame is one pbuf with headroom for the
     * prefix, so send it in place: mid-handshake the heap often has no block
     * for a second copy of a ~5 KiB ML-DSA request. The extra reference keeps
     * it alive until TX completion, which wipes it; the sender sees the
     * reference and leaves the wipe to us. Other frames are copied because
     * lwIP may still own and reuse their pbufs (TCP retransmit queue). */
    if (control && p->next == NULL && pbuf_add_header(p, prefix) == 0)
    {
        pbuf_ref(p);
        tbuf = p;
        out = (uint8_t *)tbuf->payload;
    }
    else
    {
        tbuf = pbuf_alloc(PBUF_RAW, (u16_t)(prefix + frame_len), PBUF_RAM);
        if (tbuf == NULL)
        {
            mem_free(ctx);
            LWIP_TRACE_RETURN(LWIP_E00FF, ERR_MEM);
        }
        out = (uint8_t *)tbuf->payload;
        if (pbuf_copy_partial(p, out + prefix, p->tot_len, 0) != p->tot_len)
        {
            pbuf_free(tbuf);
            mem_free(ctx);
            LWIP_TRACE_RETURN(LWIP_E0101, ERR_MEM);
        }
    }
    LINK_STATS_INC(link.xmit);
    MIB2_STATS_NETIF_ADD(netif, ifoutoctets, frame_len);
    if (prefix)
    {
        out[0] = (uint8_t)(frame_len >> 8);
        out[1] = (uint8_t)(frame_len & 0xFF);
    }
    ctx->dev = dev;
    ctx->p = tbuf;
    ctx->wipe = control;
    if (dev->pcap.buf)
        pcap_write(netif, PCAP_DIR_TX, out + prefix, frame_len);
    if (usb_fn.schedule_transfer(dev->tx.endpoint, tbuf->payload, tbuf->tot_len,
                                 bulk_transmit_callback, ctx) != USB_SUCCESS)
    {
        eth_tx_release(ctx);
        (void)eth_xmit_fatal_error(dev, ETH_USB_MAX_RETRIES);
        LWIP_TRACE_RETURN(LWIP_E0102, ERR_IF);
    }
    eth_transfer_began(dev);
    return ERR_OK;
}

/****************************************************************************
 * Code for Network Control Model (NCM)
 * for USB-Ethernet devices
 */

/* Flag Values for NCM Network Capabilities. */
enum _cdc_ncm_bm_networkcapabilities
{
    CAPABLE_ETHERNET_PACKET_FILTER,
    CAPABLE_NET_ADDRESS,
    CAPABLE_ENCAPSULATED_RESPONSE,
    CAPABLE_MAX_DATAGRAM,
    CAPABLE_NTB_INPUT_SIZE_8BYTE
};
/* Helper Macro for Returning State of Network Capabilities Flag. */
#define ncm_device_supports(dev, bm) (((dev)->class.ncm.bm_capabilities >> (bm)) & 1)

/* Data Structure for NTB Config control request. */
struct _ntb_config_data
{
    uint32_t dwNtbInMaxSize;
    uint16_t wNtbInMaxDatagrams;
    uint16_t reserved;
};

/* NCM Transfer Header (NTH) Defintion */
#define NCM_NTH_SIG 0x484D434E
struct ncm_nth
{
    uint32_t dwSignature;   // "NCMH"
    uint16_t wHeaderLength; // size of this header structure (should be 12 for NTB-16)
    uint16_t wSequence;     // counter for NTB's sent
    uint16_t wBlockLength;  // size of the NTB
    uint16_t wNdpIndex;     // offset to first NDP
};

/* NCM Datagram Pointers (NDP) Definition */
struct ncm_ndp_idx
{
    uint16_t wDatagramIndex; // offset of datagram, if 0, then is end of datagram list
    uint16_t wDatagramLen;   // length of datagram, if 0, then is end of datagram list
};
#define NCM_NDP_SIG0 0x304D434E
#define NCM_NDP_SIG1 0x314D434E
struct ncm_ndp
{
    uint32_t dwSignature;               // "NCM0"
    uint16_t wLength;                   // size of NDP16
    uint16_t wNextNdpIndex;             // offset to next NDP16
    struct ncm_ndp_idx wDatagramIdx[1]; // pointer to end of NDP
};

#define NCM_NTH_LEN sizeof(struct ncm_nth)
#define NCM_NDP_LEN sizeof(struct ncm_ndp)
#define NCM_RX_MAX_DATAGRAMS 4
#define NCM_RX_DATAGRAMS_OVERFLOW_MUL 16 // this is here in the event that max datagrams is unsupported
#define NCM_RX_QUEUE_LEN (NCM_RX_MAX_DATAGRAMS * NCM_RX_DATAGRAMS_OVERFLOW_MUL)

static bool ncm_range_fits(size_t offset, size_t len, size_t total)
{
    return offset <= total && len <= (total - offset);
}

static usb_error_t ethernet_control_setup(eth_device_t *eth)
{
    size_t transferred;
    usb_control_setup_t packet_filter_request = {
        0b00100001,
        REQUEST_SET_ETHERNET_PACKET_FILTER,
        0x1c,
        0,
        0};

    usb_fn.control_transfer(usb_fn.get_device_endpoint(eth->device, 0),
                            &packet_filter_request, NULL,
                            USB_CDC_MAX_RETRIES, &transferred);
    return USB_SUCCESS;
}

///------------------------------------------------------------
/// @brief control setup for @b Network_Control_Model (NCM)
static usb_error_t ncm_control_setup(eth_device_t *eth)
{
    if (eth->type != USB_NCM_SUBCLASS)
        return USB_SUCCESS;
    size_t transferred;
    usb_error_t error = 0;
    usb_control_setup_t get_ntb_params = {0b10100001, REQUEST_GET_NTB_PARAMETERS, 0, 0, 0x1c};
    usb_control_setup_t ntb_config_request = {0b00100001, REQUEST_SET_NTB_INPUT_SIZE, 0, 0, ncm_device_supports(eth, CAPABLE_NTB_INPUT_SIZE_8BYTE) ? 8 : 4};
    struct _ntb_config_data ntb_config_data = {NCM_RX_NTB_MAX_SIZE, NCM_RX_MAX_DATAGRAMS, 0};

    /* Query NTB Parameters for device (NCM devices) */
    error |= usb_fn.control_transfer(usb_fn.get_device_endpoint(eth->device, 0), &get_ntb_params, &eth->class.ncm.ntb_params, USB_CDC_MAX_RETRIES, &transferred);

    /* Set NTB Max Input Size to 2048 (recd minimum NCM spec v 1.2) */
    error |= usb_fn.control_transfer(usb_fn.get_device_endpoint(eth->device, 0), &ntb_config_request, &ntb_config_data, USB_CDC_MAX_RETRIES, &transferred);

    return error;
}

///------------------------------------------------------------
/// @brief linkinput function for @b Network_Control_Model (NCM)
static usb_error_t ncm_receive_callback(__attribute__((unused)) usb_endpoint_t endpoint,
                                        usb_transfer_status_t status,
                                        size_t transferred,
                                        usb_transfer_data_t *data)
{
    eth_device_t *dev = (eth_device_t *)data;
    if (!dev)
    {
        return USB_ERROR_FAILED;
    }
    eth_transfer_ended(dev);
    dev->rx_transfer_active = false;
    if (eth_is_shutting_down(dev))
    {
        return USB_SUCCESS;
    }

    uint8_t *recvbuf = dev->rx.buf;
    if (status)
    {
        log_usb_transfer_status(status);
        if (eth_xmit_fatal_error(dev, dev->rx_retries))
        {
            return USB_ERROR_FAILED;
        }
        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SERIOUS,
                    ("ncm_rx: endpoint failure, retry=%u", dev->rx_retries));
        dev->rx_retries++;
        /* See ecm_receive_callback: synchronous re-arm beats waiting
         * for the dispatcher to come around. */
        if (usb_fn.schedule_transfer(dev->rx.endpoint, dev->rx.buf,
                                     NCM_RX_NTB_MAX_SIZE,
                                     ncm_receive_callback,
                                     dev) == USB_SUCCESS)
        {
            dev->rx_transfer_active = true;
            eth_transfer_began(dev);
        }
        return USB_SUCCESS;
    }
    if (transferred)
    {
        dev->rx_retries = 0;
        bool parse_ntb = true;

        /* Bail-out branches below jump to rx_rearm rather than returning
         * directly. A malformed NTB used to leave RX un-rearmed until
         * the next dispatcher tick — fine under normal pressure, but a
         * permanent stall if the dispatcher was throttled. */
        // get header and first NDP pointers
        uint8_t *ntb = (uint8_t *)recvbuf;
        if (transferred < NCM_NTH_LEN)
            goto rx_rearm;
        struct ncm_nth *nth = (struct ncm_nth *)ntb;
        if (nth->dwSignature != NCM_NTH_SIG)
            goto rx_rearm; // validate NTH signature field. If invalid, fail out
        if (nth->wHeaderLength < NCM_NTH_LEN ||
            nth->wBlockLength < NCM_NTH_LEN ||
            nth->wBlockLength > transferred ||
            !ncm_range_fits(nth->wNdpIndex, NCM_NDP_LEN, nth->wBlockLength))
            goto rx_rearm;

        // start proc'ing first NDP
        size_t ndp_offset = nth->wNdpIndex;
        struct ncm_ndp *ndp = (struct ncm_ndp *)&ntb[ndp_offset];

        // repeat while ndp->wNextNdpIndex is non-zero
        do
        {
            if (ndp->dwSignature != NCM_NDP_SIG0)
                goto rx_rearm; // validate NDP signature field, if invalid, fail out
            if (ndp->wLength < NCM_NDP_LEN ||
                !ncm_range_fits(ndp_offset, ndp->wLength, nth->wBlockLength))
                goto rx_rearm;

            // set datagram number to 0 and set datagram index pointer
            size_t idx_offset = ndp_offset + offsetof(struct ncm_ndp, wDatagramIdx);

            // a null datagram index structure indicates end of NDP
            while (ncm_range_fits(idx_offset, sizeof(struct ncm_ndp_idx), ndp_offset + ndp->wLength))
            {
                struct ncm_ndp_idx *idx = (struct ncm_ndp_idx *)&ntb[idx_offset];
                uint16_t datagram_index = idx->wDatagramIndex;
                uint16_t datagram_len = idx->wDatagramLen;

                if (datagram_index == 0 && datagram_len == 0)
                    break;
                if (datagram_index == 0 || datagram_len == 0)
                    goto rx_rearm;
                if (!ncm_range_fits(datagram_index, datagram_len, nth->wBlockLength))
                    goto rx_rearm;

                // deliver this datagram (direct to lwIP, or ring on overflow)
                eth_rx_deliver(dev, &ntb[datagram_index], datagram_len);
                idx_offset += sizeof(struct ncm_ndp_idx);
            }
            if (parse_ntb &&
                !ncm_range_fits(idx_offset, sizeof(struct ncm_ndp_idx), ndp_offset + ndp->wLength))
                goto rx_rearm;
            // if next NDP is 0, NTB is done and so is my sanity
            if (ndp->wNextNdpIndex == 0)
                break;
            if (ndp->wNextNdpIndex <= ndp_offset ||
                !ncm_range_fits(ndp->wNextNdpIndex, NCM_NDP_LEN, nth->wBlockLength))
                goto rx_rearm;
            // set next NDP
            ndp_offset = ndp->wNextNdpIndex;
            ndp = (struct ncm_ndp *)&ntb[ndp_offset];
        } while (parse_ntb);

        LINK_STATS_INC(link.recv);
        MIB2_STATS_NETIF_ADD(&dev->iface, ifinoctets, transferred);
    }
rx_rearm:
    /* Self-re-arm on every successful or bailed-out receive so the
     * dispatcher is a safety net rather than the sole continuity path. */
    if (!eth_is_shutting_down(dev) &&
        !dev->rx_transfer_active &&
        usb_fn.schedule_transfer(dev->rx.endpoint, dev->rx.buf,
                                 NCM_RX_NTB_MAX_SIZE,
                                 ncm_receive_callback,
                                 dev) == USB_SUCCESS)
    {
        dev->rx_transfer_active = true;
        eth_transfer_began(dev);
    }
    return USB_SUCCESS;
}

/* This code packs a single TX Ethernet frame into an NCM transfer. */
#define NCM_HBUF_SIZE 64
#define get_next_offset(offset, divisor, remainder) \
    (offset) + (divisor) - ((offset) % (divisor)) + (remainder)

///---------------------------------------------------------------
/// @brief linkoutput function for @b Network_Control_Model (NCM)
static err_t ncm_bulk_transmit(struct netif *netif, struct pbuf *p)
{
    eth_device_t *dev = (eth_device_t *)netif->state;
    if (eth_is_shutting_down(dev) || dev->dead)
        LWIP_TRACE_RETURN(LWIP_E0103, ERR_IF);
    uint16_t offset_ndp = get_next_offset(NCM_NTH_LEN, dev->class.ncm.ntb_params.wNdpInAlignment, 0);
    if (!usb_eth_frame_size_ok(p))
        LWIP_TRACE_RETURN(LWIP_E0104, ERR_MEM);

    /* Size the NTB to the actual datagram, not the MTU. A 40-byte TCP ACK
     * was previously allocated and transmitted as a 1578-byte buffer; on
     * a sustained download the ACK rate is high enough that this burned
     * both pbuf memory and USB TX bandwidth, causing stalls. */
    uint16_t ntb_len = NCM_HBUF_SIZE + p->tot_len;

    // allocate TX packet buffer
    struct pbuf *obuf = pbuf_alloc(PBUF_RAW, ntb_len, PBUF_RAM);
    if (obuf == NULL)
        LWIP_TRACE_RETURN(LWIP_E0105, ERR_MEM);
    struct eth_tx_ctx *ctx = mem_malloc(sizeof(*ctx));
    if (ctx == NULL)
    {
        pbuf_free(obuf);
        LWIP_TRACE_RETURN(LWIP_E0106, ERR_MEM);
    }

    memset(obuf->payload, 0, ntb_len);

    // build NTH, NDP, and NDP_IDX in place; obuf is one zeroed PBUF_RAM block
    uint8_t *hdr_buf = (uint8_t *)obuf->payload;
    struct ncm_nth *nth = (struct ncm_nth *)hdr_buf;
    struct ncm_ndp *ndp = (struct ncm_ndp *)&hdr_buf[offset_ndp];

    // populate structs
    nth->dwSignature = NCM_NTH_SIG;
    nth->wHeaderLength = NCM_NTH_LEN;
    nth->wSequence = dev->class.ncm.sequence++;
    nth->wBlockLength = ntb_len;
    nth->wNdpIndex = offset_ndp;

    ndp->dwSignature = NCM_NDP_SIG0;
    ndp->wLength = NCM_NDP_LEN + 4;
    ndp->wNextNdpIndex = 0;

    ndp->wDatagramIdx[0].wDatagramIndex = NCM_HBUF_SIZE;
    ndp->wDatagramIdx[0].wDatagramLen = p->tot_len;
    ndp->wDatagramIdx[1].wDatagramIndex = 0;
    ndp->wDatagramIdx[1].wDatagramLen = 0;

    // copy the datagram to the pbuf
    pbuf_copy_partial(p, obuf->payload + NCM_HBUF_SIZE, p->tot_len, 0);
    LINK_STATS_INC(link.xmit);
    // Update SNMP stats(only if you use SNMP)
    MIB2_STATS_NETIF_ADD(netif, ifoutoctets, p->tot_len);

    // queue the TX
    // printf("sent packet %u at time %lu\n", sequence, sys_now());
    ctx->dev = dev;
    ctx->p = obuf;
    ctx->wipe = eth_is_control_frame(p);
    if (dev->pcap.buf)
    {
        /* obuf->payload + NCM_HBUF_SIZE is the flat frame copy already built
         * above for the USB transfer — reuse it directly to avoid a 1518-byte
         * stack allocation. */
        pcap_write(netif, PCAP_DIR_TX,
                   (const uint8_t *)obuf->payload + NCM_HBUF_SIZE,
                   (uint16_t)p->tot_len);
    }
    if (usb_fn.schedule_transfer(dev->tx.endpoint, obuf->payload, obuf->tot_len,
                                 bulk_transmit_callback, ctx) != USB_SUCCESS)
    {
        eth_tx_release(ctx);
        (void)eth_xmit_fatal_error(dev, ETH_USB_MAX_RETRIES);
        LWIP_TRACE_RETURN(LWIP_E0107, ERR_IF);
    }
    eth_transfer_began(dev);
    return ERR_OK;
}

/* netif link callback: lwIP invokes this whenever netif_set_link_up /
 * netif_set_link_down toggles. On the down edge we walk the stack's
 * PCB lists and abort any that were bound to this netif so the
 * application's err callbacks fire promptly. Connections that were
 * unbound (using netif_default implicitly) are left alone — they'll
 * fail their next operation on their own and may legitimately want to
 * survive a default-netif switch. */
static void eth_link_callback(struct netif *netif)
{
    if (!netif)
    {
        return;
    }
    eth_device_t *dev = (eth_device_t *)netif->state;
    if (eth_is_shutting_down(dev))
    {
        return;
    }
    STATE_CHG(netif, netif_is_link_up(netif) ? LWIP_STATE_LINK_UP
                                              : LWIP_STATE_LINK_DOWN);
    if (netif_is_link_up(netif))
    {
        /* Start listening for data frames the moment the link is up, and do
         * it BEFORE kicking DHCP so we can't miss the OFFER that answers the
         * DISCOVER we're about to send. (The safety-net dispatcher also arms
         * RX, but only on its next tick.) */
        eth_schedule_rx_for_netifs();
        eth_promote_default_if_needed(netif);
        eth_arm_dhcp_once(dev);
    }
    else
    {
        lwip_teardown_abort_pcbs_on_netif(netif);
    }
    /* Only the Wi-Fi bridge puts us in device mode. */
    if (dev->device_mode)
        lwip_crypto_link(netif_is_link_up(netif));
}

/* netif status callback: same idea, on the admin-down edge. Together
 * with the link callback this gives apps a single point of truth for
 * "the interface I was using just went away — abandon ship." */
static void eth_status_callback(struct netif *netif)
{
    if (!netif)
    {
        return;
    }
    eth_device_t *dev = (eth_device_t *)netif->state;
    if (eth_is_shutting_down(dev))
    {
        return;
    }
    if (netif_is_up(netif))
    {
        eth_promote_default_if_needed(netif);
        eth_arm_dhcp_once(dev);
    }
    else
    {
        lwip_teardown_abort_pcbs_on_netif(netif);
    }
}

static bool eth_netif_is_external(const struct netif *netif)
{
    return netif && ((netif->flags & NETIF_FLAG_ETHERNET) != 0);
}

static bool eth_netif_is_default_candidate(const struct netif *netif)
{
    if (!eth_netif_is_external(netif) || !netif_is_up(netif) || !netif_is_link_up(netif))
    {
        return false;
    }

    /* Do not promote as a default gateway until we actually have an IP.
     * This prevents ERR_RTE races in the high-level connection API. */
    return !ip4_addr_isany_val(*netif_ip4_addr(netif));
}

static void eth_promote_default_if_needed(struct netif *netif)
{
    if (!eth_netif_is_default_candidate(netif))
    {
        return;
    }

    if (!eth_netif_is_external(netif_default) ||
        !netif_is_up(netif_default) ||
        !netif_is_link_up(netif_default))
    {
        netif_set_default(netif);
    }
}

#if LWIP_DHCP
static bool eth_dhcp_client_running(const struct netif *netif)
{
    struct dhcp *dhcp = netif ? netif_dhcp_data(netif) : NULL;
    return dhcp && dhcp->state != DHCP_STATE_OFF;
}
#endif

static void eth_arm_dhcp_once(eth_device_t *dev)
{
#if LWIP_DHCP
    if (!dev || dev->dhcp_auto_started)
    {
        return;
    }

    struct netif *netif = &dev->iface;
    if (!eth_netif_is_external(netif) ||
        !netif_is_up(netif) ||
        !netif_is_link_up(netif))
    {
        return;
    }

    if (!eth_dhcp_client_running(netif))
    {
        /* A configured address without a DHCP client is static. */
        if (!ip4_addr_isany_val(*netif_ip4_addr(netif)))
            return;
        err_t err = dhcp_start(netif);
        if (err != ERR_OK)
        {
            LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SERIOUS,
                        ("dhcp_start failed on %c%c%u: %d",
                         netif->name[0], netif->name[1], netif->num, err));
            return;
        }
    }
    dev->dhcp_auto_started = true;
#else
    (void)dev;
#endif
}

///----------------------------------------
/// @brief ethernet NETIF initialization
/* Called by lwIP from netif_remove(), whichever path removes the interface —
 * orderly shutdown, unplug, or an application removing it directly. Commits any
 * staged packet-capture records so the tail of a capture is never lost when the
 * interface goes away. The buffer itself is released later, with the device. */
static void eth_netif_remove_callback(struct netif *netif)
{
    pcap_flush(netif);
}

static err_t eth_netif_init(struct netif *netif)
{
    eth_device_t *dev = (eth_device_t *)netif->state;
    netif->linkoutput = dev->tx.emit;
    netif->output = etharp_output;
    netif->output_ip6 = ethip6_output;
    netif->mtu = ETHERNET_IP_MTU;
    netif->mtu6 = ETHERNET_IP_MTU;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_IGMP | NETIF_FLAG_MLD6;
    MIB2_INIT_NETIF(netif, snmp_ifType_ethernet_csmacd, 100000000);
    memcpy(netif->hwaddr, dev->hwaddr, NETIF_MAX_HWADDR_LEN);
    netif->hwaddr_len = NETIF_MAX_HWADDR_LEN;
    netif_set_link_callback(netif, eth_link_callback);
    netif_set_status_callback(netif, eth_status_callback);
    netif_set_remove_callback(netif, eth_netif_remove_callback);
    return ERR_OK;
}

static bool eth_register_netif(eth_device_t *eth, bool *netif_registered,
                               bool *device_data_set, bool *rx_ring_created)
{
    uint8_t ifnum_assigned;

    for (ifnum_assigned = 0; ifnum_assigned < 8; ifnum_assigned++)
        if (!(ifnums_used & (1u << ifnum_assigned)))
            break;
    if (ifnum_assigned == 8)
    {
        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_WARNING,
                    ("WARNING, device=%p, if_slots full", eth->device));
        return false;
    }
    eth->ifslot = ifnum_assigned;

    {
        struct netif *iface = &eth->iface;
        // add to lwIP list of active netifs (save pointer to eth_device_t too)
        if (netif_add_noaddr(iface, eth, eth_netif_init, netif_input) == NULL)
        {
            LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SERIOUS,
                        ("ERROR, ? netif= <- device=%p, netif add failed", eth->device));
            return false;
        }
        *netif_registered = true;
        // set pointer to eth_device_t as associated data for usb device too
        usb_fn.set_device_data(eth->device, eth);
        *device_data_set = true;

        iface->name[0] = 'e';
        iface->name[1] = 'n';

        // allow IPv4 and IPv6 on device
        netif_create_ip6_linklocal_address(iface, 1);
        iface->ip6_autoconfig_enabled = 1;

        ifnums_used |= 1 << ifnum_assigned;                         // set flag marking the ifnum used
        netif_set_hostname(iface, lwip_app_config_get()->hostname); // set hostname from config
        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_STATE,
                    ("NEW, netif=%c%c%u <- device=%p", iface->name[0], iface->name[1], iface->num, eth->device));
    }

    eth->rx_ring = mem_buffer_create(MEM_BUFFER_RING, ETH_RX_RING_INIT_SIZE,
                                     ETH_RX_RING_MAX_SIZE,
                                     ETH_RX_RING_STEP_SIZE,
                                     BUFFER_RX_RING);
    if (!eth->rx_ring)
    {
        return false;
    }
    *rx_ring_created = true;
    mem_buffer_set_drain(eth->rx_ring, eth_rx_ring_drain, &eth->iface);
    mem_buffer_set_grow(eth->rx_ring, 85, ETH_RX_RING_STEP_SIZE);
    mem_buffer_set_shrink(eth->rx_ring, 30, ETH_RX_RING_STEP_SIZE);

    /* Wire the RX-schedule dispatcher into the master tick (idempotent —
     * attach is safe to repeat across multiple device-init calls). It re-arms
     * RX transfers that didn't self-re-arm and reaps unplugged devices.
     *
     * There is deliberately no RX-DRAIN dispatcher: received frames are now
     * delivered straight into lwIP from the RX completion (eth_rx_deliver),
     * and the overflow ring — used only when the pbuf pool is momentarily
     * full — is drained by a self-limiting sys_timeout (eth_rx_ring_drain_timer)
     * that runs only while the ring is non-empty. This removes the always-on
     * drain hop whose self-re-arming chain could wedge RX delivery if a tick
     * ever failed to re-arm. */
    lwip_dispatch_attach(LWIP_DISPATCH_ETH_RX_SCHEDULE, eth_rx_schedule_dispatch);
    lwip_dispatch_set_period(LWIP_DISPATCH_ETH_RX_SCHEDULE,
                             lwip_dispatch_period_from_ms(ETH_RX_SCHED_INTERVAL_MS));
    lwip_dispatch_start();

    /* Apply capture config now that the netif exists. If pcap_enabled is set
     * in the config appvar, this allocates the staging buffer for this device.
     * Called here — at device init — so capture is never missed: the netif
     * exists, the config has already been loaded by lwip_stack_init(), and
     * there is no separate "enable" call to misplace or forget. */
    pcap_apply_config();

    netif_set_up(&eth->iface); // tell lwIP that the interface is ready to receive
    return true;
}

/** DESCRIPTOR PARSER AWAIT STATES */
enum _descriptor_parser_await_states
{
    PARSE_HAS_CONTROL_IF = 1,
    PARSE_HAS_MAC_ADDR = (1 << 1),
    PARSE_HAS_BULK_IF_NUM = (1 << 2),
    PARSE_HAS_BULK_IF = (1 << 3),
    PARSE_HAS_ENDPOINT_INT = (1 << 4),
    PARSE_HAS_ENDPOINT_IN = (1 << 5),
    PARSE_HAS_ENDPOINT_OUT = (1 << 6)
};

/*****************************************************************************************
 * @brief Parses descriptors for a USB device and checks for a valid CDC Ethernet device.
 * @return \b True if success (with NETIF initialized), \b False if not CDC-ECM/NCM or error.
 */
#define DESCRIPTOR_MAX_LEN 256
static bool init_ethernet_usb_device(usb_device_t device)
{
    if (eth_driver_shutting_down)
    {
        return false;
    }

    if (ifnums_used == 0b11111111)
    {
        LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_WARNING,
                    ("WARNING, device=%p, if_slots full", device));
        return false;
    }

    /* No "resume into an existing live device" path: a disconnect is always
     * a full teardown (see USB_DEVICE_DISCONNECTED_EVENT/DISABLED_EVENT
     * below), and a later ENABLED_EVENT for what is logically the same
     * adapter is treated as a brand-new device, same as a typical USB host
     * stack (e.g. Linux's disconnect()/probe() pair never rehydrates old
     * driver state). If usb_fn.get_device_data(device) somehow still
     * returns a stale pointer (a prior init's struct, not yet reaped),
     * discard it rather than reuse it -- eth below is always a fresh
     * allocation, written directly during the parse below. There is no
     * separate scratch struct: a previous version of this function staged
     * parsed fields in a local `tmp` before copying into eth, partly to
     * avoid touching a live device mid-parse (no longer a concern, given
     * the above) and partly because making that scratch struct `static`
     * was empirically confirmed (twice, independently) to break real-
     * hardware device init for unknown reasons -- seeAdded note in project
     * memory: usb-ethernet-tmp-bss-bug. Removing tmp entirely sidesteps
     * that mystery rather than relying on it staying a stack automatic. */
    eth_device_t *stale = (eth_device_t *)usb_fn.get_device_data(device);
    if (stale)
    {
        usb_fn.set_device_data(device, NULL);
        eth_free_device_storage(stale);
    }

    /* The resident application's libc heap is only the unused tail of its
     * fixed BSS window. A device includes a 2 KiB RX buffer and cannot fit
     * there. Use lwIP's allocator, configured with the consumer's CRT (or
     * static memory backend), and pair it with mem_free on every teardown. */
    eth_device_t *eth = mem_calloc(1, sizeof(eth_device_t));
    if (!eth)
    {
        ERROR_CODE(LWIP_E0108, ERR_MEM);
        return false;
    }
    eth->device = device;

    bool netif_registered = false;
    bool device_data_set = false;
    bool rx_ring_created = false;

    size_t xferd, parsed_len, desc_len;
    usb_error_t err;

    struct
    {
        usb_configuration_descriptor_t *addr;
        size_t len;
    } configdata;
    struct
    {
        usb_interface_descriptor_t *addr;
        size_t len;
    } if_bulk;
    struct
    {
        uint8_t in, out, interrupt;
    } endpoint_addr;
    union
    {
        uint8_t bytes[DESCRIPTOR_MAX_LEN];   // allocate 256 bytes for descriptors
        usb_descriptor_t desc;               // descriptor type aliases
        usb_device_descriptor_t dev;         // .. device descriptor alias
        usb_configuration_descriptor_t conf; // .. config descriptor alias
    } *descriptor = mem_malloc(sizeof(*descriptor));
    if (!descriptor)
        goto fail;
    err = usb_fn.get_descriptor(device, USB_DEVICE_DESCRIPTOR, 0, &descriptor->dev, sizeof(usb_device_descriptor_t), &xferd);
    if (err || (xferd != sizeof(usb_device_descriptor_t)))
        goto fail;

    // check for main DeviceClass being type 0x00 - composite/if-specific
    if (descriptor->dev.bDeviceClass != USB_INTERFACE_SPECIFIC_CLASS)
        goto fail;

    // parse both configs for the correct one
    uint8_t num_configs = descriptor->dev.bNumConfigurations;
    for (uint8_t config = 0; config < num_configs; config++)
    {
        uint8_t ifnum = 0;
        uint8_t parse_state = 0;
        desc_len = usb_fn.get_config_descriptor_len(device, config);
        parsed_len = 0;
        if (desc_len > 256)
            // if we overflow buffer, skip descriptor
            continue;
        // fetch config descriptor
        err = usb_fn.get_descriptor(device, USB_CONFIGURATION_DESCRIPTOR, config, &descriptor->conf, desc_len, &xferd);
        if (err || (xferd != desc_len))
            // if error or not full descriptor, skip
            continue;

        // set pointer to current working descriptor
        usb_descriptor_t *desc = &descriptor->desc;
        while (parsed_len < desc_len)
        {
            switch (desc->bDescriptorType)
            {
            case USB_ENDPOINT_DESCRIPTOR:
            {
                // we should only look for this IF we have found the ECM control interface,
                // and have retrieved the bulk data interface number from the CS_INTERFACE descriptor
                // see case USB_CS_INTERFACE_DESCRIPTOR and case USB_INTERFACE_DESCRIPTOR
                usb_endpoint_descriptor_t *endpoint = (usb_endpoint_descriptor_t *)desc;
                if (parse_state & PARSE_HAS_BULK_IF)
                {
                    if (endpoint->bEndpointAddress & (USB_DEVICE_TO_HOST))
                    {
                        endpoint_addr.in = endpoint->bEndpointAddress; // set out endpoint address
                        parse_state |= PARSE_HAS_ENDPOINT_IN;
                    }
                    else
                    {
                        endpoint_addr.out = endpoint->bEndpointAddress; // set in endpoint address
                        parse_state |= PARSE_HAS_ENDPOINT_OUT;
                    }
                    if ((parse_state & PARSE_HAS_ENDPOINT_IN) &&
                        (parse_state & PARSE_HAS_ENDPOINT_OUT) &&
                        (parse_state & PARSE_HAS_ENDPOINT_INT) &&
                        (parse_state & PARSE_HAS_MAC_ADDR))
                        goto init_success; // if we have both, we are done -- hard exit
                }
                else if (parse_state & PARSE_HAS_CONTROL_IF)
                {
                    endpoint_addr.interrupt = endpoint->bEndpointAddress;
                    parse_state |= PARSE_HAS_ENDPOINT_INT;
                }
            }
            break;
            case USB_INTERFACE_DESCRIPTOR:
                // we should look for this to either:
                // (1) find the CDC Control Class/ECM interface, or
                // (2) find the Interface number that matches the Interface indicated by the USB_CS_INTERFACE descriptor
                {
                    // cast to struct of type interface descriptor
                    usb_interface_descriptor_t *iface = (usb_interface_descriptor_t *)desc;
                    // if we have a control interface and ifnum is non-zero (we have an interface num to look for)
                    if (parse_state & PARSE_HAS_BULK_IF_NUM)
                    {
                        if ((iface->bInterfaceNumber == ifnum) &&
                            (iface->bNumEndpoints == 2) &&
                            (iface->bInterfaceClass == USB_CDC_DATA_CLASS))
                        {
                            if_bulk.addr = iface;
                            if_bulk.len = desc_len - parsed_len;
                            parse_state |= PARSE_HAS_BULK_IF;
                        }
                    }
                    else
                    {
                        // if we encounter another interface type after a control interface that isn't the CS_INTERFACE
                        // then we don't have the correct interface. This could be a malformed descriptor or something else
                        parse_state = 0; // reset parser state

                        // If the interface is class CDC control and subtype ECM, this might be the correct interface union
                        // the next thing we should encounter is see case USB_CS_INTERFACE_DESCRIPTOR
                        if ((iface->bInterfaceClass == USB_COMM_CLASS) &&
                            ((iface->bInterfaceSubClass == USB_ECM_SUBCLASS) ||
                             (iface->bInterfaceSubClass == USB_NCM_SUBCLASS)))
                        {
                            // use this to set configuration
                            configdata.addr = &descriptor->conf;
                            configdata.len = desc_len;
                            eth->type = iface->bInterfaceSubClass;
                            if (usb_fn.set_configuration(device, configdata.addr, configdata.len))
                                goto fail;
                            parse_state |= PARSE_HAS_CONTROL_IF;
                        }
                    }
                }
                break;
            case USB_CS_INTERFACE_DESCRIPTOR:
                // this is a class-specific descriptor that specifies the interfaces used by the control interface
                {
                    usb_cs_interface_descriptor_t *cs = (usb_cs_interface_descriptor_t *)desc;
                    switch (cs->bDescriptorSubType)
                    {
                    case USB_ETHERNET_FUNCTIONAL_DESCRIPTOR:
                    {
                        usb_ethernet_functional_descriptor_t *ethdesc = (usb_ethernet_functional_descriptor_t *)cs;
                        usb_control_setup_t get_mac_addr = {0b10100001, REQUEST_GET_NET_ADDRESS, 0, 0, 6};
                        size_t xferd_tmp;
                        uint8_t *string_descriptor_buf = mem_malloc(DESCRIPTOR_MAX_LEN);
                        usb_string_descriptor_t *macaddr = (usb_string_descriptor_t *)string_descriptor_buf;
                        // Get MAC address and save for lwIP use (ETHARP header)
                        // if index for iMacAddress valid and GetStringDescriptor success, save MAC address
                        // else attempt control transfer to get mac address and save it
                        // else generate random compliant local MAC address and send control request to set the hwaddr, then save it
                        if (macaddr && ethdesc->iMacAddress &&
                            (!usb_fn.get_string_descriptor(device, ethdesc->iMacAddress, 0, macaddr, DESCRIPTOR_MAX_LEN, &xferd_tmp)))
                        {
                            for (uint24_t i = 0; i < NETIF_MAX_HWADDR_LEN; i++)
                                eth->hwaddr[i] = (nibble(macaddr->bString[2 * i]) << 4) | nibble(macaddr->bString[2 * i + 1]);

                            parse_state |= PARSE_HAS_MAC_ADDR;
                        }
                        else if (!usb_fn.control_transfer(usb_fn.get_device_endpoint(device, 0), &get_mac_addr, &eth->hwaddr[0], ETH_USB_MAX_RETRIES, &xferd_tmp))
                        {
                            parse_state |= PARSE_HAS_MAC_ADDR;
                        }
                        else
                        {
#define RMAC_RANDOM_MAX 0xFFFFFF
                            usb_control_setup_t set_mac_addr = {0b00100001, REQUEST_SET_NET_ADDRESS, 0, 0, 6};
                            uint24_t rmac[2];
                            rmac[0] = (uint24_t)(random() & RMAC_RANDOM_MAX);
                            rmac[1] = (uint24_t)(random() & RMAC_RANDOM_MAX);
                            memcpy(&eth->hwaddr[0], rmac, 6);
                            eth->hwaddr[0] &= 0xFE;
                            eth->hwaddr[0] |= 0x02;
                            if (!usb_fn.control_transfer(usb_fn.get_device_endpoint(device, 0), &set_mac_addr, &eth->hwaddr[0], ETH_USB_MAX_RETRIES, &xferd_tmp))
                            {
                                parse_state |= PARSE_HAS_MAC_ADDR;
                            }
                        }
                        if (string_descriptor_buf)
                            mem_free(string_descriptor_buf);
                    }
                    break;
                    case USB_UNION_FUNCTIONAL_DESCRIPTOR:
                    {
                        // if union functional type, this contains interface number for bulk transfer
                        usb_union_functional_descriptor_t *func = (usb_union_functional_descriptor_t *)cs;
                        ifnum = func->bInterface;
                        parse_state |= PARSE_HAS_BULK_IF_NUM;
                    }
                    break;
                    case USB_NCM_FUNCTIONAL_DESCRIPTOR:
                    {
                        usb_ncm_functional_descriptor_t *ncm = (usb_ncm_functional_descriptor_t *)cs;
                        eth->class.ncm.bm_capabilities = ncm->bmNetworkCapabilities;
                    }
                    break;
                    }
                }
            }
            /* Reject malformed descriptors before advancing. bLength == 0
             * would infinite-loop the walker; bLength overrunning the
             * remaining buffer would walk into adjacent memory on the
             * next iteration. Either is a fatal parse error. */
            if (desc->bLength == 0 || parsed_len + desc->bLength > desc_len)
            {
                goto fail;
            }
            parsed_len += desc->bLength;
            desc = (usb_descriptor_t *)(((uint8_t *)desc) + desc->bLength);
        }
    }
    goto fail;
init_success:
    if (ethernet_control_setup(eth))
        goto fail;

    if (ncm_control_setup(eth))
        goto fail;

    eth->rx.callback = (eth->type == USB_NCM_SUBCLASS)   ? ncm_receive_callback
                       : (eth->type == USB_ECM_SUBCLASS) ? ecm_receive_callback
                                                          : NULL;

    eth->tx.emit = (eth->type == USB_NCM_SUBCLASS)   ? ncm_bulk_transmit
                   : (eth->type == USB_ECM_SUBCLASS) ? ecm_bulk_transmit
                                                      : NULL;

    if ((eth->tx.emit == NULL) || (eth->rx.callback == NULL))
        goto fail;

    // switch to alternate interface
    if (usb_fn.set_interface(device, if_bulk.addr, if_bulk.len))
        goto fail;

    // set endpoint data
    eth->rx.endpoint = usb_fn.get_device_endpoint(device, endpoint_addr.in);
    eth->tx.endpoint = usb_fn.get_device_endpoint(device, endpoint_addr.out);
    eth->interrupt.endpoint = usb_fn.get_device_endpoint(device, endpoint_addr.interrupt);

    if (!eth_register_netif(eth, &netif_registered, &device_data_set, &rx_ring_created))
        goto fail;
    // enqueue callbacks for receiving interrupt and RX transfers from this device.
    if (usb_fn.schedule_transfer(eth->interrupt.endpoint, eth->interrupt.buf,
                                 INTERRUPT_RX_MAX, interrupt_receive_callback,
                                 eth) != USB_SUCCESS)
    {
        (void)eth_xmit_fatal_error(eth, ETH_USB_MAX_RETRIES);
        goto fail;
    }
    eth_transfer_began(eth);
    mem_free(descriptor);
    return true;

fail:
    if (descriptor)
        mem_free(descriptor);
    /* eth is always a fresh allocation here (no resume path -- see the
     * comment at function entry), so new_eth is always true: a failure at
     * any point, from the very first descriptor fetch through the final
     * schedule_transfer, fully tears down whatever partial state was
     * built. */
    eth_cleanup_failed_init(device, eth, true, netif_registered,
                            device_data_set, rx_ring_created);
    return false;
}

#define DEVICE_EP_OUT 0x04
#define DEVICE_EP_IN 0x83
#define CDC_SET_LINE_CODING 0x20
#define CDC_GET_LINE_CODING 0x21
#define CDC_SET_CONTROL_LINE_STATE 0x22
#define CDC_LINE_CODING_SIZE 7

static usb_device_descriptor_t device_descriptor_blob = {
    18, USB_DEVICE_DESCRIPTOR, 0x0200,
    USB_COMM_CLASS, 0, 0, 64,
    0x16C0, 0x05E1, 0x0300,
    1, 2, 0, 1
};

static uint8_t device_configuration[62] = {
    0x09, 0x02, 0x3E, 0x00, 0x02, 0x01, 0x00, 0xC0, 0x32,
    0x09, 0x04, 0x00, 0x00, 0x01, 0x02, 0x02, 0x00, 0x00,
    0x05, 0x24, 0x00, 0x10, 0x01,
    0x04, 0x24, 0x02, 0x02,
    0x05, 0x24, 0x06, 0x00, 0x01,
    0x07, 0x05, 0x82, 0x03, 0x08, 0x00, 0xFF,
    0x09, 0x04, 0x01, 0x00, 0x02, 0x0A, 0x00, 0x00, 0x00,
    0x07, 0x05, DEVICE_EP_OUT, 0x02, 0x40, 0x00, 0x00,
    0x07, 0x05, DEVICE_EP_IN, 0x02, 0x40, 0x00, 0x00
};

static uint16_t device_langids[2] = {0x0304, 0x0409};
static uint16_t device_manufacturer[5] = {0x030A, 'l', 'w', 'I', 'P'};
static uint16_t device_product[11] = {0x0316, 'l', 'w', 'I', 'P', ' ', 'W', 'i', '-', 'F', 'i'};
static uint8_t device_line_coding[CDC_LINE_CODING_SIZE] = {0x00, 0xC2, 0x01, 0x00, 0x00, 0x00, 0x08};
static uint8_t device_mac[NETIF_MAX_HWADDR_LEN];

static const usb_configuration_descriptor_t *const device_configurations[] = {
    (const usb_configuration_descriptor_t *)device_configuration
};

static const usb_string_descriptor_t *const device_strings[] = {
    (const usb_string_descriptor_t *)device_manufacturer,
    (const usb_string_descriptor_t *)device_product
};

const usb_standard_descriptors_t eth_device_descriptors = {
    &device_descriptor_blob,
    device_configurations,
    (const usb_string_descriptor_t *)device_langids,
    2,
    device_strings
};

static void device_apply_dtr(usb_device_t host)
{
    eth_device_t *eth = (eth_device_t *)usb_fn.get_device_data(host);

    if (!eth || eth_is_shutting_down(eth))
        return;
    if (device_dtr)
        netif_set_link_up(&eth->iface);
    else
        netif_set_link_down(&eth->iface);
}

static usb_error_t device_mac_received(__attribute__((unused)) usb_endpoint_t endpoint,
                                     usb_transfer_status_t status, size_t transferred,
                                     __attribute__((unused)) usb_transfer_data_t *data)
{
    usb_device_t host = usb_fn.find_device(NULL, NULL, USB_SKIP_HUBS);
    eth_device_t *eth = host ? (eth_device_t *)usb_fn.get_device_data(host) : NULL;

    if (status != USB_TRANSFER_COMPLETED || transferred != sizeof device_mac)
        return USB_SUCCESS;
    device_mac_valid = true;
    if (!eth || eth_is_shutting_down(eth))
        return USB_SUCCESS;

    bool link_up = netif_is_link_up(&eth->iface);
    if (link_up)
        netif_set_link_down(&eth->iface);
    memcpy(eth->hwaddr, device_mac, sizeof device_mac);
    memcpy(eth->iface.hwaddr, device_mac, sizeof device_mac);
    netif_create_ip6_linklocal_address(&eth->iface, 1);
    if (link_up)
        netif_set_link_up(&eth->iface);
    return USB_SUCCESS;
}

static usb_error_t device_handle_setup(const usb_control_setup_t *setup)
{
    usb_transfer_callback_t handler = NULL;
    void *buffer;

    if (setup->bmRequestType == (USB_DEVICE_TO_HOST | USB_CLASS_REQUEST | USB_RECIPIENT_INTERFACE) &&
        setup->bRequest == CDC_GET_LINE_CODING && setup->wLength == CDC_LINE_CODING_SIZE)
        buffer = device_line_coding;
    else if (setup->bmRequestType == (USB_HOST_TO_DEVICE | USB_CLASS_REQUEST | USB_RECIPIENT_INTERFACE) &&
             setup->bRequest == CDC_SET_LINE_CODING && setup->wLength == CDC_LINE_CODING_SIZE)
        buffer = device_line_coding;
    else if (setup->bmRequestType == (USB_HOST_TO_DEVICE | USB_CLASS_REQUEST | USB_RECIPIENT_INTERFACE) &&
             setup->bRequest == CDC_SET_CONTROL_LINE_STATE && setup->wLength == 0)
        buffer = NULL;
    else if (setup->bmRequestType == (USB_HOST_TO_DEVICE | USB_CLASS_REQUEST | USB_RECIPIENT_INTERFACE) &&
             setup->bRequest == REQUEST_SET_NET_ADDRESS && setup->wLength == sizeof device_mac)
    {
        buffer = device_mac;
        handler = device_mac_received;
    }
    else
        return USB_SUCCESS;

    usb_device_t host = usb_fn.find_device(NULL, NULL, USB_SKIP_HUBS);
    if (!host)
        return USB_SUCCESS;
    usb_fn.schedule_control_transfer(usb_fn.get_device_endpoint(host, 0), setup, buffer, handler, NULL);
    if (setup->bRequest == CDC_SET_CONTROL_LINE_STATE)
    {
        device_dtr = setup->wValue & 1;
        device_apply_dtr(host);
    }
    return USB_IGNORE;
}

static void device_attach(void)
{
    usb_device_t host = usb_fn.find_device(NULL, NULL, USB_SKIP_HUBS);

    if (eth_driver_shutting_down || !host || usb_fn.get_device_data(host))
        return;

    eth_device_t *eth = mem_calloc(1, sizeof(eth_device_t));
    if (!eth)
    {
        ERROR_CODE(LWIP_E0109, ERR_MEM);
        return;
    }

    bool netif_registered = false;
    bool device_data_set = false;
    bool rx_ring_created = false;
    uint24_t rmac[2];

    eth->device = host;
    eth->device_mode = true;
    eth->type = USB_ECM_SUBCLASS;
    eth->rx.callback = ecm_receive_callback;
    eth->tx.emit = ecm_bulk_transmit;
    eth->rx.endpoint = usb_fn.get_device_endpoint(host, DEVICE_EP_OUT);
    eth->tx.endpoint = usb_fn.get_device_endpoint(host, DEVICE_EP_IN);
    if (!eth->rx.endpoint || !eth->tx.endpoint)
        goto fail;
    usb_fn.set_endpoint_flags(eth->tx.endpoint, USB_AUTO_TERMINATE);

    if (device_mac_valid)
    {
        memcpy(eth->hwaddr, device_mac, sizeof device_mac);
    }
    else
    {
        rmac[0] = (uint24_t)(random() & 0xFFFFFF);
        rmac[1] = (uint24_t)(random() & 0xFFFFFF);
        memcpy(&eth->hwaddr[0], rmac, 6);
        eth->hwaddr[0] &= 0xFE;
        eth->hwaddr[0] |= 0x02;
    }

    if (!eth_register_netif(eth, &netif_registered, &device_data_set, &rx_ring_created))
        goto fail;

    device_apply_dtr(host);
    return;

fail:
    eth_cleanup_failed_init(host, eth, true, netif_registered,
                            device_data_set, rx_ring_created);
}

usb_error_t
eth_usb_event_callback(usb_event_t event, void *event_data,
                       __attribute__((unused)) usb_callback_data_t *callback_data)
{
    usb_device_t usb_device = event_data;
    /* Enable newly connected devices */
    switch (event)
    {
    case USB_DEVICE_CONNECTED_EVENT:
        if (eth_driver_shutting_down)
        {
            break;
        }
        if (!(usb_fn.get_role() & USB_ROLE_DEVICE))
            usb_fn.reset_device(usb_device);
        break;
    case USB_DEVICE_ENABLED_EVENT:
        if (eth_driver_shutting_down || (usb_fn.get_role() & USB_ROLE_DEVICE))
        {
            break;
        }
        if (usb_fn.get_device_flags(usb_device) & USB_IS_HUB)
        {
            /* Configure the hub -- this powers its downstream ports so
             * attached devices enumerate on their own, with independent
             * ENABLED_EVENTs, regardless of what else the user has plugged
             * into the hub. */
            union
            {
                uint8_t bytes[DESCRIPTOR_MAX_LEN];   // allocate 256 bytes for descriptors
                usb_configuration_descriptor_t conf; // .. config descriptor alias
            } *descriptor;
            size_t desc_len = usb_fn.get_config_descriptor_len(usb_device, 0);
            size_t xferd;
            if (desc_len > DESCRIPTOR_MAX_LEN)
                break;
            descriptor = mem_malloc(sizeof(*descriptor));
            if (!descriptor)
                break;
            usb_fn.get_descriptor(usb_device, USB_CONFIGURATION_DESCRIPTOR, 0, &descriptor->conf, desc_len, &xferd);
            if (desc_len != xferd)
            {
                mem_free(descriptor);
                break;
            }
            usb_fn.set_configuration(usb_device, &descriptor->conf, desc_len);
            mem_free(descriptor);
            LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_STATE,
                        ("NEW device=%p, type=hub", usb_device));

            /* Query the hub's USB device status (GET_STATUS, §9.4.5).
             * Bit 0 = self-powered: hub has its own supply and is not drawing
             * bus power from the calculator. Emit a power event so the caller
             * can see whether the hub is truly taking over power delivery. */
            {
                static const usb_control_setup_t get_status_setup = {
                    .bmRequestType = USB_DEVICE_TO_HOST | USB_STANDARD_REQUEST |
                                     USB_RECIPIENT_DEVICE,
                    .bRequest      = USB_GET_STATUS_REQUEST,
                    .wValue        = 0,
                    .wIndex        = 0,
                    .wLength       = 2
                };
                uint16_t hub_status = 0;
                size_t xferd = 0;
                usb_endpoint_t ep0 = usb_fn.get_device_endpoint(usb_device, 0);
                if (ep0 &&
                    usb_fn.control_transfer(ep0, &get_status_setup, &hub_status,
                                            USB_CDC_MAX_RETRIES, &xferd) == USB_SUCCESS &&
                    xferd == 2 &&
                    (hub_status & USB_DEVICE_SELF_POWERED_STATUS))
                {
                    POWER_EVENT(LWIP_POWER_DEVICE_SELF_POWERED, boot_BatteryCharging());
                }
            }
        }
        /* Whether this device (hub or not) also exposes a CDC-ECM/NCM
         * interface -- a combo hub+ethernet device exposes both. Checked
         * unconditionally and inline: init_ethernet_usb_device() walks every
         * interface looking for one and safely returns false if this is
         * just a plain hub with no ethernet function of its own. No longer
         * a stack-depth concern -- this function now allocates eth directly
         * instead of staging a ~2.4KB tmp struct first. */
        if (init_ethernet_usb_device(usb_device))
            break;
        break;
    case USB_DEFAULT_SETUP_EVENT:
        if (usb_fn.get_role() & USB_ROLE_DEVICE)
        {
            usb_error_t setup_result = device_handle_setup(event_data);
            lwip_invoke_usb_callback_chain(event, event_data, callback_data);
            return setup_result;
        }
        break;
    case USB_HOST_CONFIGURE_EVENT:
        if (!eth_driver_shutting_down)
            device_attach();
        break;
    case USB_DEVICE_DISCONNECTED_EVENT:
    case USB_DEVICE_DISABLED_EVENT:
    {
        device_dtr = false;
        device_mac_valid = false;
        eth_device_t *eth_device = (eth_device_t *)usb_fn.get_device_data(usb_device);
        if (eth_device)
        {
            /* Mark the device dead BEFORE any teardown. eth_is_shutting_down()
             * now reports true, so every USB transfer callback and netif op
             * fast-returns and stops touching this device. The struct is NOT
             * freed here — it is reaped later by the RX dispatch tick once its
             * in-flight transfers drain (see eth_reap_dead_devices), which
             * closes the use-after-free window where a halted transfer's
             * completion callback fires after free. */
            eth_device->dead = true;
            bool shutting_down = eth_driver_shutting_down || eth_device->shutting_down;
            eth_device->shutting_down = shutting_down;
            eth_device->rx_transfer_active = false;
            /* Abort any TCP/TLS pcbs bound to this netif explicitly. The link/
             * status netif callbacks normally do this, but they now fast-return
             * on `dead`; this is a safe lwIP-side cleanup that does not touch the
             * USB device, so the unplugged interface's connections still tear
             * down instead of dangling. */
            lwip_teardown_abort_pcbs_on_netif(&eth_device->iface);
            netif_set_link_down(&eth_device->iface);
            netif_set_down(&eth_device->iface);
            if (shutting_down)
            {
                break;
            }
            /* Only HALT/terminate endpoints when the device is still present
             * (DISABLED). On a true DISCONNECT the hardware is gone and
             * usbdrvce has already invalidated these endpoints — issuing a
             * SET_FEATURE(HALT) control transfer to a vanished device is at
             * best a no-op and at worst touches dead controller state. The
             * `dead` flag already stops every callback re-arming, and the
             * disconnect itself terminates the in-flight transfers. */
            if (event != USB_DEVICE_DISCONNECTED_EVENT)
            {
                if (eth_device->rx.endpoint)
                {
                    usb_fn.set_endpoint_flags(eth_device->rx.endpoint, USB_MANUAL_TERMINATE);
                    usb_fn.set_endpoint_halt(eth_device->rx.endpoint);
                }
                if (eth_device->tx.endpoint)
                {
                    usb_fn.set_endpoint_flags(eth_device->tx.endpoint, USB_MANUAL_TERMINATE);
                    usb_fn.set_endpoint_halt(eth_device->tx.endpoint);
                }
                if (eth_device->interrupt.endpoint)
                {
                    usb_fn.set_endpoint_flags(eth_device->interrupt.endpoint, USB_MANUAL_TERMINATE);
                    usb_fn.set_endpoint_halt(eth_device->interrupt.endpoint);
                }
            }
        }
        /* If THIS device was the one that tripped the fatal-retry path,
         * try to reset it back online. Other devices that just happen
         * to disconnect at the same time keep their normal teardown
         * path. */
        if (eth_device && eth_device->disabled_with_error && ETH_DO_RESTART_ON_ERROR &&
            !(usb_fn.get_role() & USB_ROLE_DEVICE))
        {
            LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SEVERE,
                        ("device ptr=%p: disabled with error, resetting!", usb_device));
            eth_device->disabled_with_error = false;
            eth_device->rx_retries = 0;
            eth_device->tx_retries = 0;
            eth_device->int_retries = 0;
            usb_fn.reset_device(usb_device);
            break;
        }
        if (eth_device)
        {
            ifnums_used &= ~(1 << eth_device->ifslot);
            netif_remove(&eth_device->iface);
            /* Unbind from the USB device so no later event re-finds this
             * (about-to-be-reaped) struct, then defer the free: enqueue on the
             * dead list. The RX dispatch tick frees it (and its rx_ring) once
             * pending_transfers reaches 0. Freeing synchronously here would
             * race a halted transfer's completion callback (use-after-free). */
            usb_fn.set_device_data(usb_device, NULL);
            if (eth_device->pending_transfers == 0)
            {
                /* No in-flight transfers — safe to free immediately. Use
                 * eth_free_device_storage (NOT a bare free) so the pending
                 * overflow-drain sys_timeout is cancelled first; otherwise it
                 * fires later against this freed dev (use-after-free). */
                eth_free_device_storage(eth_device);
            }
            else
            {
                eth_device->dead_next = g_dead_devices;
                g_dead_devices = eth_device;
            }
            LWIP_DEBUGF(ETH_DEBUG | LWIP_DBG_LEVEL_SEVERE,
                        ("device ptr=%p: disconnected", usb_device));
        }
    }
    break;
    case USB_DEVICE_SUSPENDED_EVENT:
    {
        /* Adapter entered USB suspend. Mark the link down so lwIP stops
         * queuing outbound frames against a device that won't accept them.
         * Do not tear down the eth_device — the device is still present,
         * just suspended; we expect a RESUMED event to follow. */
        eth_device_t *eth_device = (eth_device_t *)usb_fn.get_device_data(usb_device);
        if (eth_device && !eth_device->dead)
        {
            netif_set_link_down(&eth_device->iface);
        }
        break;
    }
    case USB_DEVICE_RESUMED_EVENT:
    {
        /* Adapter woke from USB suspend. Endpoints are still valid after
         * resume — just bring the link back up and re-arm RX so transfers
         * resume without dropping active connections. */
        eth_device_t *eth_device = (eth_device_t *)usb_fn.get_device_data(usb_device);
        if (eth_device && !eth_device->dead && !eth_driver_shutting_down)
        {
            netif_set_link_up(&eth_device->iface);
            eth_schedule_rx_for_netifs();
        }
        break;
    }
    case USB_HUB_LOCAL_POWER_GOOD_EVENT:
        /* Hub switched to its own power supply — no longer drawing bus power
         * from the calculator. Battery may now charge if a supply is present. */
        POWER_EVENT(LWIP_POWER_HUB_GOOD, boot_BatteryCharging());
        break;
    case USB_HUB_LOCAL_POWER_LOST_EVENT:
        /* Hub lost its own power supply — now drawing bus power from the
         * calculator. This is the drain scenario we want to track. */
        POWER_EVENT(LWIP_POWER_HUB_LOST, boot_BatteryCharging());
        break;
    case USB_HOST_PORT_CONNECT_STATUS_CHANGE_INTERRUPT:
        lwip_invoke_usb_callback_chain(event, event_data, callback_data);
        return USB_ERROR_NO_DEVICE;
    default:
        break;
    }
    lwip_invoke_usb_callback_chain(event, event_data, callback_data);
    return USB_SUCCESS;
}

struct netif *eth_device_netif(void)
{
    struct netif *netif = NULL;
    NETIF_FOREACH(netif)
    {
        if (!eth_is_eth_netif(netif))
            continue;
        eth_device_t *dev = (eth_device_t *)netif->state;
        if (dev->device_mode && !eth_is_shutting_down(dev))
            return netif;
    }
    return NULL;
}

uint8_t eth_get_interfaces(void)
{
    return ifnums_used;
}

bool netif_is_link_error(const struct netif *netif)
{
    if (!eth_is_eth_netif(netif))
    {
        return false;
    }
    const eth_device_t *dev = (const eth_device_t *)netif->state;
    return dev->disabled_with_error;
}

#ifdef LWIP_ETHERNET_TEST_HOOKS
bool eth_test_ring_push_frame(eth_device_t *dev, const uint8_t *data, uint16_t len)
{
    return eth_ring_push_frame(dev, data, len);
}

size_t eth_test_rx_ring_drain(struct mem_buffer *rb, void *user, size_t budget)
{
    return eth_rx_ring_drain(rb, user, budget);
}

void eth_test_schedule_rx_for_netifs(void)
{
    eth_schedule_rx_for_netifs();
}

usb_error_t eth_test_ecm_receive(eth_device_t *dev, const uint8_t *frame, size_t len)
{
    if (!dev || !frame || len > sizeof(dev->rx.buf))
    {
        return USB_ERROR_FAILED;
    }
    memcpy(dev->rx.buf, frame, len);
    return ecm_receive_callback(dev->rx.endpoint, USB_TRANSFER_COMPLETED, len, dev);
}

usb_error_t eth_test_ncm_receive(eth_device_t *dev, const uint8_t *ntb, size_t len)
{
    if (!dev || !ntb || len > sizeof(dev->rx.buf))
    {
        return USB_ERROR_FAILED;
    }
    memcpy(dev->rx.buf, ntb, len);
    return ncm_receive_callback(dev->rx.endpoint, USB_TRANSFER_COMPLETED, len, dev);
}
#endif
