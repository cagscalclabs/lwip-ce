/**
 * @file lwIP.c
 * @brief App-facing socket API. See lwIP.h for the contract.
 *
 * Design notes:
 *
 *  - Every underlying pcb callback (tcp_recv / altcp_recv / udp_recv / etc.)
 *    is hooked by *this* module, not by the application. We need to own
 *    the dispatch path so we can keep conn->status coherent and translate
 *    err_t values into lwip_error_t before the app sees them.
 *
 *  - The handle is opaque (forward-decl only in the public header) and
 *    heap-allocated; lwip_socket_create() returns a pointer, and
 *    lwip_socket_destroy() frees it. Apps interact solely through the
 *    typed accessors (lwip_socket_status, lwip_socket_last_error, etc.).
 *
 *  - lwip_socket_create allocates the socket handle/pcb and records any
 *    requested netif-level services. lwip_socket_connect owns transport
 *    readiness, mirroring socket-style behavior by parking the socket
 *    until the resident netif, link, address configuration, and requested
 *    services are usable.
 */

#include "lwIP.h"
#include "lwip/mem.h"
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/altcp.h"
#include "lwip/altcp_tcp.h"
#include "lwip/altcp_tls.h"
#include "lwip/dns.h"
#include "lwip/dhcp.h"
#include "lwip/prot/dhcp.h"
#include "lwip/timeouts.h"
#include "lwip/app_config.h"
#include "lwip/logging.h"
#include "lwip/log_file.h"
#include "lwip/teardown.h"
#include "lwip/dispatch.h"
#include "lwip/sys.h"
#include "lwip/apps/sntp.h"

#define LWIP_DBG_FILE_ID LWIP_FILE_LWIP_CE
#define LWIP_DBG_MODULE  LWIP_DBG_MOD_LWIP
#include "lwip/sntp_time.h"
#include "drivers/usb_ethernet.h"
#include "drivers/mem.h"
#include "drivers/usermem.h"
#include "lwip-imports.h"
#include "apps/altcp_tls/altcp_tls_ce.h"
#include "apps/altcp_ws/altcp_ws.h"
#include "lwip/apps/altcp_proxyconnect.h"
#include "tls/includes/base64.h"
#include "tls/includes/bytes.h"
#include "tls/includes/tls.h"
#include "armaccel/armaccel.h"
#include "wireless/wifi_hook.h"
#include "tls/includes/random.h"
#include "tls/includes/crypto_guard.h"

#include <usbdrvce.h>
#include <string.h>

/* Temporary teardown tracing — prints each phase tag to the home screen
 * and waits for a keypress, so on real hardware the last tag visible when
 * it crashes localizes the failing teardown phase. Set LWIP_STOP_TRACE 0
 * to disable. (dbgout-based tracing was CEmu-only and invisible on a
 * physical calculator.) */
#define LWIP_STOP_TRACE 0
#if LWIP_STOP_TRACE
#include <ti/screen.h>
#include <ti/getkey.h>
#define STOP_TRACE(msg)              \
    do                               \
    {                                \
        os_ClrHome();                \
        os_PutStrFull("stop: " msg); \
        os_PutStrFull(" [key]");     \
        os_GetKey();                 \
    } while (0)
#else
#define STOP_TRACE(msg) ((void)0)
#endif

/* ============================================================
 * Private struct definition (opaque to callers)
 * ============================================================ */

struct lwip_socket
{
    /* Readable via accessor (lwip_socket_status / lwip_socket_last_error). */
    lwip_status_t  status;
    lwip_error_t   last_error;

    /* App-supplied (written by lwip_socket_on_event). */
    void                *user_arg;
    lwip_socket_event_cb on_event;
    uint8_t              event_flags;

    /* Internal. */
    uint8_t   protocol;       /**< lwip_socket_type_t */
    uint8_t   aborting;
    uint16_t  remote_port;
    ip_addr_t remote_ip;
    struct netif *netif;

    /* Netif bind preference (recorded non-blocking at create). */
    uint8_t                bind_descriptor;
    bool                   has_addrinfo;
    bool                   static_applied;
    lwip_socket_addrinfo_t addrinfo;

    union {
        struct tcp_pcb   *tcp;
        struct udp_pcb   *udp;
        struct altcp_pcb *altcp;
    } pcb;
    struct altcp_tls_ce_config *tls_conf;
    struct altcp_ws_config     *ws_conf;
    /* Optional external PSK for LWIP_SOCKET_ALTCP_TLS; both fields are
     * zero/NULL until lwip_socket_set_tls_psk() is called. */
    uint8_t  tls_psk[32];
    uint8_t  tls_psk_identity[TLS_PSK_IDENTITY_MAX_LEN];
    size_t   tls_psk_identity_len;
    struct mem_buffer          *rx_ring;
    /* Stream bytes received but not yet copied into rx_ring because it was
     * full. Kept in arrival order; drained by reads. */
    struct pbuf                *rx_pending;
    size_t                      rx_ring_init;
    size_t                      rx_ring_max;
    uint16_t                    last_sent_len;
    uint16_t                    pending_events;
    lwip_error_t                pending_error;
    int                         pending_raw_error;
    uint16_t                    pending_error_component;
    uint16_t                    pending_error_operation;
    lwip_status_t               pending_state_previous;

    /* Connect / inactivity watchdog state. */
    const char *pending_host;
    uint16_t    pending_port;      /**< stashed by connect() while WAITING_SERVICES */
    uint8_t     pending_svc_flags; /**< service bits still needed before connect_now */
    uint32_t    connect_timeout_ms;
    uint32_t    connect_deadline; /**< inactivity deadline; 0 = disarmed */
    uint32_t    activity_seen;    /**< snapshot of last_activity_ms */
    uint32_t    last_activity_ms; /**< this socket's last progress, ms */

    struct lwip_socket *registry_next;

    /* Server-side: singly-linked queue of accepted peer sockets (listen socket
     * only).  Each entry was heap-allocated by the internal accept callback and
     * is transferred to the caller via lwip_socket_accept(). */
    struct lwip_socket *accept_queue;
    struct lwip_socket *accept_next; /**< link within accept_queue chain */
    bool                is_listen;   /**< pcb.tcp is a listen PCB (tcp_listen was called) */

    /* Certificate-authenticated server mode for LWIP_SOCKET_ALTCP_TLS.
     * Both set by lwip_socket_set_tls_chain_info(); NUL = not configured. */
    char tls_key_appvar[9];   /**< appvar name for EC private key (≤8 chars) */
    char tls_cert_appvar[9];  /**< appvar name for cert/chain (≤8 chars) */

    /* HTTP proxy (CONNECT tunnel) set by lwip_socket_set_proxy(); NULL =
     * direct. Allocated there, freed by destroy. */
    struct lwip_socket_proxy *proxy;
};

#define LWIP_PROXY_HOST_MAX   128   /* proxy and target host names */
#define LWIP_PROXY_CRED_MAX   64    /* "user:pass" */

struct lwip_socket_proxy
{
    struct altcp_proxyconnect_config conf;
    char host[LWIP_PROXY_HOST_MAX];     /* the proxy, resolved at connect */
    char target[LWIP_PROXY_HOST_MAX];   /* the connect() host, sent in CONNECT */
    char auth[((LWIP_PROXY_CRED_MAX + 2) / 3) * 4 + 1];   /* base64 */
};

/* ============================================================
 * Init / poll
 * ============================================================ */

/* Minimum-plausible-clock floor: if the RTC reads earlier than this at
 * startup (e.g. reset to 0/1970 by a RAM clear, or never set), it's clamped
 * forward to this value so timestamp-based checks elsewhere -- certificate
 * expiry (tls_x509_time_in_validity), PSK ticket aging -- aren't silently
 * defeated by an implausible clock before SNTP has a chance to run. This is
 * NOT a substitute for SNTP: it only rules out "clock reads before this
 * library was released," not "clock is accurate." Bump this manually each
 * release; do not try to keep it in sync with the actual build date
 * automatically. Currently: 2027-01-01T00:00:00Z. */
#define LWIP_MIN_PLAUSIBLE_CLOCK_UNIX 1798761600u

/* lwip_init_runtime_internal() clears the library BSS on every program load,
 * so this cannot remain stale across callers even though the library itself
 * is flash-resident.  Within one caller it makes lwip_stack_init() idempotent:
 * lwip_start() initializes the core during bootstrap, and lwip_network_up()
 * must not initialize the same pools, timeout lists, and callbacks again. */
static bool g_lwip_stack_started = false;

bool lwip_stack_running(void) /* for armaccel.c */
{
    return g_lwip_stack_started;
}

/* Same-run network readiness flag: true once lwip_network_up() has actually
 * brought USB up, false again once lwip_stop()/cleanup begins. */
static bool g_lwip_started = false;
static bool g_lwip_stopping = false;
static lwip_app_config_t g_lwip_cfg;
static uint8_t g_lwip_start_error = 0;
static struct lwip_socket *g_conn_registry = NULL;
static bool g_services_dirty = false;
#if LWIP_NETIF_EXT_STATUS_CALLBACK
static netif_ext_callback_t g_socket_netif_callback;
static void socket_netif_changed(struct netif *netif, netif_nsc_reason_t reason,
                                 const netif_ext_callback_args_t *args);
#endif

/* Internal event data buffers — pointed at by ev_data in the callback.
 * Static storage; valid only for the duration of the callback dispatch. */
static lwip_socket_error_data_t lwip_socket_error_data;
static lwip_socket_state_data_t lwip_socket_state_data;
static lwip_socket_io_data_t    lwip_socket_io_data;

typedef enum
{
    CONN_PENDING_WAITING_SERVICES = 0,
    CONN_PENDING_RESOLVING,
    CONN_PENDING_CONNECTING,
    CONN_PENDING_CONNECTED,
    CONN_PENDING_READABLE,
    CONN_PENDING_WRITABLE,
    CONN_PENDING_POLL,
    CONN_PENDING_CLOSING,
    CONN_PENDING_CLOSED,
    CONN_PENDING_RESET,
    CONN_PENDING_ERROR,
} conn_pending_event_t;

static void lwip_stack_cleanup(void);
bool lwip_stack_init(void); /* not static: called from lwip_init_runtime_internal
                              * (core/lwip_runtime.c) at libload bootstrap time.
                              * Internal — not in the public manifest/header. */
static void lwip_fatal_cleanup(void);
static void lwip_membuffers_release(void);
static lwip_error_t apply_service_flags(struct netif *n, uint8_t svc_flags);
static struct netif *find_external_netif(void);
static bool netif_has_usable_ipv4(const struct netif *n);
static bool netif_has_usable_gateway(const struct netif *n);
static bool host_requires_dns(const char *host);
static bool dns_has_configured_server(void);
static void lwip_socket_detach_pcb_callbacks(struct lwip_socket *conn);
static void netif_service_requests_cancel_all(lwip_netif_service_status_t status);
static void netif_service_request_cancel_by_arg(void *arg);
static bool conn_registry_has_waiting_services(void);
static void services_arm(void);
static lwip_error_t lwip_socket_connect_now(struct lwip_socket *conn,
                                            const char *host, uint16_t port);
static void services_dispatch(void);
static void conn_registry_dispatch_events(void);
static void conn_connect_watchdog(uint32_t now);
static uint32_t conn_window_ms(const struct lwip_socket *conn);
static void conn_event_enqueue(struct lwip_socket *conn,
                               conn_pending_event_t event,
                               lwip_error_t err);
static void conn_error_enqueue(struct lwip_socket *conn,
                               lwip_socket_error_component_t component,
                               lwip_socket_error_operation_t operation,
                               int raw_error,
                               lwip_error_t err);
static void lwip_socket_rx_ring_destroy(struct lwip_socket *conn);
static struct netif *socket_find_qualifying_netif(
    lwip_socket_bind_descriptor_t bind);
static void socket_bind_netif(struct lwip_socket *conn, struct netif *netif);
static lwip_error_t socket_attach_netif(struct lwip_socket *conn,
                                        lwip_socket_bind_descriptor_t bind,
                                        const lwip_socket_addrinfo_t *addrinfo,
                                        uint32_t timeout_ms);

#ifndef LWIP_STOP_SERVICE_SETTLE_MS
#define LWIP_STOP_SERVICE_SETTLE_MS 250u
#endif

#ifndef LWIP_STOP_TCP_CLOSE_TIMEOUT_MS
#define LWIP_STOP_TCP_CLOSE_TIMEOUT_MS LWIP_TCP_CLOSE_TIMEOUT_MS_DEFAULT
#endif

#ifndef LWIP_NETIF_SERVICE_REQUEST_MAX
#define LWIP_NETIF_SERVICE_REQUEST_MAX 4u
#endif

#define SOCKET_EVT_BIT(e) ((uint16_t)(1u << (uint8_t)(e)))

const char *lwip_version_string(void)
{
    return LWIP_CE_VERSION_STRING;
}

/* Spill provider for the allocator: the heap is full, so claim spare user
 * RAM (see drivers/usermem.h) and hand it over. Runs from inside an
 * allocation. InsertMem shifts RAM variables up, so pointers into them
 * (ti_GetDataPtr, os_GetAppVarData) go stale, as they already can across an
 * lwIP call that flushes a PCAP or log appvar. lwIP keeps none. */
static void *g_lwip_spill;

static bool lwip_usermem_spill(void)
{
    size_t got;
    void *block = usermem_claim(USERMEM_MIN_BYTES, (size_t)g_lwip_cfg.usermem_max_kb * 1024u, &got);

    if (!block)
        return false;
    if (mem_attach_spill(block, got))
    {
        g_lwip_spill = block;
        return true;
    }
    usermem_release(block);
    return false;
}

/* No-network bootstrap: stack memory, timers, and (RNG-only) TLS init.
 * Touches nothing USB/netif-related — see lwip_network_up() for that.
 * Dispatched once from lwip_start_with_crt() (the libload bootstrap), but
 * kept callable standalone too (e.g. re-init after lwip_stop()). This is
 * also the entry point every unit test relies on to make crypto/memory
 * primitives usable via lwip_start() alone, without bringing up
 * networking -- do not move lwip_init()/tls_init() out of here again
 * without updating every test under tests/unit/ first. */
bool lwip_stack_init(void)
{
    lwip_sntp_clamp_rtc_floor(LWIP_MIN_PLAUSIBLE_CLOCK_UNIX);
    if (g_lwip_stack_started)
    {
        return true;
    }

    /* A program that died inside a Wi-Fi call leaves the request marked as
     * waiting, and every later call would return busy. Only on a fresh start:
     * a running stack can have a job on the coprocessor. */
    lwip_wifi_reset();

    lwip_app_config_load(&g_lwip_cfg);
    lwip_set_log_verbosity((lwip_log_verbosity_t)g_lwip_cfg.log_verbosity);

    g_lwip_start_error = 0;
    g_lwip_stopping = false;
    lwip_debug_set_fatal_cleanup(lwip_fatal_cleanup);
    eth_reset_shutdown();

#if NO_SYS
    sys_init();
#endif

    if (lwip_init() != ERR_OK)
    {
        g_lwip_start_error = 1;
        lwip_membuffers_release();
        return false;
    }

    /* Opt-in: spare user RAM is claimed only when the heap fills up. */
    mem_set_spill_provider(g_lwip_cfg.usermem_enabled ? lwip_usermem_spill : NULL);

    /* lwip_log_file_start() allocates its stage buffer via mem_malloc(), so
     * it must not run until lwip_init() has set up the custom allocator
     * pool -- calling it earlier dereferences an uninitialized pool. */
    if (g_lwip_cfg.file_log_enabled)
        lwip_log_file_start(g_lwip_cfg.log_archive_kb);

    if (g_lwip_cfg.tls_enabled && !tls_init())
        WARN(LWIP_E010A);

#if LWIP_NETIF_EXT_STATUS_CALLBACK
    netif_add_ext_callback(&g_socket_netif_callback, socket_netif_changed);
#endif
    g_lwip_stack_started = true;
    return true;
}

bool lwip_network_up(void)
{
    if (g_lwip_started)
    {
        return true;
    }

    if (!lwip_stack_init())
        return false;

    /* Before USB: starting the coprocessor can block for seconds, and once
     * usb_Init returns the other end expects its requests to be answered. */
    lwip_armaccel_open();

    /* USB init via usb_fn so the libload build resolves through
     * include_library '../usbdrvce/usbdrvce.asm' without a special case. If this
     * fails we must roll back lwip_init's side effects — leaving
     * timeouts / netifs alive after lwip_network_up returned false would
     * let the next start attempt see a half-initialized stack. */
    if (usb_fn.init(eth_usb_event_callback, NULL, &eth_device_descriptors, USB_DEFAULT_INIT_FLAGS))
    {
        g_lwip_start_error = 2;
        g_lwip_started = true; /* let cleanup do its full sweep */
        lwip_stack_cleanup();
        return false;
    }

    g_lwip_started = true;
    return true;
}

bool lwip_set_heap_size(size_t heap_bytes)
{
    if (!g_lwip_stack_started)
    {
        return false;
    }
    if (heap_bytes < LWIP_TLS_FLOOR_BYTES || !mem_set_max_heap(heap_bytes))
    {
        g_lwip_start_error = 3;
        return false;
    }
    return true;
}

uint8_t lwip_start_last_error(void)
{
    return g_lwip_start_error;
}

void lwip_stop(void)
{
    /* Never retain a callback into an application after its lwIP lifecycle. */
    lwip_set_tty(NULL);
    lwip_stack_cleanup();
}

void lwip_service_events(void)
{
    eth_service_usb();
    netif_poll_all();
    sys_check_timeouts();
    lwip_log_file_flush();
    if (!g_lwip_stopping)
    {
        if (g_services_dirty)
            services_dispatch();
        conn_connect_watchdog(sys_now());
        conn_registry_dispatch_events();
    }
}

uint32_t lwip_now_ms(void)
{
    return sys_now();
}

bool lwip_tls_rng_wait_for_ready(uint16_t security_strength, uint32_t timeout_ms)
{
    uint32_t start = sys_now();

    if (security_strength != TLS_RNG_STRENGTH_128 &&
        security_strength != TLS_RNG_STRENGTH_192)
    {
        return false;
    }

    while (tls_rng_available_strength() < security_strength)
    {
        tls_rng_state_t state = tls_rng_status();
        if (state == TLS_RNG_STOPPED || state == TLS_RNG_FAILED ||
            (uint32_t)(sys_now() - start) >= timeout_ms)
        {
            return false;
        }
        lwip_service_events();
    }
    return true;
}

/* ============================================================
 * Helpers
 * ============================================================ */

static lwip_error_t lwip_err_translate(err_t e)
{
    switch (e)
    {
    case ERR_OK:
        return LWIP_OK;
    case ERR_MEM:
    case ERR_BUF:
    case ERR_MEM_CONFIG_UNSET:
        return LWIP_ERR_MEM;
    case ERR_ARG:
    case ERR_VAL:
        return LWIP_ERR_ARG;
    case ERR_RTE:
    case ERR_IF:
        return LWIP_ERR_NETIF;
    case ERR_TIMEOUT:
    case ERR_ABRT:
    case ERR_CONN:
        return LWIP_ERR_CONNECT;
    case ERR_INPROGRESS:
    case ERR_WOULDBLOCK:
    case ERR_USE:
    case ERR_ALREADY:
    case ERR_ISCONN:
        return LWIP_ERR_STATE;
    case ERR_CLSD:
    case ERR_RST:
        return LWIP_ERR_CLOSED;
    default:
        return LWIP_ERR_INTERNAL;
    }
}

static bool netif_is_external_network(const struct netif *n)
{
    return n && ((n->flags & NETIF_FLAG_ETHERNET) != 0);
}

static bool netif_is_loop_network(const struct netif *n)
{
    return n && n->name[0] == 'l' && n->name[1] == 'o';
}

static struct netif *find_external_netif(void)
{
    struct netif *n = NULL;

    if (netif_is_external_network(netif_default))
    {
        return netif_default;
    }

    NETIF_FOREACH(n)
    {
        if (netif_is_external_network(n))
        {
            return n;
        }
    }

    return NULL;
}

static struct netif *find_loop_netif(void)
{
    struct netif *n = NULL;

    if (netif_is_loop_network(netif_default))
    {
        return netif_default;
    }

    NETIF_FOREACH(n)
    {
        if (netif_is_loop_network(n))
        {
            return n;
        }
    }

    return NULL;
}

static struct netif *socket_find_qualifying_netif(
    lwip_socket_bind_descriptor_t bind)
{
    switch (bind)
    {
    case LWIP_NETIF_EXT:
        return find_external_netif();
    case LWIP_NETIF_LOOP:
        return find_loop_netif();
    case LWIP_NETIF_ANY:
    default:
    {
        struct netif *n = find_external_netif();
        return n ? n : find_loop_netif();
    }
    }
}

static void conn_registry_add(struct lwip_socket *conn)
{
    if (!conn)
        return;
    for (struct lwip_socket *cur = g_conn_registry; cur; cur = cur->registry_next)
    {
        if (cur == conn)
            return;
    }
    conn->registry_next = g_conn_registry;
    g_conn_registry = conn;
}

static void conn_registry_remove(struct lwip_socket *conn)
{
    if (!conn)
        return;
    struct lwip_socket **slot = &g_conn_registry;
    while (*slot)
    {
        if (*slot == conn)
        {
            *slot = conn->registry_next;
            conn->registry_next = NULL;
            return;
        }
        slot = &(*slot)->registry_next;
    }
}

static void conn_event_enqueue(struct lwip_socket *conn,
                               conn_pending_event_t event,
                               lwip_error_t err)
{
    if (!conn || event > CONN_PENDING_ERROR)
    {
        return;
    }
    conn->pending_events |= SOCKET_EVT_BIT(event);
    if (err != LWIP_OK)
    {
        conn->pending_error = err;
    }
}

static void conn_error_enqueue(struct lwip_socket *conn,
                               lwip_socket_error_component_t component,
                               lwip_socket_error_operation_t operation,
                               int raw_error,
                               lwip_error_t err)
{
    if (!conn)
    {
        return;
    }
    conn->last_error = err;
    conn->pending_error_component = (uint16_t)component;
    conn->pending_error_operation = (uint16_t)operation;
    conn->pending_raw_error = raw_error;
    lwip_traceback_push_socket((uint16_t)component, (uint16_t)operation,
                               raw_error, (uint16_t)err,
                               (uint16_t)conn->status);
    conn_event_enqueue(conn, CONN_PENDING_ERROR, err);
}

static bool conn_event_pop(struct lwip_socket *conn,
                           conn_pending_event_t *event,
                           lwip_error_t *err)
{
    if (!conn || !conn->pending_events || !event || !err)
    {
        return false;
    }

    uint16_t bit = 1u; /* stepped, not 1u << i: that is a library call */
    for (uint8_t i = 0; i <= (uint8_t)CONN_PENDING_ERROR; i++, bit += bit)
    {
        if (conn->pending_events & bit)
        {
            conn->pending_events &= (uint16_t)~bit;
            *event = (conn_pending_event_t)i;
            *err = (i == (uint8_t)CONN_PENDING_ERROR) ?
                (conn->pending_error ? conn->pending_error : conn->last_error) :
                LWIP_OK;
            if (i == (uint8_t)CONN_PENDING_ERROR)
            {
                conn->pending_error = LWIP_OK;
            }
            return true;
        }
    }
    return false;
}

static bool conn_pending_is_state_event(conn_pending_event_t event)
{
    return event == CONN_PENDING_WAITING_SERVICES ||
           event == CONN_PENDING_RESOLVING ||
           event == CONN_PENDING_CONNECTING ||
           event == CONN_PENDING_CONNECTED ||
           event == CONN_PENDING_CLOSING ||
           event == CONN_PENDING_CLOSED ||
           event == CONN_PENDING_RESET;
}


static lwip_status_t conn_pending_status(conn_pending_event_t event,
                                         lwip_status_t fallback)
{
    switch (event)
    {
    case CONN_PENDING_WAITING_SERVICES:
        return LWIP_STATUS_WAITING_SERVICES;
    case CONN_PENDING_RESOLVING:
        return LWIP_STATUS_RESOLVING;
    case CONN_PENDING_CONNECTING:
        return LWIP_STATUS_CONNECTING;
    case CONN_PENDING_CONNECTED:
        return LWIP_STATUS_CONNECTED;
    case CONN_PENDING_CLOSING:
        return LWIP_STATUS_CLOSING;
    case CONN_PENDING_CLOSED:
        return LWIP_STATUS_CLOSED;
    case CONN_PENDING_RESET:
        return LWIP_STATUS_RESET;
    default:
        return fallback;
    }
}

static uint8_t conn_pending_io_flags(conn_pending_event_t event)
{
    switch (event)
    {
    case CONN_PENDING_READABLE:
        return LWIP_SOCKET_IO_READABLE;
    case CONN_PENDING_WRITABLE:
        return LWIP_SOCKET_IO_WRITABLE;
    case CONN_PENDING_POLL:
        return LWIP_SOCKET_IO_POLL;
    default:
        return 0;
    }
}

static lwip_socket_error_component_t conn_transport_component(
    const struct lwip_socket *conn)
{
    if (!conn)
    {
        return LWIP_SOCKET_ERR_COMP_SOCKET;
    }
    switch ((lwip_socket_type_t)conn->protocol)
    {
    case LWIP_SOCKET_TCP:
        return LWIP_SOCKET_ERR_COMP_TCP;
    case LWIP_SOCKET_UDP:
        return LWIP_SOCKET_ERR_COMP_UDP;
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        return LWIP_SOCKET_ERR_COMP_ALTCP;
    default:
        return LWIP_SOCKET_ERR_COMP_SOCKET;
    }
}

static void conn_dispatch_user_event(struct lwip_socket *conn,
                                     lwip_socket_event_type_t type,
                                     const void *data)
{
    if (!conn || !conn->on_event)
    {
        return;
    }
    uint8_t flag = (uint8_t)(1u << (uint8_t)type);
    if (conn->event_flags & flag)
    {
        conn->on_event(conn, type, data, conn->user_arg);
    }
}

static void conn_dispatch_one_event(struct lwip_socket *conn,
                                    conn_pending_event_t event,
                                    lwip_error_t err)
{
    if (!conn)
    {
        return;
    }

    if (event == CONN_PENDING_ERROR)
    {
        lwip_error_t e = err ? err : conn->last_error;
        lwip_socket_error_data.component = conn->pending_error_component;
        lwip_socket_error_data.operation = conn->pending_error_operation;
        lwip_socket_error_data.raw_error  = conn->pending_raw_error;
        lwip_socket_error_data.err        = e;
        lwip_socket_error_data.status     = conn->status;
        conn_dispatch_user_event(conn, LWIP_SOCKET_EV_ERROR,
                                 &lwip_socket_error_data);
    }
    else if (conn_pending_is_state_event(event))
    {
        lwip_status_t current = conn_pending_status(event, conn->status);
        lwip_socket_state_data.previous = conn->pending_state_previous;
        lwip_socket_state_data.current  = current;
        conn_dispatch_user_event(conn, LWIP_SOCKET_EV_STATE_CHANGE,
                                 &lwip_socket_state_data);
        conn->pending_state_previous = current;
    }
    else
    {
        uint8_t io_flags = conn_pending_io_flags(event);
        if (io_flags)
        {
            lwip_socket_io_data.flags    = io_flags;
            lwip_socket_io_data.readable = lwip_socket_available(conn);
            lwip_socket_io_data.written  = conn->last_sent_len;
            conn_dispatch_user_event(conn, LWIP_SOCKET_EV_IO,
                                     &lwip_socket_io_data);
        }
    }
}

static void conn_registry_dispatch_events(void)
{
    struct lwip_socket *conn = g_conn_registry;
    while (conn)
    {
        struct lwip_socket *next = conn->registry_next;
        conn_pending_event_t event;
        lwip_error_t err;
        if (conn_event_pop(conn, &event, &err))
        {
            conn_dispatch_one_event(conn, event, err);
        }
        conn = next;
    }
}

static bool conn_registry_is_tcp_like(const struct lwip_socket *conn)
{
    if (!conn)
        return false;
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        return true;
#endif
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        return true;
    default:
        return false;
    }
}

static void conn_registry_close_tcp_like(void)
{
    struct lwip_socket *conn = g_conn_registry;
    while (conn)
    {
        struct lwip_socket *next = conn->registry_next;
        if (conn_registry_is_tcp_like(conn))
        {
            (void)lwip_socket_close(conn);
            if (conn->status != LWIP_STATUS_CLOSED)
            {
                conn->status = LWIP_STATUS_CLOSING;
            }
        }
        conn = next;
    }
}

static void conn_registry_abort_tcp_like(void)
{
    struct lwip_socket *conn = g_conn_registry;
    while (conn)
    {
        struct lwip_socket *next = conn->registry_next;
        if (conn_registry_is_tcp_like(conn))
        {
            (void)lwip_socket_abort(conn);
        }
        conn = next;
    }
}

static void conn_registry_close_udp(void)
{
    struct lwip_socket *conn = g_conn_registry;
    while (conn)
    {
        struct lwip_socket *next = conn->registry_next;
        if ((lwip_socket_type_t)conn->protocol == LWIP_SOCKET_UDP)
        {
            (void)lwip_socket_close(conn);
        }
        conn = next;
    }
}

static lwip_error_t lwip_socket_set_pending_host(struct lwip_socket *conn, const char *host)
{
    if (conn->pending_host == host)
        return LWIP_OK;
    if (conn->pending_host)
        mem_free((void *)conn->pending_host);
    conn->pending_host = NULL;
    if (host)
    {
        char *copy = (char *)mem_malloc(strlen(host) + 1);
        if (!copy)
            return LWIP_ERR_MEM;
        strcpy(copy, host);
        conn->pending_host = copy;
    }
    return LWIP_OK;
}

static void conn_registry_mark_closed(lwip_error_t err)
{
    while (g_conn_registry)
    {
        struct lwip_socket *conn = g_conn_registry;
        conn_registry_remove(conn);
        lwip_socket_set_pending_host(conn, NULL);
        lwip_socket_detach_pcb_callbacks(conn);
        conn->pcb.tcp = NULL;
        if (conn->tls_conf)
        {
            altcp_tls_ce_free_config(conn->tls_conf);
            conn->tls_conf = NULL;
        }
        lwip_socket_rx_ring_destroy(conn);
        conn->status = LWIP_STATUS_CLOSED;
        conn->last_error = err;
    }
}

static void lwip_stop_pump_once(void)
{
    usb_fn.handle_events();
    netif_poll_all();
    sys_check_timeouts();
}

static bool lwip_stop_wait_for_tcp(uint32_t timeout_ms)
{
    uint32_t deadline = sys_now() + timeout_ms;
    while (lwip_teardown_tcp_pcbs_pending())
    {
        if ((int32_t)(sys_now() - deadline) >= 0)
        {
            return false;
        }
        lwip_stop_pump_once();
    }
    return true;
}

static lwip_error_t lwip_socket_rx_ring_create(struct lwip_socket *conn)
{
    if (!conn)
    {
        return LWIP_ERR_ARG;
    }
    if (conn->rx_ring)
    {
        return LWIP_OK;
    }

    size_t init = conn->rx_ring_init ? conn->rx_ring_init :
        LWIP_SOCKET_RX_RING_INIT_SIZE;
    size_t max = conn->rx_ring_max ? conn->rx_ring_max :
        LWIP_SOCKET_RX_RING_MAX_SIZE;
    if (init > max)
    {
        init = max;
    }
    if (init == 0)
    {
        init = LWIP_SOCKET_RX_RING_INIT_SIZE;
    }

    conn->rx_ring = mem_buffer_create(MEM_BUFFER_RING, init, max,
                                      LWIP_SOCKET_RX_RING_STEP_SIZE,
                                      BUFFER_SOCKET_RING);
    if (!conn->rx_ring)
    {
        ERROR_CODE(LWIP_E010B, init > 0xFFFF ? 0xFFFF : init);
        conn->last_error = LWIP_ERR_MEM;
        return LWIP_ERR_MEM;
    }
    mem_buffer_set_grow(conn->rx_ring, 75, LWIP_SOCKET_RX_RING_STEP_SIZE);
    mem_buffer_set_shrink(conn->rx_ring, 25, LWIP_SOCKET_RX_RING_STEP_SIZE);
    return LWIP_OK;
}

static void lwip_socket_rx_ring_destroy(struct lwip_socket *conn)
{
    if (conn && conn->rx_ring)
    {
        mem_buffer_destroy(conn->rx_ring);
        conn->rx_ring = NULL;
    }
    if (conn && conn->rx_pending)
    {
        pbuf_free(conn->rx_pending);
        conn->rx_pending = NULL;
    }
}

/* Move as much of rx_pending into rx_ring as currently fits. */
static void lwip_socket_rx_fill(struct lwip_socket *conn)
{
    while (conn->rx_pending && conn->rx_ring)
    {
        struct pbuf *q = conn->rx_pending;
        u16_t seg = q->len;
        size_t n = seg;
        if (n && !mem_buffer_reserve(conn->rx_ring, n))
        {
            n = mem_buffer_space(conn->rx_ring);
            if (n > seg)
            {
                n = seg;
            }
        }
        if (n && !mem_buffer_push(conn->rx_ring, (const uint8_t *)q->payload, n))
        {
            return;
        }
        if (n == 0 && seg != 0)
        {
            return; /* ring full until the app reads */
        }
        conn->rx_pending = pbuf_free_header(q, (u16_t)n);
        if (n < seg)
        {
            return;
        }
    }
}

/* Takes ownership of a received stream pbuf. Whatever does not fit in the
 * rx ring now waits in rx_pending, so a pbuf larger than the ring (a TLS
 * record or WebSocket message) is never refused back to the transport.
 * TCP flow control is unaffected: the window opens only as reads drain. */
static bool lwip_socket_take_stream(struct lwip_socket *conn, struct pbuf *p)
{
    if (lwip_socket_rx_ring_create(conn) != LWIP_OK)
    {
        ERROR(LWIP_E010C);
        return false;
    }
    if (conn->rx_pending)
    {
        pbuf_cat(conn->rx_pending, p);
    }
    else
    {
        conn->rx_pending = p;
    }
    lwip_socket_rx_fill(conn);
    return true;
}

static bool lwip_socket_buffer_pbuf(struct lwip_socket *conn, struct pbuf *p)
{
    if (!conn || !p)
    {
        return false;
    }
    if (lwip_socket_rx_ring_create(conn) != LWIP_OK)
    {
        ERROR(LWIP_E010D);
        return false;
    }
    bool framed = conn->protocol == LWIP_SOCKET_UDP;
    if (!mem_buffer_reserve(conn->rx_ring, p->tot_len + (framed ? 2u : 0u)))
    {
        return false;
    }
    if (framed)
    {
        uint8_t hdr[2] = {(uint8_t)p->tot_len, (uint8_t)(p->tot_len >> 8)};
        if (!mem_buffer_push(conn->rx_ring, hdr, sizeof(hdr)))
        {
            return false;
        }
    }

    for (struct pbuf *q = p; q; q = q->next)
    {
        if (q->len == 0)
        {
            continue;
        }
        if (!mem_buffer_push(conn->rx_ring,
                             (const uint8_t *)q->payload,
                             q->len))
        {
            ERROR_CODE(LWIP_E010E, q->len);
            conn->last_error = LWIP_ERR_MEM;
            return false;
        }
        if (q->tot_len == q->len)
        {
            break;
        }
    }
    return true;
}

/* Track DHCP state for waiters. DHCP is armed by external netifs on link-up,
 * not by socket creation/connect; conns only wait for it when requested. */
#if LWIP_DHCP
static bool dhcp_client_running(const struct netif *n)
{
    struct dhcp *dhcp = n ? netif_dhcp_data(n) : NULL;
    return dhcp && dhcp->state != DHCP_STATE_OFF;
}
#endif

/* A retained address is not proof that DHCP has finished acquiring a lease.
 * Static interfaces have no running DHCP client. BOUND, RENEWING and REBINDING
 * retain a valid lease, as defined by dhcp_supplied_address(). */
static bool netif_address_configuration_ready(const struct netif *n)
{
    if (!n || !netif_has_usable_ipv4(n))
        return false;
#if LWIP_DHCP
    if (dhcp_client_running(n) && !dhcp_supplied_address(n))
        return false;
#endif
    return true;
}

static void copy_ip4_octets(uint8_t out[4], const ip4_addr_t *addr)
{
    if (!out)
        return;
    if (!addr)
    {
        memset(out, 0, 4);
        return;
    }
    out[0] = ip4_addr1(addr);
    out[1] = ip4_addr2(addr);
    out[2] = ip4_addr3(addr);
    out[3] = ip4_addr4(addr);
}

bool lwip_default_netif_info(lwip_netif_info_t *info)
{
    if (!info)
    {
        return false;
    }

    memset(info, 0, sizeof(*info));

    struct netif *n = find_external_netif();
    if (!n)
    {
        return false;
    }

    info->has_netif = true;
    info->up = netif_is_up(n) != 0;
    info->link_up = netif_is_link_up(n) != 0;

#if LWIP_DHCP
    struct dhcp *dhcp = netif_dhcp_data(n);
    info->dhcp_running = dhcp && dhcp->state != DHCP_STATE_OFF;
    info->dhcp_state = dhcp ? dhcp->state : 0;
#endif

#if LWIP_IPV4
    const ip4_addr_t *ip = netif_ip4_addr(n);
    const ip4_addr_t *mask = netif_ip4_netmask(n);
    const ip4_addr_t *gw = netif_ip4_gw(n);
    info->has_ipv4 = ip && !ip4_addr_isany(ip) && !ip4_addr_isloopback(ip);
    info->has_ipv4_gateway = gw && !ip4_addr_isany(gw);
    copy_ip4_octets(info->ipv4_addr, ip);
    copy_ip4_octets(info->ipv4_netmask, mask);
    copy_ip4_octets(info->ipv4_gateway, gw);
#endif

    return true;
}

/* Explicit membuffer sweep, run during teardown AFTER USB is quiesced
 * (usb_Cleanup) so nothing can be mid-allocation. The driver RX rings are
 * freed by eth_finish_shutdown; this releases the remaining membuffers:
 *   - the TLS file-IO buffer (and other TLS-owned state) via tls_cleanup,
 *     which frees-and-NULLs g_tls_fileio_buffer.
 *   - every registered lwIP pool via mem_buffer_lwip_release_pools.
 * Each owner NULLs its buffer pointer as it frees it, so any later stray
 * reference sees NULL rather than a dangling pointer. */
static void lwip_membuffers_release(void)
{
    if (!g_lwip_started && !g_lwip_stopping)
    {
        return;
    }
#if LWIP_ALTCP_TLS
    if (g_lwip_cfg.tls_enabled)
        tls_cleanup();
#endif
    mem_buffer_lwip_release_pools();

    /* Safety net: force-free any mem_buffer still outstanding after every
     * subsystem above has had its chance to free its own. A non-zero
     * return means something leaked a ring/pool/file buffer -- logged by
     * mem_buffer_release_all_tracked itself. Without this, a leaked buffer
     * would silently survive into a subsequent lwip_start() in the same
     * process. */
    mem_buffer_release_all_tracked();
}

static void lwip_stack_teardown(void)
{
    if (!g_lwip_started && !g_lwip_stopping)
    {
        return;
    }

    STOP_TRACE("P0 enter");

    /* Reject new API work and make re-entry a no-op while this blocking
     * teardown pumps USB/timeouts to finish orderly TCP/TLS closes. */
    g_lwip_started = false;
    g_lwip_stopping = true;
    netif_service_requests_cancel_all(LWIP_NETIF_SERVICE_FAILED);

    /* ---- Phase A: wire-side close, USB still LIVE ------------------------
     * USB must stay up here so the FIN/ACK exchange (and a best-effort DHCP
     * RELEASE) can actually flow. This is the ONLY window where inbound frames
     * are delivered into the stack during teardown, and it is bounded by the
     * TCP-close wait. */
    STOP_TRACE("P1 closeTCP+FIN");
    conn_registry_close_tcp_like();
    lwip_teardown_begin_tcp_close();
    STOP_TRACE("P2 awaitTCP");
    if (!lwip_stop_wait_for_tcp(LWIP_STOP_TCP_CLOSE_TIMEOUT_MS))
    {
        STOP_TRACE("P2b abortTCP");
        conn_registry_abort_tcp_like();
        lwip_teardown_abort_tcp_pcbs();
    }
    lwip_teardown_abort_time_wait_pcbs();

#if LWIP_UDP
    sntp_stop();
#endif

    /* DHCP RELEASE is sent synchronously here (udp_sendto schedules the TX
     * while USB is still live); usb_Cleanup below cancels it if it hasn't
     * drained. RELEASE is best-effort politeness, so we do NOT spin a settle
     * pump for it — that pump was the re-entrancy window where a freshly
     * arrived frame got delivered into a half-torn-down stack and froze us. */
    struct netif *n = NULL;
    NETIF_FOREACH(n)
    {
#if LWIP_DHCP
        if (dhcp_client_running(n))
        {
            dhcp_release_and_stop(n);
        }
#endif
    }

    /* ---- Phase B: STOP USB FIRST ----------------------------------------
     * The FIN is ACK'd (or aborted) and the RELEASE is queued, so the moment
     * we no longer need the wire we cut it. eth_prepare_shutdown flags the
     * driver so the transfer-cancel callbacks usb_Cleanup fires bail out;
     * after usb_Cleanup returns NO inbound frame can ever be delivered again.
     * Everything below then runs against a fully quiescent stack — nothing can
     * race in via netif->input as we free. */
    STOP_TRACE("P3 ethPrepare");
    eth_prepare_shutdown();
    STOP_TRACE("P4 usbCleanup");
    usb_fn.cleanup();

    /* ---- Phase C: drain & free (USB silent) ------------------------------
     * Safe to free now: lwIP NULL-guards every pcb callback (TCP_EVENT_RECV/
     * ERR/SENT/POLL all test the fn pointer) and the teardown helpers detach
     * recv/errf before abort, so aborting/freeing a pcb fires nothing — even
     * the RST a tcp_abort would emit just no-ops out the dead linkoutput. */
    STOP_TRACE("P5 dispatchStop");
    lwip_dispatch_stop();
    STOP_TRACE("P6 freePCBs");
    conn_registry_close_udp();
    lwip_teardown_remove_non_tcp_pcbs();
    conn_registry_mark_closed(LWIP_ERR_CLOSED);

    STOP_TRACE("P7 netifsDown");
    NETIF_FOREACH(n)
    {
        netif_set_link_down(n);
        netif_set_down(n);
#if LWIP_DHCP
        dhcp_cleanup(n);
#endif
    }

    /* Do not close OS/file state owned by the consumer program. The
     * resident lwIP app runs inside that program's process context, so
     * teardown must only release lwIP-owned resources. */

    /* Release low -> high: driver RX rings + netifs (eth_finish_shutdown),
     * then remaining membuffers (TLS file-IO buffer, lwIP pools). Each owner
     * frees-and-NULLs its buffer so a stray future reference sees NULL. */
    STOP_TRACE("P8 ethFinish");
    eth_finish_shutdown();
    lwip_usb_callback_chain_clear();
#if LWIP_NETIF_EXT_STATUS_CALLBACK
    netif_remove_ext_callback(&g_socket_netif_callback);
#endif
    g_services_dirty = false;
    lwip_dispatch_set_period(LWIP_DISPATCH_CONN_SERVICES, 0);
    STOP_TRACE("P9 memRelease");
    lwip_membuffers_release();
    /* Return the spare user RAM, unless the app still holds a mem_request()
     * block in it; the OS then frees it when the program exits. */
    if (mem_detach_spill())
    {
        usermem_release(g_lwip_spill);
        g_lwip_spill = NULL;
    }
    mem_set_spill_provider(NULL);

    lwip_log_file_stop();
    STOP_TRACE("P10 complete");
    g_lwip_stopping = false;
    g_lwip_stack_started = false;
}

/* Every teardown (lwip_stop, a failed lwip_start, fatal cleanup) ends here,
 * whether or not the stack was running. tls_cleanup() only resets the crypto
 * guard when TLS is enabled, and lwIP crypto is also callable without a
 * running stack, so reset the guard unconditionally: it re-enables interrupts
 * even if some guarded call left them off. TI-OS needs them (keypad, APD,
 * clock) once the program exits. */
static void lwip_stack_cleanup(void)
{
    lwip_armaccel_close();
    lwip_stack_teardown();
    tls_crypto_guard_cleanup();
}

static void lwip_fatal_cleanup(void)
{
    lwip_stack_cleanup();
}

static lwip_error_t apply_service_flags(struct netif *n, uint8_t svc_flags)
{
    if (!n)
        return LWIP_OK;

#if LWIP_DHCP
    if ((svc_flags & LWIP_SOCKET_SVC_DHCP) &&
        netif_is_up(n) && netif_is_link_up(n) &&
        !dhcp_client_running(n))
    {
        err_t err = dhcp_start(n);
        if (err != ERR_OK)
        {
            return lwip_err_translate(err);
        }
    }
#endif

    /* DNS is initialized once by lwip_init(). Reinitializing here can
     * overwrite the server learned from DHCP with DNS_SERVER_ADDRESS. */

    if (svc_flags & LWIP_SOCKET_SVC_SNTP)
    {
        if (!netif_is_up(n) || !netif_is_link_up(n) ||
            !netif_address_configuration_ready(n) ||
            !netif_has_usable_gateway(n))
        {
            return LWIP_OK;
        }
        if (netif_is_external_network(n) && netif_default != n)
        {
            netif_set_default(n);
        }
#if LWIP_DHCP
        if ((svc_flags & LWIP_SOCKET_SVC_DHCP) &&
            (!dhcp_client_running(n) || !netif_has_usable_gateway(n)))
        {
            return LWIP_OK;
        }
#endif
#if LWIP_DNS
        /* Wait for DNS to be configured (populated by DHCP) before starting
         * SNTP — otherwise the NTP server name lookup fails silently. */
        if (!dns_has_configured_server())
        {
            return LWIP_OK;
        }
#endif
        if (!sntp_enabled())
        {
            sntp_servermode_dhcp(1);
            sntp_setoperatingmode(SNTP_OPMODE_POLL);
            sntp_init();
        }
    }

    return LWIP_OK;
}

static bool socket_addrinfo_valid(const lwip_socket_addrinfo_t *addrinfo)
{
    if (!addrinfo)
    {
        return true;
    }
    return !ip4_addr_isany_val(addrinfo->ip) &&
           !ip4_addr_isloopback(&addrinfo->ip) &&
           !ip4_addr_isany_val(addrinfo->netmask) &&
           !ip4_addr_isany_val(addrinfo->gateway);
}

static void socket_apply_addrinfo(struct netif *netif,
                                  const lwip_socket_addrinfo_t *addrinfo)
{
#if LWIP_IPV4
    if (netif && addrinfo)
    {
        netif_set_addr(netif, &addrinfo->ip, &addrinfo->netmask,
                       &addrinfo->gateway);
    }
#else
    (void)netif;
    (void)addrinfo;
#endif
}

/* Record the bind preference and static address without blocking. Resolve
 * an existing interface eagerly; services_dispatch resolves late registration
 * after the netif callback signals it to the event loop. */
static lwip_error_t socket_attach_netif(struct lwip_socket *conn,
                                        lwip_socket_bind_descriptor_t bind,
                                        const lwip_socket_addrinfo_t *addrinfo,
                                        uint32_t timeout_ms)
{
    struct netif *netif;

    (void)timeout_ms; /* now an async connect window, applied in connect() */
    if (!conn || !socket_addrinfo_valid(addrinfo))
    {
        return LWIP_ERR_ARG;
    }

    conn->bind_descriptor = (uint8_t)bind;
    conn->has_addrinfo = addrinfo != NULL;
    conn->static_applied = false;
    if (addrinfo)
    {
        conn->addrinfo = *addrinfo;
    }

    /* Best-effort eager resolution. Absence of a netif is not an error —
     * the async path retries. */
    netif = socket_find_qualifying_netif(bind);
    if (netif)
    {
        socket_bind_netif(conn, netif);
    }
    return LWIP_OK;
}

/* Bind a resolved netif onto the socket: apply the static IP (once) or kick
 * DHCP/DNS, promote an external netif to default, and record it. Shared by the
 * eager path in socket_attach_netif and the deferred retry in services_dispatch. */
static void socket_bind_netif(struct lwip_socket *conn, struct netif *netif)
{
    if (!conn || !netif)
    {
        return;
    }

    if (conn->bind_descriptor != LWIP_NETIF_LOOP &&
        !netif_is_loop_network(netif) &&
        conn->has_addrinfo && !conn->static_applied)
    {
#if LWIP_DHCP
        dhcp_release_and_stop(netif);
#endif
        socket_apply_addrinfo(netif, &conn->addrinfo);
        conn->static_applied = true;
    }

    conn->netif = netif;
    if (netif_is_external_network(netif))
    {
        netif_set_default(netif);
    }
}

lwip_error_t lwip_request_services(uint8_t flags, uint32_t timeout_ms)
{
    return lwip_netif_request_services(NULL, flags, timeout_ms, NULL, NULL);
}

static bool lwip_socket_services_timed_out(uint32_t now, uint32_t deadline)
{
    return (int32_t)(now - deadline) >= 0;
}

static void lwip_socket_fail(struct lwip_socket *conn, lwip_error_t err)
{
    if (!conn)
        return;
    ERROR_CODE(LWIP_E010F, err);
    lwip_socket_set_pending_host(conn, NULL);
    conn->connect_deadline = 0;
    conn->status = LWIP_STATUS_ERROR;
    conn->last_error = err;
    conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_NETIF,
                       LWIP_SOCKET_ERR_OP_CONNECT, (int)err, err);
}

void lwip_socket_netif_teardown_complete(const struct netif *netif)
{
    if (!netif)
        return;

    for (struct lwip_socket *conn = g_conn_registry; conn;
         conn = conn->registry_next)
    {
        if (conn->netif != netif)
            continue;

        conn->netif = NULL;
        conn->static_applied = false;

        /* tcp_abort() and the ALTCP error chain normally clear these first.
         * Any pointer still present for a transport that had started is now
         * stale (UDP and listeners have no error callback), so invalidate it
         * without dereferencing it. Pre-connect sockets retain their live PCB
         * so normal destroy can still release it. */
        bool transport_started =
            conn->status == LWIP_STATUS_CONNECTING ||
            conn->status == LWIP_STATUS_CONNECTED ||
            conn->status == LWIP_STATUS_CLOSING;
        if (transport_started || conn->is_listen)
        {
            conn->pcb.tcp = NULL;
        }

        if (conn->status == LWIP_STATUS_CLOSED ||
            conn->status == LWIP_STATUS_RESET ||
            conn->status == LWIP_STATUS_ERROR)
        {
            continue;
        }

        lwip_socket_set_pending_host(conn, NULL);
        conn->connect_deadline = 0;
        conn->status = LWIP_STATUS_ERROR;
        conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_NETIF,
                           transport_started ? LWIP_SOCKET_ERR_OP_RECV
                                             : LWIP_SOCKET_ERR_OP_CONNECT,
                           (int)ERR_IF, LWIP_ERR_NETIF);
    }
}

static bool netif_has_usable_ipv4(const struct netif *n)
{
#if LWIP_IPV4
    const ip4_addr_t *addr = n ? netif_ip4_addr(n) : NULL;
    return addr && !ip4_addr_isany(addr) && !ip4_addr_isloopback(addr);
#else
    (void)n;
    return true;
#endif
}

static bool netif_has_usable_gateway(const struct netif *n)
{
#if LWIP_IPV4
    const ip4_addr_t *gw = n ? netif_ip4_gw(n) : NULL;
    return gw && !ip4_addr_isany(gw);
#else
    (void)n;
    return true;
#endif
}

static bool host_requires_dns(const char *host)
{
    if (!host || !*host)
    {
        return false;
    }
    /* A NULL output makes lwIP's aton just validate the literal. */
    if (ip4addr_aton(host, NULL))
    {
        return false;
    }
#if LWIP_IPV6
    if (ip6addr_aton(host, NULL))
    {
        return false;
    }
#endif
    return true;
}

static bool dns_has_configured_server(void)
{
#if LWIP_DNS
    for (uint8_t i = 0; i < DNS_MAX_SERVERS; i++)
    {
        const ip_addr_t *server = dns_getserver(i);
        if (server && !ip_addr_isany(server))
        {
            return true;
        }
    }
#endif
    return false;
}

typedef struct
{
    bool active;
    struct netif *netif;
    uint8_t pending_flags; /* services not yet settled (UP/FAILED/TIMEOUT) */
    uint8_t ready_bitmap;  /* services confirmed UP so far on this request */
    uint32_t deadline;     /* 0 = no timeout */
    lwip_netif_service_cb cb;
    void *cb_data;
} lwip_netif_service_request_t;

static lwip_netif_service_request_t
    g_netif_service_requests[LWIP_NETIF_SERVICE_REQUEST_MAX];

#if LWIP_NETIF_EXT_STATUS_CALLBACK
/* These callbacks may run before a netif transition is complete. Only
 * invalidate cached pointers and schedule work; never connect or call apps
 * from inside netif_add/remove/set_addr. */
static void socket_netif_changed(struct netif *netif, netif_nsc_reason_t reason,
                                 const netif_ext_callback_args_t *args)
{
    (void)args;
    if (reason & LWIP_NSC_NETIF_REMOVED)
    {
        for (struct lwip_socket *c = g_conn_registry; c; c = c->registry_next)
        {
            if (c->netif == netif)
            {
                c->netif = NULL;
                c->static_applied = false;
            }
        }
        for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
        {
            if (g_netif_service_requests[i].netif == netif)
                g_netif_service_requests[i].netif = NULL;
        }
    }
    g_services_dirty = true;
}
#endif

static uint8_t socket_required_services(const struct lwip_socket *conn,
                                         const char *host)
{
    if (conn->bind_descriptor == LWIP_NETIF_LOOP ||
        netif_is_loop_network(conn->netif))
        return 0;
    uint8_t flags = conn->has_addrinfo ? 0 : LWIP_SOCKET_SVC_DHCP;
    if (host_requires_dns(host))
        flags |= LWIP_SOCKET_SVC_DNS;
    if (conn->protocol == LWIP_SOCKET_ALTCP_TLS ||
        conn->protocol == LWIP_SOCKET_ALTCP_WSS)
        flags |= LWIP_SOCKET_SVC_SNTP;
    return flags;
}

static bool socket_uses_tls(const struct lwip_socket *conn)
{
    return conn != NULL &&
           (conn->protocol == LWIP_SOCKET_ALTCP_TLS ||
            conn->protocol == LWIP_SOCKET_ALTCP_WSS);
}

static bool socket_network_ready(const struct lwip_socket *conn, uint8_t flags)
{
    if (socket_uses_tls(conn) &&
        tls_rng_available_strength() < TLS_RNG_STRENGTH_128)
        return false;
    return conn->netif && netif_is_up(conn->netif) &&
           netif_is_link_up(conn->netif) &&
           (netif_is_loop_network(conn->netif) ||
            netif_address_configuration_ready(conn->netif)) &&
           lwip_are_services_ready(conn->netif, flags);
}

static bool netif_service_base_ready(const struct netif *netif)
{
    return netif &&
           netif_is_up(netif) &&
           netif_is_link_up(netif);
}

static bool netif_service_ready(struct netif *netif, uint8_t service_id)
{
    if (!netif_service_base_ready(netif))
    {
        return false;
    }

    switch (service_id)
    {
    case LWIP_SOCKET_SVC_DHCP:
#if LWIP_DHCP
        return dhcp_client_running(netif) &&
               dhcp_supplied_address(netif) &&
               netif_has_usable_ipv4(netif);
#else
        return netif_has_usable_ipv4(netif);
#endif
    case LWIP_SOCKET_SVC_DNS:
#if LWIP_DNS
        return netif_address_configuration_ready(netif) && dns_has_configured_server();
#else
        return true;
#endif
    case LWIP_SOCKET_SVC_SNTP:
        /* The SNTP module is compiled under LWIP_UDP, not LWIP_SNTP. */
#if LWIP_UDP
        return netif_address_configuration_ready(netif) &&
               netif_has_usable_gateway(netif) &&
               sntp_enabled() != 0 &&
               lwip_sntp_time_was_set();
#else
        return false;
#endif
    default:
        return false;
    }
}

static void netif_service_emit(lwip_netif_service_request_t *req,
                               struct netif *netif,
                               uint8_t service_id,
                               lwip_netif_service_status_t status)
{
    if (req && req->cb)
    {
        lwip_netif_service_event_t ev = {
            .service_id  = service_id,
            .status      = status,
            .ready_bitmap = req->ready_bitmap,
        };
        req->cb(netif, &ev, req->cb_data);
    }
}

static bool netif_service_requests_active(void)
{
    for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
    {
        if (g_netif_service_requests[i].active)
        {
            return true;
        }
    }
    return false;
}

static void netif_service_requests_cancel_all(lwip_netif_service_status_t status)
{
    (void)status;
    for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
    {
        lwip_netif_service_request_t *req = &g_netif_service_requests[i];
        if (!req->active)
        {
            continue;
        }

        req->active = false;
        req->pending_flags = 0;
        req->netif = NULL;
        req->cb = NULL;
        req->cb_data = NULL;
    }
}

static void netif_service_request_cancel_by_arg(void *arg)
{
    for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
    {
        lwip_netif_service_request_t *req = &g_netif_service_requests[i];
        if (req->active && req->cb_data == arg)
        {
            req->active        = false;
            req->pending_flags = 0;
            req->netif         = NULL;
            req->cb            = NULL;
            req->cb_data       = NULL;
        }
    }
}

/* Check and settle one service bit. Returns true if the bit was settled
 * (either UP or timed-out) and callers should emit + clear it. */
static void netif_service_settle_bit(lwip_netif_service_request_t *req,
                                     struct netif *netif,
                                     uint8_t svc_id,
                                     bool timed_out)
{
    if (!(req->pending_flags & svc_id))
        return;

    if (netif_service_ready(netif, svc_id))
    {
        req->pending_flags &= (uint8_t)~svc_id;
        req->ready_bitmap  |= svc_id;
        netif_service_emit(req, netif, svc_id, LWIP_NETIF_SERVICE_UP);
    }
    else if (timed_out)
    {
        req->pending_flags &= (uint8_t)~svc_id;
        netif_service_emit(req, netif, svc_id, LWIP_NETIF_SERVICE_TIMEOUT);
    }
}

static void netif_services_dispatch(uint32_t now)
{
    for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
    {
        lwip_netif_service_request_t *req = &g_netif_service_requests[i];
        if (!req->active)
            continue;

        struct netif *netif = req->netif ? req->netif : find_external_netif();
        uint8_t pending = req->pending_flags;
        lwip_error_t svc_err = apply_service_flags(netif, pending);

        if (svc_err != LWIP_OK)
        {
            req->active = false;
            req->pending_flags = 0;
            if (pending & LWIP_SOCKET_SVC_DHCP)
                netif_service_emit(req, netif, LWIP_SOCKET_SVC_DHCP,
                                   LWIP_NETIF_SERVICE_FAILED);
            if (pending & LWIP_SOCKET_SVC_DNS)
                netif_service_emit(req, netif, LWIP_SOCKET_SVC_DNS,
                                   LWIP_NETIF_SERVICE_FAILED);
            if (pending & LWIP_SOCKET_SVC_SNTP)
                netif_service_emit(req, netif, LWIP_SOCKET_SVC_SNTP,
                                   LWIP_NETIF_SERVICE_FAILED);
            continue;
        }

        /* deadline == 0 means no timeout was requested. */
        bool timed_out = req->deadline && lwip_socket_services_timed_out(now, req->deadline);

        netif_service_settle_bit(req, netif, LWIP_SOCKET_SVC_DHCP, timed_out);
        netif_service_settle_bit(req, netif, LWIP_SOCKET_SVC_DNS,  timed_out);
        netif_service_settle_bit(req, netif, LWIP_SOCKET_SVC_SNTP, timed_out);

        if (req->pending_flags == 0)
            req->active = false;
    }
}

lwip_error_t lwip_netif_request_services(struct netif *netif,
                                         uint8_t flags,
                                         uint32_t timeout_ms,
                                         lwip_netif_service_cb cb,
                                         void *cb_data)
{
    flags &= (LWIP_SOCKET_SVC_DHCP | LWIP_SOCKET_SVC_DNS | LWIP_SOCKET_SVC_SNTP);
    if (!flags)
        return LWIP_ERR_ARG;
    if (!g_lwip_started || g_lwip_stopping)
        return LWIP_ERR_STATE;

    struct netif *target = netif ? netif : find_external_netif();
    lwip_error_t err = apply_service_flags(target, flags);
    if (err != LWIP_OK)
        return err;

    uint32_t deadline = timeout_ms ? sys_now() + timeout_ms : 0;

    /* Merge into existing request for the same netif/cb/arg triple. */
    for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
    {
        lwip_netif_service_request_t *req = &g_netif_service_requests[i];
        if (req->active && req->netif == netif && req->cb == cb &&
            req->cb_data == cb_data)
        {
            req->pending_flags |= flags;
            req->deadline = deadline;
            services_arm();
            return LWIP_OK;
        }
    }

    for (uint8_t i = 0; i < LWIP_NETIF_SERVICE_REQUEST_MAX; i++)
    {
        lwip_netif_service_request_t *req = &g_netif_service_requests[i];
        if (!req->active)
        {
            req->active       = true;
            req->netif        = netif;
            req->pending_flags = flags;
            req->ready_bitmap  = 0;
            req->deadline      = deadline;
            req->cb            = cb;
            req->cb_data       = cb_data;
            services_arm();
            return LWIP_OK;
        }
    }

    return LWIP_ERR_MEM;
}

bool lwip_are_services_ready(struct netif *netif, uint8_t flags)
{
    struct netif *target = netif ? netif : find_external_netif();
    if (!target)
        return false;
    flags &= (LWIP_SOCKET_SVC_DHCP | LWIP_SOCKET_SVC_DNS | LWIP_SOCKET_SVC_SNTP);
    if (!flags)
        return true;
    if (flags & LWIP_SOCKET_SVC_DHCP)
    {
        if (!netif_service_ready(target, LWIP_SOCKET_SVC_DHCP))
            return false;
    }
    if (flags & LWIP_SOCKET_SVC_DNS)
    {
        if (!netif_service_ready(target, LWIP_SOCKET_SVC_DNS))
            return false;
    }
    if (flags & LWIP_SOCKET_SVC_SNTP)
    {
        if (!netif_service_ready(target, LWIP_SOCKET_SVC_SNTP))
            return false;
    }
    return true;
}

static bool conn_registry_has_waiting_services(void)
{
    for (struct lwip_socket *c = g_conn_registry; c; c = c->registry_next)
    {
        if (c->status == LWIP_STATUS_WAITING_SERVICES)
            return true;
    }
    return false;
}

/* Poll all WAITING_SERVICES sockets: advance to connect_now when all required
 * services are ready, or fail them if their deadline has passed. */
static void conn_waiting_services_poll(uint32_t now)
{
    struct lwip_socket *conn = g_conn_registry;
    while (conn)
    {
        struct lwip_socket *next = conn->registry_next;

        if (conn->status != LWIP_STATUS_WAITING_SERVICES)
        {
            conn = next;
            continue;
        }

        if (socket_uses_tls(conn) && tls_rng_status() == TLS_RNG_FAILED)
        {
            lwip_socket_set_pending_host(conn, NULL);
            conn->pending_svc_flags = 0;
            conn->pending_port = 0;
            conn->connect_deadline = 0;
            conn->status = LWIP_STATUS_ERROR;
            conn->last_error = LWIP_ERR_CONNECT;
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TLS,
                               LWIP_SOCKET_ERR_OP_TLS_INIT,
                               (int)tls_rng_last_failure(),
                               LWIP_ERR_CONNECT);
            conn = next;
            continue;
        }

        if (conn->connect_deadline &&
            lwip_socket_services_timed_out(now, conn->connect_deadline))
        {
            lwip_socket_set_pending_host(conn, NULL);
            conn->pending_svc_flags = 0;
            conn->pending_port      = 0;
            conn->connect_deadline  = 0;
            lwip_socket_fail(conn, LWIP_ERR_SERVICES);
            conn = next;
            continue;
        }

        /* Re-resolve netif each tick in case USB enumerated after connect(). */
        if (!conn->netif)
        {
            struct netif *netif = socket_find_qualifying_netif(
                (lwip_socket_bind_descriptor_t)conn->bind_descriptor);
            if (netif)
                socket_bind_netif(conn, netif);
        }

        conn->pending_svc_flags = socket_required_services(conn, conn->pending_host);
        if (!socket_network_ready(conn, conn->pending_svc_flags))
        {
            /* Keep apply_service_flags firing each tick now that we have a netif. */
            if (conn->netif)
            {
                lwip_error_t err = apply_service_flags(conn->netif, conn->pending_svc_flags);
                if (err != LWIP_OK)
                {
                    lwip_socket_set_pending_host(conn, NULL);
                    conn->pending_svc_flags = 0;
                    conn->pending_port = 0;
                    conn->connect_deadline = 0;
                    lwip_socket_fail(conn, err);
                }
            }
            conn = next;
            continue;
        }

        /* All services ready — advance to connect. */
        const char *host = conn->pending_host;
        uint16_t    port = conn->pending_port;
        conn->pending_svc_flags = 0;
        conn->pending_port      = 0;
        conn->connect_deadline  = 0;
        conn->pending_host      = NULL; /* connect_now re-stores via set_pending_host */

        lwip_socket_connect_now(conn, host, port);

        if (host)
            mem_free((void *)host);

        conn = next;
    }
}

static void services_dispatch(void)
{
    g_services_dirty = false;
    if (g_lwip_stopping)
        return;
    /* Resolve idle sockets too, so get_netif reflects late enumeration. */
    for (struct lwip_socket *c = g_conn_registry; c; c = c->registry_next)
    {
        if (!c->netif && (c->status == LWIP_STATUS_INIT ||
                         c->status == LWIP_STATUS_WAITING_SERVICES))
        {
            struct netif *n = socket_find_qualifying_netif(
                (lwip_socket_bind_descriptor_t)c->bind_descriptor);
            if (n)
                socket_bind_netif(c, n);
        }
    }
    bool svc_active    = netif_service_requests_active();
    bool sockets_wait  = conn_registry_has_waiting_services();

    if (!svc_active && !sockets_wait)
    {
        lwip_dispatch_set_period(LWIP_DISPATCH_CONN_SERVICES, 0);
        return;
    }

    uint32_t now = sys_now();
    if (svc_active)
        netif_services_dispatch(now);
    if (sockets_wait)
        conn_waiting_services_poll(now);

    if (!netif_service_requests_active() && !conn_registry_has_waiting_services())
        lwip_dispatch_set_period(LWIP_DISPATCH_CONN_SERVICES, 0);
}

static void services_arm(void)
{
    /* 100 ms cadence: fast enough that the app sees CONNECTING soon
     * after DHCP completes, slow enough not to dominate CPU. */
    lwip_dispatch_attach(LWIP_DISPATCH_CONN_SERVICES, services_dispatch);
    if (!lwip_dispatch_get_period(LWIP_DISPATCH_CONN_SERVICES))
        lwip_dispatch_set_period(LWIP_DISPATCH_CONN_SERVICES,
                                 lwip_dispatch_period_from_ms(100));
    g_services_dirty = true;
    lwip_dispatch_start();
}

/* ============================================================
 * Connect/handshake inactivity watchdog
 *
 * A socket in RESOLVING / CONNECTING is failed only after
 * `connect_window` ms in which *that socket* made no progress. Once the
 * socket is CONNECTED the watchdog stops: an idle established session is
 * normal (an IRC client can go minutes between server PINGs, issue #113),
 * and a peer that really vanished is caught by TCP's own retransmit give-up
 * and keepalive. Progress is
 * this socket's own traffic: received and acknowledged bytes, a completed
 * connect, a completed lookup, or an application write (see
 * conn_note_activity). Interface-wide line activity deliberately does not
 * count — unrelated traffic (another socket, ARP, broadcasts, DHCP renewals)
 * must not keep a silent or hung socket alive (issue #93). This replaces the
 * old fixed wall-clock services deadline and also covers the post-resolve
 * phases the deadline never watched.
 * ============================================================ */

static uint32_t conn_window_ms(const struct lwip_socket *conn)
{
    if (conn && conn->connect_timeout_ms)
    {
        return conn->connect_timeout_ms;
    }
    return 30000u; /* 30 s default inactivity window */
}

/* Note progress on this socket only. The inactivity deadline is extended by
 * this socket's own traffic, never by unrelated frames on the wire (see
 * conn_connect_watchdog). */
static void conn_note_activity(struct lwip_socket *conn)
{
    if (conn)
        conn->last_activity_ms = sys_now();
}


/* Returns true for any socket state that the inactivity watchdog should
 * monitor.  WAITING_SERVICES is excluded: services may take a while and
 * the connect_deadline for that phase is managed by conn_waiting_services_poll,
 * not here.  CONNECTED is excluded: see the block comment above. */
static bool conn_has_inactivity_timeout(const struct lwip_socket *conn)
{
    if (!conn || !conn->connect_timeout_ms)
        return false;
    return conn->status == LWIP_STATUS_RESOLVING  ||
           conn->status == LWIP_STATUS_CONNECTING;
}


/* Fail a socket that went quiet mid-connect. Aborts the underlying
 * connecting pcb so SYN/handshake retransmits stop, but leaves the handle in
 * the registry (status ERROR) so the queued ERROR event still reaches the app;
 * the app then destroys it. */
static void conn_connect_fail_timeout(struct lwip_socket *conn)
{
    if (!conn)
    {
        return;
    }
    lwip_socket_set_pending_host(conn, NULL);
    conn->connect_deadline = 0;
    lwip_socket_detach_pcb_callbacks(conn);
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp)
        {
            struct tcp_pcb *pcb = conn->pcb.tcp;
            conn->pcb.tcp = NULL;
            /* ERROR_AUDIT: connect timeout is reported after transport cleanup. */
            tcp_abort(pcb);
        }
        break;
#endif
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
        {
            struct altcp_pcb *pcb = conn->pcb.altcp;
            conn->pcb.altcp = NULL;
            /* ERROR_AUDIT: connect timeout is reported after transport cleanup. */
            altcp_abort(pcb);
        }
        if (conn->tls_conf)
        {
            altcp_tls_ce_free_config(conn->tls_conf);
            conn->tls_conf = NULL;
        }
        if (conn->ws_conf)
        {
            altcp_ws_free_config(conn->ws_conf);
            conn->ws_conf = NULL;
        }
        break;
    default:
        break;
    }
    conn->status = LWIP_STATUS_ERROR;
    conn->last_error = LWIP_ERR_CONNECT;
    ERROR_CODE(LWIP_E0110, LWIP_ERR_CONNECT);
    conn_error_enqueue(conn, conn_transport_component(conn),
                       LWIP_SOCKET_ERR_OP_CONNECT, (int)ERR_TIMEOUT,
                       LWIP_ERR_CONNECT);
}

static void conn_connect_watchdog(uint32_t now)
{
    struct lwip_socket *conn = g_conn_registry;

    while (conn)
    {
        struct lwip_socket *next = conn->registry_next;
        uint32_t activity = conn->last_activity_ms;

        if (!conn_has_inactivity_timeout(conn))
        {
            /* No timeout configured or not in a monitored state: disarm and
             * keep activity snapshot current for the next connect attempt. */
            if (conn->status != LWIP_STATUS_WAITING_SERVICES)
                conn->connect_deadline = 0;
            conn->activity_seen = activity;
            conn = next;
            continue;
        }

        if (conn->connect_deadline == 0)
        {
            /* Just entered a monitored state — arm a fresh idle window. */
            conn->connect_deadline = now + conn_window_ms(conn);
            conn->activity_seen = activity;
        }
        else if (activity != conn->activity_seen)
        {
            /* This socket made progress since last tick: push the deadline
             * forward. Frames belonging to other sockets, ARP, broadcasts and
             * DHCP renewals deliberately do not count. */
            conn->activity_seen = activity;
            conn->connect_deadline = now + conn_window_ms(conn);
        }
        else if (lwip_socket_services_timed_out(now, conn->connect_deadline))
        {
            conn_connect_fail_timeout(conn);
        }

        conn = next;
    }
}

/* ============================================================
 * Callback bridges: lower-level pcb → user-facing lwip_socket cb.
 *
 * One set per protocol. Each shim:
 *   - looks up the owning lwip_socket via the pcb's arg slot,
 *   - updates conn->status,
 *   - re-dispatches to the registered user callback (if any).
 * ============================================================ */

/* --- altcp (covers ALTCP and ALTCP_TLS) --- */

static err_t conn_altcp_recv_cb(void *arg, struct altcp_pcb *pcb,
                                struct pbuf *p, err_t err)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (!c)
    {
        if (p)
            pbuf_free(p);
        return ERR_OK;
    }
    if (g_lwip_stopping)
    {
        if (p)
            pbuf_free(p);
        else
            c->status = LWIP_STATUS_CLOSED;
        return ERR_OK;
    }
    if (err != ERR_OK)
    {
        c->status = LWIP_STATUS_ERROR;
        c->last_error = lwip_err_translate(err);
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_ALTCP,
                           LWIP_SOCKET_ERR_OP_RECV, (int)err,
                           c->last_error);
        if (p)
            pbuf_free(p);
        return ERR_OK;
    }
    if (p == NULL)
    {
        c->status = LWIP_STATUS_CLOSED;
        conn_event_enqueue(c, CONN_PENDING_CLOSED, LWIP_OK);
        return ERR_OK;
    }
    if (!lwip_socket_take_stream(c, p))
    {
        return ERR_MEM;
    }
    conn_event_enqueue(c, CONN_PENDING_READABLE, LWIP_OK);
    return ERR_OK;
}

static err_t conn_altcp_sent_cb(void *arg, struct altcp_pcb *pcb, u16_t len)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (g_lwip_stopping)
        return ERR_OK;
    if (c)
    {
        c->last_sent_len = (uint16_t)len;
        conn_event_enqueue(c, CONN_PENDING_WRITABLE, LWIP_OK);
    }
    if (c && c->aborting)
        /* ERROR_AUDIT: propagate caller-requested socket abort. */
        return ERR_ABRT;
    return ERR_OK;
}

static err_t conn_altcp_poll_cb(void *arg, struct altcp_pcb *pcb)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    if (g_lwip_stopping)
        return ERR_OK;
    if (c)
        conn_event_enqueue(c, CONN_PENDING_POLL, LWIP_OK);
    if (c && c->aborting)
        /* ERROR_AUDIT: propagate caller-requested socket abort. */
        return ERR_ABRT;
    return ERR_OK;
}

static void conn_altcp_err_cb(void *arg, err_t err)
{
    struct lwip_socket *c = (struct lwip_socket *)arg;
    if (!c)
        return;
    /* Distinguish a peer RST (clean reset) from a stack abort/error so the
     * app can tell "remote end hung up abruptly" from "something broke". */
    if (err == ERR_RST)
    {
        c->status = LWIP_STATUS_RESET;
        c->last_error = LWIP_ERR_CLOSED;
    }
    else
    {
        c->status = LWIP_STATUS_ERROR;
        c->last_error = lwip_err_translate(err);
    }
    ERROR_CODE(LWIP_E0111, c->last_error);
    c->pcb.altcp = NULL; /* lower layer freed the pcb */
    if (g_lwip_stopping)
        return;
    if (err == ERR_RST)
    {
        conn_event_enqueue(c, CONN_PENDING_RESET, LWIP_OK);
    }
    else
    {
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_ALTCP,
                           LWIP_SOCKET_ERR_OP_RECV, (int)err, c->last_error);
    }
}

static err_t conn_altcp_connected_cb(void *arg, struct altcp_pcb *pcb, err_t err)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (!c)
        return ERR_OK;
    if (g_lwip_stopping)
        return ERR_OK;
    if (err != ERR_OK)
    {
        c->status = LWIP_STATUS_ERROR;
        c->last_error = lwip_err_translate(err);
        ERROR_CODE(LWIP_E0112, c->last_error);
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_ALTCP,
                           LWIP_SOCKET_ERR_OP_CONNECT, (int)err,
                           c->last_error);
        return ERR_OK;
    }
    c->status = LWIP_STATUS_CONNECTED;
    STATE_CHG(c, LWIP_STATE_CONN_ESTABLISHED);
    conn_event_enqueue(c, CONN_PENDING_CONNECTED, LWIP_OK);
    if (c->aborting)
        /* ERROR_AUDIT: propagate caller-requested socket abort. */
        return ERR_ABRT;
    return ERR_OK;
}

/* --- UDP --- */

static void conn_udp_recv_cb(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                             const ip_addr_t *addr, u16_t port)
{
    (void)pcb;
    (void)addr;
    (void)port;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (!c)
    {
        if (p)
            pbuf_free(p);
        return;
    }
    if (g_lwip_stopping)
    {
        if (p)
            pbuf_free(p);
        return;
    }
    if (p)
    {
        if (lwip_socket_buffer_pbuf(c, p))
        {
            conn_event_enqueue(c, CONN_PENDING_READABLE, LWIP_OK);
        }
        else
        {
            conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_MEM,
                               LWIP_SOCKET_ERR_OP_RECV, (int)ERR_MEM,
                               LWIP_ERR_MEM);
        }
        pbuf_free(p);
    }
}

/* --- raw TCP --- */

#if LWIP_TCP
static err_t conn_tcp_recv_cb(void *arg, struct tcp_pcb *pcb,
                              struct pbuf *p, err_t err)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (!c)
    {
        if (p)
            pbuf_free(p);
        return ERR_OK;
    }
    if (g_lwip_stopping)
    {
        if (p)
            pbuf_free(p);
        else
            c->status = LWIP_STATUS_CLOSED;
        return ERR_OK;
    }
    if (err != ERR_OK)
    {
        c->status = LWIP_STATUS_ERROR;
        c->last_error = lwip_err_translate(err);
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_TCP,
                           LWIP_SOCKET_ERR_OP_RECV, (int)err,
                           c->last_error);
        if (p)
            pbuf_free(p);
        return ERR_OK;
    }
    if (p == NULL)
    {
        c->status = LWIP_STATUS_CLOSED;
        conn_event_enqueue(c, CONN_PENDING_CLOSED, LWIP_OK);
        return ERR_OK;
    }
    if (!lwip_socket_take_stream(c, p))
    {
        return ERR_MEM;
    }
    conn_event_enqueue(c, CONN_PENDING_READABLE, LWIP_OK);
    return ERR_OK;
}

static err_t conn_tcp_sent_cb(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (g_lwip_stopping)
        return ERR_OK;
    if (c)
    {
        c->last_sent_len = (uint16_t)len;
        conn_event_enqueue(c, CONN_PENDING_WRITABLE, LWIP_OK);
    }
    if (c && c->aborting)
        /* ERROR_AUDIT: propagate caller-requested socket abort. */
        return ERR_ABRT;
    return ERR_OK;
}

static err_t conn_tcp_poll_cb(void *arg, struct tcp_pcb *pcb)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    if (g_lwip_stopping)
        return ERR_OK;
    if (c)
        conn_event_enqueue(c, CONN_PENDING_POLL, LWIP_OK);
    if (c && c->aborting)
        /* ERROR_AUDIT: propagate caller-requested socket abort. */
        return ERR_ABRT;
    return ERR_OK;
}

static void conn_tcp_err_cb(void *arg, err_t err)
{
    struct lwip_socket *c = (struct lwip_socket *)arg;
    if (!c)
        return;
    if (err == ERR_RST)
    {
        c->status = LWIP_STATUS_RESET;
        c->last_error = LWIP_ERR_CLOSED;
    }
    else
    {
        c->status = LWIP_STATUS_ERROR;
        c->last_error = lwip_err_translate(err);
    }
    ERROR_CODE(LWIP_E0113, c->last_error);
    c->pcb.tcp = NULL;
    if (g_lwip_stopping)
        return;
    if (err == ERR_RST)
        conn_event_enqueue(c, CONN_PENDING_RESET, LWIP_OK);
    else
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_TCP,
                           LWIP_SOCKET_ERR_OP_RECV, (int)err, c->last_error);
}

static err_t conn_tcp_connected_cb(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)pcb;
    struct lwip_socket *c = (struct lwip_socket *)arg;
    conn_note_activity(c);
    if (!c)
        return ERR_OK;
    if (g_lwip_stopping)
        return ERR_OK;
    if (err != ERR_OK)
    {
        c->status = LWIP_STATUS_ERROR;
        c->last_error = lwip_err_translate(err);
        ERROR_CODE(LWIP_E0114, c->last_error);
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_TCP,
                           LWIP_SOCKET_ERR_OP_CONNECT, (int)err,
                           c->last_error);
        return ERR_OK;
    }
    c->status = LWIP_STATUS_CONNECTED;
    STATE_CHG(c, LWIP_STATE_CONN_ESTABLISHED);
    conn_event_enqueue(c, CONN_PENDING_CONNECTED, LWIP_OK);
    if (c->aborting)
        /* ERROR_AUDIT: propagate caller-requested socket abort. */
        return ERR_ABRT;
    return ERR_OK;
}
#endif /* LWIP_TCP */

static err_t socket_altcp_accept_cb(void *arg, struct altcp_pcb *newpcb, err_t err);
#if LWIP_TCP
static err_t socket_tcp_accept_cb(void *arg, struct tcp_pcb *newpcb, err_t err);
#endif

/* Re-bind the underlying pcb's callbacks to our shim functions. Called
 * from create() and again from set_poll() when the interval changes. */
static void rebind_pcb_callbacks(struct lwip_socket *c)
{
    if (!c)
        return;
    switch ((lwip_socket_type_t)c->protocol)
    {
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (c->pcb.altcp)
        {
            altcp_arg(c->pcb.altcp, c);
            if (c->is_listen)
            {
                altcp_accept(c->pcb.altcp, socket_altcp_accept_cb);
            }
            else
            {
                altcp_recv(c->pcb.altcp, conn_altcp_recv_cb);
                altcp_sent(c->pcb.altcp, conn_altcp_sent_cb);
                altcp_err(c->pcb.altcp, conn_altcp_err_cb);
                altcp_poll(c->pcb.altcp, conn_altcp_poll_cb, 4);
            }
        }
        break;
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (c->pcb.tcp)
        {
            tcp_arg(c->pcb.tcp, c);
            if (c->is_listen)
            {
                tcp_accept(c->pcb.tcp, socket_tcp_accept_cb);
            }
            else
            {
                tcp_recv(c->pcb.tcp, conn_tcp_recv_cb);
                tcp_sent(c->pcb.tcp, conn_tcp_sent_cb);
                tcp_err(c->pcb.tcp, conn_tcp_err_cb);
                tcp_poll(c->pcb.tcp, conn_tcp_poll_cb, 4);
            }
        }
        break;
#endif
    case LWIP_SOCKET_UDP:
        if (c->pcb.udp)
        {
            udp_recv(c->pcb.udp, conn_udp_recv_cb, c);
        }
        break;
    default:
        break;
    }
}

/* ============================================================
 * Lifecycle: create / destroy
 * ============================================================ */

struct lwip_socket *lwip_socket_create(lwip_socket_type_t type,
                                       lwip_socket_bind_descriptor_t bind,
                                       const lwip_socket_addrinfo_t *addrinfo,
                                       uint32_t timeout_ms)
{
    return lwip_socket_create_ex(type, bind, addrinfo, timeout_ms,
                                 LWIP_SOCKET_RX_RING_MAX_SIZE);
}

struct lwip_socket *lwip_socket_create_ex(lwip_socket_type_t protocol,
                                          lwip_socket_bind_descriptor_t bind,
                                          const lwip_socket_addrinfo_t *addrinfo,
                                          uint32_t timeout_ms,
                                          size_t rx_ring_max)
{
    lwip_error_t attach_err;

    if (!g_lwip_started || g_lwip_stopping)
        return NULL;
    if (bind != LWIP_NETIF_ANY &&
        bind != LWIP_NETIF_LOOP &&
        bind != LWIP_NETIF_EXT)
    {
        return NULL;
    }

    struct lwip_socket *conn = mem_malloc(sizeof(*conn));
    if (!conn)
        return NULL;
    memset(conn, 0, sizeof(*conn));
    conn->status = LWIP_STATUS_INIT;
    conn->protocol = (uint8_t)protocol;
    conn->connect_timeout_ms = timeout_ms;
    conn->rx_ring_init = LWIP_SOCKET_RX_RING_INIT_SIZE;
    conn->rx_ring_max = rx_ring_max ? rx_ring_max : LWIP_SOCKET_RX_RING_MAX_SIZE;

    attach_err = socket_attach_netif(conn, bind, addrinfo, timeout_ms);
    if (attach_err != LWIP_OK)
    {
        mem_free(conn);
        return NULL;
    }

    if (lwip_socket_rx_ring_create(conn) != LWIP_OK)
    {
        ERROR(LWIP_E0115);
        mem_free(conn);
        return NULL;
    }

    switch (protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        conn->pcb.tcp = tcp_new();
        if (!conn->pcb.tcp)
            goto fail_mem;
        break;
#endif
    case LWIP_SOCKET_UDP:
        conn->pcb.udp = udp_new();
        if (!conn->pcb.udp)
            goto fail_mem;
        break;
    case LWIP_SOCKET_ALTCP:
        conn->pcb.altcp = altcp_new(NULL); /* default = altcp_tcp */
        if (!conn->pcb.altcp)
            goto fail_mem;
        break;
    case LWIP_SOCKET_ALTCP_TLS:
        /* tls_init() now runs eagerly in lwip_stack_init() (called from
         * lwip_start()); this is a defensive fallback only (tls_init()
         * gates on tls_ctx.initialized, so it's re-call-safe and a no-op
         * if already initialized there). Refuse outright if the wizard
         * has TLS disabled. */
        if (!g_lwip_cfg.tls_enabled ||
            (!tls_ctx.initialized && !tls_init()))
        {
            lwip_socket_rx_ring_destroy(conn);
            mem_free(conn);
            return NULL;
        }
        /* TLS config is built in lwip_socket_connect once we know the host
         * (needed for SNI). The pcb is allocated then too. */
        conn->tls_conf = NULL;
        conn->pcb.altcp = NULL;
        break;
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        /* ws_conf and pcb are created at connect() once the host/path are known. */
        conn->ws_conf    = NULL;
        conn->tls_conf   = NULL;
        conn->pcb.altcp  = NULL;
        break;
    default:
        lwip_socket_rx_ring_destroy(conn);
        mem_free(conn);
        return NULL;
    }

    rebind_pcb_callbacks(conn);
    conn_registry_add(conn);

    /* Prewarm interface services without starting DHCP on static/loopback
     * sockets. Destination DNS requirements are known at connect time. */
    uint8_t svc = socket_required_services(conn, NULL);
    if (svc)
        lwip_netif_request_services(conn->netif, svc, 0, NULL, NULL);
    g_services_dirty = true;

    return conn;

fail_mem:
    ERROR(LWIP_E0116);
    lwip_socket_rx_ring_destroy(conn);
    mem_free(conn);
    return NULL;
}

lwip_error_t lwip_socket_set_tls_cert(struct lwip_socket *socket,
                                      const char *privkey_appvar,
                                      const char *chain_appvar)
{
    if (!socket || socket->protocol != (uint8_t)LWIP_SOCKET_ALTCP_TLS)
        return LWIP_ERR_ARG;
    if (!privkey_appvar || !chain_appvar ||
        privkey_appvar[0] == '\0' || chain_appvar[0] == '\0')
        return LWIP_ERR_ARG;
    if (strlen(privkey_appvar) > 8 || strlen(chain_appvar) > 8)
        return LWIP_ERR_ARG;
    if (socket->status != LWIP_STATUS_INIT)
        return LWIP_ERR_STATE;
    strncpy(socket->tls_key_appvar,  privkey_appvar, 8);
    socket->tls_key_appvar[8]  = '\0';
    strncpy(socket->tls_cert_appvar, chain_appvar, 8);
    socket->tls_cert_appvar[8] = '\0';
    return LWIP_OK;
}

lwip_error_t lwip_socket_set_tls_psk(struct lwip_socket *socket,
                                     const uint8_t psk[32],
                                     const uint8_t *identity,
                                     size_t identity_len)
{
    if (!socket || socket->protocol != (uint8_t)LWIP_SOCKET_ALTCP_TLS)
        return LWIP_ERR_ARG;
    if (!psk || !identity || identity_len == 0 ||
        identity_len > TLS_PSK_IDENTITY_MAX_LEN)
        return LWIP_ERR_ARG;
    if (socket->status != LWIP_STATUS_INIT)
        return LWIP_ERR_STATE;
    memcpy(socket->tls_psk, psk, 32);
    memcpy(socket->tls_psk_identity, identity, identity_len);
    socket->tls_psk_identity_len = identity_len;
    return LWIP_OK;
}

lwip_error_t lwip_socket_set_proxy(struct lwip_socket *socket, const char *host,
                                   uint16_t port, const char *user, const char *pass)
{
    struct lwip_socket_proxy *px;
    size_t hlen;
    size_t ulen = 0;
    size_t plen = 0;
    bool auth = user && user[0];

    /* Validate everything before touching the socket, so a failed call
     * leaves any earlier proxy setting exactly as it was. */
    if (!socket || socket->protocol != (uint8_t)LWIP_SOCKET_ALTCP_TLS)
        return LWIP_ERR_ARG;
    if (!host || !port || (hlen = strlen(host)) == 0 || hlen >= LWIP_PROXY_HOST_MAX)
        return LWIP_ERR_ARG;
    if (auth)
    {
        ulen = strlen(user);
        plen = pass ? strlen(pass) : 0;
        if (ulen + 1 + plen > LWIP_PROXY_CRED_MAX)
            return LWIP_ERR_ARG;
    }
    if (socket->status != LWIP_STATUS_INIT)
        return LWIP_ERR_STATE;
    px = socket->proxy;
    if (!px)
    {
        px = (struct lwip_socket_proxy *)mem_malloc(sizeof(*px));
        if (!px)
            return LWIP_ERR_MEM;
        socket->proxy = px;
    }
    tls_secure_memzero(px, sizeof(*px));
    memcpy(px->host, host, hlen + 1);
    px->conf.proxy_port = port;
    px->conf.target_host = px->target;
    if (auth)
    {
        char cred[LWIP_PROXY_CRED_MAX + 1];
        size_t encoded;

        memcpy(cred, user, ulen);
        cred[ulen] = ':';
        if (plen)
            memcpy(cred + ulen + 1, pass, plen);
        encoded = tls_base64_encode((const uint8_t *)cred, ulen + 1 + plen,
                                    (uint8_t *)px->auth, sizeof(px->auth) - 1);
        tls_secure_memzero(cred, sizeof(cred));
        if (encoded == 0)
        {
            /* Cannot happen with auth[] sized for LWIP_PROXY_CRED_MAX, but
             * never leave a proxy configured without the credentials the
             * caller asked for. */
            tls_secure_memzero(px, sizeof(*px));
            mem_free(px);
            socket->proxy = NULL;
            return LWIP_ERR_ARG;
        }
        px->conf.auth_b64 = px->auth;
    }
    return LWIP_OK;
}

/* Detach the conn shim from every callback slot on the underlying
 * pcb. After this the pcb may still emit events (a deferred recv after
 * tcp_close, the err cb after abort, etc.) but they'll go to NULL and
 * be swallowed by lwIP instead of dereferencing into a freed conn. */
static void lwip_socket_detach_pcb_callbacks(struct lwip_socket *conn)
{
    if (!conn)
        return;
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp)
        {
            tcp_arg(conn->pcb.tcp, NULL);
            if (conn->is_listen)
            {
                tcp_accept(conn->pcb.tcp, NULL);
            }
            else
            {
                /* tcp_recv/sent/err/poll are only valid on connected PCBs,
                 * not on the listen PCB produced by tcp_listen(). */
                tcp_recv(conn->pcb.tcp, NULL);
                tcp_sent(conn->pcb.tcp, NULL);
                tcp_err(conn->pcb.tcp, NULL);
                tcp_poll(conn->pcb.tcp, NULL, conn->pcb.tcp->pollinterval);
            }
        }
        break;
#endif
    case LWIP_SOCKET_UDP:
        if (conn->pcb.udp)
        {
            udp_recv(conn->pcb.udp, NULL, NULL);
        }
        break;
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
        {
            altcp_arg(conn->pcb.altcp, NULL);
            if (conn->is_listen)
            {
                /* ALTCP poll setters ultimately call tcp_poll(), which is
                 * invalid for the underlying LISTEN PCB. */
                altcp_accept(conn->pcb.altcp, NULL);
            }
            else
            {
                altcp_recv(conn->pcb.altcp, NULL);
                altcp_sent(conn->pcb.altcp, NULL);
                altcp_err(conn->pcb.altcp, NULL);
                altcp_poll(conn->pcb.altcp, NULL, conn->pcb.altcp->pollinterval);
            }
        }
        break;
    default:
        break;
    }
}

lwip_error_t lwip_socket_destroy(struct lwip_socket *conn)
{
    if (!conn)
        return LWIP_ERR_ARG;
    conn_registry_remove(conn);
    if (conn->status == LWIP_STATUS_WAITING_SERVICES)
        netif_service_request_cancel_by_arg(conn);
    /* Drain any queued-but-not-yet-accepted peer sockets on a listener. */
    while (conn->accept_queue)
    {
        struct lwip_socket *q = conn->accept_queue;
        conn->accept_queue = q->accept_next;
        conn_registry_remove(q);
        if (q->protocol == LWIP_SOCKET_TCP && q->pcb.tcp)
        {
            tcp_arg(q->pcb.tcp, NULL);
            /* ERROR_AUDIT: destroy-owned queued peer cleanup. */
            tcp_abort(q->pcb.tcp);
        }
        else if ((q->protocol == LWIP_SOCKET_ALTCP ||
                  q->protocol == LWIP_SOCKET_ALTCP_TLS ||
                  q->protocol == LWIP_SOCKET_ALTCP_WS ||
                  q->protocol == LWIP_SOCKET_ALTCP_WSS) && q->pcb.altcp)
        {
            altcp_arg(q->pcb.altcp, NULL);
            /* ERROR_AUDIT: destroy-owned queued ALTCP peer cleanup. */
            altcp_abort(q->pcb.altcp);
        }
        lwip_socket_rx_ring_destroy(q);
        mem_free(q);
    }
    lwip_socket_set_pending_host(conn, NULL);
    /* Destruction is not graceful close. lwip_socket_close() owns orderly
     * FIN shutdown; destroy must leave no live pcb that can outlast this
     * transparent handle. Detach first so abort-side callbacks cannot
     * dereference the about-to-be-zeroed conn. */
    lwip_socket_detach_pcb_callbacks(conn);
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp)
        {
            if (conn->is_listen)
                tcp_close(conn->pcb.tcp);  /* listen PCB — tcp_abort is invalid */
            else
                /* ERROR_AUDIT: explicit socket destruction cleanup. */
                tcp_abort(conn->pcb.tcp);
        }
        break;
#endif
    case LWIP_SOCKET_UDP:
        if (conn->pcb.udp)
            udp_remove(conn->pcb.udp);
        break;
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
        {
            /* ERROR_AUDIT: explicit socket destruction cleanup. */
            altcp_abort(conn->pcb.altcp);
        }
        if (conn->tls_conf)
        {
            altcp_tls_ce_free_config(conn->tls_conf);
        }
        if (conn->ws_conf)
        {
            altcp_ws_free_config(conn->ws_conf);
            conn->ws_conf = NULL;
        }
        if (conn->proxy)
        {
            /* auth holds the base64 proxy credentials. */
            tls_secure_memzero(conn->proxy, sizeof(*conn->proxy));
            mem_free(conn->proxy);
            conn->proxy = NULL;
        }
        break;
    default:
        break;
    }
    lwip_socket_rx_ring_destroy(conn);
    mem_free(conn);
    return LWIP_OK;
}

/* ============================================================
 * Connect (with DNS-or-IP resolution)
 * ============================================================ */

/* Issue the transport-level connect once we have a final ip_addr. Returns
 * lwip_err_t so the caller can roll status/error back on failure. */
static err_t start_transport_connect(struct lwip_socket *c)
{
    STATE_CHG(c, LWIP_STATE_CONN_CONNECTING);

    switch ((lwip_socket_type_t)c->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        tcp_bind_netif(c->pcb.tcp, c->netif);
        return tcp_connect(c->pcb.tcp, &c->remote_ip, c->remote_port,
                           conn_tcp_connected_cb);
#endif
    case LWIP_SOCKET_UDP:
    {
        udp_bind_netif(c->pcb.udp, c->netif);
        err_t e = udp_connect(c->pcb.udp, &c->remote_ip, c->remote_port);
        if (e == ERR_OK)
        {
            c->status = LWIP_STATUS_CONNECTED;
            conn_event_enqueue(c, CONN_PENDING_CONNECTED, LWIP_OK);
        }
        return e;
    }
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
    {
        struct altcp_pcb *leaf = c->pcb.altcp;
        while (leaf && leaf->inner_conn)
        {
            leaf = leaf->inner_conn;
        }
        if (leaf && leaf->state && c->netif)
        {
            tcp_bind_netif((struct tcp_pcb *)leaf->state, c->netif);
        }
        if (c->proxy)
        {
            /* remote_ip is the proxy's address (see connect_now). */
            ip_addr_copy(c->proxy->conf.proxy_addr, c->remote_ip);
        }
        return altcp_connect(c->pcb.altcp, &c->remote_ip, c->remote_port,
                             conn_altcp_connected_cb);
    }
    default:
        return ERR_VAL;
    }
}

#if LWIP_DNS
static void conn_dns_found_cb(const char *name, const ip_addr_t *ipaddr,
                              void *callback_arg)
{
    (void)name;
    struct lwip_socket *c = (struct lwip_socket *)callback_arg;
    conn_note_activity(c);
    if (!c)
        return;
    /* The lookup may complete after the inactivity watchdog already failed and
     * aborted this conn (status != RESOLVING, pcb torn down). Acting on it then
     * would re-enter connect on a dead pcb — drop the stale result. */
    if (c->status != LWIP_STATUS_RESOLVING)
    {
        return;
    }
    if (!ipaddr)
    {
        lwip_socket_set_pending_host(c, NULL);
        c->connect_deadline = 0;
        c->status = LWIP_STATUS_ERROR;
        c->last_error = LWIP_ERR_DNS;
        ERROR_CODE(LWIP_E0117, c->last_error);
        conn_error_enqueue(c, LWIP_SOCKET_ERR_COMP_DNS,
                           LWIP_SOCKET_ERR_OP_DNS_LOOKUP, (int)ERR_VAL,
                           LWIP_ERR_DNS);
        return;
    }
    c->remote_ip = *ipaddr;
    c->status = LWIP_STATUS_CONNECTING;
    conn_event_enqueue(c, CONN_PENDING_CONNECTING, LWIP_OK);

    err_t err = start_transport_connect(c);
    if (err != ERR_OK)
    {
        lwip_error_t mapped = lwip_err_translate(err);
        lwip_socket_set_pending_host(c, NULL);
        c->connect_deadline = 0;
        c->status = LWIP_STATUS_ERROR;
        c->last_error = mapped;
        ERROR_CODE(LWIP_E0118, c->last_error);
        conn_error_enqueue(c, conn_transport_component(c),
                           LWIP_SOCKET_ERR_OP_CONNECT, (int)err,
                           c->last_error);
        return;
    }
    lwip_socket_set_pending_host(c, NULL);
    c->connect_deadline = 0;
}
#endif /* LWIP_DNS */

/* Internal: do the actual connect (literal-IP fast path / DNS / TLS
 * setup). Both the public entry point and the services dispatcher
 * call into this once the netif is ready. */
static lwip_error_t lwip_socket_connect_now(struct lwip_socket *conn,
                                          const char *host,
                                          uint16_t port)
{
    conn->remote_port = port;

    /* ALTCP_TLS connects need a TLS config and a wrapped pcb. We defer
     * both until connect() so the SNI hostname is in hand. */
    if (conn->protocol == LWIP_SOCKET_ALTCP_TLS && conn->pcb.altcp == NULL)
    {
        if (conn->tls_key_appvar[0] != '\0')
        {
            conn->tls_conf = altcp_tls_ce_create_config_cert_client(
                host, conn->tls_key_appvar, conn->tls_cert_appvar);
        }
        else if (conn->tls_psk_identity_len > 0)
        {
            struct tls_psk_identity *id = (struct tls_psk_identity *)mem_malloc(sizeof(*id));
            if (id)
            {
                memset(id, 0, sizeof(*id));
                size_t copy = conn->tls_psk_identity_len;
                if (copy > sizeof(id->identity))
                    copy = sizeof(id->identity);
                memcpy(id->identity, conn->tls_psk_identity, copy);
                id->identity_len = copy;
                conn->tls_conf = altcp_tls_ce_create_config_psk_client(
                    conn->tls_psk, id);
                mem_free(id);
            }
            else
            {
                conn->tls_conf = NULL;
            }
        }
        else
        {
            conn->tls_conf = altcp_tls_ce_create_config_client_ecdhe(host);
        }
        if (!conn->tls_conf)
        {
            conn->status = LWIP_STATUS_ERROR;
            conn->last_error = LWIP_ERR_MEM;
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TLS,
                               LWIP_SOCKET_ERR_OP_TLS_CONFIG, (int)ERR_MEM,
                               LWIP_ERR_MEM);
            return LWIP_ERR_MEM;
        }
        if (conn->proxy)
        {
            /* TLS inside a CONNECT tunnel: tls -> proxyconnect -> tcp. TLS
             * (SNI, certificate) still checks the connect() host. */
            struct altcp_pcb *tunnel;
            size_t tlen = strlen(host);

            if (tlen >= sizeof(conn->proxy->target))
                tlen = sizeof(conn->proxy->target) - 1;
            memcpy(conn->proxy->target, host, tlen);
            conn->proxy->target[tlen] = '\0';
            /* Revocation (OCSP) lookups for this connection use the proxy
             * too (altcp_tls_ocsp.c). */
            conn->tls_conf->proxy = &conn->proxy->conf;
            tunnel = altcp_proxyconnect_new_tcp(&conn->proxy->conf, IPADDR_TYPE_V4);
            conn->pcb.altcp = tunnel ? altcp_tls_ce_wrap(conn->tls_conf, tunnel) : NULL;
            if (!conn->pcb.altcp && tunnel)
                altcp_close(tunnel);
        }
        else
        {
            conn->pcb.altcp = altcp_tls_ce_new(conn->tls_conf, IPADDR_TYPE_V4);
        }
        if (!conn->pcb.altcp)
        {
            altcp_tls_ce_free_config(conn->tls_conf);
            conn->tls_conf = NULL;
            conn->status = LWIP_STATUS_ERROR;
            conn->last_error = LWIP_ERR_MEM;
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TLS,
                               LWIP_SOCKET_ERR_OP_CREATE, (int)ERR_MEM,
                               LWIP_ERR_MEM);
            return LWIP_ERR_MEM;
        }
        rebind_pcb_callbacks(conn);
    }

    /* WS/WSS: build ws_conf + pcb now that host and path are known. */
    if ((conn->protocol == LWIP_SOCKET_ALTCP_WS ||
         conn->protocol == LWIP_SOCKET_ALTCP_WSS) &&
        conn->pcb.altcp == NULL)
    {
        altcp_ws_config_t *old_conf = conn->ws_conf;

        /* ws_conf created by the socket layer is the app's — rebuild it with
         * the resolved host so the HTTP Host header is correct. */
        conn->ws_conf = altcp_ws_create_config(host,
                                               old_conf ? old_conf->path : "/",
                                               old_conf ? old_conf->subprotocol : NULL);
        if (old_conf)
            altcp_ws_free_config(old_conf);
        if (!conn->ws_conf)
        {
            conn->status     = LWIP_STATUS_ERROR;
            conn->last_error = LWIP_ERR_MEM;
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_ALTCP,
                               LWIP_SOCKET_ERR_OP_CREATE, (int)ERR_MEM,
                               LWIP_ERR_MEM);
            return LWIP_ERR_MEM;
        }

        if (conn->protocol == LWIP_SOCKET_ALTCP_WSS)
        {
            if (!g_lwip_cfg.tls_enabled ||
                (!tls_ctx.initialized && !tls_init()))
            {
                altcp_ws_free_config(conn->ws_conf);
                conn->ws_conf    = NULL;
                conn->status     = LWIP_STATUS_ERROR;
                conn->last_error = LWIP_ERR_MEM;
                conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TLS,
                                   LWIP_SOCKET_ERR_OP_TLS_INIT, (int)ERR_MEM,
                                   LWIP_ERR_MEM);
                return LWIP_ERR_MEM;
            }
            conn->tls_conf = altcp_tls_ce_create_config_client_ecdhe(host);
            if (!conn->tls_conf)
            {
                altcp_ws_free_config(conn->ws_conf);
                conn->ws_conf    = NULL;
                conn->status     = LWIP_STATUS_ERROR;
                conn->last_error = LWIP_ERR_MEM;
                conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TLS,
                                   LWIP_SOCKET_ERR_OP_TLS_CONFIG, (int)ERR_MEM,
                                   LWIP_ERR_MEM);
                return LWIP_ERR_MEM;
            }
            conn->pcb.altcp = altcp_ws_new_tls(conn->ws_conf, conn->tls_conf,
                                               IPADDR_TYPE_V4);
        }
        else
        {
            conn->pcb.altcp = altcp_ws_new(conn->ws_conf, IPADDR_TYPE_V4);
        }

        if (!conn->pcb.altcp)
        {
            if (conn->tls_conf)
            {
                altcp_tls_ce_free_config(conn->tls_conf);
                conn->tls_conf = NULL;
            }
            altcp_ws_free_config(conn->ws_conf);
            conn->ws_conf    = NULL;
            conn->status     = LWIP_STATUS_ERROR;
            conn->last_error = LWIP_ERR_MEM;
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_ALTCP,
                               LWIP_SOCKET_ERR_OP_CREATE, (int)ERR_MEM,
                               LWIP_ERR_MEM);
            return LWIP_ERR_MEM;
        }
        rebind_pcb_callbacks(conn);
    }

    if (conn->protocol == LWIP_SOCKET_ALTCP_TLS ||
        conn->protocol == LWIP_SOCKET_ALTCP_WSS)
        sys_restart_timeouts();

    /* Through a proxy, the name to resolve and connect to is the proxy's;
     * the target goes in the CONNECT request (remote_port stays its port). */
    if (conn->proxy && conn->protocol == LWIP_SOCKET_ALTCP_TLS)
        host = conn->proxy->host;

    /* IPv4 / IPv6 literal short-circuits DNS. Try v4 first because it
     * fails fast on anything containing ':'; v6 succeeds on either
     * '::1'-style or v4-mapped forms. */
    if (ip4addr_aton(host, ip_2_ip4(&conn->remote_ip)))
    {
        IP_SET_TYPE_VAL(conn->remote_ip, IPADDR_TYPE_V4);
        conn->status = LWIP_STATUS_CONNECTING;
        conn_event_enqueue(conn, CONN_PENDING_CONNECTING, LWIP_OK);
        err_t err = start_transport_connect(conn);
        if (err != ERR_OK)
        {
            conn->status = LWIP_STATUS_ERROR;
            conn->last_error = lwip_err_translate(err);
            ERROR_CODE(LWIP_E0119, conn->last_error);
            conn_error_enqueue(conn, conn_transport_component(conn),
                               LWIP_SOCKET_ERR_OP_CONNECT, (int)err,
                               conn->last_error);
            return conn->last_error;
        }
        lwip_socket_set_pending_host(conn, NULL);
        conn->connect_deadline = 0;
        return LWIP_OK;
    }
#if LWIP_IPV6
    if (ip6addr_aton(host, ip_2_ip6(&conn->remote_ip)))
    {
        IP_SET_TYPE_VAL(conn->remote_ip, IPADDR_TYPE_V6);
        conn->status = LWIP_STATUS_CONNECTING;
        conn_event_enqueue(conn, CONN_PENDING_CONNECTING, LWIP_OK);
        err_t err = start_transport_connect(conn);
        if (err != ERR_OK)
        {
            conn->status = LWIP_STATUS_ERROR;
            conn->last_error = lwip_err_translate(err);
            ERROR_CODE(LWIP_E011A, conn->last_error);
            conn_error_enqueue(conn, conn_transport_component(conn),
                               LWIP_SOCKET_ERR_OP_CONNECT, (int)err,
                               conn->last_error);
            return conn->last_error;
        }
        lwip_socket_set_pending_host(conn, NULL);
        conn->connect_deadline = 0;
        return LWIP_OK;
    }
#endif

#if LWIP_DNS
    lwip_error_t host_err = lwip_socket_set_pending_host(conn, host);
    if (host_err != LWIP_OK)
        return host_err;

    conn->status = LWIP_STATUS_RESOLVING;
    conn_event_enqueue(conn, CONN_PENDING_RESOLVING, LWIP_OK);
    err_t derr = dns_gethostbyname(conn->pending_host, &conn->remote_ip,
                                   conn_dns_found_cb, conn);
    if (derr == ERR_OK)
    {
        /* Cached hit — drive the next stage synchronously. conn_dns_found_cb
         * may itself fail (e.g. tcp_connect() returning ERR_MEM) and set
         * conn->status/last_error accordingly; surface that. */
        conn_dns_found_cb(host, &conn->remote_ip, conn);
        if (conn->status == LWIP_STATUS_ERROR)
        {
            return conn->last_error;
        }
        return LWIP_OK;
    }
    if (derr == ERR_INPROGRESS)
    {
        return LWIP_OK; /* async — caller polls status */
    }
    lwip_socket_set_pending_host(conn, NULL);
    conn->connect_deadline = 0;
    conn->status = LWIP_STATUS_ERROR;
    conn->last_error = LWIP_ERR_DNS;
    ERROR_CODE(LWIP_E011B, conn->last_error);
    conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_DNS,
                       LWIP_SOCKET_ERR_OP_DNS_LOOKUP, (int)derr,
                       LWIP_ERR_DNS);
    return LWIP_ERR_DNS;
#else
    conn->pending_host = NULL;
    conn->connect_deadline = 0;
    conn->status = LWIP_STATUS_ERROR;
    conn->last_error = LWIP_ERR_DNS;
    ERROR_CODE(LWIP_E011C, conn->last_error);
    conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_DNS,
                       LWIP_SOCKET_ERR_OP_DNS_LOOKUP, (int)ERR_VAL,
                       LWIP_ERR_DNS);
    return LWIP_ERR_DNS;
#endif
}

lwip_error_t lwip_socket_connect(struct lwip_socket *conn,
                               const char *host,
                               uint16_t port)
{
    if (!conn || !host)
        return LWIP_ERR_ARG;
    if (conn->status == LWIP_STATUS_CONNECTED ||
        conn->status == LWIP_STATUS_CONNECTING ||
        conn->status == LWIP_STATUS_RESOLVING  ||
        conn->status == LWIP_STATUS_WAITING_SERVICES)
    {
        return LWIP_ERR_STATE;
    }

    /* Resolve the netif if create() ran before USB enumerated. */
    if (!conn->netif)
    {
        struct netif *netif = socket_find_qualifying_netif(
            (lwip_socket_bind_descriptor_t)conn->bind_descriptor);
        if (netif)
            socket_bind_netif(conn, netif);
    }

    uint8_t svc = socket_required_services(conn, host);
    if (!socket_network_ready(conn, svc))
    {
        lwip_error_t herr = lwip_socket_set_pending_host(conn, host);
        if (herr != LWIP_OK)
            return herr;
        conn->pending_port = port;
        conn->pending_svc_flags = svc;
        conn->connect_deadline = sys_now() + conn_window_ms(conn);
        conn->status = LWIP_STATUS_WAITING_SERVICES;
        conn_event_enqueue(conn, CONN_PENDING_WAITING_SERVICES, LWIP_OK);
        /* The socket owns this wait. Do not allocate an unbounded,
         * anonymous service request that outlives a cancelled connection. */
        services_arm();
        return LWIP_OK;
    }

    return lwip_socket_connect_now(conn, host, port);
}

/* ============================================================
 * Server: listen / accept
 * ============================================================ */

/* Internal tcp_accept callback: allocate a peer socket, wire its rx ring and
 * callbacks, set it CONNECTED, and enqueue it on the listener's accept_queue.
 * The peer socket is heap-allocated here; ownership transfers to the app when
 * it calls lwip_socket_accept(). */
static err_t socket_altcp_accept_cb(void *arg, struct altcp_pcb *newpcb, err_t err)
{
    struct lwip_socket *listener = (struct lwip_socket *)arg;

    if (err != ERR_OK || !newpcb || !listener)
    {
        ERROR_CODE(LWIP_E011D, err != ERR_OK ? (uint16_t)(-err) : (uint16_t)(-ERR_ARG));
        return ERR_VAL;
    }

    struct lwip_socket *peer = mem_malloc(sizeof(*peer));
    if (!peer)
    {
        ERROR_CODE(LWIP_E011E, -ERR_MEM);
        altcp_abort(newpcb);
        return ERR_ABRT;
    }
    memset(peer, 0, sizeof(*peer));
    peer->status       = LWIP_STATUS_CONNECTED;
    peer->protocol     = listener->protocol; /* preserves ALTCP_TLS etc. */
    peer->pcb.altcp    = newpcb;
    peer->netif        = listener->netif;
    peer->rx_ring_init = LWIP_SOCKET_RX_RING_INIT_SIZE;
    peer->rx_ring_max  = listener->rx_ring_max;

    if (lwip_socket_rx_ring_create(peer) != LWIP_OK)
    {
        ERROR_CODE(LWIP_E011F, -ERR_MEM);
        mem_free(peer);
        altcp_abort(newpcb);
        return ERR_ABRT;
    }

    rebind_pcb_callbacks(peer);
    conn_registry_add(peer);

    struct lwip_socket **tail = &listener->accept_queue;
    while (*tail)
        tail = &(*tail)->accept_next;
    *tail = peer;
    peer->accept_next = NULL;

    return ERR_OK;
}

static err_t socket_tcp_accept_cb(void *arg, struct tcp_pcb *newpcb, err_t err)
{
    struct lwip_socket *listener = (struct lwip_socket *)arg;

    if (err != ERR_OK || !newpcb || !listener)
    {
        ERROR_CODE(LWIP_E0120, err != ERR_OK ? (uint16_t)(-err) : (uint16_t)(-ERR_ARG));
        return ERR_VAL;
    }

    struct lwip_socket *peer = mem_malloc(sizeof(*peer));
    if (!peer)
    {
        ERROR_CODE(LWIP_E0121, -ERR_MEM);
        tcp_abort(newpcb);
        return ERR_ABRT;
    }
    memset(peer, 0, sizeof(*peer));
    peer->status   = LWIP_STATUS_CONNECTED;
    peer->protocol = LWIP_SOCKET_TCP;
    peer->pcb.tcp  = newpcb;
    peer->netif    = listener->netif;
    peer->rx_ring_init = LWIP_SOCKET_RX_RING_INIT_SIZE;
    peer->rx_ring_max  = listener->rx_ring_max;

    if (lwip_socket_rx_ring_create(peer) != LWIP_OK)
    {
        ERROR_CODE(LWIP_E0122, -ERR_MEM);
        mem_free(peer);
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    rebind_pcb_callbacks(peer);
    conn_registry_add(peer);
    tcp_setprio(newpcb, TCP_PRIO_MIN);

    /* Append to listener's accept queue (FIFO). */
    struct lwip_socket **tail = &listener->accept_queue;
    while (*tail)
        tail = &(*tail)->accept_next;
    *tail = peer;
    peer->accept_next = NULL;

    return ERR_OK;
}

lwip_error_t lwip_socket_listen(struct lwip_socket *conn, uint16_t port)
{
    if (!conn)
        return LWIP_ERR_ARG;
    if (conn->status != LWIP_STATUS_INIT)
        return LWIP_ERR_STATE;

    lwip_socket_type_t proto = (lwip_socket_type_t)conn->protocol;

    /* ---- plain TCP ---- */
    if (proto == LWIP_SOCKET_TCP)
    {
        if (!conn->pcb.tcp)
            return LWIP_ERR_STATE;
        if (tcp_bind(conn->pcb.tcp, NULL, port) != ERR_OK)
            return LWIP_ERR_CONNECT;
        struct tcp_pcb *lpcb = tcp_listen(conn->pcb.tcp);
        if (!lpcb)
            return LWIP_ERR_MEM;
        conn->pcb.tcp   = lpcb;
        conn->status    = LWIP_STATUS_CONNECTED;
        conn->is_listen = true;
        tcp_arg(lpcb, conn);
        tcp_accept(lpcb, socket_tcp_accept_cb);
        return LWIP_OK;
    }

#if LWIP_ALTCP_TLS
    /* ---- TLS server ---- */
    if (proto == LWIP_SOCKET_ALTCP_TLS)
    {
        struct altcp_tls_ce_config *conf = NULL;

        if (conn->tls_key_appvar[0] != '\0')
        {
            /* Certificate-authenticated server: use cert + key appvars. */
            conf = altcp_tls_ce_create_config_cert_server(
                       conn->tls_key_appvar, conn->tls_cert_appvar);
        }
        else if (conn->tls_psk_identity_len > 0)
        {
            /* PSK-authenticated server: use stored PSK fields. */
            struct tls_psk_identity *id = (struct tls_psk_identity *)mem_malloc(sizeof(*id));
            if (id)
            {
                memset(id, 0, sizeof(*id));
                memcpy(id->identity, conn->tls_psk_identity,
                       conn->tls_psk_identity_len);
                id->identity_len = conn->tls_psk_identity_len;
                conf = altcp_tls_ce_create_config_psk_server(conn->tls_psk, id);
                mem_free(id);
            }
        }
        else
        {
            /* No credentials configured. */
            return LWIP_ERR_ARG;
        }

        if (!conf)
            return LWIP_ERR_MEM;

        struct altcp_pcb *pcb = altcp_tls_ce_new(conf, IPADDR_TYPE_V4);
        if (!pcb)
        {
            altcp_tls_ce_free_config(conf);
            return LWIP_ERR_MEM;
        }

        if (altcp_bind(pcb, NULL, port) != ERR_OK)
        {
            altcp_close(pcb);
            altcp_tls_ce_free_config(conf);
            return LWIP_ERR_CONNECT;
        }

        struct altcp_pcb *lpcb = altcp_listen(pcb);
        if (!lpcb)
        {
            altcp_close(pcb);
            altcp_tls_ce_free_config(conf);
            return LWIP_ERR_MEM;
        }

        conn->pcb.altcp = lpcb;
        conn->tls_conf  = conf;
        conn->status    = LWIP_STATUS_CONNECTED;
        conn->is_listen = true;
        altcp_arg(lpcb, conn);
        altcp_accept(lpcb, socket_altcp_accept_cb);
        return LWIP_OK;
    }
#endif /* LWIP_ALTCP_TLS */

    return LWIP_ERR_PROTO;
}

struct lwip_socket *lwip_socket_accept(struct lwip_socket *listener)
{
    if (!listener || !listener->accept_queue)
        return NULL;

    struct lwip_socket *peer = listener->accept_queue;
    listener->accept_queue = peer->accept_next;
    peer->accept_next = NULL;

    /* peer was heap-allocated by socket_tcp_accept_cb and is already in the
     * registry; caller takes ownership. Nothing to copy or repoint. */
    return peer;
}

/* ============================================================
 * Write / shutdown / close
 * ============================================================ */

lwip_error_t lwip_socket_write(struct lwip_socket *conn,
                             const uint8_t *buf,
                             size_t len)
{
    if (!conn || !buf || len == 0 || len > (size_t)UINT16_MAX)
        return LWIP_ERR_ARG;
    if (conn->status != LWIP_STATUS_CONNECTED)
    {
        /* Distinguish "you closed me or the peer did" from "I'm not
         * ready yet." Apps in retry loops can use this to back off vs.
         * give up. */
        if (conn->status == LWIP_STATUS_CLOSING ||
            conn->status == LWIP_STATUS_CLOSED)
        {
            return LWIP_ERR_CLOSED;
        }
        return LWIP_ERR_STATE;
    }
    if (len > 0xFFFFu ||
        ((conn->protocol == LWIP_SOCKET_TCP ||
          conn->protocol == LWIP_SOCKET_ALTCP) && len > TCP_SND_BUF))
        return LWIP_ERR_ARG;

    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
    {
        err_t e = tcp_write(conn->pcb.tcp, buf, (u16_t)len, TCP_WRITE_FLAG_COPY);
        if (e == ERR_OK)
        {
            e = tcp_output(conn->pcb.tcp);
        }
        if (e != ERR_OK)
        {
            lwip_error_t mapped = lwip_err_translate(e);
            if (mapped == LWIP_ERR_MEM)
            {
                return mapped;
            }
            ERROR_CODE(LWIP_E0123, -e);
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TCP,
                               LWIP_SOCKET_ERR_OP_WRITE, (int)e, mapped);
            return mapped;
        }
        /* Outbound write is this socket's progress. */
        conn_note_activity(conn);
        return LWIP_OK;
    }
#endif
    case LWIP_SOCKET_UDP:
    {
        struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
        if (!p)
        {
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_MEM,
                               LWIP_SOCKET_ERR_OP_ALLOC, (int)ERR_MEM,
                               LWIP_ERR_MEM);
            return LWIP_ERR_MEM;
        }
        memcpy(p->payload, buf, len);
        err_t e = udp_send(conn->pcb.udp, p);
        pbuf_free(p);
        if (e != ERR_OK)
        {
            lwip_error_t mapped = lwip_err_translate(e);
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_UDP,
                               LWIP_SOCKET_ERR_OP_SEND, (int)e, mapped);
            return mapped;
        }
        conn_note_activity(conn);
        return LWIP_OK;
    }
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
    {
        err_t e = altcp_write(conn->pcb.altcp, buf, (u16_t)len,
                              TCP_WRITE_FLAG_COPY);
        if (e == ERR_OK)
        {
            e = altcp_output(conn->pcb.altcp);
        }
        if (e != ERR_OK)
        {
            lwip_error_t mapped = lwip_err_translate(e);
            if (mapped == LWIP_ERR_MEM)
            {
                return mapped;
            }
            conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_ALTCP,
                               LWIP_SOCKET_ERR_OP_WRITE, (int)e, mapped);
            return mapped;
        }
        conn_note_activity(conn);
        return LWIP_OK;
    }
    default:
        return LWIP_ERR_PROTO;
    }
}

size_t lwip_socket_available(const struct lwip_socket *conn)
{
    if (!conn || !conn->rx_ring)
        return 0;
    if (conn->protocol == LWIP_SOCKET_UDP)
    {
        uint8_t hdr[2];
        if (!mem_buffer_peek(conn->rx_ring, 0, hdr, sizeof(hdr)))
            return 0;
        return (size_t)hdr[0] | ((size_t)hdr[1] << 8);
    }
    return mem_buffer_len(conn->rx_ring);
}

static size_t lwip_socket_read_datagram(struct lwip_socket *conn,
                                        uint8_t *buf, size_t len)
{
    uint8_t hdr[2];
    if (mem_buffer_pop(conn->rx_ring, hdr, sizeof(hdr)) != sizeof(hdr))
        return 0;
    size_t left = (size_t)hdr[0] | ((size_t)hdr[1] << 8);
    size_t take = len < left ? len : left;
    if (take)
        mem_buffer_pop(conn->rx_ring, buf, take);
    left -= take;
    while (left)
    {
        uint8_t skip[16];
        size_t n = left < sizeof(skip) ? left : sizeof(skip);
        mem_buffer_pop(conn->rx_ring, skip, n);
        left -= n;
    }
    return take;
}

size_t lwip_socket_read(struct lwip_socket *conn, uint8_t *buf, size_t len)
{
    if (!conn || !buf || len == 0 || !conn->rx_ring)
    {
        return 0;
    }
    lwip_socket_rx_fill(conn);
    /* mem_buffer_pop requires len <= bytes available; clamp to what's there. */
    size_t avail = mem_buffer_len(conn->rx_ring);
    if (avail == 0)
    {
        return 0;
    }
    if (conn->protocol == LWIP_SOCKET_UDP)
    {
        return lwip_socket_read_datagram(conn, buf, len);
    }
    if (len > avail)
    {
        len = avail;
    }
    len = mem_buffer_pop(conn->rx_ring, buf, len);
    lwip_socket_rx_fill(conn);
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp && !conn->is_listen)
            tcp_recved(conn->pcb.tcp, (u16_t)len);
        break;
#endif
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
            altcp_recved(conn->pcb.altcp, (u16_t)len);
        break;
    default:
        break;
    }
    return len;
}

lwip_status_t lwip_socket_status(const struct lwip_socket *conn)
{
    return conn ? conn->status : LWIP_STATUS_ERROR;
}

lwip_error_t lwip_socket_last_error(const struct lwip_socket *conn)
{
    return conn ? conn->last_error : LWIP_ERR_ARG;
}

struct netif *lwip_socket_get_netif(const struct lwip_socket *conn)
{
    return conn ? conn->netif : NULL;
}

lwip_error_t lwip_socket_shutdown(struct lwip_socket *conn)
{
    if (!conn)
        return LWIP_ERR_ARG;
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp)
        {
            err_t e = tcp_shutdown(conn->pcb.tcp, 0, 1);
            if (e == ERR_OK)
            {
                conn->status = LWIP_STATUS_CLOSING;
                conn_event_enqueue(conn, CONN_PENDING_CLOSING, LWIP_OK);
            }
            if (e != ERR_OK)
            {
                lwip_error_t mapped = lwip_err_translate(e);
                conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TCP,
                                   LWIP_SOCKET_ERR_OP_SHUTDOWN, (int)e,
                                   mapped);
                return mapped;
            }
            return LWIP_OK;
        }
        return LWIP_ERR_STATE;
#endif
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
        {
            err_t e = altcp_shutdown(conn->pcb.altcp, 0, 1);
            if (e == ERR_OK)
            {
                conn->status = LWIP_STATUS_CLOSING;
                conn_event_enqueue(conn, CONN_PENDING_CLOSING, LWIP_OK);
            }
            if (e != ERR_OK)
            {
                lwip_error_t mapped = lwip_err_translate(e);
                conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_ALTCP,
                                   LWIP_SOCKET_ERR_OP_SHUTDOWN, (int)e,
                                   mapped);
                return mapped;
            }
            return LWIP_OK;
        }
        return LWIP_ERR_STATE;
    case LWIP_SOCKET_UDP:
        return LWIP_OK; /* UDP has no shutdown */
    default:
        return LWIP_ERR_PROTO;
    }
}

lwip_error_t lwip_socket_close(struct lwip_socket *conn)
{
    if (!conn)
        return LWIP_ERR_ARG;

    lwip_socket_set_pending_host(conn, NULL);

    /* Detach BEFORE attempting close so a deferred FIN ACK/err cb
     * doesn't reach into a half-torn-down conn. If close() then fails
     * we re-bind the callbacks below so the app keeps getting events
     * on the still-live pcb. */
    lwip_socket_detach_pcb_callbacks(conn);
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp)
        {
            err_t e = tcp_close(conn->pcb.tcp);
            if (e != ERR_OK)
            {
                /* Close didn't go through (typically ERR_MEM for FIN
                 * enqueue). Re-arm the callbacks so the app continues
                 * to see events, and return the error for retry. */
                if (!g_lwip_stopping)
                {
                    rebind_pcb_callbacks(conn);
                }
                conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_TCP,
                                   LWIP_SOCKET_ERR_OP_CLOSE, (int)e,
                                   lwip_err_translate(e));
                return conn->last_error;
            }
            conn->pcb.tcp = NULL;
        }
        break;
#endif
    case LWIP_SOCKET_UDP:
        if (conn->pcb.udp)
        {
            udp_remove(conn->pcb.udp);
            conn->pcb.udp = NULL;
        }
        break;
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
        {
            err_t e = altcp_close(conn->pcb.altcp);
            if (e != ERR_OK)
            {
                if (!g_lwip_stopping)
                {
                    rebind_pcb_callbacks(conn);
                }
                conn_error_enqueue(conn, LWIP_SOCKET_ERR_COMP_ALTCP,
                                   LWIP_SOCKET_ERR_OP_CLOSE, (int)e,
                                   lwip_err_translate(e));
                return conn->last_error;
            }
            conn->pcb.altcp = NULL;
        }
        if (conn->tls_conf)
        {
            altcp_tls_ce_free_config(conn->tls_conf);
            conn->tls_conf = NULL;
        }
        if (conn->ws_conf)
        {
            altcp_ws_free_config(conn->ws_conf);
            conn->ws_conf = NULL;
        }
        break;
    default:
        return LWIP_ERR_PROTO;
    }
    conn->status = LWIP_STATUS_CLOSED;
    conn_event_enqueue(conn, CONN_PENDING_CLOSED, LWIP_OK);
    conn_registry_remove(conn);
    return LWIP_OK;
}

lwip_error_t lwip_socket_abort(struct lwip_socket *conn)
{
    if (!conn)
        return LWIP_ERR_ARG;
    conn_registry_remove(conn);
    lwip_socket_set_pending_host(conn, NULL);
    switch ((lwip_socket_type_t)conn->protocol)
    {
#if LWIP_TCP
    case LWIP_SOCKET_TCP:
        if (conn->pcb.tcp)
        {
            struct tcp_pcb *pcb = conn->pcb.tcp;
            conn->pcb.tcp = NULL;
            conn->aborting = 1;
            tcp_arg(pcb, NULL);
            tcp_recv(pcb, NULL);
            tcp_sent(pcb, NULL);
            tcp_err(pcb, NULL);
            tcp_poll(pcb, NULL, pcb->pollinterval);
            /* ERROR_AUDIT: caller explicitly requested socket abort. */
            tcp_abort(pcb);
        }
        break;
#endif
    case LWIP_SOCKET_UDP:
        if (conn->pcb.udp)
        {
            udp_remove(conn->pcb.udp);
            conn->pcb.udp = NULL;
        }
        break;
    case LWIP_SOCKET_ALTCP:
    case LWIP_SOCKET_ALTCP_TLS:
    case LWIP_SOCKET_ALTCP_WS:
    case LWIP_SOCKET_ALTCP_WSS:
        if (conn->pcb.altcp)
        {
            struct altcp_pcb *pcb = conn->pcb.altcp;
            conn->pcb.altcp = NULL;
            conn->aborting = 1;
            altcp_arg(pcb, NULL);
            altcp_recv(pcb, NULL);
            altcp_sent(pcb, NULL);
            altcp_err(pcb, NULL);
            altcp_poll(pcb, NULL, pcb->pollinterval);
            /* ERROR_AUDIT: caller explicitly requested socket abort. */
            altcp_abort(pcb);
        }
        if (conn->tls_conf)
        {
            altcp_tls_ce_free_config(conn->tls_conf);
            conn->tls_conf = NULL;
        }
        if (conn->ws_conf)
        {
            altcp_ws_free_config(conn->ws_conf);
            conn->ws_conf = NULL;
        }
        break;
    default:
        return LWIP_ERR_PROTO;
    }
    conn->status = LWIP_STATUS_CLOSED;
    return LWIP_OK;
}

/* ============================================================
 * Callback + status helpers
 * ============================================================ */

void lwip_socket_on_event(struct lwip_socket *conn,
                          uint8_t event_flags,
                          lwip_socket_event_cb cb,
                          void *arg)
{
    if (!conn)
        return;
    conn->on_event    = cb;
    conn->user_arg    = arg;
    conn->event_flags = cb ?
        (uint8_t)((event_flags | LWIP_SOCKET_EVENTF_ERROR) &
                  LWIP_SOCKET_EVENTF_ALL) :
        0;
}

bool lwip_socket_is_active(const struct lwip_socket *conn)
{
    if (!conn)
        return false;
    switch (conn->status)
    {
    case LWIP_STATUS_INIT:
    case LWIP_STATUS_WAITING_SERVICES:
    case LWIP_STATUS_RESOLVING:
    case LWIP_STATUS_CONNECTING:
    case LWIP_STATUS_CONNECTED:
    case LWIP_STATUS_CLOSING:
        return true;
    default:
        return false;
    }
}

lwip_error_t lwip_socket_resize_rx_max(struct lwip_socket *conn,
                                       size_t new_max)
{
    if (!conn || new_max == 0)
    {
        return LWIP_ERR_ARG;
    }
    if (!conn->rx_ring)
    {
        return LWIP_ERR_STATE;
    }
    /* Shrinking below what's already buffered would lose data -- refuse
     * rather than silently drop it. The ring's own initial size (set once
     * at socket creation) is never touched here. */
    if (mem_buffer_len(conn->rx_ring) > new_max)
    {
        return LWIP_ERR_MEM;
    }
    /* Lower the ceiling immediately; the ring shrinks toward it on its own
     * as data drains (mem_buffer_set_shrink's existing step/threshold). */
    mem_buffer_set_max_size(conn->rx_ring, new_max);
    /* Growing: ask for the full new ceiling up front so a caller raising
     * the max can rely on it being usable right away rather than waiting
     * for the next write to trigger growth. mem_buffer_reserve's len is
     * bytes beyond what's already stored, so request the shortfall to
     * reach new_max as total capacity. */
    if (new_max > conn->rx_ring_max)
    {
        size_t have = mem_buffer_len(conn->rx_ring);
        size_t shortfall = (new_max > have) ? (new_max - have) : 0;
        if (shortfall && !mem_buffer_reserve(conn->rx_ring, shortfall))
        {
            return LWIP_ERR_MEM;
        }
    }
    conn->rx_ring_max = new_max;
    lwip_socket_rx_fill(conn);
    return LWIP_OK;
}

lwip_error_t lwip_socket_set_timeout(struct lwip_socket *conn,
                                     uint32_t timeout_ms)
{
    if (!conn)
    {
        return LWIP_ERR_ARG;
    }
    conn->connect_timeout_ms = timeout_ms; /* 0 ⇒ no timeout */
    /* Re-arm so the watchdog picks up the new window on its next tick. */
    conn->connect_deadline = 0;
    return LWIP_OK;
}

lwip_error_t lwip_socket_set_ws_config(struct lwip_socket *conn,
                                       const char *path,
                                       const char *subprotocol)
{
    if (!conn)
        return LWIP_ERR_ARG;
    if (conn->protocol != LWIP_SOCKET_ALTCP_WS &&
        conn->protocol != LWIP_SOCKET_ALTCP_WSS)
        return LWIP_ERR_PROTO;
    if (conn->status != LWIP_STATUS_INIT)
        return LWIP_ERR_STATE;

    if (conn->ws_conf)
    {
        altcp_ws_free_config(conn->ws_conf);
        conn->ws_conf = NULL;
    }
    conn->ws_conf = altcp_ws_create_config("", path ? path : "/", subprotocol);
    if (!conn->ws_conf)
        return LWIP_ERR_MEM;
    return LWIP_OK;
}
