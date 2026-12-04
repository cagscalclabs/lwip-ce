#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <ti/getcsc.h>
#include <ti/screen.h>
#include <ti/vars.h>
#include <fileioc.h>
#include <graphx.h>

#include "lwip/app_config.h"
#include "lwip/log_file.h"
#include "lwip/mem.h"
#include "drivers/pcap.h"
#include "drivers/pcap_decode.h"
#include "drivers/pcap_record.h"
#include "drivers/mem.h"
#include "lwip-imports.h"
#include "lwIP.h"
#include "parsers/lzss.h"
#include "app/ui.h"
#include "app/wifi_screen.h"

#define TZ_MIN_MINUTES (-12 * 60)
#define TZ_MAX_MINUTES (14 * 60)
#define TZ_STEP_MINUTES 15
#define PCAP_MAX_LIST 48
#define PCAP_HEX_COLS 8
#define TEXT_ROWS 14
#define TEXT_COLS 48

enum
{
    ROW_SECTION,
    ROW_WIFI,
    ROW_HOSTNAME,
    ROW_TIMEZONE,
    ROW_DST,
    ROW_TLS,
    ROW_OCSP_ENABLED,
    ROW_PQ_ENABLED,
    ROW_MLKEM768_ENABLED,
    ROW_MLKEM512_ENABLED,
    ROW_CRYPTO_OFFLOAD,
    ROW_BRIDGE_RNG,
    ROW_PCAP_ENABLED,
    ROW_PCAP_SIZE,
    ROW_PCAP_VIEW,
    ROW_LOG_ENABLED,
    ROW_LOG_VERBOSITY,
    ROW_LOG_SLOTS,
    ROW_LOG_VIEW,
    ROW_USERMEM_ENABLED,
    ROW_USERMEM_MAX
};

static lwip_app_config_t g_cfg;
static size_t g_pcap_offsets[PCAP_MAX_LIST];

static void format_tz(char *buf, size_t size, int16_t minutes)
{
    int16_t abs_min = minutes < 0 ? (int16_t)-minutes : minutes;

    if (!minutes)
        snprintf(buf, size, "UTC");
    else
        snprintf(buf, size, "UTC%c%u:%02u", minutes < 0 ? '-' : '+', abs_min / 60, abs_min % 60);
}

static uint16_t next_pcap_size(uint16_t current, bool up)
{
    static const uint16_t sizes[] = {
        LWIP_CFG_PCAP_SIZE_4K, LWIP_CFG_PCAP_SIZE_8K, LWIP_CFG_PCAP_SIZE_16K, LWIP_CFG_PCAP_SIZE_32K
    };
    int index = 0;

    while (index < 3 && sizes[index] < current)
        index++;
    if (up && index < 3)
        index++;
    if (!up && index > 0)
        index--;
    return sizes[index];
}

static int load_pcap_offsets(void)
{
    struct pcap_reader_ctx ctx;
    struct pcap *hdr;
    const uint8_t *data;
    int count = 0;

    if (!pcap_init_reader_ctx(&ctx))
        return 0;
    while (count < PCAP_MAX_LIST && pcap_read_next(&ctx, &hdr, &data))
        g_pcap_offsets[count++] = ctx.offset - sizeof(struct pcap) - hdr->len;
    pcap_close_reader_ctx(&ctx);
    return count;
}

static const struct pcap *pcap_at(int index)
{
    var_t *var = os_GetAppVarData("lwIPPCAP", NULL);

    return var ? (const struct pcap *)((const uint8_t *)var->data + g_pcap_offsets[index]) : NULL;
}

static int pcap_detail_rows(const struct pcap_decoded *decoded)
{
    int rows = 0;

    for (unsigned i = 0; i < decoded->count; i++)
        rows += 1 + (int)((decoded->section[i].length + PCAP_HEX_COLS - 1) / PCAP_HEX_COLS);
    return rows;
}

static void pcap_detail_line(const struct pcap_decoded *decoded, const uint8_t *data, int row,
                             char *buf, size_t size)
{
    buf[0] = '\0';
    for (unsigned j = 0; j < decoded->count; j++)
    {
        const struct pcap_section *section = &decoded->section[j];
        int rows = 1 + (int)((section->length + PCAP_HEX_COLS - 1) / PCAP_HEX_COLS);

        if (row >= rows)
        {
            row -= rows;
            continue;
        }
        if (!row)
        {
            snprintf(buf, size, "%s: %s", section->name, section->detail ? section->detail : "");
            return;
        }

        size_t relative = (size_t)(row - 1) * PCAP_HEX_COLS;
        size_t offset = section->offset + relative;
        size_t n = section->length - relative;
        int pos = snprintf(buf, size, "%04X  ", (unsigned)offset);

        if (n > PCAP_HEX_COLS)
            n = PCAP_HEX_COLS;
        for (size_t i = 0; i < n; i++)
            pos += snprintf(buf + pos, size - (size_t)pos, "%02X ", data[offset + i]);
        return;
    }
}

static void pcap_detail(const struct pcap *hdr)
{
    const uint8_t *data = (const uint8_t *)hdr + sizeof(struct pcap);
    struct pcap_decoded decoded = pcap_decode(data, hdr->len);
    int total = pcap_detail_rows(&decoded);
    int scroll = 0;
    char title[32];

    uint32_t ts_sec;
    int n = snprintf(title, sizeof title, "%c%c%u %s, %u bytes", hdr->ifname[0], hdr->ifname[1], hdr->ifnum,
                     hdr->direction == PCAP_DIR_TX ? "sent" : "received", hdr->len);
    if (n > 0 && (size_t)n < sizeof title && pcap_ts_unpack(pcap_rec_ts((const uint8_t *)hdr), &ts_sec, NULL))
        snprintf(title + n, sizeof title - (size_t)n, " %02u:%02u:%02u", (unsigned)(ts_sec / 3600),
                 (unsigned)(ts_sec / 60 % 60), (unsigned)(ts_sec % 60));

    for (;;)
    {
        char lines[TEXT_ROWS][TEXT_COLS];
        const char *ptrs[TEXT_ROWS];
        int shown = 0;

        for (; shown < TEXT_ROWS && scroll + shown < total; shown++)
        {
            pcap_detail_line(&decoded, data, scroll + shown, lines[shown], sizeof lines[shown]);
            ptrs[shown] = lines[shown];
        }
        ui_frame(title, NULL, NULL, 0, "up/down: scroll   clear: back");
        ui_body_text(ptrs, shown, 0);
        ui_present();

        uint8_t key = ui_wait_key();
        if (key == sk_Clear)
            return;
        if (key == sk_Up && scroll > 0)
            scroll--;
        if (key == sk_Down && scroll + TEXT_ROWS < total)
            scroll++;
    }
}

static void pcap_viewer(void)
{
    ui_item_t *items;
    char (*labels)[20];
    ui_list_t list = {0, 0};
    int count = load_pcap_offsets();

    if (!count)
    {
        ui_message("Packet capture", "No packets captured yet", NULL);
        return;
    }
    items = mem_is_ready() ? mem_malloc((mem_size_t)(count * (sizeof *items + sizeof *labels))) : NULL;
    if (!items)
    {
        ui_message("Packet capture", "Not enough memory", NULL);
        return;
    }
    labels = (char (*)[20])(items + count);

    for (int i = 0; i < count; i++)
    {
        const struct pcap *hdr = pcap_at(i);

        if (!hdr)
            goto done;
        snprintf(labels[i], sizeof labels[i], "#%d  %c%c%u %s  %u B", i + 1, hdr->ifname[0], hdr->ifname[1],
                 hdr->ifnum, hdr->direction == PCAP_DIR_TX ? "TX" : "RX", hdr->len);
        items[i] = (ui_item_t){UI_ITEM_ACTION, labels[i], NULL, NULL, false, 0};
    }

    for (;;)
    {
        char right[16];

        snprintf(right, sizeof right, "%d packets", count);
        ui_frame("Packet capture", right, NULL, 0, "enter: view   clear: back");
        ui_list_draw(&list, items, count);
        ui_present();

        uint8_t key = ui_wait_key();
        if (key == sk_Clear)
            break;
        ui_list_key(&list, items, count, key);
        if (key == sk_Enter)
        {
            const struct pcap *hdr = pcap_at(list.selected);
            if (hdr)
                pcap_detail(hdr);
        }
    }
done:
    mem_free(items);
}

static const char *verbosity_name(uint8_t level)
{
    switch ((lwip_log_verbosity_t)level)
    {
    case LWIP_LOG_VERBOSITY_ERROR:   return "ERROR";
    case LWIP_LOG_VERBOSITY_WARNING: return "WARNING";
    case LWIP_LOG_VERBOSITY_INFO:    return "INFO";
    case LWIP_LOG_VERBOSITY_DEBUG:   return "DEBUG";
    default:                         return "?";
    }
}

/* Saved logs, newest first: the active log (if any), then the archive slots
 * from newest to oldest. Entries are ring indices; LOG_ACTIVE is lwIPLog. */
#define LOG_ACTIVE 0xFFu
typedef struct
{
    uint8_t count;
    uint8_t idx[LWIP_LOG_RING_SLOTS + 1u];
} log_list_t;

static void log_name(uint8_t idx, char out[9])
{
    if (idx == LOG_ACTIVE)
        memcpy(out, LWIP_LOG_APPVAR, sizeof LWIP_LOG_APPVAR);
    else
        snprintf(out, 9, LWIP_LOG_ARCHIVE_PFX "%02u", (unsigned)idx);
}

static int log_slots(log_list_t *list)
{
    var_t *var;
    uint8_t meta[3] = {0};
    char name[9];

    list->count = 0;
    if ((var = os_GetAppVarData(LWIP_LOG_APPVAR, NULL)) && var->size)
        list->idx[list->count++] = LOG_ACTIVE;
    if ((var = os_GetAppVarData(LWIP_LOG_META_APPVAR, NULL)) && var->size >= sizeof meta)
        memcpy(meta, var->data, sizeof meta);

    /* meta[2] is the ring size; older rings used the slot count (1-9). */
    uint8_t ring = meta[2] ? meta[2] : (uint8_t)LWIP_LOG_RING_SLOTS;
    if (ring > LWIP_LOG_RING_SLOTS)
        ring = LWIP_LOG_RING_SLOTS;

    for (int i = (int)meta[1] - 1; i >= 0 && list->count < sizeof list->idx; i--)
    {
        uint8_t idx = (uint8_t)((meta[0] + i) % ring);
        log_name(idx, name);
        if ((var = os_GetAppVarData(name, NULL)) && var->size)
            list->idx[list->count++] = idx;
    }
    return list->count;
}

/* A decompressed archive slot, held from the static heap while it's shown. */
static uint8_t *g_log_text;

static void log_text_free(void)
{
    if (g_log_text)
        mem_free(g_log_text);
    g_log_text = NULL;
}

/* Text of saved log `name`. A plain log is read in place (re-fetched each
 * time: the stack runs while the viewer waits for keys, and a rotation can
 * move or replace the variable). A compressed slot is decompressed once into
 * g_log_text; a slot that can't be shown yields a one-line message. */
static const uint8_t *log_text(const char *name, uint16_t *size, bool reload)
{
    static const char no_mem[] = "Not enough memory to open this log.";
    static const char damaged[] = "This log is damaged and can't be shown.";
    var_t *var = os_GetAppVarData(name, NULL);
    const uint8_t *msg;

    if (!var || var->size < LWIP_LOG_SLOT_HDR_LEN ||
        memcmp(var->data, LWIP_LOG_SLOT_MAGIC, LWIP_LOG_SLOT_MAGIC_LEN))
    {
        log_text_free();
        *size = var ? var->size : 0;
        return var ? var->data : NULL;
    }
    if (!reload && g_log_text)
    {
        *size = (uint16_t)(var->data[4] | (var->data[5] << 8));
        return g_log_text;
    }

    uint16_t orig = (uint16_t)(var->data[4] | (var->data[5] << 8));
    log_text_free();
    msg = (const uint8_t *)no_mem;
    *size = sizeof no_mem - 1;
    if (orig && app_mem_ready() && (g_log_text = mem_malloc(orig)))
    {
        if (lzss_decompress(var->data + LWIP_LOG_SLOT_HDR_LEN,
                            var->size - LWIP_LOG_SLOT_HDR_LEN,
                            g_log_text, orig) == orig)
        {
            *size = orig;
            return g_log_text;
        }
        log_text_free();
        msg = (const uint8_t *)damaged;
        *size = sizeof damaged - 1;
    }
    return msg;
}

static uint16_t log_wrap_next(const uint8_t *data, uint16_t size, uint16_t pos, char *out, size_t cap)
{
    uint16_t end = pos;
    uint16_t take;

    while (end < size && data[end] != '\n')
        end++;
    take = (uint16_t)(end - pos);
    if (take >= cap)
        take = (uint16_t)(cap - 1);
    for (;;)
    {
        memcpy(out, data + pos, take);
        out[take] = '\0';
        if (take <= 1 || (int)gfx_GetStringWidth(out) <= UI_WIDTH - 16)
            break;
        take--;
    }
    pos = (uint16_t)(pos + take);
    if (pos >= end)
        pos = end < size ? (uint16_t)(end + 1) : end;
    return pos;
}

static void log_viewer(void)
{
    log_list_t list;
    int count = log_slots(&list);
    int slot = 0;
    int top = 0;
    int total = -1;
    char name[9];

    if (!count)
    {
        ui_message("Log", "No log saved yet", NULL);
        return;
    }

    for (;;)
    {
        uint16_t size;
        const uint8_t *data;

        log_name(list.idx[slot], name);
        data = log_text(name, &size, total < 0);
        char lines[TEXT_ROWS][TEXT_COLS];
        const char *ptrs[TEXT_ROWS];
        char title[32];
        uint16_t pos = 0;
        int shown = 0;

        if (total < 0)
        {
            for (total = 0; pos < size; total++)
                pos = log_wrap_next(data, size, pos, lines[0], TEXT_COLS);
            top = total > TEXT_ROWS ? total - TEXT_ROWS : 0;
            pos = 0;
        }
        for (int row = 0; row < top && pos < size; row++)
            pos = log_wrap_next(data, size, pos, lines[0], TEXT_COLS);
        for (; shown < TEXT_ROWS && pos < size; shown++)
        {
            pos = log_wrap_next(data, size, pos, lines[shown], TEXT_COLS);
            ptrs[shown] = lines[shown];
        }

        if (list.idx[slot] == LOG_ACTIVE)
            snprintf(title, sizeof title, "Log");
        else
            snprintf(title, sizeof title, "Log archive %d",
                     slot + (list.idx[0] == LOG_ACTIVE ? 0 : 1));
        char right[8];
        snprintf(right, sizeof right, "%d/%d", slot + 1, count);
        ui_frame(title, right, NULL, 0, "left/right: file   del: delete   clear: back");
        ui_body_text(ptrs, shown, 0);
        ui_present();

        uint8_t key = ui_wait_key();
        if (key == sk_Clear)
        {
            log_text_free();
            return;
        }
        if (key == sk_Del && ui_confirm("Delete log", "Delete all saved logs?"))
        {
            log_text_free();
            for (int i = 0; i < count; i++)
            {
                log_name(list.idx[i], name);
                ti_Delete(name);
            }
            ti_Delete(LWIP_LOG_META_APPVAR);
            return;
        }
        if (key == sk_Left && slot > 0)
            slot--, total = -1;
        if (key == sk_Right && slot < count - 1)
            slot++, total = -1;
        if (key == sk_Up && top > 0)
            top--;
        if (key == sk_Down && top + TEXT_ROWS < total)
            top++;
    }
}

static void edit_hostname(void)
{
    char buffer[LWIP_CFG_HOSTNAME_MAX];

    snprintf(buffer, sizeof buffer, "%s", g_cfg.hostname);
    if (ui_edit_text("Hostname", buffer, sizeof buffer, false) && buffer[0])
        snprintf(g_cfg.hostname, sizeof g_cfg.hostname, "%s", buffer);
}

/* Swap size limit: the highest multiple of the step that is at most half
 * of free RAM, the same hard cap the library applies when it claims. */
static uint8_t swap_max_kb(void)
{
    void *free_start;
    size_t kb = os_MemChk(&free_start) / 2u / 1024u;

    kb -= kb % LWIP_CFG_USERMEM_KB_STEP;
    if (kb > LWIP_CFG_USERMEM_KB_MAX)
        kb = LWIP_CFG_USERMEM_KB_MAX;
    if (kb < LWIP_CFG_USERMEM_KB_MIN)
        kb = LWIP_CFG_USERMEM_KB_MIN;
    return (uint8_t)kb;
}

static int build_menu(ui_item_t *items, uint8_t *roles, char *tz, size_t tz_size, char *pcap, size_t pcap_size,
                      char *slots, size_t slots_size, char *usermem, size_t usermem_size, bool has_pcap,
                      bool has_log)
{
    uint8_t wifi_color;
    const char *wifi = app_wifi_summary(&wifi_color);
    int count = 0;

    format_tz(tz, tz_size, g_cfg.tz_offset_minutes);
    snprintf(pcap, pcap_size, "%u KiB", g_cfg.pcap_max_bytes / 1024u);
    snprintf(slots, slots_size, "%u KiB", (unsigned)g_cfg.log_archive_kb);
    if (g_cfg.usermem_max_kb > swap_max_kb())
        g_cfg.usermem_max_kb = swap_max_kb();
    snprintf(usermem, usermem_size, "%u KiB", (unsigned)g_cfg.usermem_max_kb);

#define ADD(role, ...) (roles[count] = (role), items[count++] = (ui_item_t){__VA_ARGS__})
    ADD(ROW_SECTION, UI_ITEM_SECTION, "Network", NULL, NULL, false, 0);
    ADD(ROW_WIFI, UI_ITEM_ACTION, "Wi-Fi", "Saved networks and scanning", wifi, false, wifi_color);
    ADD(ROW_HOSTNAME, UI_ITEM_ACTION, "Hostname", "Name shown to the network", g_cfg.hostname, false, 0);
    ADD(ROW_SECTION, UI_ITEM_SECTION, "Time", NULL, NULL, false, 0);
    ADD(ROW_TIMEZONE, UI_ITEM_VALUE, "Timezone", "left/right to change", tz, false, 0);
    ADD(ROW_DST, UI_ITEM_TOGGLE, "Daylight saving", "Add an hour in summer", NULL, g_cfg.dst_enabled != 0, 0);
    ADD(ROW_SECTION, UI_ITEM_SECTION, "Security", NULL, NULL, false, 0);
    ADD(ROW_TLS, UI_ITEM_TOGGLE, "TLS", "Allow encrypted sockets", NULL, g_cfg.tls_enabled != 0, 0);
    ADD(ROW_OCSP_ENABLED, UI_ITEM_TOGGLE, "Revocation checking", "Check certificate status via OCSP", NULL,
        g_cfg.ocsp_enabled != 0, 0);
    ADD(ROW_PQ_ENABLED, UI_ITEM_TOGGLE, "Enable Post-Quantum", "Hybrid ML-KEM key exchange", NULL,
        g_cfg.pq_enabled != 0, 0);
    ADD(ROW_MLKEM768_ENABLED, UI_ITEM_TOGGLE, "Pure ML-KEM-768", "Non-hybrid PQ TLS group", NULL,
        (g_cfg.mlkem_groups & LWIP_CFG_MLKEM768) != 0, 0);
    ADD(ROW_MLKEM512_ENABLED, UI_ITEM_TOGGLE, "Pure ML-KEM-512", "Non-hybrid PQ TLS group", NULL,
        (g_cfg.mlkem_groups & LWIP_CFG_MLKEM512) != 0, 0);
    ADD(ROW_CRYPTO_OFFLOAD, UI_ITEM_TOGGLE, "Crypto offload", "Bridge does TLS key math", NULL,
        g_cfg.crypto_offload != 0, 0);
    ADD(ROW_BRIDGE_RNG, UI_ITEM_TOGGLE, "Bridge TRNG", "Bridge supplies all randomness", NULL,
        g_cfg.bridge_rng != 0, 0);
    ADD(ROW_SECTION, UI_ITEM_SECTION, "Diagnostics", NULL, NULL, false, 0);
    ADD(ROW_PCAP_ENABLED, UI_ITEM_TOGGLE, "Enable PCAP", "Always capture packets", NULL,
        g_cfg.pcap_enabled != 0, 0);
    ADD(ROW_PCAP_SIZE, UI_ITEM_VALUE, "Capture limit", "left/right to change", pcap, false, 0);
    if (has_pcap)
        ADD(ROW_PCAP_VIEW, UI_ITEM_ACTION, "Packet capture", "Inspect saved packets", NULL, false, 0);
    ADD(ROW_LOG_ENABLED, UI_ITEM_TOGGLE, "Enable logging", "Log all events to file", NULL,
        g_cfg.file_log_enabled != 0, 0);
    ADD(ROW_LOG_VERBOSITY, UI_ITEM_VALUE, "Verbosity", "left/right to change",
        verbosity_name(g_cfg.log_verbosity), false, 0);
    ADD(ROW_LOG_SLOTS, UI_ITEM_VALUE, "Log archive size", "Flash kept for old logs", slots, false, 0);
    if (has_log)
        ADD(ROW_LOG_VIEW, UI_ITEM_ACTION, "View log", "Inspect saved log", NULL, false, 0);
    ADD(ROW_SECTION, UI_ITEM_SECTION, "Memory", NULL, NULL, false, 0);
    ADD(ROW_USERMEM_ENABLED, UI_ITEM_TOGGLE, "Enable swap", "Use spare RAM when heap is full", NULL,
        g_cfg.usermem_enabled != 0, 0);
    ADD(ROW_USERMEM_MAX, UI_ITEM_VALUE, "Swap size", "left/right to change", usermem, false, 0);
#undef ADD
    return count;
}

static void restore_os_screen(void)
{
    os_SetDrawFGColor(0x0000);
    os_SetDrawBGColor(0xFFFF);
    os_DrawFGColor = 0x0000;
    os_DrawBGColor = 0xFFFF;
    os_TextFGColor = 0x0000;
    os_TextBGColor = 0xFFFF;
    os_DrawColorCode = 0;
    os_PenCol = 0;
    os_PenRow = 0;
    os_CurRow = 0;
    os_CurCol = 0;
    os_FontSelect(os_LargeFont);
    os_ClrTxtShd();
    os_ClrHomeFull();
}

int main(void)
{
    ui_item_t items[26]; /* 25 rows at most */
    uint8_t roles[26];
    char tz[16];
    char pcap[16];
    char slots[12];
    char usermem[12];
    log_list_t log_list;
    char version[16];
    ui_list_t list = {1, 0};
    bool has_pcap;
    bool has_log;

    lwip_fileio_self_init();
    lwip_app_config_load(&g_cfg);
    lwip_set_log_verbosity((lwip_log_verbosity_t)g_cfg.log_verbosity);
    has_pcap = load_pcap_offsets() > 0;
    has_log = log_slots(&log_list) > 0;
    snprintf(version, sizeof version, "v%s", lwip_version_string());

    ui_begin();
    ui_set_idle(app_net_idle);
    app_net_begin();

    for (;;)
    {
        int count = build_menu(items, roles, tz, sizeof tz, pcap, sizeof pcap, slots, sizeof slots, usermem,
                               sizeof usermem, has_pcap, has_log);

        ui_frame("lwIP-CE Settings", version, NULL, 0, "enter: open   left/right: change   clear: save and quit");
        ui_list_draw(&list, items, count);
        ui_present();

        uint8_t key = ui_wait_key();
        uint8_t role = roles[list.selected];

        if (key == sk_Clear)
            break;
        if (ui_list_key(&list, items, count, key))
            continue;

        bool left = key == sk_Left;
        bool right = key == sk_Right;
        bool enter = key == sk_Enter;

        switch (role)
        {
        case ROW_WIFI:
            if (enter)
                app_wifi_screen();
            break;
        case ROW_HOSTNAME:
            if (enter)
                edit_hostname();
            break;
        case ROW_TIMEZONE:
            if (left && g_cfg.tz_offset_minutes > TZ_MIN_MINUTES)
                g_cfg.tz_offset_minutes = (int16_t)(g_cfg.tz_offset_minutes - TZ_STEP_MINUTES);
            if ((right || enter) && g_cfg.tz_offset_minutes < TZ_MAX_MINUTES)
                g_cfg.tz_offset_minutes = (int16_t)(g_cfg.tz_offset_minutes + TZ_STEP_MINUTES);
            break;
        case ROW_DST:
            if (enter || left || right)
                g_cfg.dst_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.dst_enabled;
            break;
        case ROW_TLS:
            if (enter || left || right)
                g_cfg.tls_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.tls_enabled;
            break;
        case ROW_OCSP_ENABLED:
            if (enter || left || right)
                g_cfg.ocsp_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.ocsp_enabled;
            break;
        case ROW_PQ_ENABLED:
            if (enter || left || right)
                g_cfg.pq_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.pq_enabled;
            break;
        case ROW_MLKEM768_ENABLED:
            if (enter || left || right)
                g_cfg.mlkem_groups = (uint8_t)((g_cfg.mlkem_groups & ~LWIP_CFG_MLKEM768) |
                    ((right || (!left && !(g_cfg.mlkem_groups & LWIP_CFG_MLKEM768)))
                         ? LWIP_CFG_MLKEM768 : 0));
            break;
        case ROW_MLKEM512_ENABLED:
            if (enter || left || right)
                g_cfg.mlkem_groups = (uint8_t)((g_cfg.mlkem_groups & ~LWIP_CFG_MLKEM512) |
                    ((right || (!left && !(g_cfg.mlkem_groups & LWIP_CFG_MLKEM512)))
                         ? LWIP_CFG_MLKEM512 : 0));
            break;
        case ROW_CRYPTO_OFFLOAD:
            if (enter || left || right)
                g_cfg.crypto_offload = right ? 1 : left ? 0 : (uint8_t)!g_cfg.crypto_offload;
            break;
        case ROW_BRIDGE_RNG:
            if (enter || left || right)
                g_cfg.bridge_rng = right ? 1 : left ? 0 : (uint8_t)!g_cfg.bridge_rng;
            break;
        case ROW_PCAP_ENABLED:
            if (enter || left || right)
                g_cfg.pcap_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.pcap_enabled;
            break;
        case ROW_PCAP_SIZE:
            if (left || right || enter)
                g_cfg.pcap_max_bytes = next_pcap_size(g_cfg.pcap_max_bytes, !left);
            break;
        case ROW_PCAP_VIEW:
            if (enter)
                pcap_viewer();
            break;
        case ROW_LOG_ENABLED:
            if (enter || left || right)
                g_cfg.file_log_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.file_log_enabled;
            break;
        case ROW_LOG_VERBOSITY:
            if (left && g_cfg.log_verbosity > LWIP_CFG_LOG_VERBOSITY_MIN)
                g_cfg.log_verbosity--;
            if ((right || enter) && g_cfg.log_verbosity < LWIP_CFG_LOG_VERBOSITY_MAX)
                g_cfg.log_verbosity++;
            lwip_set_log_verbosity((lwip_log_verbosity_t)g_cfg.log_verbosity);
            break;
        case ROW_LOG_SLOTS:
            if (left && g_cfg.log_archive_kb > LWIP_CFG_LOG_ARCHIVE_KB_MIN)
                g_cfg.log_archive_kb = (uint8_t)(g_cfg.log_archive_kb - LWIP_CFG_LOG_ARCHIVE_KB_STEP);
            if ((right || enter) && g_cfg.log_archive_kb < LWIP_CFG_LOG_ARCHIVE_KB_MAX)
                g_cfg.log_archive_kb = (uint8_t)(g_cfg.log_archive_kb + LWIP_CFG_LOG_ARCHIVE_KB_STEP);
            break;
        case ROW_USERMEM_ENABLED:
            if (enter || left || right)
                g_cfg.usermem_enabled = right ? 1 : left ? 0 : (uint8_t)!g_cfg.usermem_enabled;
            break;
        case ROW_USERMEM_MAX:
            if (left && g_cfg.usermem_max_kb > LWIP_CFG_USERMEM_KB_MIN)
                g_cfg.usermem_max_kb = (uint8_t)(g_cfg.usermem_max_kb - LWIP_CFG_USERMEM_KB_STEP);
            if ((right || enter) && g_cfg.usermem_max_kb + LWIP_CFG_USERMEM_KB_STEP <= swap_max_kb())
                g_cfg.usermem_max_kb = (uint8_t)(g_cfg.usermem_max_kb + LWIP_CFG_USERMEM_KB_STEP);
            break;
        case ROW_LOG_VIEW:
            if (enter)
            {
                log_viewer();
                has_log = log_slots(&log_list) > 0;
            }
            break;
        default:
            break;
        }
    }

    lwip_app_config_save(&g_cfg);
    lwip_app_config_refresh();
    app_net_stop();
    ui_set_idle(NULL);
    ui_end();
    restore_os_screen();
    return 0;
}
