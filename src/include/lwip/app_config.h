#ifndef LWIP_APP_CONFIG_H
#define LWIP_APP_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

#include "lwip/logging.h"

#define LWIP_CFG_APPVAR "lwIPCFG"

#define LWIP_CFG_HOSTNAME_MAX 16

#define LWIP_CFG_PCAP_SIZE_4K   (4u * 1024u)
#define LWIP_CFG_PCAP_SIZE_8K   (8u * 1024u)
#define LWIP_CFG_PCAP_SIZE_16K (16u * 1024u)
#define LWIP_CFG_PCAP_SIZE_32K (32u * 1024u)
#define LWIP_CFG_PCAP_SIZE_DEFAULT LWIP_CFG_PCAP_SIZE_4K

/* Hard cap on each log file.  Not user-configurable; kept here for reference
 * by log_file.c and the config app. */
#define LWIP_CFG_LOG_FILE_MAX_BYTES  (16u * 1024u)

/* lwIP's own appvar writes (PCAP, log) stop while this much RAM would no
 * longer be free afterwards. Running user RAM dry makes OS routines that
 * don't check first (CreateVar, Arc_Unarc, ...) throw ERR: Memory and kill
 * the running program, whoever calls them. */
#define LWIP_APPVAR_RAM_FLOOR (4u * 1024u)

/* Log archive budget: total archived (compressed) log bytes to keep, in KiB.
 * Each rotation adds one compressed slot; the oldest slots are deleted until
 * the archive fits. Stored as one byte; 16 KiB steps. */
#define LWIP_CFG_LOG_ARCHIVE_KB_MIN     16u
#define LWIP_CFG_LOG_ARCHIVE_KB_MAX     240u
#define LWIP_CFG_LOG_ARCHIVE_KB_STEP    16u
#define LWIP_CFG_LOG_ARCHIVE_KB_DEFAULT 32u

/* Former setting: a fixed count of uncompressed 16 KiB archive slots. Read
 * only to migrate a saved count to a budget (slots * 16 KiB), and still
 * written so an older lwIP-CE reading this config keeps a similar size. */
#define LWIP_CFG_LOG_ARCHIVE_SLOTS_MIN     1u
#define LWIP_CFG_LOG_ARCHIVE_SLOTS_MAX     9u

#define LWIP_CFG_DNS                  (1u << 0) /* legacy config bit */
#define LWIP_CFG_LOG_USB              (1u << 1) /* legacy config bit */
#define LWIP_CFG_AUTO_NTP             (1u << 2) /* legacy config bit */
#define LWIP_CFG_DHCP                 (1u << 3) /* legacy config bit */
#define LWIP_CFG_TEST_HTTP            (1u << 4)
/* Legacy TLS chain trust bit. The runtime policy is no longer user
 * configurable from the app wizard; CertificateVerify still runs for the
 * live leaf signature. */
#define LWIP_CFG_FULL_CHAIN_VERIFY    (1u << 5)
/* Keep cryptography off the ARM coprocessor of Python models. Inverted, so settings saved before it existed leave the
 * coprocessor on. */
#define LWIP_CFG_NO_ARMACCEL          (1u << 6)
#define LWIP_CFG_LOG_TLS              (1u << 7) /* legacy config bit */

/* lwip_app_config_t.mlkem_groups bits. They are one setting, "Enable Pure
 * ML-KEM/DSA": both bits are set or both clear (normalization turns either
 * one alone, from an older lwIPCFG, into both). The two bits remain so older
 * settings AppVars keep parsing. When on: the standalone MLKEM768 and
 * MLKEM512 TLS groups and ML-DSA-44 certificate / CertificateVerify
 * signatures. */
#define LWIP_CFG_MLKEM512             (1u << 0)
#define LWIP_CFG_MLKEM768             (1u << 1)
#define LWIP_CFG_PURE_PQ              (LWIP_CFG_MLKEM512 | LWIP_CFG_MLKEM768)

/* Legacy runtime fields retained for source compatibility. They are no longer
 * serialized into the settings AppVar. */
#define LWIP_TLS_FLOOR_BYTES        (24u * 1024u)
#define LWIP_MIN_FLOOR_BYTES        LWIP_TLS_FLOOR_BYTES
#define LWIP_CFG_MEM_CAP_DEF        (0xFFFFu)   /* uncapped at init; lwip_start() then sets the caller's heap size */
#define LWIP_CFG_MEM_CAP_STEP       1024u
/* Vestigial log-config fields. The appvar-backed log system was replaced by
 * the unified event callback (lwip_set_event_cb). */
#define LWIP_CFG_LOG_ENABLED_DEF    1u

/* Swap: when enabled and lwIP's heap fills up, lwIP claims a block of free
 * user RAM, up to usermem_max_kb KiB, and allocates from it too. The real
 * limit is half of free RAM (see drivers/usermem.h); the settings app tops
 * out there. KB_MAX only bounds the stored byte. */
#define LWIP_CFG_USERMEM_KB_MIN     4u
#define LWIP_CFG_USERMEM_KB_MAX     254u
#define LWIP_CFG_USERMEM_KB_STEP    2u
#define LWIP_CFG_USERMEM_KB_DEFAULT 16u

/* User-configurable verbosity gate (see lwip_log_verbosity_t). Persisted as
 * a plain uint8_t matching that enum's values. */
#define LWIP_CFG_LOG_VERBOSITY_DEFAULT LWIP_LOG_VERBOSITY_INFO
#define LWIP_CFG_LOG_VERBOSITY_MIN     LWIP_LOG_VERBOSITY_ERROR
#define LWIP_CFG_LOG_VERBOSITY_MAX     LWIP_LOG_VERBOSITY_DEBUG

typedef struct lwip_app_config {
    uint16_t lwip_mem_cap;
    uint8_t flags;
    /* Standalone (non-hybrid) ML-KEM TLS groups, draft-ietf-tls-mlkem:
     * LWIP_CFG_MLKEM512 | LWIP_CFG_MLKEM768, off (0) by default. They have
     * no classical component, so each is opt-in. Shares the RAM byte of the
     * vestigial log_enabled field, which nothing reads, so the struct (and
     * every RAM copy of it) keeps its size; persisted as two settings. */
    union {
        uint8_t log_enabled;     /* vestigial alias; do not use */
        uint8_t mlkem_groups;
    };
    int16_t tz_offset_minutes;
    uint8_t dst_enabled;
    uint8_t log_verbosity;   /* lwip_log_verbosity_t: ERROR|WARNING|INFO|DEBUG */
    /* Deprecated alias retained for source compatibility. */
    union {
        uint16_t pcap_max_bytes;
        uint16_t log_size_bytes; /* Deprecated alias. */
    };
    char hostname[LWIP_CFG_HOSTNAME_MAX];
    uint8_t tls_enabled;
    uint8_t pcap_enabled;       /* User-persisted PCAP on/off toggle. */
    uint8_t file_log_enabled;   /* Route all events to lwIPLog appvar. */
    uint8_t log_archive_kb;     /* Archive budget in KiB (see LWIP_CFG_LOG_ARCHIVE_KB_*). */
    uint8_t crypto_offload; /* hand X25519 and RSA checks to the Wi-Fi bridge */
    uint8_t bridge_rng;     /* seed every random byte from the bridge TRNG */
    uint8_t ocsp_enabled;   /* check certificate revocation via OCSP */
    uint8_t usermem_enabled; /* also allocate from spare user RAM */
    uint8_t usermem_max_kb;  /* how much of it, in KiB */
    uint8_t pq_enabled;      /* "Enable Hybrid ML-KEM": hybrid TLS key exchange */
} lwip_app_config_t;

/** "Enable Pure ML-KEM/DSA" (see LWIP_CFG_PURE_PQ). */
static inline bool lwip_app_config_pure_pq(const lwip_app_config_t *cfg)
{
    return cfg && (cfg->mlkem_groups & LWIP_CFG_PURE_PQ) != 0;
}

void lwip_app_config_defaults(lwip_app_config_t *cfg);
bool lwip_app_config_load(lwip_app_config_t *cfg);
bool lwip_app_config_save(const lwip_app_config_t *cfg);
const lwip_app_config_t *lwip_app_config_get(void);
bool lwip_app_config_refresh(void);

#endif
