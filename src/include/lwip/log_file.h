#ifndef LWIP_LOG_FILE_H
#define LWIP_LOG_FILE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Active log appvar (RAM).  Hard-capped at LWIP_CFG_LOG_FILE_MAX_BYTES
 * (16 KiB).  When it fills, it is compressed into a new archive slot and a
 * fresh active file begins. */
#define LWIP_LOG_APPVAR      "lwIPLog"

/* Longest single formatted log line log_file.c ever writes (including the
 * terminating newline), kept in sync with LOG_LINE_MAX there. The viewer
 * (config app) uses this to size its per-line read buffer so a long line is
 * wrapped across rows instead of silently truncated. */
#define LWIP_LOG_LINE_MAX    192u

/* Archive slot appvars: "lwIPLg00" .. "lwIPLg99", a ring of up to
 * LWIP_LOG_RING_SLOTS archived slots.  A 4-byte ring-metadata appvar
 * (lwIPLgMD: head, count, ring size, session-open flag) tracks them; slot
 * (head + i) % ring size is the i-th oldest.  The oldest slots are deleted
 * once the archived slots together exceed the user's archive budget
 * (LWIP_CFG_LOG_ARCHIVE_KB_*). */
#define LWIP_LOG_ARCHIVE_PFX "lwIPLg"
#define LWIP_LOG_META_APPVAR "lwIPLgMD"
#define LWIP_LOG_RING_SLOTS  100u

/* A compressed slot starts with this 6-byte header, then an LZSS stream
 * (lwip/parsers/lzss.h) of the log text:
 *   0x1B 'L' 'Z' 0x01 | original length (u16 little-endian)
 * A slot without the header is plain log text (slots written before
 * compression, or a log that did not compress). */
#define LWIP_LOG_SLOT_MAGIC     "\x1BLZ\x01"
#define LWIP_LOG_SLOT_MAGIC_LEN 4u
#define LWIP_LOG_SLOT_HDR_LEN   6u

/**
 * Start the file logger.
 *
 * Installs an internal event callback that captures every lwIP event to
 * lwIPLog using a RAM-staging/flush scheme.  Any previously registered event
 * callback is chained: both still fire.
 *
 * Each active log is hard-capped at LWIP_CFG_LOG_FILE_MAX_BYTES (16 KiB).
 * When it fills, it is compressed into the next archive slot; the oldest
 * slots are deleted while the archive exceeds archive_kb.
 *
 * @param archive_kb  Archive budget in KiB (LWIP_CFG_LOG_ARCHIVE_KB_MIN..MAX).
 * @return true on success.
 *
 * @internal Not part of the public API (absent from exports.txt and
 * public_api_manifest.csv on purpose). Called only from the two
 * config-driven entry points (lwip_stack_init() in lwIP.c, and main.c's
 * startup) using the user's persisted file_log_enabled setting -- a dev
 * embedding this stack must not be able to start logging the user disabled,
 * or stop logging the user enabled.
 */
bool lwip_log_file_start(uint8_t archive_kb);

/** Flush the in-RAM staging buffer to the appvar immediately.
 *  No-op if the logger is not running.
 * @internal Not part of the public API. Viewing, clearing, and iterating
 * captured logs is the config app's job (main.c), which reads the appvars
 * directly -- there is deliberately no app-facing API for any of it. A dev
 * embedding this stack should direct the user to the config app to manage
 * their own captured logs, not build another path to them. */
void lwip_log_file_flush(void);

/** Record that the RTC is about to be changed, regardless of log level:
 *
 *    <ts> <source>: Setting clock from <from> to <to>
 *
 * <ts> is the clock before the change; lines after it use the new clock, so
 * this is what explains a jump in log (and capture) times. <from>/<to> are
 * "YYYY-MM-DD HH:MM:SS" local time. No-op if the logger is not running.
 * @internal Called by sntp_time.c just before it writes the RTC. */
void lwip_log_file_clock_set(const char *source, const char *from, const char *to);

/** Stop the file logger, flush remaining data, restore previous callback.
 * @internal Not part of the public API; see lwip_log_file_start(). */
void lwip_log_file_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* LWIP_LOG_FILE_H */
