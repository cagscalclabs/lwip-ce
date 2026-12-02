/**
 * @file lzss.h
 * @brief Fast LZSS compression for lwIP-CE
 * @author Anthony Cagliano
 * @author Claude Code
 *
 * @note Byte-aligned LZSS with a 4 KiB window and match lengths of 3..18. The
 * per-token loops are eZ80 assembly that runs from the 0xE30800 fast-RAM
 * window. The format and a bit-exact host reference live in
 * tools/lzss/lzss.py, which can compress or decompress files for the
 * calculator.
 *
 * Two interfaces share the same stream format:
 * - One-shot: lzss_compress() / lzss_decompress() on whole buffers. Fastest,
 *   no heap use.
 * - Streaming: an encoder or decoder object takes input in pieces and hands
 *   output to a callback. For any input, the encoder's output is
 *   byte-identical to lzss_compress(), however the input is split.
 *
 * Known constraints:
 * - As with every lwIP-CE function, call lwip_start() first. Before that, the
 *   library isn't wired up and every call returns 0.
 * - The compressor is greedy with a single 256-entry hash probe per position.
 *   This trades ratio for speed (roughly 35-45% on text).
 * - The 0xE30800 window is shared with the TLS crypto primitives. Do not call
 *   these functions from inside a crypto operation. The streaming callbacks
 *   may freely use TLS or crypto: the encoder saves its state around them.
 * - The compressor disables interrupts while its core runs, then restores
 *   them.
 * - The stream has no header or length field. Store the original length
 *   yourself if a reader needs it before decompressing.
 */

#ifndef LWIP_CE_LZSS_H
#define LWIP_CE_LZSS_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the back-reference window, in bytes. */
#define LZSS_WINDOW_SIZE 4096
/** Shortest and longest match lengths the format can encode. */
#define LZSS_MIN_MATCH 3
#define LZSS_MAX_MATCH 18

/** Error return for the one-shot functions. */
#define LZSS_ERR ((size_t)-1)

/** Worst-case compressed size of an n-byte input (every byte a literal). */
#define LZSS_COMPRESS_BOUND(n) ((n) + (((n) + 7) / 8))

/** Status codes for the streaming interface. */
typedef enum {
    LZSS_OK = 0,
    LZSS_E_ARG = -1,      /**< NULL object or invalid argument. */
    LZSS_E_NOMEM = -2,    /**< Allocation failed. */
    LZSS_E_CORRUPT = -3,  /**< Decoder: the stream is malformed. */
    LZSS_E_TRUNCATED = -4,/**< Decoder: the stream ended inside a token. */
    LZSS_E_ABORTED = -5,  /**< The output callback returned false. */
} lzss_status_t;

/**
 * Output callback for the streaming interface.
 * @param data  bytes produced; valid only for the duration of the call
 * @param len   number of bytes (never 0)
 * @param user  the pointer given to the write/finish call
 * @return true to continue, false to abort. The call then returns
 *         LZSS_E_ABORTED and the object must be freed or reset.
 */
typedef bool (*lzss_emit_fn)(const void *data, size_t len, void *user);

/**
 * Compress a buffer.
 * @param src      input
 * @param src_len  input length
 * @param dst      output buffer; must not overlap src
 * @param dst_cap  size of dst. LZSS_COMPRESS_BOUND(src_len) always suffices.
 * @return compressed length, or LZSS_ERR if dst is too small.
 */
size_t lzss_compress(const void *src, size_t src_len, void *dst, size_t dst_cap);

/**
 * Decompress a buffer. src may be in flash (an archived variable).
 * @param src      compressed stream
 * @param src_len  stream length
 * @param dst      output buffer; must not overlap src
 * @param dst_cap  size of dst
 * @return decompressed length, or LZSS_ERR if the stream is malformed or
 *         truncated, or does not fit in dst_cap.
 */
size_t lzss_decompress(const void *src, size_t src_len, void *dst, size_t dst_cap);

/** Opaque streaming encoder. */
typedef struct lzss_encoder lzss_encoder_t;
/** Opaque streaming decoder. */
typedef struct lzss_decoder lzss_decoder_t;

/**
 * Create a streaming encoder.
 * @param chunk  input staging size in bytes (0 = 1024). Larger values cost
 *               heap but slide the window less often. The heap cost is
 *               about LZSS_WINDOW_SIZE + chunk + 1 KiB.
 * @return the encoder, or NULL if out of memory.
 */
lzss_encoder_t *lzss_encoder_new(size_t chunk);

/**
 * Feed input to the encoder. Output is emitted in batches, not necessarily
 * during every call. Large pieces are faster than many small ones.
 */
lzss_status_t lzss_encoder_write(lzss_encoder_t *enc, const void *data, size_t len,
                                 lzss_emit_fn emit, void *user);

/**
 * Compress any remaining input and emit the rest of the stream. Afterwards the
 * encoder is reset and can start a new stream.
 */
lzss_status_t lzss_encoder_finish(lzss_encoder_t *enc, lzss_emit_fn emit, void *user);

/** Free an encoder. NULL is ignored. */
void lzss_encoder_free(lzss_encoder_t *enc);

/**
 * Create a streaming decoder.
 * @param chunk  output staging size in bytes (0 = 1024). The heap cost is
 *               about LZSS_WINDOW_SIZE + chunk.
 * @return the decoder, or NULL if out of memory.
 */
lzss_decoder_t *lzss_decoder_new(size_t chunk);

/**
 * Feed compressed bytes to the decoder. Decompressed bytes go to emit as they
 * are produced. On LZSS_E_CORRUPT or LZSS_E_ABORTED the decoder must be reset
 * with lzss_decoder_finish() or freed.
 */
lzss_status_t lzss_decoder_write(lzss_decoder_t *dec, const void *data, size_t len,
                                 lzss_emit_fn emit, void *user);

/**
 * End the stream. Returns LZSS_E_TRUNCATED if the input stopped inside a
 * token, LZSS_OK otherwise. The decoder is reset either way.
 */
lzss_status_t lzss_decoder_finish(lzss_decoder_t *dec);

/** Free a decoder. NULL is ignored. */
void lzss_decoder_free(lzss_decoder_t *dec);

#ifdef __cplusplus
}
#endif

#endif /* LWIP_CE_LZSS_H */
