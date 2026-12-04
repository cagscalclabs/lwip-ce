/**
 * @file hybrid.h
 * @author Anthony Cagliano
 * @brief X25519MLKEM768 and SecP256r1MLKEM768 hybrid key agreement for
 *        TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05, docs/rfc/).
 *
 * Wire formats (draft Section 4):
 *   X25519MLKEM768 (0x11EC):
 *     client key_exchange = ML-KEM-768 ek (1184) || X25519 public (32)  = 1216
 *     server key_exchange = ML-KEM-768 ct (1088) || X25519 public (32)  = 1120
 *     shared secret       = ML-KEM ss (32)       || X25519 ss (32)      =   64
 *   The ML-KEM part comes first in all three (the draft notes this group
 *   name reverses the usual hybrid order for historical reasons).
 *   SecP256r1MLKEM768 (0x11EB):
 *     client key_exchange = P-256 point (65)     || ML-KEM-768 ek (1184) = 1249
 *     server key_exchange = P-256 point (65)     || ML-KEM-768 ct (1088) = 1153
 *     shared secret       = ECDH x-coord (32)    || ML-KEM ss (32)       =   64
 *   The ECDH part comes first; points are uncompressed (0x04 || X || Y).
 * SecP384r1MLKEM1024 is not implemented.
 *
 * The TLS handshake uses these through tls_handshake_context; they are also
 * exported so applications and tests can exercise the key shares directly.
 * Errors return the TLS alert the draft mandates, 0 on success.
 */

#ifndef tls_hybrid_h
#define tls_hybrid_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "mlkem.h"

/** Hybrid groups are compiled into the TLS state machine. */
#define TLS_HYBRID_KEX 1

#define TLS_NAMED_GROUP_X25519MLKEM768       0x11EC  /**< draft Section 6: 4588 */
#define TLS_X25519MLKEM768_CLIENT_SHARE_LEN  1216    /**< 1184 + 32 */
#define TLS_X25519MLKEM768_SERVER_SHARE_LEN  1120    /**< 1088 + 32 */
#define TLS_X25519MLKEM768_SECRET_LEN        64      /**< 32 + 32 */
/** Client-side state kept between ClientHello and ServerHello: the ML-KEM-768
 *  decapsulation key (it embeds the encapsulation key sent in the share). */
#define TLS_X25519MLKEM768_CLIENT_STATE_LEN  TLS_MLKEM768_DK_LEN

#define TLS_NAMED_GROUP_SECP256R1MLKEM768       0x11EB  /**< draft Section 6: 4587 */
#define TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN  1249    /**< 65 + 1184 */
#define TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN  1153    /**< 65 + 1088 */
#define TLS_SECP256R1MLKEM768_SECRET_LEN        64      /**< 32 + 32 */
#define TLS_SECP256R1MLKEM768_CLIENT_STATE_LEN  TLS_MLKEM768_DK_LEN

/** Largest hybrid shares and secret, for buffer sizing. */
#define TLS_HYBRID_CLIENT_SHARE_MAX  TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN
#define TLS_HYBRID_SERVER_SHARE_MAX  TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN
#define TLS_HYBRID_SECRET_LEN        64
#define TLS_HYBRID_CLIENT_STATE_LEN  TLS_MLKEM768_DK_LEN

/** Hybrid key-exchange policy (tls_handshake_context.hybrid_mode). */
enum tls_hybrid_mode {
    /** Classical groups only; the default, wire-identical to builds
     *  without hybrid support. */
    TLS_HYBRID_OFF = 0,
    /** Client: advertise X25519MLKEM768 and SecP256r1MLKEM768 in
     *  supported_groups but send the X25519 share; a server that wants the hybrid group asks for it with a
     *  HelloRetryRequest (avoids ML-KEM keygen for classical servers).
     *  Server: select X25519MLKEM768 when the client sent that share. */
    TLS_HYBRID_ENABLED = 1,
    /** Client: send the X25519MLKEM768 share in ClientHello1 (classical
     *  servers answer with a HelloRetryRequest for X25519 or P-256).
     *  Server: as ENABLED, and also send a HelloRetryRequest for a hybrid
     *  group (X25519MLKEM768 first) the client advertised without a share. */
    TLS_HYBRID_PREFERRED = 2
};

/***************************************************************************
 * @brief Client: generate the ML-KEM-768 half of the key share.
 * @param state TLS_X25519MLKEM768_CLIENT_STATE_LEN bytes, caller-owned.
 * @returns false if the RNG cannot supply 192-bit strength yet.
 */
bool tls_x25519mlkem768_client_keygen(uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN]);

/** Client: write the 1216-byte key_exchange (ek || X25519 public). */
void tls_x25519mlkem768_client_share(uint8_t share[TLS_X25519MLKEM768_CLIENT_SHARE_LEN],
                                     const uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN],
                                     const uint8_t x25519_public[32]);

/***************************************************************************
 * @brief Client: process the server's key_exchange into the 64-byte secret.
 * @returns 0, or the alert to send: illegal_parameter (0x2F) for a wrong
 *          length or a failed X25519 (incl. the all-zero check);
 *          internal_error (0x50) if decapsulation fails otherwise.
 *          On error secret is zeroed.
 */
uint8_t tls_x25519mlkem768_client_finish(uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                                         const uint8_t *server_share, size_t server_share_len,
                                         const uint8_t state[TLS_X25519MLKEM768_CLIENT_STATE_LEN],
                                         const uint8_t x25519_private[32]);

/***************************************************************************
 * @brief Server: answer a client key_exchange.
 * Writes the 1120-byte server key_exchange (ct || X25519 public) and the
 * 64-byte secret.
 * @returns 0, or illegal_parameter (0x2F) for a wrong length, a failed
 *          FIPS 203 Section 7.2 encapsulation-key check, or a failed X25519;
 *          internal_error (0x50) if encapsulation fails otherwise (RNG).
 *          On error both outputs are zeroed.
 */
uint8_t tls_x25519mlkem768_server_respond(uint8_t server_share[TLS_X25519MLKEM768_SERVER_SHARE_LEN],
                                          uint8_t secret[TLS_X25519MLKEM768_SECRET_LEN],
                                          const uint8_t *client_share, size_t client_share_len,
                                          const uint8_t x25519_private[32],
                                          const uint8_t x25519_public[32]);

/***************************************************************************
 * SecP256r1MLKEM768. Same contracts as the X25519MLKEM768 functions above,
 * with the 65-byte uncompressed P-256 point (validated on the curve; an
 * invalid point is illegal_parameter) and the ECDH-first order. The client
 * state is the same ML-KEM-768 dk (tls_x25519mlkem768_client_keygen).
 */
void tls_secp256r1mlkem768_client_share(uint8_t share[TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN],
                                        const uint8_t state[TLS_SECP256R1MLKEM768_CLIENT_STATE_LEN],
                                        const uint8_t p256_public[65]);
uint8_t tls_secp256r1mlkem768_client_finish(uint8_t secret[TLS_SECP256R1MLKEM768_SECRET_LEN],
                                            const uint8_t *server_share, size_t server_share_len,
                                            const uint8_t state[TLS_SECP256R1MLKEM768_CLIENT_STATE_LEN],
                                            const uint8_t p256_private[32]);
uint8_t tls_secp256r1mlkem768_server_respond(uint8_t server_share[TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN],
                                             uint8_t secret[TLS_SECP256R1MLKEM768_SECRET_LEN],
                                             const uint8_t *client_share, size_t client_share_len,
                                             const uint8_t p256_private[32],
                                             const uint8_t p256_public[65]);

#ifdef TLS_HYBRID_INTERNAL
/* Group-generic forms used by the TLS state machine (not exported). group
 * is a hybrid codepoint; ecdh_* are the X25519 (32-byte public) or P-256
 * (65-byte public) key pair matching it. */
bool tls_hybrid_group_supported(uint16_t group);
size_t tls_hybrid_client_share_len(uint16_t group);  /**< 0 if not hybrid */
size_t tls_hybrid_server_share_len(uint16_t group);  /**< 0 if not hybrid */
void tls_hybrid_client_share(uint16_t group, uint8_t *share, const uint8_t *state,
                             const uint8_t *ecdh_public);
uint8_t tls_hybrid_client_finish(uint16_t group, uint8_t secret[TLS_HYBRID_SECRET_LEN],
                                 const uint8_t *server_share, size_t server_share_len,
                                 const uint8_t *state, const uint8_t *ecdh_private);
uint8_t tls_hybrid_server_respond(uint16_t group, uint8_t *server_share,
                                  uint8_t secret[TLS_HYBRID_SECRET_LEN],
                                  const uint8_t *client_share, size_t client_share_len,
                                  const uint8_t *ecdh_private, const uint8_t *ecdh_public);
#endif

#ifdef TLS_HYBRID_TEST
/* Validation only, never in release builds: the TLS 1.3 handshake secret
 * (no PSK) from fixed ML-KEM and X25519 component secrets, through the same
 * concatenation and key-schedule code the handshake uses. */
bool tls_x25519mlkem768_handshake_secret_derand(uint8_t *handshake_secret, uint8_t hash_algorithm,
                                                const uint8_t mlkem_ss[32],
                                                const uint8_t x25519_ss[32]);
/* The same for SecP256r1MLKEM768 (ECDH ss first). */
bool tls_secp256r1mlkem768_handshake_secret_derand(uint8_t *handshake_secret, uint8_t hash_algorithm,
                                                   const uint8_t ecdh_ss[32],
                                                   const uint8_t mlkem_ss[32]);
#endif

#endif
