/**
 * @file handshake.h
 * @brief TLS 1.3 Handshake Protocol
 * @author Anthony Cagliano
 * @author Claude Code
 * @author OpenAI Codex
 *
 * @note Implements TLS 1.3 handshake with PSK and/or ECDHE (X25519) key exchange.
 * @note Certificate chains are checked against a signed truststore appvar when
 *       a matching root subject is available. As a temporary compatibility
 *       policy, the current implementation warns and proceeds when no matching
 *       trust anchor is found or a chain link uses a known unsupported
 *       signature operation/RSA width. Invalid signatures for supported
 *       operations still fail closed.
 */

/*
 * Known constraints:
 * - X25519 is sent in ClientHello1. P-256 is advertised and generated only
 *   speculatively through bridge offload or on demand after a conforming
 *   HelloRetryRequest.
 * - Cross-record non-Certificate handshake message reassembly is bounded at
 *   TLS_HS_REASSEMBLY_MAX bytes (16KB). Certificate chains stream through a
 *   dedicated walker and are not subject to that whole-message bound.
 * - The ALTCP CE transport keeps encrypted input as pbufs and passes complete
 *   records into this layer. Very large non-Certificate handshake messages
 *   are bounded by TLS_HS_REASSEMBLY_MAX.
 */

#ifndef TLS_HANDSHAKE_H
#define TLS_HANDSHAKE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "hash.h"
#include "aes.h"
#include "key.h"
#include "mlkem.h"
#include "x509.h"
#include "tls-alpn.h"
#include "lwip/logging.h"

#ifdef __cplusplus
extern "C"
{
#endif

/* TLS 1.3 Constants */
#define TLS_VERSION_1_3 0x0304
#define TLS_LEGACY_VERSION 0x0303 /* TLS 1.2 for compatibility */
#define TLS_PSK_IDENTITY_MAX_LEN 256

/* Cipher Suites. Non-PSK ClientHello offers 0x1301, 0x1302, 0x1304 in that
 * order; PSK/resumption offers only the SHA-256 suites (0x1301, 0x1304). */
#define TLS_AES_128_GCM_SHA256 0x1301
#define TLS_AES_256_GCM_SHA384 0x1302
#define TLS_AES_128_CCM_SHA256 0x1304

/* Largest traffic-key secret/key sizes across the supported suites. Secrets
 * follow the transcript hash (48 bytes for SHA-384); AES keys are at most 32
 * bytes. The IV is always 12 bytes (RFC 8446 section 5.3). */
#define TLS_TRAFFIC_SECRET_MAX TLS_SHA384_DIGEST_LEN
#define TLS_TRAFFIC_KEY_MAX 32

/* Extension Types */
#define TLS_EXT_SERVER_NAME 0x0000
#define TLS_EXT_RECORD_SIZE_LIMIT   0x001c
#define TLS_EXT_SUPPORTED_GROUPS 0x000a
#define TLS_EXT_SIGNATURE_ALGORITHMS 0x000d
#define TLS_EXT_ALPN 0x0010
#define TLS_EXT_CERTIFICATE_AUTHORITIES 0x002f
#define TLS_EXT_OID_FILTERS 0x0030
#define TLS_EXT_SIGNATURE_ALGORITHMS_CERT 0x0032
#define TLS_EXT_KEY_SHARE 0x0033
#define TLS_EXT_SUPPORTED_VERSIONS 0x002b
#define TLS_EXT_PSK_KEY_EXCHANGE_MODES 0x002d
#define TLS_EXT_PRE_SHARED_KEY 0x0029
#define TLS_EXT_EARLY_DATA 0x002a
#define TLS_EXT_COOKIE 0x002c

/* RFC 8449 record_size_limit value: 4096 bytes as big-endian uint16. */
#define TLS_RECORD_SIZE_LIMIT_4096_HI 0x10
#define TLS_RECORD_SIZE_LIMIT_4096_LO 0x00

/* Named Groups. Only X25519 and P-256 are offered for ECDHE. P-384
 * (0x0018) has primitives but is not offered as a key-exchange group; it is
 * used for ECDSA signatures and truststore anchors. */
#define TLS_NAMED_GROUP_X25519    0x001d
#define TLS_NAMED_GROUP_SECP256R1 0x0017

/* PSK Key Exchange Modes */
#define TLS_PSK_MODE_KE 0x00     /* PSK-only */
#define TLS_PSK_MODE_DHE_KE 0x01 /* PSK with ECDHE */

/* Handshake Message Types */
#define TLS_HANDSHAKE_CLIENT_HELLO 0x01
#define TLS_HANDSHAKE_SERVER_HELLO 0x02
#define TLS_HANDSHAKE_CERTIFICATE 0x0b
#define TLS_HANDSHAKE_CERTIFICATE_REQUEST 0x0d
#define TLS_HANDSHAKE_CERTIFICATE_VERIFY 0x0f

/* Cursor for tls_server_send_flight(), which emits one message per call.
 * Without a server certificate the certificate steps are skipped. */
#define TLS_SERVER_FLIGHT_ENCRYPTED_EXTENSIONS  0
#define TLS_SERVER_FLIGHT_CERTIFICATE           1
#define TLS_SERVER_FLIGHT_CERTIFICATE_VERIFY    2
#define TLS_SERVER_FLIGHT_FINISHED              3
#define TLS_SERVER_FLIGHT_DONE                  4

/* Cursor for tls_send_client_certificate(), which emits the client's response
 * to CertificateRequest one message per call. */
#define TLS_CLIENT_FLIGHT_CERTIFICATE           0
#define TLS_CLIENT_FLIGHT_CERTIFICATE_VERIFY    1
#define TLS_CLIENT_FLIGHT_DONE                  2
#define TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS 0x08
#define TLS_HANDSHAKE_FINISHED 0x14
#define TLS_HANDSHAKE_KEY_UPDATE 0x18
    /* Server-side handshake message types across TLS versions */
    enum tls_server_handshake_type
    {
        TLS_SERVER_HANDSHAKE_HELLO_REQUEST = 0x00, /* TLS 1.2 and earlier */
        TLS_SERVER_HANDSHAKE_SERVER_HELLO = 0x02,
        TLS_SERVER_HANDSHAKE_NEW_SESSION_TICKET = 0x04,
        TLS_SERVER_HANDSHAKE_ENCRYPTED_EXTENSIONS = 0x08,
        TLS_SERVER_HANDSHAKE_CERTIFICATE = 0x0b,
        TLS_SERVER_HANDSHAKE_SERVER_KEY_EXCHANGE = 0x0c, /* TLS 1.2 and earlier */
        TLS_SERVER_HANDSHAKE_CERTIFICATE_REQUEST = 0x0d,
        TLS_SERVER_HANDSHAKE_SERVER_HELLO_DONE = 0x0e, /* TLS 1.2 and earlier */
        TLS_SERVER_HANDSHAKE_CERTIFICATE_VERIFY = 0x0f,
        TLS_SERVER_HANDSHAKE_FINISHED = 0x14,
        TLS_SERVER_HANDSHAKE_KEY_UPDATE = 0x18,
        TLS_SERVER_HANDSHAKE_MESSAGE_HASH = 0xfe /* TLS 1.3 HRR transcript */
    };

/* Content Types */
#define TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC 0x14
#define TLS_CONTENT_TYPE_ALERT 0x15
#define TLS_CONTENT_TYPE_HANDSHAKE 0x16
#define TLS_CONTENT_TYPE_APPLICATION_DATA 0x17

/* Alert Levels */
#define TLS_ALERT_LEVEL_WARNING 0x01
#define TLS_ALERT_LEVEL_FATAL 0x02

/* Alert Descriptions */
#define TLS_ALERT_CLOSE_NOTIFY 0x00
#define TLS_ALERT_UNEXPECTED_MESSAGE 0x0A
#define TLS_ALERT_BAD_RECORD_MAC 0x14
#define TLS_ALERT_RECORD_OVERFLOW 0x16
#define TLS_ALERT_HANDSHAKE_FAILURE 0x28
#define TLS_ALERT_BAD_CERTIFICATE      0x2A
#define TLS_ALERT_UNSUPPORTED_CERTIFICATE 0x2B
#define TLS_ALERT_CERTIFICATE_REVOKED  0x2C
#define TLS_ALERT_CERTIFICATE_EXPIRED  0x2D
#define TLS_ALERT_UNKNOWN_CA 0x30
#define TLS_ALERT_ILLEGAL_PARAMETER 0x2F
#define TLS_ALERT_DECODE_ERROR 0x32
#define TLS_ALERT_DECRYPT_ERROR 0x33
#define TLS_ALERT_PROTOCOL_VERSION 0x46
#define TLS_ALERT_INTERNAL_ERROR 0x50
#define TLS_ALERT_USER_CANCELED 0x5A
#define TLS_ALERT_UNSUPPORTED_EXTENSION 0x6E

/* Bound on flat, cross-record handshake-message reassembly. Certificate
 * messages use a streaming walker instead. */
#define TLS_HS_REASSEMBLY_MAX 16384

    /**
     * @brief Transport write callback used by tls_send_alert / close_notify.
     *
     * altcp_tls_ce sets this on the context during setup so handshake.c can
     * push encrypted records out without depending on lwIP/altcp directly.
     * Implementations should hand the bytes to the transport and return true
     * iff the write was accepted.
     */
    typedef bool (*tls_transport_write_fn)(void *transport_arg,
                                           const uint8_t *data, size_t len);

    /**
     * @brief TLS 1.3 PSK Identity
     */
    struct tls_psk_identity
    {
        uint8_t identity[TLS_PSK_IDENTITY_MAX_LEN]; /* PSK identity (e.g., session ticket) */
        size_t identity_len;                        /* Length of identity */
        uint32_t obfuscated_ticket_age;             /* Obfuscated age for resumption */
    };

    enum tls_psk_type
    {
        TLS_PSK_TYPE_RESUMPTION = 0, /* NewSessionTicket/resumption PSK: "res binder" */
        TLS_PSK_TYPE_EXTERNAL = 1    /* Caller-provisioned external PSK: "ext binder" */
    };

    /**
     * @brief TLS 1.3 Traffic Keys
     */
    struct tls_traffic_keys
    {
        /* Key schedule secrets (suite hash length: 32 or 48 bytes) */
        uint8_t handshake_secret[TLS_TRAFFIC_SECRET_MAX];
        uint8_t master_secret[TLS_TRAFFIC_SECRET_MAX];
        uint8_t resumption_master_secret[TLS_TRAFFIC_SECRET_MAX];

        /* Traffic secrets */
        uint8_t client_handshake_traffic_secret[TLS_TRAFFIC_SECRET_MAX];
        uint8_t server_handshake_traffic_secret[TLS_TRAFFIC_SECRET_MAX];
        uint8_t client_application_traffic_secret[TLS_TRAFFIC_SECRET_MAX];
        uint8_t server_application_traffic_secret[TLS_TRAFFIC_SECRET_MAX];

        /* Derived AEAD keys/IVs (suite key length: 16 or 32 bytes) */
        uint8_t client_handshake_key[TLS_TRAFFIC_KEY_MAX];
        uint8_t client_handshake_iv[12];
        uint8_t server_handshake_key[TLS_TRAFFIC_KEY_MAX];
        uint8_t server_handshake_iv[12];
        uint8_t client_application_key[TLS_TRAFFIC_KEY_MAX];
        uint8_t client_application_iv[12];
        uint8_t server_application_key[TLS_TRAFFIC_KEY_MAX];
        uint8_t server_application_iv[12];
    };

    /**
     * @brief TLS 1.3 Handshake Context
     */
    struct tls_handshake_context
    {
        /* PSK Configuration */
        uint8_t psk[32]; /* Pre-shared key */
        struct tls_psk_identity psk_identity;
        bool psk_mode;              /* true = PSK/PSK+ECDHE, false = pure ECDHE */
        enum tls_psk_type psk_type; /* Binder label selector for offered PSK */

        /* Handshake State */
        uint8_t client_random[32];
        uint8_t server_random[32];
        uint16_t cipher_suite; /* Selected TLS 1.3 cipher suite. */
        uint8_t hash_len;      /* Suite transcript hash length: 32 or 48. */
        uint8_t key_len;       /* Suite AEAD key length: 16 or 32. */
        uint8_t transcript_hash_algo; /* Hash currently running the transcript. */

        /* Serialized first ClientHello. Retained only until the server picks
         * the suite hash: a SHA-384 suite requires re-hashing the ClientHello
         * with SHA-384, which is only known after ServerHello. Never populated
         * in PSK mode (PSK offers SHA-256 suites exclusively). */
        uint8_t *client_hello_buf;
        size_t client_hello_len;

        /* Transcript Hash (running hash of all handshake messages) */
        struct tls_hash_context transcript_hash_storage; /* Embedded storage */
        struct tls_hash_context *transcript_hash;        /* Pointer to storage or NULL */

        /* Derived Keys */
        struct tls_traffic_keys keys;

        /* Record AEAD working state. Kept in the (heap) handshake context so
         * the record path does not put a tls_aes_context on the 4 KiB stack
         * or allocate one per record. */
        struct tls_aes_context record_aes;

        /* Sequence Numbers (for record layer) */
        uint64_t client_seq_num;
        uint64_t server_seq_num;
        uint64_t client_hs_seq_num; /* Handshake traffic sequence numbers */
        uint64_t server_hs_seq_num;
        uint8_t client_key_updates;
        uint8_t server_key_updates;

        /* Connection State */
        enum
        {
            TLS_STATE_INIT,
            TLS_STATE_CLIENT_HELLO_SENT,
            TLS_STATE_HRR_RECEIVED,      /* HRR sent/received; second ClientHello pending */
            TLS_STATE_SERVER_HELLO_RECEIVED,
            TLS_STATE_HANDSHAKE_KEYS_DERIVED,
            TLS_STATE_ENCRYPTED_EXTENSIONS_RECEIVED,
            TLS_STATE_CERTIFICATE_RECEIVED,
            TLS_STATE_CERTIFICATE_VERIFY_RECEIVED,
            TLS_STATE_SERVER_FINISHED_RECEIVED,
            TLS_STATE_HANDSHAKE_COMPLETE,
            TLS_STATE_ERROR
        } state;

        /* Pre-connect pseudo-handshake state. Client ALTCP users gate TCP on
         * the X25519 share only. P-256 may continue through bridge offload in
         * the background, or be generated on demand after an HRR. */
        enum
        {
            TLS_KEYSHARE_STATE_IDLE,
            TLS_KEYSHARE_STATE_GENERATING,
            TLS_KEYSHARE_STATE_READY,
            TLS_KEYSHARE_STATE_ERROR
        } keyshare_state;
        uint8_t keyshare_ready;

        /* ECDHE key exchange state. Both groups are advertised, but
         * ClientHello1 carries only the X25519 key share. */
        uint8_t ecdhe_private[32];   /* Ephemeral X25519 private key */
        /* Computed (EC)DHE shared secret: 32 bytes for X25519/P-256 and the
         * standalone ML-KEM groups (mlkem_negotiated), 64 for the hybrid
         * groups (hybrid_negotiated). */
        uint8_t ecdhe_shared[64];
        uint8_t ecdhe_public[32];    /* Our ephemeral X25519 public key */
        bool ecdhe_negotiated;       /* True if server selected PSK+ECDHE */
        /* X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, src/tls/includes/hybrid.h).
         * hybrid_mode is enum tls_hybrid_mode; 0 (off) is the default and keeps
         * the classical wire format. share_group is the group of the key_share
         * in the most recent ClientHello. hybrid_state holds the client's
         * ML-KEM-768 decapsulation key (heap, 2400 bytes) while a hybrid share
         * is outstanding. */
        uint8_t  hybrid_mode;
        bool     hybrid_negotiated;
        uint16_t share_group;
        uint8_t *hybrid_state;
        /* Standalone MLKEM512 / MLKEM768 (draft-ietf-tls-mlkem). Each mode
         * is enum tls_hybrid_mode for that one group; 0 (off) is the default
         * and leaves the ClientHello and server selection unchanged.
         * hybrid_state doubles as the client state for these groups (always
         * TLS_HYBRID_CLIENT_STATE_LEN bytes); hybrid_state_set is the ML-KEM
         * parameter set it holds (512 / 768). mlkem_negotiated: a standalone
         * group was selected (ecdhe_shared then holds the 32-byte ML-KEM ss). */
        uint8_t  mlkem512_mode;
        uint8_t  mlkem768_mode;
        /* ML-DSA-44 signatures (draft-ietf-tls-mldsa mldsa44 = 0x0904 in
         * CertificateVerify, RFC 9881 id-ml-dsa-44 in certificates). Set only
         * from the user's "Enable Pure ML-KEM/DSA" setting; false (default)
         * leaves the ClientHello unchanged and treats ML-DSA as unsupported. */
        bool     mldsa_enabled;
        bool     mlkem_negotiated;
        uint16_t hybrid_state_set;
        /* Crypto offload (wireless/crypto.h): the X25519 job in flight, the
         * server key share kept for a local fallback, and signature checks
         * still waiting for the bridge's verdict. */
        uint16_t ecdhe_job;
        uint16_t p256_job;
        uint16_t mlkem_job;
        uint16_t mlkem_pending_group;
        uint8_t ecdhe_peer[65];
        uint8_t mlkem_pending_ct[TLS_MLKEM768_CT_LEN];
        uint8_t mlkem_pending_secret[32];
        struct tls_deferred_verify *deferred;

        /* P-256 (secp256r1) ephemeral key pair for ECDHE */
        uint8_t p256_private[32];    /* Ephemeral P-256 private key */
        uint8_t p256_public[65];     /* Our ephemeral P-256 public key (uncompressed) */
        bool client_certificate_requested; /* True if server sent TLS 1.3 CertificateRequest */
        bool client_certificate_compatible; /* Configured identity matches the request */

        /* HelloRetryRequest state (RFC 8446 §4.1.4).
         * hrr_cookie_len > 0 after a valid HRR that carried a cookie extension.
         * hrr_done is set after processing the first HRR so a second HRR is
         * rejected with unexpected_message (RFC 8446 §4.1.4 forbids two HRRs). */
        uint8_t *hrr_cookie;         /* Heap-allocated HRR cookie bytes, or NULL */
        size_t   hrr_cookie_len;     /* Length of hrr_cookie, 0 = no cookie */
        uint16_t hrr_requested_group;/* NamedGroup requested by HRR, or 0 */
        bool     hrr_done;           /* True once one HRR has been processed */
        uint8_t  hrr_session_id[32]; /* CH1 legacy_session_id echoed by the server */
        uint8_t  hrr_session_id_len;
        uint8_t  hrr_ch1_invariant_hash[32]; /* CH1 excluding key_share */
        uint32_t ticket_age_add;     /* NST ticket_age_add */
        uint32_t ticket_received_ms; /* sys_now() when last ticket was accepted */
        uint32_t ticket_lifetime;    /* NST ticket_lifetime, seconds (RFC 8446 4.6.1) */

        /* SNI hostname for server_name extension */
        const char *hostname;

        /* Caller-owned ALPN ProtocolNameList contents (one-byte length plus
         * bytes for each protocol). The configuration must outlive this
         * handshake, as it already must for hostname and key material. */
        const uint8_t *alpn_protocols;
        size_t alpn_protocols_len;
        const uint8_t *negotiated_alpn;
        uint8_t negotiated_alpn_len;

        /* Transport plumbing for outbound records (alerts, close_notify). Set by
         * the altcp layer before the handshake begins. NULL means tls_send_alert
         * just updates local state without emitting on the wire. */
        tls_transport_write_fn transport_write;
        void *transport_arg;

        /* Cross-record handshake message reassembly buffer. Allocated on demand
         * from the custom heap when an inner handshake message exceeds the
         * current decrypted record; freed once the message is consumed.
         * Certificate messages bypass this buffer: body bytes stream through
         * cert_walker (declared below) so only one cert at a time is held
         * flat, regardless of chain depth. hs_reasm_buf still holds the
         * 4-byte handshake header for the in-flight Certificate so the
         * dispatch path can read msg_type uniformly. */
        uint8_t *hs_reasm_buf;
        size_t hs_reasm_cap;
        size_t hs_reasm_len;
        size_t hs_reasm_expected; /* Total bytes expected (4 + body), 0 = idle */
        size_t hs_reasm_body_fed; /* Body bytes routed through cert_walker so far */

        /* Lazy-allocated walker for in-flight Certificate message body.
         * NULL when no Certificate is being received. Struct definition is
         * private to handshake.c. */
        struct tls_cert_walker *cert_walker;

        /* Deferred certificate-chain verification. Each chain link (and the
         * final trust-anchor check) is queued as a job and run one per
         * dispatch tick via tls_cert_jobs_step(), so a slow signature check
         * does not block the stack for the whole chain. Handshake bytes that
         * arrive after the Certificate while jobs are queued are held in
         * hs_deferred and replayed in order once the queue drains. */
        /* Which client traffic keys protect what we send: 0 none (plaintext),
         * 1 handshake keys, 2 application keys. Advances monotonically, so an
         * alert sent after the handshake (even in TLS_STATE_ERROR) is never
         * encrypted under keys the peer has stopped using. */
        uint8_t tx_epoch;
        /* A fatal alert has already been sent; later ones are suppressed so
         * the first (most specific) description is the one on the wire. */
        bool fatal_alert_sent;
        /* A NewSessionTicket was received since the last time the altcp layer
         * cached the resulting PSK. Only a fresh ticket may be (re)cached:
         * caching stamps its receive time, so re-caching an old one would
         * extend its lifetime (RFC 8446 4.6.1, Appendix C.4). */
        bool ticket_fresh;
        /* A server Finished or KeyUpdate was just processed. RFC 8446 5.1:
         * messages must not span a key change, so nothing may follow it in
         * the same record. Cleared at the record boundary. */
        bool key_change_pending;
        /* The ClientHello carried a server_name extension. */
        bool sni_sent;

        struct tls_cert_job *cert_jobs;
        uint8_t cert_jobs_count;
        bool ocsp_enabled;
        bool ocsp_pending;
        uint8_t *hs_deferred;
        size_t hs_deferred_len;
        size_t hs_deferred_cap;


        /* True once close_notify has been sent so we don't send it twice. */
        bool close_notify_sent;

        /* Negotiated record size limit (RFC 8449). Set from the server's
         * EncryptedExtensions echo; defaults to the TLS maximum (16384).
         * The decryption path enforces this and sends record_overflow if
         * a plaintext record exceeds it. */
        uint16_t peer_record_size_limit;

        /* True once a close_notify alert has been received from the peer
         * (RFC 8446 6.1). The altcp layer checks this to deliver an EOF to
         * the application the same way it would for a TCP FIN, instead of
         * silently discarding the alert and leaving the application hanging
         * on a read that never completes. */
        bool peer_close_notify_received;

        /* Leaf cert public key captured during Certificate-receive.
         * Used by tls_recv_certificate_verify to verify the server's
         * CertificateVerify signature. Key material pointers reference a
         * heap block containing the copied public-key material; freed in
         * tls_handshake_cleanup (leaf_pubkey.allocated=true).
         * alg == TLS_ALG_UNKNOWN when no leaf cert has been seen. */
        struct tls_key leaf_pubkey;

        /* Server identity for cert-authenticated server mode. All are caller-
         * owned and must outlive the handshake (held by the altcp config).
         * server_cert == server_chain[0] when chain_len > 0. */
        struct tls_x509_object  *server_cert;       /* leaf cert; NULL = PSK-only mode */
        struct tls_key          *server_key;        /* private key for leaf cert */
        struct tls_x509_object **server_chain;      /* cert chain: leaf first, then intermediates */
        size_t                   server_chain_len;  /* number of entries in server_chain */
        uint8_t                  server_flight_step; /* tls_server_send_flight cursor */
        uint8_t                  client_flight_step; /* tls_send_client_certificate cursor */
        struct tls_key          *client_key;        /* optional mTLS private key */
        struct tls_x509_object **client_chain;      /* mTLS chain, leaf first */
        size_t                   client_chain_len;
    };

    /**
     * @brief Initialize a TLS 1.3 PSK handshake context
     *
     * @param ctx Handshake context to initialize
     * @param psk Pre-shared key (32 bytes)
     * @param psk_identity PSK identity
     * @return true on success, false on failure
     */
    bool tls_handshake_init(
        struct tls_handshake_context *ctx,
        const uint8_t psk[32],
        const struct tls_psk_identity *psk_identity);

#define TLS_KEYSHARE_X25519_READY 0x01u
#define TLS_KEYSHARE_P256_READY   0x02u
#define TLS_KEYSHARE_BOTH_READY   (TLS_KEYSHARE_X25519_READY | TLS_KEYSHARE_P256_READY)

    /** Initialize a client handshake without generating its public shares. */
    bool tls_handshake_keyshares_begin(
        struct tls_handshake_context *ctx,
        const uint8_t psk[32],
        const struct tls_psk_identity *psk_identity);

    /** Advance staged X25519 generation. TCP may open when this returns 1. */
    int tls_handshake_keyshares_step(struct tls_handshake_context *ctx);

    /**
     * Advance P-256 public-share generation.
     * @param allow_software  Permit the blocking local fallback. This is false
     *        for speculative work and true only after an HRR requests P-256.
     * @return 1 when ready, 0 while bridge work is pending, or -1 on failure.
     */
    int tls_handshake_p256_step(struct tls_handshake_context *ctx,
                                bool allow_software);

    /**
     * @brief Generate ClientHello message
     *
     * Creates a TLS 1.3 ClientHello with PSK extension for resumption or
     * PSK-only mode. The message includes:
     * - Random nonce
     * - Cipher suites (TLS_AES_128_GCM_SHA256 and TLS_AES_128_CCM_SHA256)
     * - Extensions (supported_versions, psk_key_exchange_modes, pre_shared_key)
     * - PSK binder (HMAC of transcript)
     *
     * @param ctx Handshake context
     * @param out Output buffer for ClientHello, or NULL to query its size
     * @param out_len Size of output buffer; must be zero when out is NULL
     * @param written Number of bytes written, or required when querying
     * @return true on success, false on failure
     *
     */
    bool tls_send_client_hello(
        struct tls_handshake_context *ctx,
        uint8_t *out,
        size_t out_len,
        size_t *written);

    /**
     * @brief Process ServerHello message
     *
     * Parses and validates ServerHello from server:
     * - Extracts server random
     * - Verifies cipher suite selection
     * - Processes extensions (supported_versions, pre_shared_key)
     * - Updates transcript hash
     *
     * @param ctx Handshake context
     * @param data ServerHello message data
     * @param data_len Length of ServerHello
     * @return true on success, false on failure
     *
     */
    bool tls_recv_server_hello(
        struct tls_handshake_context *ctx,
        const uint8_t *data,
        size_t data_len);

    /**
     * @brief Derive handshake keys from PSK
     *
     * Performs TLS 1.3 key schedule for PSK-only mode:
     * 1. Early Secret = HKDF-Extract(0, PSK)
     * 2. Handshake Secret = HKDF-Extract(Early Secret, 0)
     * 3. Derive handshake traffic secrets
     * 4. Derive handshake keys and IVs
     *
     * @param ctx Handshake context
     * @return true on success, false on failure
     *
     */
    /**
     * @brief Collect work handed to the Wi-Fi bridge.
     *
     * Call before the ClientHello is built, before handshake keys are
     * derived, and before the handshake is declared complete.
     *
     * @return 1 when everything is in, 0 while the bridge is still working,
     *         -1 on failure (alert sent, state set to TLS_STATE_ERROR)
     */
    int tls_offload_settle(struct tls_handshake_context *ctx);

    bool tls_derive_handshake_keys(struct tls_handshake_context *ctx);

    /**
     * @brief Derive application keys
     *
     * Derives application traffic keys from master secret:
     * 1. Master Secret = HKDF-Extract(Handshake Secret, 0)
     * 2. Derive application traffic secrets
     * 3. Derive application keys and IVs
     *
     * @param ctx Handshake context
     * @return true on success, false on failure
     *
     */
    bool tls_derive_application_keys(struct tls_handshake_context *ctx);

    /**
     * @brief Generate Finished message
     *
     * Creates Finished message with HMAC verification:
     * finished_key = HKDF-Expand-Label(traffic_secret, "finished", "", 32)
     * verify_data = HMAC(finished_key, transcript_hash)
     *
     * @param ctx Handshake context
     * @param is_client true for client Finished, false for server Finished
     * @param out Output buffer for Finished message
     * @param out_len Size of output buffer
     * @param written Number of bytes written
     * @return true on success, false on failure
     *
     */
    bool tls_send_finished(
        struct tls_handshake_context *ctx,
        bool is_client,
        uint8_t *out,
        size_t out_len,
        size_t *written);

    /**
     * @brief Generate an empty TLS 1.3 client Certificate message.
     *
     * Used when a server sent CertificateRequest but the client has no
     * configured client identity. TLS 1.3 clients reply with an empty
     * Certificate message, then send Finished.
     *
     * @param ctx Handshake context
     * @param out Output buffer for Certificate message
     * @param out_len Size of output buffer
     * @param written Number of bytes written
     * @return true on success, false on failure
     */
    bool tls_send_empty_certificate(
        struct tls_handshake_context *ctx,
        uint8_t *out,
        size_t out_len,
        size_t *written);

    /** Build client Certificate and CertificateVerify, or an empty Certificate. */
    bool tls_send_client_certificate(
        struct tls_handshake_context *ctx,
        uint8_t *out,
        size_t out_len,
        size_t *written);

    /**
     * @brief Process decrypted inner plaintext from a pbuf chain.
     *
     * Post-AEAD dispatch entry called by the altcp layer's streaming record
     * decrypter. Walks the decrypted pbuf chain segment-by-segment and feeds
     * each segment into the cross-record handshake-message reassembler.
     *
     * @param ctx Handshake context
     * @param inner_content_type Decrypted TLSInnerPlaintext content type
     * @param plaintext Decrypted-plaintext pbuf chain
     * @param plaintext_len Total bytes of plaintext to walk (<= chain length)
     * @return true on success, false on fatal protocol/parse failure
     */
    struct pbuf;
    bool tls_process_inner_plaintext_pbuf(
        struct tls_handshake_context *ctx,
        uint8_t inner_content_type,
        const struct pbuf *plaintext,
        size_t plaintext_len);

    /**
     * @brief True while certificate-chain verification jobs are queued.
     * Handshake processing past the Certificate is held until they finish.
     */
    bool tls_cert_jobs_pending(const struct tls_handshake_context *ctx);

#define TLS_OCSP_URL_MAX 128u

    /* One authenticated status lookup detached from a verified certificate
     * link. The transport owns this object until tls_ocsp_query_free(). */
    struct tls_ocsp_query {
        char url[TLS_OCSP_URL_MAX];
        uint8_t serial[20];
        uint8_t serial_len;
        uint8_t issuer_name_hash[20];
        uint8_t issuer_key_hash[20];
        struct tls_key issuer;
        uint8_t *issuer_mat;
        size_t issuer_mat_len;
        bool allow_mldsa;   /* handshake's mldsa_enabled, for the response */
    };


    /**
     * @brief Run one queued certificate verification job.
     *
     * Call from a periodic tick while tls_cert_jobs_pending(). When the queue
     * drains, handshake bytes held back behind the Certificate are replayed
     * in order. Returns false on a fatal failure (bad chain, or a failure in
     * the replayed messages): a fatal alert has been sent, ctx->state is
     * TLS_STATE_ERROR, and the caller must abort the connection.
     */
    bool tls_cert_jobs_step(struct tls_handshake_context *ctx);

    /* Run one certificate job and transfer any resulting OCSP lookup to the
     * caller without copying its issuer key. */
    bool tls_cert_jobs_step_ocsp(struct tls_handshake_context *ctx,
                                 struct tls_ocsp_query **query_out);
    void tls_ocsp_query_free(struct tls_ocsp_query *query);
    bool tls_ocsp_jobs_pending(const struct tls_handshake_context *ctx);
    bool tls_ocsp_job_done(struct tls_handshake_context *ctx,
                           int ocsp_status);

    /**
     * @brief Register a transport write callback for outbound records.
     *
     * Used by the altcp_tls_ce layer to give the handshake code a way to send
     * alerts/close_notify without including lwIP. Must be called after
     * tls_handshake_init and before any operation that might emit a record.
     */
    void tls_set_transport(
        struct tls_handshake_context *ctx,
        tls_transport_write_fn write_fn,
        void *transport_arg);

    /**
     * @brief Send a close_notify alert (warning level) and remember that we did.
     *
     * Idempotent: subsequent calls are no-ops. Intended to be called from the
     * altcp close path before the TCP FIN.
     *
     * @return true if close_notify was sent (or already sent), false on failure.
     */
    bool tls_send_close_notify(struct tls_handshake_context *ctx);

/** Send one fatal alert under the currently active record epoch. */
bool tls_send_fatal_alert(struct tls_handshake_context *ctx, uint8_t description);

/* TLS 1.3 server role (ECDSA P-256 certificate or external PSK, with X25519).
 * Parses ClientHello and builds either a legal X25519 HelloRetryRequest or
 * ServerHello into `out`; then tls_derive_handshake_keys(), followed by
 * tls_server_send_flight() for EncryptedExtensions, optional Certificate and
 * CertificateVerify, and Finished. Finally derive application keys and call
 * tls_server_recv_finished() for the client's Finished. */
bool tls_server_recv_client_hello(struct tls_handshake_context *ctx,
                                  const uint8_t *msg, size_t len,
                                  uint8_t *out, size_t out_cap, size_t *written);
bool tls_server_send_flight(struct tls_handshake_context *ctx,
                            uint8_t *out, size_t out_cap, size_t *written);
bool tls_server_recv_finished(struct tls_handshake_context *ctx,
                              const uint8_t *msg, size_t len);

/* Set the server's certificate chain and private key on a server-mode context.
 * Must be called before tls_server_recv_client_hello.
 * chain[0] is the leaf; chain[1..chain_len-1] are intermediates (omit root).
 * key must have ec.priv != NULL. All are caller-owned. */
void tls_server_set_cert(struct tls_handshake_context *ctx,
                         struct tls_x509_object **chain, size_t chain_len,
                         struct tls_key *key);

/** Return a human-readable name for a TLS alert description byte (e.g. "bad_record_mac"). */
const char *tls_alert_name(uint8_t description);


    /**
     * @brief Clean up handshake context
     *
     * Securely zeroes sensitive data.
     *
     * @param ctx Handshake context to clean
     */
    void tls_handshake_cleanup(struct tls_handshake_context *ctx);


#ifdef __cplusplus
}
#endif

#endif /* TLS_HANDSHAKE_H */
