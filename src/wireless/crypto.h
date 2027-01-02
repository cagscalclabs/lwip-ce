#ifndef LWIP_WIRELESS_CRYPTO_H
#define LWIP_WIRELESS_CRYPTO_H

/* Crypto offload to the Wi-Fi bridge, and of X25519 and ECDSA checks to the ARM coprocessor.
 *
 * Every operation is asynchronous, because TLS runs inside USB receive
 * callbacks and cannot wait there for a reply. A start call returns a job
 * handle, or 0 when the caller must do the work itself: offload is off, there
 * is no bridge, the bridge lacks the operation, or every job slot is busy.
 * When a job finishes, altcp_tls_ce_offload_ready() runs from the timer
 * context so waiting handshakes can collect it. A job the bridge never answers
 * finishes as LWIP_CRYPTO_FAILED, and the caller falls back to local code. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct pbuf;

typedef uint16_t lwip_crypto_job_t;
#define LWIP_CRYPTO_MLDSA44_MAX_MESSAGE 4096u

typedef enum
{
    LWIP_CRYPTO_PENDING,
    LWIP_CRYPTO_OK,
    LWIP_CRYPTO_REJECTED, /* bad signature, or an all-zero X25519 result */
    LWIP_CRYPTO_FAILED    /* no answer: do the work locally */
} lwip_crypto_status_t;

/* out = X25519(scalar, point); point NULL means the base point (a public key).
 * out is written when the reply arrives, so it must outlive the job: cancel
 * the job before freeing it. */
lwip_crypto_job_t lwip_crypto_x25519(const uint8_t scalar[32], const uint8_t *point,
                                     uint8_t out[32]);

/* RSA signature check over a SHA-256 digest. alg is CTL_RSA_*; the signature
 * is exactly mod_len bytes. */
lwip_crypto_job_t lwip_crypto_rsa_verify(uint8_t alg, const uint8_t digest[32],
                                         const uint8_t *modulus, size_t mod_len,
                                         const uint8_t *exponent, size_t exp_len,
                                         const uint8_t *sig);

/* P-256 with an uncompressed point. point NULL: out gets our public key (65
 * bytes). Otherwise out gets the ECDH shared secret's x-coordinate (32). The
 * same lifetime rule as lwip_crypto_x25519() applies to out. */
lwip_crypto_job_t lwip_crypto_p256(const uint8_t scalar[32], const uint8_t *point, uint8_t *out);

/* ECDSA P-256 check over a SHA-256 digest; rs is r then s, big-endian. */
lwip_crypto_job_t lwip_crypto_p256_verify(const uint8_t digest[32], const uint8_t pub[65],
                                          const uint8_t rs[64]);

lwip_crypto_job_t lwip_crypto_p384_verify(const uint8_t digest[48], const uint8_t pub[97],
                                          const uint8_t rs[96]);

lwip_crypto_job_t lwip_crypto_sha(uint8_t alg, const uint8_t *data, size_t len, uint8_t *out);

/* len (at most CTL_RANDOM_MAX) bytes from the bridge TRNG into out. */
lwip_crypto_job_t lwip_crypto_random(uint8_t *out, uint8_t len);

/* ML-DSA-44 verification of a message with an empty context. */
lwip_crypto_job_t lwip_crypto_mldsa44_verify(const uint8_t public_key[1312],
                                              const uint8_t signature[2420],
                                              const uint8_t *message, size_t message_len);

/* ML-KEM-512/768 decapsulation from FIPS 203 d || z seed and ciphertext. */
lwip_crypto_job_t lwip_crypto_mlkem512_decaps(const uint8_t seed[64],
                                              const uint8_t ciphertext[768],
                                              uint8_t shared_secret[32]);
lwip_crypto_job_t lwip_crypto_mlkem768_decaps(const uint8_t seed[64],
                                              const uint8_t ciphertext[1088],
                                              uint8_t shared_secret[32]);

/* CTL_CAP_* the bridge offers and the settings allow; 0 before it answers. */
uint8_t lwip_crypto_caps(void);

/* Anything but PENDING releases the job. */
lwip_crypto_status_t lwip_crypto_take(lwip_crypto_job_t job);

void lwip_crypto_cancel(lwip_crypto_job_t job);

/* Asks for fresh reseed input when the bridge TRNG is the entropy source. */
void lwip_crypto_reseed(void);

/* The coprocessor runs one job at a time. Settle waits for the pending job, drop fails it. */
void lwip_crypto_accel_settle(void);
bool lwip_crypto_accel_busy(void);
void lwip_crypto_accel_drop(void);
void lwip_crypto_accel_random(void);

/* Link edges of the bridge netif. */
void lwip_crypto_link(bool up);

/* Forgets jobs and capabilities left behind by an earlier program. */
void lwip_crypto_reset(void);

/* Consumes a crypto reply; false when the frame is not one. */
bool lwip_crypto_reply(const uint8_t *header, struct pbuf *p);

#endif
