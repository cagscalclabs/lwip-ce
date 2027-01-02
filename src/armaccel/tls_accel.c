#include <string.h>

#include "armaccel.h"
#include "../tls/includes/accel.h"
#include "../tls/includes/hash.h"
#include "../tls/includes/mldsa.h"
#include "../tls/includes/mlkem.h"

#define COUNT(list) (sizeof(list) / sizeof((list)[0]))
#define CALL(function, inputs, outputs) \
    verdict(lwip_armaccel_call(function, inputs, COUNT(inputs), outputs, COUNT(outputs)))

/* Shorter jobs are faster on the eZ80, or as fast. */
#define MIN_HASH_BLOCKS 2
#define MIN_AES_BYTES   256
#define MIN_ROUNDS      2

#define MAX_ROUNDS       1024
#define MAX_PASSWORD     128
#define AES_KEY_MAX      32
#define AES_COUNTER_LAST 15

static const uint8_t zeros[AES_KEY_MAX];

static tls_accel_t verdict(uint8_t status)
{
    return status == ARMACCEL_JOB_OK ? TLS_ACCEL_OK
         : status == ARMACCEL_JOB_REJECTED ? TLS_ACCEL_REJECTED
                                           : TLS_ACCEL_UNAVAILABLE;
}

/* The coprocessor's words are big-endian. */
static void reverse_words(uint8_t *at, uint8_t word, uint8_t count)
{
    for (; count--; at += word)
    {
        for (uint8_t i = 0; i < word / 2; i++)
        {
            uint8_t byte = at[i];

            at[i] = at[word - 1 - i];
            at[word - 1 - i] = byte;
        }
    }
}

/* header is empty, or the sponge's rate. */
static size_t hash_blocks(uint8_t function, uint8_t *state, uint8_t state_len, const uint8_t *header,
                          uint8_t header_len, uint8_t block, const uint8_t *data, size_t len)
{
    size_t done = 0;

    if (!lwip_armaccel_active())
        return 0;
    while (len - done >= (size_t)MIN_HASH_BLOCKS * block)
    {
        size_t part = len - done;
        part = (part > ARMACCEL_BULK_MAX ? ARMACCEL_BULK_MAX : part) / block * block;
        const lwip_armaccel_input_t inputs[] = {{state, state_len}, {header, header_len}, {data + done, part}};
        const lwip_armaccel_output_t outputs[] = {{state, state_len}};

        if (CALL(function, inputs, outputs) != TLS_ACCEL_OK)
            break;
        done += part;
    }
    return done;
}

size_t tls_accel_sha256(uint32_t state[8], const uint8_t *data, size_t len)
{
    size_t done;

    if (!lwip_armaccel_active())
        return 0;
    reverse_words((uint8_t *)state, 4, 8);
    done = hash_blocks(ARMACCEL_SHA256_BLOCKS, (uint8_t *)state, 32, NULL, 0, 64, data, len);
    reverse_words((uint8_t *)state, 4, 8);
    return done;
}

size_t tls_accel_sha512(uint64_t state[8], const uint8_t *data, size_t len)
{
    size_t done;

    if (!lwip_armaccel_active())
        return 0;
    reverse_words((uint8_t *)state, 8, 8);
    done = hash_blocks(ARMACCEL_SHA512_BLOCKS, (uint8_t *)state, 64, NULL, 0, 128, data, len);
    reverse_words((uint8_t *)state, 8, 8);
    return done;
}

size_t tls_accel_keccak(uint8_t state[200], uint8_t rate, const uint8_t *data, size_t len)
{
    const uint8_t header[4] = {rate};

    return hash_blocks(ARMACCEL_KECCAK_ABSORB, state, 200, header, sizeof header, rate, data, len);
}

static void advance_counter(uint8_t *counter, size_t blocks)
{
    for (uint8_t i = AES_COUNTER_LAST; blocks && i > AES_COUNTER_LAST - 4; i--)
    {
        blocks += counter[i];
        counter[i] = (uint8_t)blocks;
        blocks >>= 8;
    }
}

bool tls_accel_aes(const tls_accel_aes_t *aes, const uint8_t *in, uint8_t *out, size_t len, size_t *total)
{
    const uint8_t header[4] = {aes->mode, aes->key_len};
    bool mac_only = aes->mode == ARMACCEL_AES_GHASH || aes->mode == ARMACCEL_AES_CCM_VERIFY;
    uint8_t unused[ARMACCEL_AES_BLOCK];
    size_t done = 0;

    *total = 0;
    if (!lwip_armaccel_active())
        return true;
    while (len - done >= MIN_AES_BYTES)
    {
        size_t part = len - done > ARMACCEL_BULK_MAX ? ARMACCEL_BULK_MAX : (len - done) & ~(size_t)15;
        uint8_t last[ARMACCEL_AES_BLOCK];
        uint8_t status;
        const lwip_armaccel_input_t inputs[] = {{header, sizeof header},
                                                {aes->key, aes->key_len},
                                                {zeros, AES_KEY_MAX - aes->key_len},
                                                {aes->iv ? aes->iv : zeros, ARMACCEL_AES_BLOCK},
                                                {aes->hash_key ? aes->hash_key : zeros, ARMACCEL_AES_BLOCK},
                                                {aes->mac ? aes->mac : zeros, ARMACCEL_AES_BLOCK},
                                                {in + done, part}};
        const lwip_armaccel_output_t outputs[] = {{aes->mac ? aes->mac : unused, ARMACCEL_AES_BLOCK},
                                                  {out + done, mac_only ? 0 : part}};

        memcpy(last, in + done + part - sizeof last, sizeof last);
        status = lwip_armaccel_call(ARMACCEL_AES, inputs, COUNT(inputs), outputs, COUNT(outputs));
        if (status != ARMACCEL_JOB_OK)
            return mac_only || status != ARMACCEL_JOB_LOST;
        done += part;
        *total = done;
        if (aes->mode == ARMACCEL_AES_CBC_ENCRYPT)
            memcpy(aes->iv, out + done - sizeof last, sizeof last);
        else if (aes->mode == ARMACCEL_AES_CBC_DECRYPT)
            memcpy(aes->iv, last, sizeof last);
        else if (aes->mode != ARMACCEL_AES_GHASH)
            advance_counter(aes->iv, part / ARMACCEL_AES_BLOCK);
    }
    return true;
}

static size_t padding(size_t len)
{
    return (0 - len) & (ARMACCEL_AES_BLOCK - 1);
}

static tls_accel_t damaged(uint8_t status)
{
    return status == ARMACCEL_JOB_LOST ? TLS_ACCEL_REJECTED : verdict(status);
}

/* A whole GCM message in one job. Results go to out, or back into the pieces. */
static tls_accel_t gcm_record(uint8_t mode, const tls_accel_record_t *record, const tls_accel_part_t *parts,
                              uint8_t count, uint8_t *out, const uint8_t *tag, uint8_t *new_tag)
{
    const uint8_t header[4] = {mode, record->key_len};
    uint8_t sizes[ARMACCEL_AES_BLOCK] = {0};
    uint8_t unused[ARMACCEL_AES_BLOCK];
    lwip_armaccel_input_t inputs[7 + TLS_ACCEL_PARTS + 3] = {{header, sizeof header},
                                                             {record->key, record->key_len},
                                                             {zeros, AES_KEY_MAX - record->key_len},
                                                             {record->nonce, 12},
                                                             {zeros, ARMACCEL_AES_BLOCK - 12},
                                                             {sizes, sizeof sizes},
                                                             {tag, ARMACCEL_AES_BLOCK}};
    lwip_armaccel_output_t outputs[1 + TLS_ACCEL_PARTS + 1] = {{new_tag, ARMACCEL_AES_BLOCK}};
    uint8_t in = 7;
    uint8_t results = 1;
    size_t len = 0;

    if (count > TLS_ACCEL_PARTS)
        return TLS_ACCEL_UNAVAILABLE;
    for (uint8_t i = 0; i < count; i++)
    {
        inputs[in++] = (lwip_armaccel_input_t){parts[i].data, parts[i].len};
        if (!out)
            outputs[results++] = (lwip_armaccel_output_t){parts[i].data, parts[i].len};
        len += parts[i].len;
    }
    if (len == 0 || len > tls_accel_gcm_max(record->aad_len))
        return TLS_ACCEL_UNAVAILABLE;
    if (out)
        outputs[results++] = (lwip_armaccel_output_t){out, len};
    outputs[results++] = (lwip_armaccel_output_t){unused, padding(len)};
    inputs[in++] = (lwip_armaccel_input_t){zeros, padding(len)};
    inputs[in++] = (lwip_armaccel_input_t){record->aad, record->aad_len};
    inputs[in++] = (lwip_armaccel_input_t){zeros, padding(record->aad_len)};
    sizes[0] = (uint8_t)len;
    sizes[1] = (uint8_t)(len >> 8);
    sizes[2] = record->aad_len;
    return damaged(lwip_armaccel_call(ARMACCEL_AES, inputs, in, outputs, results));
}

size_t tls_accel_gcm_max(size_t aad_len)
{
    uint8_t features = lwip_armaccel_features();
    size_t max = features & ARMACCEL_FEATURE_AEAD_DECRYPT ? ARMACCEL_AES_MAX : ARMACCEL_BULK_MAX;

    return features & ARMACCEL_FEATURE_GCM ? max - aad_len - padding(aad_len) : 0;
}

tls_accel_t tls_accel_gcm_open(const tls_accel_record_t *record, const tls_accel_part_t *parts, uint8_t count,
                               const uint8_t tag[16])
{
    uint8_t unused[ARMACCEL_AES_BLOCK];

    return gcm_record(ARMACCEL_AES_GCM_OPEN, record, parts, count, NULL, tag, unused);
}

tls_accel_t tls_accel_gcm_seal(const tls_accel_record_t *record, const tls_accel_part_t *parts, uint8_t count,
                               uint8_t *out, uint8_t tag[16])
{
    return gcm_record(ARMACCEL_AES_GCM_SEAL, record, parts, count, out, zeros, tag);
}

tls_accel_t tls_accel_aes_parts(const tls_accel_aes_t *aes, const tls_accel_part_t *parts, uint8_t count, size_t len)
{
    const uint8_t header[4] = {aes->mode, aes->key_len};
    lwip_armaccel_input_t inputs[6 + TLS_ACCEL_PARTS] = {{header, sizeof header},
                                                         {aes->key, aes->key_len},
                                                         {zeros, AES_KEY_MAX - aes->key_len},
                                                         {aes->iv, ARMACCEL_AES_BLOCK},
                                                         {aes->hash_key ? aes->hash_key : zeros, ARMACCEL_AES_BLOCK},
                                                         {aes->mac, ARMACCEL_AES_BLOCK}};
    lwip_armaccel_output_t outputs[1 + TLS_ACCEL_PARTS] = {{aes->mac, ARMACCEL_AES_BLOCK}};
    size_t left = len;
    tls_accel_t done;
    uint8_t used = 0;

    if (!(lwip_armaccel_features() & ARMACCEL_FEATURE_AEAD_DECRYPT) || len == 0 || len > ARMACCEL_AES_MAX || padding(len))
        return TLS_ACCEL_UNAVAILABLE;
    for (; left && used < count && used < TLS_ACCEL_PARTS; used++)
    {
        size_t take = parts[used].len < left ? parts[used].len : left;

        inputs[6 + used] = (lwip_armaccel_input_t){parts[used].data, take};
        outputs[1 + used] = (lwip_armaccel_output_t){parts[used].data, take};
        left -= take;
    }
    if (left)
        return TLS_ACCEL_UNAVAILABLE;
    done = damaged(lwip_armaccel_call(ARMACCEL_AES, inputs, 6 + used, outputs, 1 + used));
    if (done == TLS_ACCEL_OK)
        advance_counter(aes->iv, len / ARMACCEL_AES_BLOCK);
    return done;
}

size_t tls_accel_pbkdf2(uint8_t algorithm, const uint8_t *password, size_t password_len, uint8_t *u, uint8_t *total,
                        size_t digest_len, size_t rounds)
{
    size_t done = 0;
    uint8_t header[4] = {algorithm == TLS_HASH_SHA256   ? ARMACCEL_HASH_SHA256
                         : algorithm == TLS_HASH_SHA384 ? ARMACCEL_HASH_SHA384
                                                        : ARMACCEL_HASH_SHA512};

    if (password_len > MAX_PASSWORD ||
        (algorithm != TLS_HASH_SHA256 && algorithm != TLS_HASH_SHA384 && algorithm != TLS_HASH_SHA512))
        return 0;
    while (rounds - done >= MIN_ROUNDS)
    {
        size_t part = rounds - done > MAX_ROUNDS ? MAX_ROUNDS : rounds - done;
        const lwip_armaccel_input_t inputs[] = {
            {header, sizeof header}, {u, digest_len}, {total, digest_len}, {password, password_len}};
        const lwip_armaccel_output_t outputs[] = {{u, digest_len}, {total, digest_len}};

        header[2] = (uint8_t)part;
        header[3] = (uint8_t)(part >> 8);
        if (CALL(ARMACCEL_PBKDF2, inputs, outputs) != TLS_ACCEL_OK)
            break;
        done += part;
    }
    return done;
}

tls_accel_t tls_accel_rsa(uint8_t *base, size_t len, const uint8_t exponent[3], const uint8_t *modulus)
{
    const uint8_t header[8] = {(uint8_t)len, (uint8_t)(len >> 8), 3, 0, exponent[0], exponent[1], exponent[2]};
    const lwip_armaccel_input_t inputs[] = {{header, sizeof header}, {modulus, len}, {base, len}};
    const lwip_armaccel_output_t outputs[] = {{base, len}};

    uint8_t status = lwip_armaccel_call(ARMACCEL_RSA_PUBLIC, inputs, COUNT(inputs), outputs, COUNT(outputs));

    return status == ARMACCEL_JOB_LOST ? TLS_ACCEL_REJECTED : verdict(status);
}

tls_accel_t tls_accel_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t *point)
{
    static const uint8_t base[32] = {9};
    const lwip_armaccel_input_t inputs[] = {{scalar, 32}, {point ? point : base, 32}};
    const lwip_armaccel_output_t outputs[] = {{out, 32}};

    return CALL(ARMACCEL_X25519, inputs, outputs);
}

static uint8_t on_curve(uint8_t curve_len, uint8_t p256_function)
{
    return curve_len == 32 ? p256_function : p256_function + (ARMACCEL_P384_PUBLIC - ARMACCEL_P256_PUBLIC);
}

/* For the public key and the signature there are fixed-base tables on the eZ80, which beat firmware without this. */
static bool beats_tables(uint8_t curve_len)
{
    return curve_len == 32 || (lwip_armaccel_features() & ARMACCEL_FEATURE_FAST_P384);
}

tls_accel_t tls_accel_ec_public(uint8_t curve_len, uint8_t *pub, const uint8_t *priv)
{
    if (!beats_tables(curve_len))
        return TLS_ACCEL_UNAVAILABLE;

    const lwip_armaccel_input_t inputs[] = {{priv, curve_len}};
    const lwip_armaccel_output_t outputs[] = {{pub, 2 * curve_len + 1}};

    return CALL(on_curve(curve_len, ARMACCEL_P256_PUBLIC), inputs, outputs);
}

tls_accel_t tls_accel_ec_secret(uint8_t curve_len, uint8_t *secret, const uint8_t *priv, const uint8_t *peer)
{
    const lwip_armaccel_input_t inputs[] = {{priv, curve_len}, {peer, 2 * curve_len + 1}};
    const lwip_armaccel_output_t outputs[] = {{secret, curve_len}};

    return CALL(on_curve(curve_len, ARMACCEL_P256_SECRET), inputs, outputs);
}

tls_accel_t tls_accel_ec_sign(uint8_t curve_len, uint8_t *sig, const uint8_t *hash, const uint8_t *priv)
{
    if (!beats_tables(curve_len))
        return TLS_ACCEL_UNAVAILABLE;

    const lwip_armaccel_input_t inputs[] = {{hash, curve_len}, {priv, curve_len}};
    const lwip_armaccel_output_t outputs[] = {{sig, 2 * curve_len}};

    return CALL(on_curve(curve_len, ARMACCEL_P256_SIGN), inputs, outputs);
}

tls_accel_t tls_accel_ec_verify(uint8_t curve_len, const uint8_t *sig, const uint8_t *hash, const uint8_t *pub)
{
    const lwip_armaccel_input_t inputs[] = {{sig, 2 * curve_len}, {hash, curve_len}, {pub, 2 * curve_len + 1}};

    return verdict(lwip_armaccel_call(on_curve(curve_len, ARMACCEL_P256_VERIFY), inputs, COUNT(inputs), NULL, 0));
}

static uint8_t at_level(uint8_t k, uint8_t mlkem512_function)
{
    return k == 2 ? mlkem512_function
                  : mlkem512_function + (ARMACCEL_MLKEM768_KEYGEN - ARMACCEL_MLKEM512_KEYGEN);
}

tls_accel_t tls_accel_mlkem_keygen(uint8_t k, uint8_t *ek, uint8_t *dk, const uint8_t *d, const uint8_t *z)
{
    const lwip_armaccel_input_t inputs[] = {{d, 32}, {z, 32}};
    const lwip_armaccel_output_t outputs[] = {{ek, k == 2 ? TLS_MLKEM512_EK_LEN : TLS_MLKEM768_EK_LEN},
                                              {dk, k == 2 ? TLS_MLKEM512_DK_LEN : TLS_MLKEM768_DK_LEN}};

    return CALL(at_level(k, ARMACCEL_MLKEM512_KEYGEN), inputs, outputs);
}

tls_accel_t tls_accel_mlkem_encaps(uint8_t k, uint8_t *ct, uint8_t *ss, const uint8_t *ek, const uint8_t *m)
{
    const lwip_armaccel_input_t inputs[] = {{m, 32}, {ek, k == 2 ? TLS_MLKEM512_EK_LEN : TLS_MLKEM768_EK_LEN}};
    const lwip_armaccel_output_t outputs[] = {{ct, k == 2 ? TLS_MLKEM512_CT_LEN : TLS_MLKEM768_CT_LEN}, {ss, 32}};

    return CALL(at_level(k, ARMACCEL_MLKEM512_ENCAPS), inputs, outputs);
}

tls_accel_t tls_accel_mlkem_decaps(uint8_t k, uint8_t *ss, const uint8_t *ct, const uint8_t *dk)
{
    const lwip_armaccel_input_t inputs[] = {{ct, k == 2 ? TLS_MLKEM512_CT_LEN : TLS_MLKEM768_CT_LEN},
                                            {dk, k == 2 ? TLS_MLKEM512_DK_LEN : TLS_MLKEM768_DK_LEN}};
    const lwip_armaccel_output_t outputs[] = {{ss, 32}};

    return CALL(at_level(k, ARMACCEL_MLKEM512_DECAPS), inputs, outputs);
}

tls_accel_t tls_accel_mldsa44_keygen(uint8_t *pk, uint8_t *sk, const uint8_t *xi)
{
    const lwip_armaccel_input_t inputs[] = {{xi, TLS_MLDSA44_SEED_LEN}};
    const lwip_armaccel_output_t outputs[] = {{pk, TLS_MLDSA44_PK_LEN}, {sk, TLS_MLDSA44_SK_LEN}};

    return CALL(ARMACCEL_MLDSA44_KEYGEN, inputs, outputs);
}

tls_accel_t tls_accel_mldsa44_sign(uint8_t *sig, const uint8_t *sk, const uint8_t *mu, const uint8_t *rnd)
{
    const lwip_armaccel_input_t inputs[] = {{rnd, 32}, {mu, 64}, {sk, TLS_MLDSA44_SK_LEN}};
    const lwip_armaccel_output_t outputs[] = {{sig, TLS_MLDSA44_SIG_LEN}};

    return CALL(ARMACCEL_MLDSA44_SIGN, inputs, outputs);
}

tls_accel_t tls_accel_mldsa44_verify(const uint8_t *pk, const uint8_t *sig, const uint8_t *mu)
{
    const lwip_armaccel_input_t inputs[] = {{mu, 64}, {pk, TLS_MLDSA44_PK_LEN}, {sig, TLS_MLDSA44_SIG_LEN}};

    return verdict(lwip_armaccel_call(ARMACCEL_MLDSA44_VERIFY, inputs, COUNT(inputs), NULL, 0));
}
