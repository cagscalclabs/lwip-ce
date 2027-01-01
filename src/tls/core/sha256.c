#include "../includes/accel.h"
#include "../includes/hash.h"

/* primitives/sha256.s */
void tls_sha256_update_core(struct tls_sha256_context *ctx, const uint8_t *data, size_t len);

void tls_sha256_update(struct tls_sha256_context *ctx, const uint8_t *data, size_t len)
{
    size_t head = ctx->datalen ? TLS_SHA256_BLOCK_LEN - ctx->datalen : 0;
    size_t done;

    if (len > head)
    {
        tls_sha256_update_core(ctx, data, head);
        data += head;
        len -= head;
        done = tls_accel_sha256(ctx->state, data, len);
        ctx->bitlen += (uint64_t)done << 3;
        data += done;
        len -= done;
    }
    tls_sha256_update_core(ctx, data, len);
}
