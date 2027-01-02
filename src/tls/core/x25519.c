#include "../contrib/x25519/src/x25519.h"
#include "../includes/accel.h"

/* contrib/x25519, renamed by tools/build/patches/x25519-core-names.patch */
bool tls_x25519_secret_core(uint8_t shared_secret[32], const uint8_t my_private[32], const uint8_t their_public[32]);
/* primitives/x25519_base.s */
bool tls_x25519_publickey_core(uint8_t public_key[32], const uint8_t private_key[32]);

bool tls_x25519_secret(uint8_t shared_secret[32], const uint8_t my_private[32], const uint8_t their_public[32])
{
    tls_accel_t done = tls_accel_x25519(shared_secret, my_private, their_public);

    return done ? done == TLS_ACCEL_OK : tls_x25519_secret_core(shared_secret, my_private, their_public);
}

bool tls_x25519_publickey(uint8_t public_key[32], const uint8_t private_key[32])
{
    tls_accel_t done = tls_accel_x25519(public_key, private_key, NULL);

    return done ? done == TLS_ACCEL_OK : tls_x25519_publickey_core(public_key, private_key);
}
