#!/usr/bin/env python3
"""X25519MLKEM768 and SecP256r1MLKEM768 host tests (draft-ietf-tls-ecdhe-mlkem-05, docs/rfc/).

1. prim: the key shares and key schedule, built from the real hybrid.c,
   mlkem.c, sha3.c, hkdf.c, hmac.c and hash.c (portable SHA-2 / X25519 shims).
   Expected handshake secrets are computed here with hashlib/hmac.
2. state: the TLS 1.3 state machine (ClientHello, HelloRetryRequest,
   ServerHello, server ClientHello) extracted from handshake.c with the
   tls_signatures mocks, linked against the real hybrid/ML-KEM code."""
from pathlib import Path
import hashlib
import hmac
import re
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]
src = root / "src"
CFLAGS = ["cc", "-std=c99", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
          "-Wno-unused-function", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
          f"-I{src / 'include'}", f"-I{src}"]
COMMON = [str(src / "tls/core/hybrid.c"), str(src / "tls/core/mlkem.c"), str(src / "tls/core/sha3.c"),
          str(here / "x25519_ref.c"), str(here / "p256_ref.c"), str(root / "tests/host/mlkem/host_shims.c")]


def hkdf_extract(h, salt, ikm):
    return hmac.new(salt or bytes(h().digest_size), ikm, h).digest()


def expand_label(h, secret, label, ctx, n):
    full = b"tls13 " + label
    info = n.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(secret, t + info + bytes([i]), h).digest()
        out += t
        i += 1
    return out[:n]


def handshake_secret(h, dhe):
    hl = h().digest_size
    early = hkdf_extract(h, None, bytes(hl))
    derived = expand_label(h, early, b"derived", h(b"").digest(), hl)
    return hkdf_extract(h, derived, dhe)


k = bytes(range(1, 33))
x = bytes(range(0x21, 0x41))
expect = [handshake_secret(hashlib.sha256, k + x).hex(), handshake_secret(hashlib.sha384, k + x).hex(),
          handshake_secret(hashlib.sha256, x).hex(),
          # SecP256r1MLKEM768: ECDH ss (x) first, then ML-KEM ss (k)
          handshake_secret(hashlib.sha256, x + k).hex(), handshake_secret(hashlib.sha384, x + k).hex()]

with tempfile.TemporaryDirectory() as tmp:
    prim = Path(tmp) / "prim"
    subprocess.run(CFLAGS + ["-DTLS_HYBRID_TEST", str(here / "prim.c"), str(here / "shims.c"),
                             str(src / "tls/core/hkdf.c"), str(src / "tls/core/hmac.c"),
                             str(src / "tls/core/hash.c"), str(root / "tests/host/mlkem/heap_shim.c"),
                             "-o", str(prim)] + COMMON, check=True)
    subprocess.run([str(prim)] + expect, check=True)

    # ---- state machine harness
    hs = (src / "tls/core/handshake.c").read_text()

    def function(name):
        m = re.search(r"^(?:static )?[\w \*]+?\b" + name + r"\([^;]*?\)\s*\{", hs, re.M)
        assert m, name
        pos, depth = m.end(), 1
        while depth:
            depth += (hs[pos] == "{") - (hs[pos] == "}")
            pos += 1
        return hs[m.start():pos] + "\n"

    source = (root / "tests/host/tls_signatures/mock.h").read_text()
    # Real P-256 (p256_ref.c) so SecP256r1MLKEM768 handshakes agree end to end.
    source = re.sub(r"static bool tls_p256_publickey\(.*?\n\{.*?\}\n", "bool tls_p256_publickey(uint8_t *pub, const uint8_t *priv);\n", source, count=1, flags=re.S)
    source = re.sub(r"static bool tls_p256_secret\(.*?\n\{.*?\}\n", "bool tls_p256_secret(uint8_t *out, const uint8_t *priv, const uint8_t *peer);\n", source, count=1, flags=re.S)
    source += '#include "ip_identity.h"\n#define TLS_HYBRID_INTERNAL\n#include "hybrid.h"\n#define TLS_SIG_ECDSA_SECP256R1_SHA256 0x0403\n'
    source += 'static bool tls_server_check_psk(struct tls_handshake_context *c, const uint8_t *m, size_t o, const uint8_t *e, size_t n, uint16_t *s)\n{ (void)c; (void)m; (void)o; (void)e; (void)n; *s = 0; return false; }\n'
    source += hs[hs.index('#define TLS_AES_GCM_RECORD_LIMIT'):hs.index('static bool tls_cipher_suite_supported')]
    for name in ['transcript_hash_init', 'transcript_hash_update', 'transcript_hash_digest',
                 'tls_parse_handshake_header', 'tls_cipher_suite_supported', 'tls_cipher_suite_offered',
                 'tls_cipher_suite_hash', 'tls_client_hello_clear', 'tls_client_hello_save',
                 'tls_transcript_select_suite_hash', 'tls_extension_type_known',
                 'tls_handshake_init_common', 'tls_handshake_init', 'tls_send_client_hello',
                 'tls_recv_server_hello', 'tls_srv_be16', 'tls_server_recv_client_hello']:
        source += function(name)
    source += (here / "state.c").read_text()
    # Same logging shim as tests/host/tls_signatures (lwip/logging.h -> no-ops).
    (Path(tmp) / "lwip").mkdir()
    (Path(tmp) / "lwip/logging.h").write_text(
        "#define INFO(...) ((void)0)\n#define ERROR(...) ((void)0)\n#define DEBUG(...) ((void)0)\n"
        "#define WARN(...) ((void)0)\n#define tls_phase_trace(p) ((void)0)\n#define tls_phase_trace_begin() ((void)0)\n")
    harness = Path(tmp) / "harness.c"
    harness.write_text(source)
    state = Path(tmp) / "state"
    inc = ["-Duint24_t=uint32_t", f"-I{tmp}", f"-I{src / 'tls/includes'}", f"-I{src / 'tls/core'}", f"-I{root / 'tests/host/tls_signatures'}"]
    state_flags = [f for f in CFLAGS if not f.startswith("-I")]
    subprocess.run(state_flags + inc + ["-Wno-unused-parameter", "-Wno-unused-variable", "-Wno-unused-but-set-variable",
                                   "-Wno-sign-compare", str(harness)] + COMMON
                   + [str(root / "tests/host/mlkem/heap_shim.c"), "-o", str(state)], check=True)
    subprocess.run([str(state)], check=True)
print("TLS hybrid host tests: PASS")
