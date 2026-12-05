#!/usr/bin/env python3
"""Standalone MLKEM512 / MLKEM768 host tests (draft-ietf-tls-mlkem-11,
compliance entries in docs/tls-specifications.xml).

0. heap: hybrid.c references no allocator; mlkem.c references none either,
   and takes its one-shot per-call workspace through tls_crypto_ws_acquire/
   tls_crypto_ws_release (nm on the compiled objects).
1. prim: the key shares and key schedule, built from the real hybrid.c,
   mlkem.c, sha3.c, hkdf.c, hmac.c and hash.c with the portable shims of
   tests/host/tls_hybrid and tests/host/mlkem. Expected handshake secrets are
   computed here with hashlib/hmac (RFC 8446 7.1).
2. state: the TLS 1.3 state machine extracted from handshake.c (as
   tests/host/tls_hybrid does), plus the lwIPCFG parser from app_config.c and
   the altcp policy hook from altcp_tls_ce.c, linked against the real
   ML-KEM code. Reuses tests/host/tls_hybrid/state.c for its message parsers.

RAM_BUDGET (bytes) bounds the largest handshake buffer and the client's
peak handshake RAM; default 4096, the budget tests/host/tls_hybrid uses."""
from pathlib import Path
import hashlib
import hmac
import os
import re
import subprocess
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[2]
src = root / "src"
hybrid_tests = root / "tests/host/tls_hybrid"
RAM_BUDGET = int(os.environ.get("RAM_BUDGET", "4096"))
CFLAGS = ["cc", "-std=c99", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
          "-Wno-unused-function", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
          f"-I{src / 'include'}", f"-I{src}"]
KEM = [str(src / "tls/core/hybrid.c"), str(src / "tls/core/mlkem.c"), str(src / "tls/core/sha3.c"),
       str(hybrid_tests / "x25519_ref.c"), str(hybrid_tests / "p256_ref.c"),
       str(root / "tests/host/mlkem/host_shims.c")]


def rfc8446_handshake_secret(h, dhe):
    """HKDF-Extract(Derive-Secret(Early, "derived", ""), dhe), no PSK."""
    hl = h().digest_size
    early = hmac.new(bytes(hl), bytes(hl), h).digest()
    label = b"tls13 derived"
    ctx = h(b"").digest()
    info = hl.to_bytes(2, "big") + bytes([len(label)]) + label + bytes([len(ctx)]) + ctx
    derived = hmac.new(early, info + b"\x01", h).digest()[:hl]
    return hmac.new(derived, dhe, h).digest()


def extract(text, name):
    m = re.search(r"^(?:static )?[\w \*]+?\b" + name + r"\([^;]*?\)\s*\{", text, re.M)
    assert m, name
    pos, depth = m.end(), 1
    while depth:
        depth += (text[pos] == "{") - (text[pos] == "}")
        pos += 1
    return text[m.start():pos] + "\n"


with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)

    # ---- 0. no allocator references in the KEM layer
    forbidden = re.compile(r"malloc|calloc|realloc|\bfree\b|_free$|mem_buffer_custom|scratch_alloc|fileio_alloc")
    for name in ["hybrid.c", "mlkem.c"]:
        obj = tmp / (name + ".o")
        subprocess.run(["cc", "-std=c99", "-O1", "-c", f"-I{src / 'include'}", f"-I{src}",
                        str(src / "tls/core" / name), "-o", str(obj)], check=True)
        undefined = subprocess.run(["nm", "-u", str(obj)], check=True, capture_output=True, text=True).stdout.split()
        heap = [s for s in undefined if forbidden.search(s.lstrip("_"))]
        if name == "mlkem.c":
            ws = {"tls_crypto_ws_acquire", "tls_crypto_ws_release"}
            assert not heap, f"mlkem.c allocator use: {heap}"
            assert ws <= {s.lstrip("_") for s in undefined}, "mlkem.c does not use the crypto workspace"
            print(f"heap calls in {name}: none; one-shot workspace via {sorted(ws)}")
            continue
        print(f"heap calls in {name}: {len(heap)} {heap if heap else ''}".rstrip())
        assert not heap, f"{name} references an allocator: {heap}"

    # ---- 1. primitives
    k = bytes(range(1, 33))
    prim = tmp / "prim"
    subprocess.run(CFLAGS + ["-DTLS_HYBRID_TEST", str(here / "prim.c"), str(hybrid_tests / "shims.c"),
                             str(src / "tls/core/hkdf.c"), str(src / "tls/core/hmac.c"),
                             str(src / "tls/core/hash.c"), str(root / "tests/host/mlkem/heap_shim.c"),
                             "-o", str(prim)] + KEM, check=True)
    subprocess.run([str(prim), rfc8446_handshake_secret(hashlib.sha256, k).hex(),
                    rfc8446_handshake_secret(hashlib.sha384, k).hex()], check=True)

    # ---- 2. state machine
    hs = (src / "tls/core/handshake.c").read_text()
    cfg_src = (src / "core/app_config.c").read_text()
    altcp_src = (src / "apps/altcp_tls/altcp_tls_ce.c").read_text()

    source = (root / "tests/host/tls_signatures/mock.h").read_text()
    # Real P-256 (p256_ref.c), as tests/host/tls_hybrid does.
    source = re.sub(r"static bool tls_p256_publickey\(.*?\n\{.*?\}\n",
                    "bool tls_p256_publickey(uint8_t *pub, const uint8_t *priv);\n", source, count=1, flags=re.S)
    source = re.sub(r"static bool tls_p256_secret\(.*?\n\{.*?\}\n",
                    "bool tls_p256_secret(uint8_t *out, const uint8_t *priv, const uint8_t *peer);\n",
                    source, count=1, flags=re.S)
    # Counting allocators: every handshake heap request is tallied.
    counting = ("static unsigned heap_allocs; static size_t heap_peak_req;\n"
                "static void *count_alloc(size_t n) { heap_allocs++; if (n > heap_peak_req) heap_peak_req = n; return malloc(n); }\n")
    for fn in ["mem_buffer_custom_malloc", "tls_scratch_alloc"]:
        pat = r"static void \*" + fn + r"\(size_t n\) \{ return malloc\(n\); \}"
        assert re.search(pat, source), fn
        source = re.sub(pat, f"static void *{fn}(size_t n) {{ return count_alloc(n); }}", source, count=1)
    source = source.replace("static unsigned last_alert;", counting + "static unsigned last_alert;", 1)
    source += ('#include "ip_identity.h"\n#define TLS_HYBRID_INTERNAL\n#include "hybrid.h"\n'
               '#define TLS_SIG_ECDSA_SECP256R1_SHA256 0x0403\n')
    source += ('static bool tls_server_check_psk(struct tls_handshake_context *c, const uint8_t *m, size_t o, '
               'const uint8_t *e, size_t n, uint16_t *s)\n'
               '{ (void)c; (void)m; (void)o; (void)e; (void)n; *s = 0; return false; }\n')
    source += hs[hs.index('#define TLS_AES_GCM_RECORD_LIMIT'):hs.index('static bool tls_cipher_suite_supported')]
    for name in ['transcript_hash_init', 'transcript_hash_update', 'transcript_hash_digest',
                 'tls_parse_handshake_header', 'tls_cipher_suite_supported', 'tls_cipher_suite_offered',
                 'tls_cipher_suite_hash', 'tls_client_hello_clear', 'tls_client_hello_save',
                 'tls_transcript_select_suite_hash', 'tls_extension_type_known',
                 'tls_handshake_init_common', 'tls_handshake_init', 'tls_send_client_hello',
                 'tls_recv_server_hello', 'tls_srv_be16', 'tls_server_recv_client_hello']:
        source += extract(hs, name)
    # Settings: the real lwIPCFG TLV parser and the altcp policy hook.
    source += f'#include "{src / "include/lwip/app_config.h"}"\n'
    source += cfg_src[cfg_src.index('#define LWIP_CFG_FORMAT_VERSION'):cfg_src.index('static lwip_app_config_t g_cfg;')]
    for name in ['read_u16_le', 'write_u16_le', 'append_setting', 'lwip_app_config_normalize',
                 'lwip_app_config_defaults', 'parse_serialized_config']:
        source += extract(cfg_src, name)
    source += "struct altcp_tls_ce_config;\n" + extract(altcp_src, 'altcp_tls_ce_apply_mlkem_policy')
    # tests/host/tls_hybrid/state.c supplies the parsers and drivers.
    source += "#define main tls_hybrid_state_main\n" + (hybrid_tests / "state.c").read_text() + "#undef main\n"
    source += (here / "state.c").read_text()

    (tmp / "lwip").mkdir()
    (tmp / "lwip/logging.h").write_text(
        "#define INFO(...) ((void)0)\n#define ERROR(...) ((void)0)\n#define DEBUG(...) ((void)0)\n"
        "#define WARN(...) ((void)0)\n#define tls_phase_trace(p) ((void)0)\n#define tls_phase_trace_begin() ((void)0)\n"
        "#ifndef MLKEM_PURE_LOG_SHIM\n#define MLKEM_PURE_LOG_SHIM\n"
        "typedef enum { LWIP_LOG_VERBOSITY_ERROR, LWIP_LOG_VERBOSITY_WARNING, LWIP_LOG_VERBOSITY_INFO,\n"
        "               LWIP_LOG_VERBOSITY_DEBUG } lwip_log_verbosity_t;\n#endif\n")
    harness = tmp / "harness.c"
    harness.write_text(source)
    state = tmp / "state"
    inc = ["-Duint24_t=uint32_t", f"-DRAM_BUDGET={RAM_BUDGET}u", f"-I{tmp}", f"-I{src / 'tls/includes'}",
           f"-I{src / 'tls/core'}", f"-I{root / 'tests/host/tls_signatures'}"]
    state_flags = [f for f in CFLAGS if not f.startswith("-I")]
    subprocess.run(state_flags + inc + ["-Wno-unused-parameter", "-Wno-unused-variable",
                                        "-Wno-unused-but-set-variable", "-Wno-sign-compare", str(harness)]
                   + KEM + [str(root / "tests/host/mlkem/heap_shim.c"), "-o", str(state)], check=True)
    subprocess.run([str(state)], check=True)
print("TLS standalone ML-KEM host tests: PASS")
