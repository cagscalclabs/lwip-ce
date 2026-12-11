#!/usr/bin/env python3
"""Regress adversary finding F1 (2026-12-05): an oversize post-handshake
record length must be rejected from the 5-byte header (RFC 8446 section 5.2,
record_overflow) before any of the claimed payload is buffered or acked."""

from pathlib import Path
import re
import subprocess
import tempfile


source = (Path(__file__).resolve().parents[3] /
          "src/apps/altcp_tls/altcp_tls_ce.c").read_text()


def function(signature: str) -> str:
    match = re.search(r"^" + signature + r"\([^;]*?\)\s*\{", source, re.M)
    assert match, signature
    pos = match.end()
    depth = 1
    while depth:
        depth += (source[pos] == "{") - (source[pos] == "}")
        pos += 1
    return source[match.start():pos] + "\n"


# The application-data loop checks the length before waiting for the record.
appldata = function(r"altcp_tls_ce_handle_rx_appldata_impl")
overflow = appldata.index("rec_payload_len > ALTCP_TLS_CE_MAX_RECORD_PLAINTEXT + 256u")
partial = appldata.index("state->rx->tot_len < total_rec_len")
assert overflow < partial, "record_overflow must be decided before buffering the payload"
assert "TLS_ALERT_RECORD_OVERFLOW" in appldata[overflow:partial]

c_test = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ALTCP_TLS_CE_MAX_RECORD_PLAINTEXT 16384u
#define ALTCP_TLS_CE_FLAGS_HANDSHAKE_DONE 1u
#define ALTCP_TLS_CE_HS_RX_ACK_CAP (5u + ALTCP_TLS_CE_MAX_RECORD_PLAINTEXT + 256u)

struct pbuf { uint16_t tot_len; const uint8_t *data; };
struct altcp_pcb { struct altcp_pcb *inner_conn; };
typedef struct {
    unsigned flags;
    struct pbuf *rx, *rx_app;
    struct altcp_pcb *conn;
    size_t rx_acked_len;
} altcp_tls_ce_state_t;

static size_t acked;
static void altcp_tls_ce_lower_recved(struct altcp_pcb *pcb, int len)
{
    (void)pcb;
    assert(len > 0);
    acked += (size_t)len;
}
static uint16_t pbuf_copy_partial(const struct pbuf *p, void *out, uint16_t len, uint16_t off)
{
    if ((size_t)off + len > p->tot_len) len = (uint16_t)(p->tot_len - off);
    memcpy(out, p->data + off, len);
    return len;
}

''' + function(r"static void altcp_tls_ce_open_window_for_record") + r'''

static size_t window_for(uint16_t claimed, uint16_t queued)
{
    static uint8_t bytes[65535];
    struct altcp_pcb inner = {0}, outer = {&inner};
    struct pbuf rx = {queued, bytes};
    altcp_tls_ce_state_t st = {ALTCP_TLS_CE_FLAGS_HANDSHAKE_DONE, &rx, NULL, &outer, 0};
    bytes[0] = 23; bytes[1] = 3; bytes[2] = 3;
    bytes[3] = (uint8_t)(claimed >> 8); bytes[4] = (uint8_t)claimed;
    acked = 0;
    altcp_tls_ce_open_window_for_record(&st);
    assert(st.rx_acked_len == acked);
    return acked;
}

int main(void)
{
    /* Legal records: the window opens for the whole record, never beyond. */
    assert(window_for(100, 60) == 60);
    assert(window_for(100, 400) == 105);
    assert(window_for(16640, 1460) == 1460);
    assert(window_for(16640, 30000) == 5 + 16640);
    /* Illegal lengths: nothing past the header is pre-acked. */
    assert(window_for(16641, 1460) == 5);
    assert(window_for(65535, 30000) == 5);
    return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "t.c"
    exe = Path(tmp) / "t"
    src.write_text(c_test)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", "-o", str(exe), str(src)], check=True)
    subprocess.run([str(exe)], check=True)
print("record_overflow header-first regression passed")
