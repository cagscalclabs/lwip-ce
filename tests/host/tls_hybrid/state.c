/* ---- Hybrid-group TLS 1.3 state-machine tests (appended to the harness) ---- */
void ref_x25519_public(uint8_t pub[32], const uint8_t priv[32]);

static int st_fail;
/* Local stand-in for tls_handshake_cleanup (which pulls in the certificate
 * walker): release what these handshakes allocate. */
void tls_handshake_cleanup(struct tls_handshake_context *ctx)
{
    tls_client_hello_clear(ctx);
    if (ctx->hrr_cookie) { free(ctx->hrr_cookie); ctx->hrr_cookie = NULL; }
    if (ctx->hybrid_state) { free(ctx->hybrid_state); ctx->hybrid_state = NULL; }
}
#define T(c, ...) do { if (!(c)) { st_fail++; printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static unsigned b16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }
static void p16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static struct tls_handshake_context cli, srv;
static uint8_t ch[4096], sh[4096];
static size_t ch_len, sh_len;
static const void *dummy_chain[1] = {(void *)1};

/* Offset of the extensions-length field in a ClientHello (ch=1) or ServerHello. */
static size_t ext_base(const uint8_t *m, int is_ch)
{
    size_t o = 4 + 2 + 32;
    o += 1 + m[o];
    if (is_ch) { o += 2 + b16(m + o); o += 1 + m[o]; }
    else o += 3;
    return o;
}
/* Find extension `type`; returns body offset (0 if absent) and its length. */
static size_t find_ext(const uint8_t *m, int is_ch, unsigned type, size_t *elen)
{
    size_t o = ext_base(m, is_ch), end = o + 2 + b16(m + o);
    for (o += 2; o + 4 <= end; o += 4 + b16(m + o + 2))
        if (b16(m + o) == type) { *elen = b16(m + o + 2); return o + 4; }
    return 0;
}
/* Group and key_exchange length of the (single) key share. */
static void share_of(const uint8_t *m, int is_ch, unsigned *group, unsigned *klen)
{
    size_t el, o = find_ext(m, is_ch, 0x0033, &el);
    *group = 0; *klen = 0;
    if (!o) return;
    if (is_ch) o += 2;
    *group = b16(m + o);
    *klen = el == 2 ? 0 : b16(m + o + 2);
}
static bool groups_are(const uint8_t *m, const unsigned *g, size_t n)
{
    size_t el, o = find_ext(m, 1, 0x000a, &el);
    if (!o || el != 2 + 2 * n || b16(m + o) != 2 * n) return false;
    for (size_t i = 0; i < n; i++) if (b16(m + o + 2 + 2 * i) != g[i]) return false;
    return true;
}
/* Change the first key share's key_exchange length by delta (>0 appends
 * zero bytes, <0 drops trailing bytes) and fix every enclosing length. */
static void resize_share(uint8_t *m, size_t *len, int is_ch, int delta)
{
    size_t el, eb = ext_base(m, is_ch), o = find_ext(m, is_ch, 0x0033, &el);
    size_t ko = o + (is_ch ? 2 : 0), kend = ko + 4 + b16(m + ko + 2);
    memmove(m + kend + delta, m + kend, *len - kend);
    if (delta > 0) memset(m + kend, 0, (size_t)delta);
    *len += delta;
    size_t body = ((size_t)m[1] << 16 | (size_t)m[2] << 8 | m[3]) + delta;
    m[1] = (uint8_t)(body >> 16); m[2] = (uint8_t)(body >> 8); m[3] = (uint8_t)body;
    p16(m + eb, b16(m + eb) + delta);
    p16(m + o - 2, b16(m + o - 2) + delta);
    if (is_ch) p16(m + o, b16(m + o) + delta);
    p16(m + ko + 2, b16(m + ko + 2) + delta);
}

static void client_init(uint8_t mode)
{
    tls_handshake_cleanup(&cli);
    memset(&cli, 0, sizeof cli);
    assert(tls_handshake_init(&cli, NULL, NULL));
    cli.hybrid_mode = mode;
    for (int i = 0; i < 32; i++) cli.ecdhe_private[i] = (uint8_t)(0x40 + i);
    ref_x25519_public(cli.ecdhe_public, cli.ecdhe_private);
    /* P-256 key pair ready, as after tls_handshake_p256_step */
    for (int i = 0; i < 32; i++) cli.p256_private[i] = (uint8_t)(0x11 + i);
    assert(tls_p256_publickey(cli.p256_public, cli.p256_private));
    cli.keyshare_ready |= TLS_KEYSHARE_P256_READY;
}
static void server_init(uint8_t mode)
{
    tls_handshake_cleanup(&srv);
    memset(&srv, 0, sizeof srv);
    assert(tls_handshake_init(&srv, NULL, NULL));
    srv.server_cert = (void *)1;
    srv.server_key = (void *)1;
    srv.server_chain = (void *)dummy_chain;
    srv.server_chain_len = 1;
    srv.hybrid_mode = mode;
    for (int i = 0; i < 32; i++) srv.ecdhe_private[i] = (uint8_t)(0x90 + i);
    ref_x25519_public(srv.ecdhe_public, srv.ecdhe_private);
    for (int i = 0; i < 32; i++) srv.p256_private[i] = (uint8_t)(0x61 + i);
}
static bool client_hello(void) { return tls_send_client_hello(&cli, ch, sizeof ch, &ch_len); }
static bool server_hello(void) { return tls_server_recv_client_hello(&srv, ch, ch_len, sh, sizeof sh, &sh_len); }

static const unsigned classical_groups[] = {0x001d, 0x0017};
static const unsigned hybrid_groups[] = {0x11EC, 0x11EB, 0x001d, 0x0017};

static void test_default_unchanged(void)
{
    unsigned g, k;
    client_init(TLS_HYBRID_OFF);
    T(client_hello(), "CH");
    share_of(ch, 1, &g, &k);
    T(groups_are(ch, classical_groups, 2) && g == 0x001d && k == 32, "default CH groups/share %x/%u", g, k);
    server_init(TLS_HYBRID_ENABLED);
    T(server_hello(), "SH");
    share_of(sh, 0, &g, &k);
    T(g == 0x001d && k == 32 && !srv.hybrid_negotiated, "hybrid-enabled server keeps X25519 for classical client");
    printf("default: CH groups x25519,secp256r1, share x25519/32; hybrid server answers x25519/32\n");
}

static void test_hrr_to_hybrid(void)
{
    unsigned g, k;
    client_init(TLS_HYBRID_ENABLED);
    server_init(TLS_HYBRID_PREFERRED);
    T(client_hello(), "CH1");
    share_of(ch, 1, &g, &k);
    T(groups_are(ch, hybrid_groups, 4) && g == 0x001d && k == 32 && !cli.hybrid_state, "ENABLED CH1");
    T(server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "server HRR");
    share_of(sh, 0, &g, &k);
    T(g == 0x11EC && k == 0 && srv.hrr_requested_group == 0x11EC, "HRR selects X25519MLKEM768 (%x)", g);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.state == TLS_STATE_HRR_RECEIVED &&
      cli.hrr_requested_group == 0x11EC, "client accepts HRR to hybrid");
    T(client_hello(), "CH2");
    share_of(ch, 1, &g, &k);
    T(g == 0x11EC && k == TLS_X25519MLKEM768_CLIENT_SHARE_LEN && cli.hybrid_state, "CH2 share %x/%u", g, k);
    T(server_hello() && srv.state == TLS_STATE_SERVER_HELLO_RECEIVED && srv.hybrid_negotiated, "server SH after HRR");
    share_of(sh, 0, &g, &k);
    T(g == 0x11EC && k == TLS_X25519MLKEM768_SERVER_SHARE_LEN, "SH share %x/%u", g, k);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hybrid_negotiated && !cli.hybrid_state, "client SH");
    T(!memcmp(cli.ecdhe_shared, srv.ecdhe_shared, 64), "64-byte secrets agree");
    printf("HRR to hybrid: CH1 x25519/32 -> HRR 0x11EC -> CH2 0x11EC/%u -> SH 0x11EC/%u, 64-byte secrets agree\n", 1216, 1120);
}

/* Replace group `from` with `to` in a ClientHello's supported_groups (the
 * server's view of a client that offers SecP256r1MLKEM768 but not 11EC). */
static void swap_group(uint8_t *m, unsigned from, unsigned to)
{
    size_t el, o = find_ext(m, 1, 0x000a, &el);
    for (size_t i = 2; o && i + 1 < el; i += 2)
        if (b16(m + o + i) == from) p16(m + o + i, to);
}

static void test_hrr_to_p256_hybrid(void)
{
    unsigned g, k;
    uint8_t ch2[4096], sh2[4096]; size_t ch2_len, sh2_len;
    client_init(TLS_HYBRID_ENABLED);
    server_init(TLS_HYBRID_PREFERRED);
    T(client_hello(), "CH1");
    swap_group(ch, 0x11EC, 0x0018);                  /* 11EB is now the only hybrid offer */
    T(server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "server HRR");
    share_of(sh, 0, &g, &k);
    T(g == 0x11EB && k == 0 && srv.hrr_requested_group == 0x11EB, "HRR selects SecP256r1MLKEM768 (%x)", g);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hrr_requested_group == 0x11EB, "client accepts HRR to 0x11EB");
    T(client_hello(), "CH2");
    share_of(ch, 1, &g, &k);
    T(g == 0x11EB && k == TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN && cli.hybrid_state, "CH2 share %x/%u", g, k);
    {
        size_t el, o = find_ext(ch, 1, 0x0033, &el);
        T(!memcmp(ch + o + 6, cli.p256_public, 65) && !memcmp(ch + o + 6 + 65, cli.hybrid_state + 1152, 1184),
          "CH2 share layout: P-256 point || ek");
    }
    memcpy(ch2, ch, ch_len); ch2_len = ch_len;
    swap_group(ch, 0x11EC, 0x0018);
    T(server_hello() && srv.hybrid_negotiated, "server SH after HRR");
    share_of(sh, 0, &g, &k);
    T(g == 0x11EB && k == TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN, "SH share %x/%u", g, k);
    {
        size_t el, o = find_ext(sh, 0, 0x0033, &el);
        T(sh[o + 4] == 0x04 && !memcmp(sh + o + 4, srv.p256_public, 65), "SH share layout: P-256 point || ct");
    }
    memcpy(sh2, sh, sh_len); sh2_len = sh_len;
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hybrid_negotiated && !cli.hybrid_state, "client SH");
    T(!memcmp(cli.ecdhe_shared, srv.ecdhe_shared, 64), "64-byte secrets agree");
    {
        /* Largest handshake buffers on the hybrid path (calculator sizes:
         * ClientHello2 record body with the largest share (SecP256r1MLKEM768),
         * client ML-KEM state, server ServerHello cap). */
        size_t srv_cap = 5 + 128 + TLS_HYBRID_SERVER_SHARE_MAX - 32;
        size_t peak_client = ch2_len + TLS_HYBRID_CLIENT_STATE_LEN;
        printf("BUFFERS: ClientHello(SecP256r1MLKEM768) %zu B, client state %d B, client peak %zu B; "
               "ServerHello %zu B (server cap %zu B); budget 4096 B: %s\n",
               ch2_len, TLS_HYBRID_CLIENT_STATE_LEN, peak_client, sh2_len, srv_cap,
               peak_client <= 4096 && srv_cap <= 4096 ? "ok" : "OVER");
        T(peak_client <= 4096 && srv_cap <= 4096 && sh2_len + 5 <= srv_cap, "buffer budget");
    }
    printf("HRR to SecP256r1MLKEM768: CH1 x25519/32 -> HRR 0x11EB -> CH2 0x11EB/%d -> SH 0x11EB/%d, 64-byte secrets agree\n",
           TLS_SECP256R1MLKEM768_CLIENT_SHARE_LEN, TLS_SECP256R1MLKEM768_SERVER_SHARE_LEN);

    /* The same CH2 offered directly to a fresh hybrid server: direct 0x11EB. */
    server_init(TLS_HYBRID_ENABLED);
    memcpy(ch, ch2, ch2_len); ch_len = ch2_len;
    swap_group(ch, 0x11EC, 0x0018);
    T(server_hello() && srv.hybrid_negotiated, "direct 0x11EB SH");
    share_of(sh, 0, &g, &k);
    T(g == 0x11EB && k == 1153, "direct SH %x/%u", g, k);
    /* server: wrong-length (1248/1250) and invalid-point client shares */
    for (int d = -1; d <= 1; d += 2) {
        server_init(TLS_HYBRID_ENABLED);
        memcpy(ch, ch2, ch2_len); ch_len = ch2_len;
        swap_group(ch, 0x11EC, 0x0018);
        resize_share(ch, &ch_len, 1, d);
        last_alert = 0;
        T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "0x11EB client share %d: alert %u", 1249 + d, last_alert);
    }
    server_init(TLS_HYBRID_ENABLED);
    memcpy(ch, ch2, ch2_len); ch_len = ch2_len;
    swap_group(ch, 0x11EC, 0x0018);
    {
        size_t el, o = find_ext(ch, 1, 0x0033, &el);
        ch[o + 6 + 64] ^= 1;                         /* P-256 point off the curve */
    }
    last_alert = 0;
    T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "0x11EB off-curve point: alert %u", last_alert);
    /* client: wrong-length (1152/1154) and invalid-point server shares */
    for (int d = -2; d <= 1; d++) {
        if (d == 0) continue;
        client_init(TLS_HYBRID_ENABLED);
        server_init(TLS_HYBRID_PREFERRED);
        T(client_hello(), "CH1");
        swap_group(ch, 0x11EC, 0x0018);
        T(server_hello() && tls_recv_server_hello(&cli, sh, sh_len) && client_hello(), "HRR round");
        memcpy(sh, sh2, sh2_len); sh_len = sh2_len;
        if (d == -2) { size_t el, o = find_ext(sh, 0, 0x0033, &el); sh[o + 4 + 64] ^= 1; }
        else resize_share(sh, &sh_len, 0, d);
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "0x11EB server share case %d: alert %u", d, last_alert);
    }
    printf("SecP256r1MLKEM768 rejects: client share 1248/1250 or off-curve, server share 1152/1154 or off-curve -> illegal_parameter\n");
}

static void test_hrr_from_hybrid(void)
{
    unsigned g, k;
    client_init(TLS_HYBRID_PREFERRED);
    server_init(TLS_HYBRID_OFF);
    T(client_hello(), "CH1");
    share_of(ch, 1, &g, &k);
    T(groups_are(ch, hybrid_groups, 4) && g == 0x11EC && k == 1216 && cli.hybrid_state, "PREFERRED CH1 %x/%u", g, k);
    T(server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "classical server HRRs");
    share_of(sh, 0, &g, &k);
    T(g == 0x001d, "HRR selects x25519 (%x)", g);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hrr_requested_group == 0x001d, "client accepts HRR from hybrid");
    T(client_hello(), "CH2");
    share_of(ch, 1, &g, &k);
    T(g == 0x001d && k == 32 && !cli.hybrid_state, "CH2 x25519/32 and hybrid state released");
    T(server_hello() && !srv.hybrid_negotiated, "server SH x25519");
    T(tls_recv_server_hello(&cli, sh, sh_len) && !cli.hybrid_negotiated && cli.ecdhe_negotiated, "client SH x25519");
    printf("HRR from hybrid: CH1 0x11EC/1216 -> HRR x25519 -> CH2 x25519/32 -> SH x25519\n");
}

static void test_direct_and_client_rejects(void)
{
    unsigned g, k;
    uint8_t good[4096]; size_t good_len;
    client_init(TLS_HYBRID_PREFERRED);
    server_init(TLS_HYBRID_ENABLED);
    T(client_hello() && server_hello() && srv.hybrid_negotiated, "direct hybrid SH");
    share_of(sh, 0, &g, &k);
    T(g == 0x11EC && k == 1120 && sh_len == 4 + 2 + 32 + 1 + 0 + 3 + 2 + 6 + 8 + 1120, "SH %x/%u len %zu", g, k, sh_len);
    memcpy(good, sh, sh_len); good_len = sh_len;
    T(tls_recv_server_hello(&cli, sh, sh_len) && !memcmp(cli.ecdhe_shared, srv.ecdhe_shared, 64), "direct agree");

    /* wrong-length server share (1119, 1121): illegal_parameter */
    for (int d = -1; d <= 1; d += 2) {
        client_init(TLS_HYBRID_PREFERRED);
        T(client_hello(), "CH");
        memcpy(sh, good, good_len); sh_len = good_len;
        resize_share(sh, &sh_len, 0, d);
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "server share %d bytes: alert %u", 1120 + d, last_alert);
    }
    /* ServerHello picking X25519 although ClientHello carried only the hybrid share */
    client_init(TLS_HYBRID_OFF);
    server_init(TLS_HYBRID_OFF);
    T(client_hello() && server_hello(), "classical CH/SH");
    memcpy(good, sh, sh_len); good_len = sh_len;
    client_init(TLS_HYBRID_PREFERRED);
    T(client_hello(), "CH");
    last_alert = 0;
    T(!tls_recv_server_hello(&cli, good, good_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
      "unsent X25519 share selected: alert %u", last_alert);
    /* HRR repeating the hybrid share already sent, or an unoffered group */
    static const unsigned bad_hrr[] = {0x11EC, 0x0018};
    for (int i = 0; i < 2; i++) {
        client_init(TLS_HYBRID_PREFERRED);
        server_init(TLS_HYBRID_OFF);
        T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "HRR");
        size_t el, o = find_ext(sh, 0, 0x0033, &el);
        p16(sh + o, bad_hrr[i]);
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "HRR for %x rejected: alert %u", bad_hrr[i], last_alert);
    }
    printf("client rejects: server share 1119/1121, unsent x25519 selected, HRR repeating 0x11EC, HRR 0x0018 -> illegal_parameter\n");
}

static void test_server_rejects(void)
{
    uint8_t good[4096]; size_t good_len;
    client_init(TLS_HYBRID_PREFERRED);
    T(client_hello(), "CH");
    memcpy(good, ch, ch_len); good_len = ch_len;
    for (int d = -1; d <= 1; d += 2) {
        server_init(TLS_HYBRID_ENABLED);
        memcpy(ch, good, good_len); ch_len = good_len;
        resize_share(ch, &ch_len, 1, d);
        last_alert = 0;
        T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "client share %d: alert %u", 1216 + d, last_alert);
    }
    server_init(TLS_HYBRID_ENABLED);
    memcpy(ch, good, good_len); ch_len = good_len;
    size_t el, o = find_ext(ch, 1, 0x0033, &el);
    ch[o + 6] = 0xFF; ch[o + 7] |= 0x0F;           /* first ek coefficient 4095 */
    last_alert = 0;
    T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "malformed ek: alert %u", last_alert);
    /* after HRR(0x11EC) the second ClientHello must carry the hybrid share */
    client_init(TLS_HYBRID_ENABLED);
    server_init(TLS_HYBRID_PREFERRED);
    T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "HRR");
    T(tls_recv_server_hello(&cli, sh, sh_len), "client HRR");
    cli.hrr_requested_group = 0x001d;                /* misbehaving client keeps x25519 */
    cli.hybrid_mode = TLS_HYBRID_OFF;
    T(client_hello(), "CH2");
    last_alert = 0;
    T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "CH2 without requested hybrid share: alert %u", last_alert);
    printf("server rejects: client share 1215/1217, malformed ek, CH2 without requested hybrid share -> illegal_parameter\n");
}

int main(void)
{
    test_default_unchanged();
    test_hrr_to_hybrid();
    test_hrr_to_p256_hybrid();
    test_hrr_from_hybrid();
    test_direct_and_client_rejects();
    test_server_rejects();
    tls_handshake_cleanup(&cli);
    tls_handshake_cleanup(&srv);
    printf("%s\n", st_fail ? "TLS hybrid state machine: FAIL" : "TLS hybrid state machine: PASS");
    return st_fail != 0;
}
