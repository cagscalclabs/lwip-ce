/* ---- Standalone ML-KEM TLS 1.3 state-machine tests (draft-ietf-tls-mlkem-11).
 * Appended to the harness after tests/host/tls_hybrid/state.c (whose main()
 * is renamed), reusing its ClientHello/ServerHello parsers and the
 * client_init / server_init / client_hello / server_hello drivers. */

/* Group list of a ClientHello's supported_groups. */
static size_t groups_of(const uint8_t *m, unsigned *g, size_t cap)
{
    size_t el, o = find_ext(m, 1, 0x000a, &el), n = 0;
    for (size_t i = 2; o && i + 1 < el && n < cap; i += 2) g[n++] = b16(m + o + i);
    return n;
}
static bool group_listed(const uint8_t *m, unsigned group)
{
    unsigned g[16];
    size_t n = groups_of(m, g, 16);
    for (size_t i = 0; i < n; i++) if (g[i] == group) return true;
    return false;
}
static void client_pq(uint8_t hybrid, uint8_t m768, uint8_t m512)
{
    client_init(hybrid);
    cli.mlkem768_mode = m768;
    cli.mlkem512_mode = m512;
}
static void server_pq(uint8_t hybrid, uint8_t m768, uint8_t m512)
{
    server_init(hybrid);
    srv.mlkem768_mode = m768;
    srv.mlkem512_mode = m512;
}

enum { OFF = TLS_HYBRID_OFF, ON = TLS_HYBRID_ENABLED, PREF = TLS_HYBRID_PREFERRED };

/* ---- (5) default ClientHello, and enabling the groups through the real
 * settings path: persisted lwIPCFG TLV -> parse -> altcp policy -> ClientHello. */
static lwip_app_config_t test_cfg;
const lwip_app_config_t *lwip_app_config_get(void) { return &test_cfg; }
struct altcp_tls_ce_config { int unused; };
static struct altcp_tls_ce_config dummy_conf;

static size_t cfg_blob(uint8_t *out, int with_512, int with_768, uint8_t v512, uint8_t v768)
{
    size_t used = LWIP_CFG_HEADER_SIZE;
    memcpy(out, lwip_cfg_magic, 4);
    out[4] = LWIP_CFG_FORMAT_VERSION;
    out[5] = LWIP_CFG_HEADER_SIZE;
    if (with_512) assert(append_setting(out, 128, &used, LWIP_CFG_ID_MLKEM512_ENABLED, &v512, 1));
    if (with_768) assert(append_setting(out, 128, &used, LWIP_CFG_ID_MLKEM768_ENABLED, &v768, 1));
    write_u16_le(out + 6, (uint16_t)(used - LWIP_CFG_HEADER_SIZE));
    return used;
}

static void test_default_client_hello(void)
{
    unsigned g[16], sg, sk;
    uint8_t blob[128];
    size_t n;

    /* compiled defaults and an lwIPCFG without the new settings: both off */
    lwip_app_config_defaults(&test_cfg);
    T(test_cfg.mlkem_groups == 0 && test_cfg.pq_enabled == 0, "defaults off");
    T(parse_serialized_config(&test_cfg, blob, cfg_blob(blob, 0, 0, 0, 0)) && test_cfg.mlkem_groups == 0,
      "config without ML-KEM ids parses to off");
    client_init(OFF);
    altcp_tls_ce_apply_mlkem_policy(&dummy_conf, &cli);
    T(cli.mlkem512_mode == OFF && cli.mlkem768_mode == OFF, "policy off");
    T(client_hello(), "default CH");
    n = groups_of(ch, g, 16);
    share_of(ch, 1, &sg, &sk);
    T(!group_listed(ch, 0x0200) && !group_listed(ch, 0x0201), "default CH must not list 0x0200 / 0x0201");
    T(n == 2 && g[0] == 0x001d && g[1] == 0x0017 && sg == 0x001d && sk == 32, "default CH groups/share");
    printf("default ClientHello: supported_groups =");
    for (size_t i = 0; i < n; i++) printf(" 0x%04X", g[i]);
    printf("; MLKEM512 listed: %s, MLKEM768 listed: %s\n", group_listed(ch, 0x0200) ? "YES" : "no",
           group_listed(ch, 0x0201) ? "YES" : "no");

    /* the user's hybrid setting alone (pq_enabled -> PREFERRED) still
     * offers no standalone group, and lists exactly what it did before */
    client_init(PREF);
    altcp_tls_ce_apply_mlkem_policy(&dummy_conf, &cli);
    T(client_hello(), "hybrid CH");
    T(groups_are(ch, hybrid_groups, 4) && !group_listed(ch, 0x0200) && !group_listed(ch, 0x0201),
      "hybrid-only CH unchanged");

    /* enable both via the persisted settings */
    T(parse_serialized_config(&test_cfg, blob, cfg_blob(blob, 1, 1, 1, 1)) &&
      test_cfg.mlkem_groups == (LWIP_CFG_MLKEM512 | LWIP_CFG_MLKEM768), "config with both ids");
    client_init(OFF);
    altcp_tls_ce_apply_mlkem_policy(&dummy_conf, &cli);
    T(cli.mlkem512_mode == ON && cli.mlkem768_mode == ON, "policy on");
    T(client_hello(), "enabled CH");
    n = groups_of(ch, g, 16);
    share_of(ch, 1, &sg, &sk);
    T(group_listed(ch, 0x0200) && group_listed(ch, 0x0201), "enabled CH must list both");
    T(n == 4 && g[0] == 0x0201 && g[1] == 0x0200 && g[2] == 0x001d && g[3] == 0x0017 &&
      sg == 0x001d && sk == 32 && !cli.hybrid_state, "enabled CH groups (768 before 512), x25519 share, no keygen");
    printf("config-enabled ClientHello: supported_groups =");
    for (size_t i = 0; i < n; i++) printf(" 0x%04X", g[i]);
    printf("; MLKEM512 listed: %s, MLKEM768 listed: %s; key_share 0x%04X/%u\n",
           group_listed(ch, 0x0200) ? "yes" : "NO", group_listed(ch, 0x0201) ? "yes" : "NO", sg, sk);

    /* one setting ("Enable Pure ML-KEM/DSA"): an older lwIPCFG with only one
     * per-group id on is normalized to both; both ids 0 clear it */
    T(parse_serialized_config(&test_cfg, blob, cfg_blob(blob, 1, 1, 0, 1)) &&
      test_cfg.mlkem_groups == LWIP_CFG_PURE_PQ, "legacy 768-only normalized to both");
    client_init(OFF);
    altcp_tls_ce_apply_mlkem_policy(&dummy_conf, &cli);
    T(client_hello() && group_listed(ch, 0x0201) && group_listed(ch, 0x0200), "legacy 768-only CH lists both");
    T(parse_serialized_config(&test_cfg, blob, cfg_blob(blob, 1, 0, 1, 0)) &&
      test_cfg.mlkem_groups == LWIP_CFG_PURE_PQ, "legacy 512-only normalized to both");
    client_init(OFF);
    altcp_tls_ce_apply_mlkem_policy(&dummy_conf, &cli);
    T(client_hello() && group_listed(ch, 0x0200) && group_listed(ch, 0x0201), "legacy 512-only CH lists both");
    T(parse_serialized_config(&test_cfg, blob, cfg_blob(blob, 1, 1, 0, 0)) &&
      test_cfg.mlkem_groups == 0, "both ids 0 -> off");
    /* malformed setting (2-byte value) rejects the config */
    {
        uint8_t v2[2] = {1, 1};
        size_t used = LWIP_CFG_HEADER_SIZE;
        memcpy(blob, lwip_cfg_magic, 4); blob[4] = LWIP_CFG_FORMAT_VERSION; blob[5] = LWIP_CFG_HEADER_SIZE;
        assert(append_setting(blob, 128, &used, LWIP_CFG_ID_MLKEM768_ENABLED, v2, 2));
        write_u16_le(blob + 6, (uint16_t)(used - LWIP_CFG_HEADER_SIZE));
        T(!parse_serialized_config(&test_cfg, blob, used), "2-byte ML-KEM setting rejected");
    }
    /* no config handle: never on */
    test_cfg.mlkem_groups = LWIP_CFG_MLKEM512 | LWIP_CFG_MLKEM768;
    client_init(OFF);
    altcp_tls_ce_apply_mlkem_policy(NULL, &cli);
    T(cli.mlkem512_mode == OFF && cli.mlkem768_mode == OFF, "NULL config stays off");
    lwip_app_config_defaults(&test_cfg);
}

/* ---- (4) HRR to and from each group */
struct grp { unsigned id; size_t ek, ct; const char *name; };
static const struct grp G[2] = {{0x0200, 800, 768, "MLKEM512"}, {0x0201, 1184, 1088, "MLKEM768"}};

static void modes_for(unsigned id, uint8_t mode, uint8_t *m768, uint8_t *m512)
{
    *m768 = id == 0x0201 ? mode : OFF;
    *m512 = id == 0x0200 ? mode : OFF;
}

static void test_hrr_to(const struct grp *x)
{
    unsigned g, k;
    uint8_t c768, c512, s768, s512;
    modes_for(x->id, ON, &c768, &c512);
    modes_for(x->id, PREF, &s768, &s512);
    client_pq(OFF, c768, c512);
    server_pq(OFF, s768, s512);
    T(client_hello(), "CH1");
    share_of(ch, 1, &g, &k);
    T(g == 0x001d && k == 32 && group_listed(ch, x->id) && !cli.hybrid_state, "%s CH1", x->name);
    T(server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "%s server HRR", x->name);
    share_of(sh, 0, &g, &k);
    T(g == x->id && k == 0 && srv.hrr_requested_group == x->id, "HRR selects %s (%x)", x->name, g);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.state == TLS_STATE_HRR_RECEIVED &&
      cli.hrr_requested_group == x->id, "client accepts HRR to %s", x->name);
    T(client_hello(), "CH2");
    share_of(ch, 1, &g, &k);
    {
        size_t el, o = find_ext(ch, 1, 0x0033, &el);
        size_t dk = x->ek == 800 ? 1632 : 2400;
        T(g == x->id && k == x->ek && el == 2 + 4 + x->ek && cli.hybrid_state &&
          cli.hybrid_state_set == (x->ek == 800 ? 512 : 768) &&
          !memcmp(ch + o + 6, cli.hybrid_state + dk - x->ek - 64, x->ek),
          "%s CH2 share %x/%u is the bare ek", x->name, g, k);
    }
    T(server_hello() && srv.state == TLS_STATE_SERVER_HELLO_RECEIVED && srv.mlkem_negotiated &&
      !srv.hybrid_negotiated, "%s server SH after HRR", x->name);
    share_of(sh, 0, &g, &k);
    T(g == x->id && k == x->ct, "%s SH share %x/%u", x->name, g, k);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.mlkem_negotiated && !cli.hybrid_negotiated &&
      cli.ecdhe_negotiated && !cli.hybrid_state, "%s client SH", x->name);
    T(!memcmp(cli.ecdhe_shared, srv.ecdhe_shared, 32), "%s 32-byte secrets agree", x->name);
    printf("HRR to %s: CH1 x25519/32 -> HRR 0x%04X -> CH2 0x%04X/%zu -> SH 0x%04X/%zu, 32-byte secrets agree, "
           "key schedule (EC)DHE input %u B\n", x->name, x->id, x->id, x->ek, x->id, x->ct,
           cli.hybrid_negotiated ? 64u : 32u);
}

static void test_hrr_from(const struct grp *x)
{
    unsigned g, k;
    uint8_t c768, c512;
    modes_for(x->id, PREF, &c768, &c512);
    client_pq(OFF, c768, c512);
    server_pq(OFF, OFF, OFF);                       /* classical server */
    T(client_hello(), "CH1");
    share_of(ch, 1, &g, &k);
    T(g == x->id && k == x->ek && cli.hybrid_state, "%s PREFERRED CH1 %x/%u", x->name, g, k);
    T(server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "classical server HRRs");
    share_of(sh, 0, &g, &k);
    T(g == 0x001d, "HRR selects x25519 (%x)", g);
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hrr_requested_group == 0x001d, "client accepts HRR from %s", x->name);
    T(client_hello(), "CH2");
    share_of(ch, 1, &g, &k);
    T(g == 0x001d && k == 32 && !cli.hybrid_state && cli.hybrid_state_set == 0, "CH2 x25519/32, ML-KEM state released");
    T(server_hello() && !srv.mlkem_negotiated, "server SH x25519");
    T(tls_recv_server_hello(&cli, sh, sh_len) && !cli.mlkem_negotiated && cli.ecdhe_negotiated, "client SH x25519");
    printf("HRR from %s: CH1 0x%04X/%zu -> HRR x25519 -> CH2 x25519/32 -> SH x25519\n", x->name, x->id, x->ek);
}

/* HRR from MLKEM768 to MLKEM512: the client regenerates its key pair for
 * the other parameter set. */
static void test_hrr_between(void)
{
    unsigned g, k;
    client_pq(OFF, PREF, ON);
    server_pq(OFF, OFF, PREF);
    T(client_hello(), "CH1");
    share_of(ch, 1, &g, &k);
    T(g == 0x0201 && k == 1184 && cli.hybrid_state_set == 768, "CH1 0x0201");
    T(server_hello() && srv.state == TLS_STATE_HRR_RECEIVED && srv.hrr_requested_group == 0x0200, "HRR 0x0200");
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hrr_requested_group == 0x0200, "client accepts");
    T(client_hello(), "CH2");
    share_of(ch, 1, &g, &k);
    T(g == 0x0200 && k == 800 && cli.hybrid_state_set == 512, "CH2 0x0200/800 with a fresh ML-KEM-512 key");
    T(server_hello() && srv.mlkem_negotiated, "SH");
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.mlkem_negotiated &&
      !memcmp(cli.ecdhe_shared, srv.ecdhe_shared, 32), "agree");
    printf("HRR MLKEM768 -> MLKEM512: CH1 0x0201/1184 -> HRR 0x0200 -> CH2 0x0200/800 (new key pair) -> SH 0x0200/768\n");
}

/* ---- (4) negotiation order with the hybrid groups present */
static void test_order_with_hybrid(void)
{
    unsigned g, k;
    static const unsigned all[] = {0x11EC, 0x11EB, 0x0201, 0x0200, 0x001d, 0x0017};

    /* client list: hybrids, then 768, then 512, then classical */
    client_pq(ON, ON, ON);
    T(client_hello() && groups_are(ch, all, 6), "CH lists hybrids, 0x0201, 0x0200, x25519, P-256");
    share_of(ch, 1, &g, &k);
    T(g == 0x001d && k == 32, "ENABLED everywhere still sends x25519");
    /* server preferring everything asks for the hybrid first */
    server_pq(PREF, PREF, PREF);
    T(server_hello() && srv.hrr_requested_group == 0x11EC, "server HRR prefers X25519MLKEM768 (%x)", srv.hrr_requested_group);
    /* hybrid off on the server: 768 before 512 */
    server_pq(OFF, PREF, PREF);
    T(server_hello() && srv.hrr_requested_group == 0x0201, "server HRR prefers 0x0201 over 0x0200 (%x)", srv.hrr_requested_group);
    /* client sends the hybrid share when both kinds are PREFERRED */
    client_pq(PREF, PREF, PREF);
    T(client_hello(), "CH");
    share_of(ch, 1, &g, &k);
    T(g == 0x11EC && k == 1216, "hybrid share wins in CH1 (%x/%u)", g, k);
    server_pq(ON, ON, ON);
    T(server_hello() && srv.hybrid_negotiated && !srv.mlkem_negotiated, "server selects the hybrid share");
    T(tls_recv_server_hello(&cli, sh, sh_len) && cli.hybrid_negotiated && !cli.mlkem_negotiated, "client hybrid");
    /* a server with both standalone groups on takes the 0x0201 share sent */
    client_pq(OFF, PREF, ON);
    server_pq(OFF, ON, ON);
    T(client_hello() && server_hello() && srv.mlkem_negotiated, "server takes the 0x0201 share");
    share_of(sh, 0, &g, &k);
    T(g == 0x0201 && k == 1088, "SH 0x0201/1088");
    /* a server with the standalone groups off ignores their shares */
    client_pq(OFF, PREF, OFF);
    server_pq(ON, OFF, OFF);
    T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED &&
      srv.hrr_requested_group == 0x001d, "pure-off server HRRs to x25519 (%x)", srv.hrr_requested_group);
    printf("order with hybrid: CH lists 0x11EC 0x11EB 0x0201 0x0200 0x001D 0x0017; server HRR picks 0x11EC, "
           "then 0x0201 over 0x0200; hybrid share wins CH1 and is selected; pure-off server ignores 0x0201\n");
}

/* ---- (3) rejections in the state machine */
static void test_client_rejects(void)
{
    uint8_t good[4096]; size_t good_len;
    for (int i = 0; i < 2; i++) {
        const struct grp *x = &G[i];
        uint8_t c768, c512;
        modes_for(x->id, PREF, &c768, &c512);
        /* wrong-length ciphertext (ct +- 1): illegal_parameter */
        client_pq(OFF, c768, c512);
        server_pq(OFF, c768, c512);
        T(client_hello() && server_hello() && srv.mlkem_negotiated, "%s direct", x->name);
        memcpy(good, sh, sh_len); good_len = sh_len;
        for (int d = -1; d <= 1; d += 2) {
            client_pq(OFF, c768, c512);
            T(client_hello(), "CH");
            memcpy(sh, good, good_len); sh_len = good_len;
            resize_share(sh, &sh_len, 0, d);
            last_alert = 0;
            T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER &&
              cli.state == TLS_STATE_ERROR, "%s server share %zu: alert %u", x->name, x->ct + d, last_alert);
        }
        /* decapsulation failure (corrupted dk): internal_error, abort */
        client_pq(OFF, c768, c512);
        T(client_hello(), "CH");
        {
            size_t dk = x->ek == 800 ? 1632 : 2400;
            cli.hybrid_state[dk - x->ek - 64 + 3] ^= 0x10;
        }
        memcpy(sh, good, good_len); sh_len = good_len;
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_INTERNAL_ERROR &&
          cli.state == TLS_STATE_ERROR && !cli.hybrid_state, "%s decaps failure: alert %u", x->name, last_alert);
        /* ServerHello selecting the group although CH carried x25519 */
        modes_for(x->id, ON, &c768, &c512);
        client_pq(OFF, c768, c512);
        T(client_hello(), "CH");
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, good, good_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "%s unsent share selected: alert %u", x->name, last_alert);
        /* HRR repeating the share already sent */
        modes_for(x->id, PREF, &c768, &c512);
        client_pq(OFF, c768, c512);
        server_pq(OFF, OFF, OFF);
        T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "HRR");
        {
            size_t el, o = find_ext(sh, 0, 0x0033, &el);
            p16(sh + o, x->id);
        }
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "%s HRR repeating sent share: alert %u", x->name, last_alert);
    }
    printf("client rejects: server share ct+-1 -> illegal_parameter; corrupted dk -> internal_error; "
           "unsent 0x0200/0x0201 selected, HRR repeating sent share -> illegal_parameter\n");
}

/* HRR naming a standalone group the client did not offer */
static void test_client_rejects_unoffered_hrr(void)
{
    for (int i = 0; i < 2; i++) {
        /* real HRR from a hybrid-PREFERRED server, group rewritten */
        client_pq(ON, OFF, OFF);
        server_pq(PREF, OFF, OFF);
        T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "HRR");
        size_t el, o = find_ext(sh, 0, 0x0033, &el);
        p16(sh + o, G[i].id);
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "HRR for unoffered %s: alert %u", G[i].name, last_alert);
        /* same with the other standalone group enabled: still unoffered */
        client_pq(ON, i == 0 ? ON : OFF, i == 1 ? ON : OFF);
        server_pq(PREF, OFF, OFF);
        T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "HRR");
        o = find_ext(sh, 0, 0x0033, &el);
        p16(sh + o, G[i].id);
        last_alert = 0;
        T(!tls_recv_server_hello(&cli, sh, sh_len) && last_alert == TLS_ALERT_ILLEGAL_PARAMETER,
          "HRR for %s with only the other enabled: alert %u", G[i].name, last_alert);
    }
    printf("client rejects: HRR for a standalone group its policy has off -> illegal_parameter\n");
}

static void test_pure_server_rejects(void)
{
    uint8_t good[4096]; size_t good_len;
    for (int i = 0; i < 2; i++) {
        const struct grp *x = &G[i];
        uint8_t c768, c512;
        modes_for(x->id, PREF, &c768, &c512);
        client_pq(OFF, c768, c512);
        T(client_hello(), "CH");
        memcpy(good, ch, ch_len); good_len = ch_len;
        /* wrong-length ek (ek +- 1): illegal_parameter */
        for (int d = -1; d <= 1; d += 2) {
            server_pq(OFF, ON, ON);
            memcpy(ch, good, good_len); ch_len = good_len;
            resize_share(ch, &ch_len, 1, d);
            last_alert = 0;
            T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "%s client share %zu: alert %u",
              x->name, x->ek + d, last_alert);
        }
        /* malformed ek (FIPS 203 7.2): illegal_parameter */
        server_pq(OFF, ON, ON);
        memcpy(ch, good, good_len); ch_len = good_len;
        {
            size_t el, o = find_ext(ch, 1, 0x0033, &el);
            ch[o + 6] = 0xFF; ch[o + 7] |= 0x0F;
        }
        last_alert = 0;
        T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "%s malformed ek: alert %u", x->name, last_alert);
        /* the share for one standalone group sent under the other codepoint */
        server_pq(OFF, ON, ON);
        memcpy(ch, good, good_len); ch_len = good_len;
        {
            unsigned other = x->id ^ 1;
            size_t el, o = find_ext(ch, 1, 0x0033, &el);
            p16(ch + o + 2, other);
            swap_group(ch, x->id, other);
        }
        last_alert = 0;
        T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "%s ek under the other codepoint: alert %u",
          x->name, last_alert);
        /* after HRR(x) the second ClientHello must carry that share */
        modes_for(x->id, ON, &c768, &c512);
        client_pq(OFF, c768, c512);
        {
            uint8_t s768, s512;
            modes_for(x->id, PREF, &s768, &s512);
            server_pq(OFF, s768, s512);
        }
        T(client_hello() && server_hello() && srv.state == TLS_STATE_HRR_RECEIVED, "HRR");
        T(tls_recv_server_hello(&cli, sh, sh_len), "client HRR");
        cli.hrr_requested_group = 0x001d;            /* misbehaving client keeps x25519 */
        cli.mlkem768_mode = cli.mlkem512_mode = OFF;
        T(client_hello(), "CH2");
        last_alert = 0;
        T(!server_hello() && last_alert == TLS_ALERT_ILLEGAL_PARAMETER, "%s CH2 without requested share: alert %u",
          x->name, last_alert);
    }
    printf("server rejects: client share ek+-1, malformed ek, ek under the other codepoint, "
           "CH2 without the requested share -> illegal_parameter\n");
}

/* ---- (6) at the TLS layer: the same ClientHello answered twice */
static void test_fresh_ciphertexts(void)
{
    uint8_t c[4096], s1[4096]; size_t c_len, s1_len;
    for (int i = 0; i < 2; i++) {
        uint8_t c768, c512;
        modes_for(G[i].id, PREF, &c768, &c512);
        client_pq(OFF, c768, c512);
        T(client_hello(), "CH");
        memcpy(c, ch, ch_len); c_len = ch_len;
        server_pq(OFF, ON, ON);
        T(server_hello(), "SH1");
        memcpy(s1, sh, sh_len); s1_len = sh_len;
        server_pq(OFF, ON, ON);
        memcpy(ch, c, c_len); ch_len = c_len;
        T(server_hello(), "SH2");
        size_t el, o1 = find_ext(s1, 0, 0x0033, &el), o2 = find_ext(sh, 0, 0x0033, &el);
        bool differ = s1_len == sh_len && memcmp(s1 + o1 + 4, sh + o2 + 4, G[i].ct) != 0;
        T(differ, "%s ServerHello ciphertexts for the same ek must differ", G[i].name);
        printf("%s: two ServerHellos to the same ClientHello ek carry different ciphertexts: %s\n",
               G[i].name, differ ? "yes" : "NO");
    }
}

/* ---- (7) RAM / largest buffer and allocator calls on the standalone path */
static void test_buffers(void)
{
    unsigned budget = RAM_BUDGET;
    size_t peak_ch = 0, peak_sh = 0;
    unsigned allocs_before, allocs;
    size_t bytes_before, bytes;
    for (int i = 0; i < 2; i++) {
        uint8_t c768, c512, s768, s512;
        modes_for(G[i].id, ON, &c768, &c512);
        modes_for(G[i].id, PREF, &s768, &s512);
        client_pq(OFF, c768, c512);
        server_pq(OFF, s768, s512);
        allocs_before = heap_allocs; bytes_before = heap_peak_req;
        heap_peak_req = 0;
        T(client_hello() && server_hello() && tls_recv_server_hello(&cli, sh, sh_len) && client_hello(), "HRR round");
        if (ch_len > peak_ch) peak_ch = ch_len;
        T(server_hello() && tls_recv_server_hello(&cli, sh, sh_len) && cli.mlkem_negotiated, "SH");
        if (sh_len > peak_sh) peak_sh = sh_len;
        allocs = heap_allocs - allocs_before; bytes = heap_peak_req;
        (void)bytes_before;
        printf("%s handshake allocator calls (client+server, custom allocator): %u, largest single request %zu B\n",
               G[i].name, allocs, bytes);
    }
    size_t srv_cap = 5 + 128 + TLS_HYBRID_SERVER_SHARE_MAX - 32;
    size_t state = TLS_HYBRID_CLIENT_STATE_LEN;
    size_t peak_client = peak_ch + state;
    size_t largest = peak_ch > srv_cap ? peak_ch : srv_cap;
    printf("PEAK RAM (standalone ML-KEM path): ClientHello2 %zu B + client ML-KEM state %zu B = %zu B; "
           "ServerHello %zu B in server cap %zu B; largest handshake buffer %zu B; budget %u B: %s\n",
           peak_ch, state, peak_client, peak_sh, srv_cap, largest, budget,
           peak_client <= budget && largest <= budget ? "ok" : "OVER");
    T(peak_client <= budget && largest <= budget && peak_sh + 5 <= srv_cap, "RAM budget");
}

int main(void)
{
    test_default_client_hello();
    test_hrr_to(&G[0]);
    test_hrr_to(&G[1]);
    test_hrr_from(&G[0]);
    test_hrr_from(&G[1]);
    test_hrr_between();
    test_order_with_hybrid();
    test_client_rejects();
    test_client_rejects_unoffered_hrr();
    test_pure_server_rejects();
    test_fresh_ciphertexts();
    test_buffers();
    tls_handshake_cleanup(&cli);
    tls_handshake_cleanup(&srv);
    printf("%s\n", st_fail ? "TLS standalone ML-KEM state machine: FAIL" : "TLS standalone ML-KEM state machine: PASS");
    return st_fail != 0;
}
