/* NETSRV: lwIP-CE as a TLS 1.3 server with an external PSK or certificate,
 * driven by openssl s_client from tests/net/run.py. Each cipher suite is
 * checked with a client that echoes a line through the calc. */
#include <stdio.h>
#include <string.h>

#include <tice.h>

#include "net.h"

#define PSK_IDENTITY "lwip-ce-nettest"
#define PORT_PQ_SRV 7105

static uint8_t psk[32];

static struct altcp_pcb *server_peer;

static err_t srv_recv(void *arg, struct altcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)arg; (void)err;
    if (!p)
    {
        altcp_close(pcb);
        return ERR_OK;
    }
    for (struct pbuf *q = p; q; q = q->next) altcp_write(pcb, q->payload, q->len, TCP_WRITE_FLAG_COPY);
    altcp_output(pcb);
    altcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static err_t srv_accept(void *arg, struct altcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !pcb) return ERR_VAL;
    server_peer = pcb;
    altcp_recv(pcb, srv_recv);
    return ERR_OK;
}

static void test_psk_server(void)
{
    struct tls_psk_identity id = {0};
    struct altcp_tls_config *conf;
    struct altcp_pcb *l;
    char reply[64];
    err_t err;
    memcpy(id.identity, PSK_IDENTITY, strlen(PSK_IDENTITY));
    id.identity_len = strlen(PSK_IDENTITY);
    conf = altcp_tls_create_config_psk_server(psk, &id);
    if (!check("altcp_tls_create_config_psk_server", conf != NULL)) return;
    l = altcp_tls_new(conf, IPADDR_TYPE_V4);
    if (check("TLS server bind", l && altcp_bind(l, IP_ANY_TYPE, PORT_PSK + 1) == ERR_OK))
    {
        l = altcp_listen_with_backlog_and_err(l, 1, &err);
        if (check("TLS server listen", l != NULL))
        {
            altcp_accept(l, srv_accept);
            server_peer = NULL;
            check("s_client echo through calc TLS server (AES-128-GCM)",
                  host_call("psk-client 7101 gcm x25519", reply, sizeof(reply), 180000) && !strcmp(reply, "echo"));
            check("TLS server accepted", server_peer != NULL);
            server_peer = NULL;
            check("s_client echo through calc TLS server (AES-128-CCM)",
                  host_call("psk-client 7101 ccm x25519", reply, sizeof(reply), 180000) && !strcmp(reply, "echo"));
            check("s_client with a wrong PSK refused", !host_call("psk-client-badkey 7101", reply, sizeof(reply), 180000));
            check("TLS listener closes", altcp_close(l) == ERR_OK);
        }
    }
    altcp_tls_free_config(conf);
}

/* Post-quantum key exchange on the server side. There is no API for it: the
 * host boots this suite with an lwIPCFG whose post-quantum settings are on
 * ("Enable Post-Quantum" for the hybrid groups, "Pure ML-KEM-768/512" for the
 * standalone ones), and the server config must pick them up. s_client offers
 * only the one group, so the calc must answer with that group's ML-KEM
 * ciphertext. Needs OpenSSL 3.5+ on the host; skipped (not failed) otherwise,
 * and then the host boots without the settings. */
static void psk_server_kem(const char *peer_query, const char *kind,
                           const char *const groups[2], const char *const names[2])
{
    struct tls_psk_identity id = {0};
    struct altcp_tls_config *conf;
    struct altcp_pcb *l;
    char reply[64], cmd[48], label[80];
    err_t err;
    if (!host_call(peer_query, reply, sizeof(reply), 10000) || strcmp(reply, "1"))
    {
        note("  %s server checks skipped: host openssl lacks the groups", kind);
        return;
    }
    memcpy(id.identity, PSK_IDENTITY, strlen(PSK_IDENTITY));
    id.identity_len = strlen(PSK_IDENTITY);
    conf = altcp_tls_create_config_psk_server(psk, &id);
    snprintf(label, sizeof(label), "%s PSK server config", kind);
    if (!check(label, conf != NULL)) return;
    l = altcp_tls_new(conf, IPADDR_TYPE_V4);
    snprintf(label, sizeof(label), "%s TLS server bind", kind);
    if (check(label, l && altcp_bind(l, IP_ANY_TYPE, PORT_PQ_SRV) == ERR_OK))
    {
        l = altcp_listen_with_backlog_and_err(l, 1, &err);
        snprintf(label, sizeof(label), "%s TLS server listen", kind);
        if (check(label, l != NULL))
        {
            altcp_accept(l, srv_accept);
            for (uint8_t i = 0; i < 2; i++)
            {
                server_peer = NULL;
                snprintf(cmd, sizeof(cmd), "psk-client %u gcm %s", PORT_PQ_SRV, groups[i]);
                snprintf(label, sizeof(label), "s_client echo through calc TLS server (%s)", names[i]);
                check(label, host_call(cmd, reply, sizeof(reply), 180000) && !strcmp(reply, "echo"));
            }
            snprintf(label, sizeof(label), "%s TLS listener closes", kind);
            check(label, altcp_close(l) == ERR_OK);
        }
    }
    altcp_tls_free_config(conf);
}

static void test_psk_server_pq(void)
{
    static const char *const groups[2] = {"x25519mlkem768", "p256mlkem768"};
    static const char *const names[2] = {"X25519MLKEM768", "SecP256r1MLKEM768"};
    psk_server_kem("pq-peer", "hybrid", groups, names);
}

/* Standalone ML-KEM (draft-ietf-tls-mlkem): s_client is forced to MLKEM768,
 * then MLKEM512, with no classical group to fall back on. */
static void test_psk_server_mlkem(void)
{
    static const char *const groups[2] = {"mlkem768", "mlkem512"};
    static const char *const names[2] = {"MLKEM768", "MLKEM512"};
    psk_server_kem("mlkem-peer", "ML-KEM", groups, names);
}

static void test_cert_server(void)
{
    struct altcp_tls_config *conf = altcp_tls_create_config_cert_server(
        "lwIPSKEY", "lwIPSCRT");
    if (!check("altcp_tls_create_config_cert_server", conf != NULL)) return;

    struct altcp_pcb *l;
    char reply[64];
    err_t err;
    l = altcp_tls_new(conf, IPADDR_TYPE_V4);
    if (check("cert TLS server bind", l && altcp_bind(l, IP_ANY_TYPE, PORT_CERT_SRV) == ERR_OK))
    {
        l = altcp_listen_with_backlog_and_err(l, 1, &err);
        if (check("cert TLS server listen", l != NULL))
        {
            altcp_accept(l, srv_accept);
            server_peer = NULL;
            check("s_client cert echo (accept self-signed)",
                  host_call("cert-client 7102", reply, sizeof(reply), 180000) && !strcmp(reply, "echo"));
            check("cert TLS server accepted", server_peer != NULL);
            check("cert TLS listener closes", altcp_close(l) == ERR_OK);
        }
    }
    altcp_tls_free_config(conf);
}

static void test_still_alive(void)
{
    struct lwip_socket *sock = open_socket(LWIP_SOCKET_TCP, HOST, PORT_ECHO, NULL, 15000);
    bool ok = sock && write_all(sock, (const uint8_t *)"alive", 5) && read_exact(sock, buf, 5, 10000) == 5 &&
              !memcmp(buf, "alive", 5);
    check("stack healthy after TLS server sessions", ok);
    close_socket(sock);
}

int main(void)
{
    for (uint8_t i = 0; i < 32; i++) psk[i] = pattern(i);
    if (net_begin("server"))
    {
        test_psk_server();
        test_psk_server_pq();
        test_psk_server_mlkem();
        test_cert_server();
        test_still_alive();
    }
    return net_end();
}
