#ifndef ALTCP_TLS_OCSP_H
#define ALTCP_TLS_OCSP_H

#include <stdbool.h>

#include "../../tls/includes/handshake.h"
#include "../../tls/includes/ocsp.h"
#include "lwip/apps/altcp_proxyconnect.h"

typedef void (*altcp_tls_ocsp_done_fn)(void *arg, tls_ocsp_status_t status);

/* Takes ownership of query on success. With proxy (the proxy the TLS
 * connection itself goes through; NULL: direct), the lookup is sent to the
 * proxy as an absolute-URL request instead of straight to the responder.
 * The proxy's address must already be resolved. Its settings are copied. */
bool altcp_tls_ocsp_start(struct tls_ocsp_query *query, void *owner,
                          altcp_tls_ocsp_done_fn done, void *arg,
                          const struct altcp_proxyconnect_config *proxy);

/* Cancel every lookup owned by owner. DNS callbacks retain only an inert
 * shell until lwIP reports completion, avoiding callback-argument UAF. */
void altcp_tls_ocsp_cancel(void *owner);

#endif
