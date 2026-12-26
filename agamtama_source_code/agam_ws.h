#ifndef AGAM_WS_H
#define AGAM_WS_H

#include "agam_core.h"
#include <stddef.h>
#include <stdint.h>

#ifdef AGAM_ENABLE_SSL
  #include <openssl/ssl.h>
#endif

typedef struct AgamWsConn {
    AgamSocket sock;
#ifdef AGAM_ENABLE_SSL
    SSL *ssl;
#endif
} AgamWsConn;

typedef int (*agam_ws_recv_fn)(void *conn_ctx, char *buf, int len);
typedef int (*agam_ws_send_fn)(void *conn_ctx, const char *buf, int len);

typedef void (*agam_ws_on_msg_cb)(
    void *conn_ctx,
    int opcode,
    const uint8_t *payload,
    size_t len,
    void *user_data
);

void agam_ws_init(void);
void agam_ws_cleanup(void);

int agam_ws_is_upgrade_request(const char *raw_headers);

int agam_ws_handshake(
    void *conn_ctx,
    agam_ws_send_fn send_fn,
    const char *raw_headers
);

int agam_ws_send_text(
    void *conn_ctx,
    agam_ws_send_fn send_fn,
    const char *text,
    size_t len
);

/* Broadcast ke klien WS yang terdaftar (memakai SSL_write bila ssl != NULL) */
int agam_ws_broadcast_text(const char *text, size_t len, AgamSocket exclude_sock);

void agam_ws_serve_client(
    void *conn_ctx,
    AgamSocket sock,
#ifdef AGAM_ENABLE_SSL
    SSL *ssl,
#endif
    agam_ws_recv_fn recv_fn,
    agam_ws_send_fn send_fn,
    agam_ws_on_msg_cb on_msg,
    void *user_data
);

#endif /* AGAM_WS_H */