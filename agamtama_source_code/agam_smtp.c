#include "agam_smtp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET agam_sock_t;
  #define AGAM_INVALID_SOCK INVALID_SOCKET
  #define agam_close_sock(s) closesocket(s)
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <sys/time.h>
  typedef int agam_sock_t;
  #define AGAM_INVALID_SOCK (-1)
  #define agam_close_sock(s) close(s)
#endif

#ifdef AGAM_ENABLE_SSL
  #include <openssl/ssl.h>
  #include <openssl/err.h>
#endif

typedef struct {
    agam_sock_t sock;
    int use_ssl;
#ifdef AGAM_ENABLE_SSL
    SSL_CTX *ssl_ctx;
    SSL *ssl;
#endif
} AgamSmtpConn;

static int smtp_has_crlf(const char *s) {
    if (!s) return 0;
    return (strchr(s, '\r') != NULL || strchr(s, '\n') != NULL);
}

static void smtp_set_timeout(agam_sock_t s, int timeout_ms) {
    if (timeout_ms <= 0) timeout_ms = 15000;
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static int smtp_raw_send(AgamSmtpConn *c, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = 0;
#ifdef AGAM_ENABLE_SSL
        if (c->use_ssl && c->ssl) {
            n = SSL_write(c->ssl, data + sent, (int)(len - sent));
        } else
#endif
        {
#ifdef _WIN32
            n = send(c->sock, data + sent, (int)(len - sent), 0);
#else
            n = (int)send(c->sock, data + sent, len - sent, 0);
#endif
        }
        if (n <= 0) return 0;
        sent += (size_t)n;
    }
    return 1;
}

static int smtp_send_line(AgamSmtpConn *c, const char *line) {
    size_t len = strlen(line);
    if (!smtp_raw_send(c, line, len)) return 0;
    return smtp_raw_send(c, "\r\n", 2);
}

static int smtp_read_reply(AgamSmtpConn *c, char *out_buf, size_t cap, int *out_code) {
    size_t total = 0;
    int code = 0;
    if (out_buf && cap > 0) out_buf[0] = '\0';

    for (;;) {
        char line[1024];
        size_t llen = 0;
        int got_crlf = 0;

        while (llen + 1 < sizeof(line)) {
            char ch = 0;
            int n = 0;
#ifdef AGAM_ENABLE_SSL
            if (c->use_ssl && c->ssl) {
                n = SSL_read(c->ssl, &ch, 1);
            } else
#endif
            {
#ifdef _WIN32
                n = recv(c->sock, &ch, 1, 0);
#else
                n = (int)recv(c->sock, &ch, 1, 0);
#endif
            }
            if (n <= 0) return 0;
            line[llen++] = ch;
            if (ch == '\n') { got_crlf = 1; break; }
        }
        line[llen] = '\0';

        if (out_buf && cap > 1 && total + llen + 1 < cap) {
            memcpy(out_buf + total, line, llen);
            total += llen;
            out_buf[total] = '\0';
        }

        if (llen >= 4 &&
            line[0] >= '0' && line[0] <= '9' &&
            line[1] >= '0' && line[1] <= '9' &&
            line[2] >= '0' && line[2] <= '9') {
            code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
            if (got_crlf && line[3] == ' ') break;
        } else if (got_crlf) {
            break;
        }
    }
    if (out_code) *out_code = code;
    return 1;
}

static char *smtp_base64_encode(const unsigned char *src, size_t len) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t out_len = 4 * ((len + 2) / 3);
    char *out = (char *)malloc(out_len + 1);
    size_t i = 0, j = 0;
    if (!out) return NULL;
    while (i < len) {
        unsigned int a = src[i++];
        unsigned int b = (i < len) ? src[i++] : 0;
        unsigned int c = (i < len) ? src[i++] : 0;
        unsigned int triple = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(triple >> 18) & 0x3F];
        out[j++] = tbl[(triple >> 12) & 0x3F];
        out[j++] = (i > len + 1) ? '=' : tbl[(triple >> 6) & 0x3F];
        out[j++] = (i > len) ? '=' : tbl[triple & 0x3F];
    }
    /* Perbaiki padding tepat */
    {
        size_t rem = len % 3;
        if (rem == 1) { out[out_len - 2] = '='; out[out_len - 1] = '='; }
        else if (rem == 2) { out[out_len - 1] = '='; }
    }
    out[out_len] = '\0';
    return out;
}

static int smtp_upgrade_tls(AgamSmtpConn *c, const char *host) {
#ifdef AGAM_ENABLE_SSL
    SSL_library_init();
    SSL_load_error_strings();
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ssl_ctx) return 0;
    SSL_CTX_set_default_verify_paths(c->ssl_ctx);
    SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, NULL);

    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl) return 0;
    SSL_set_fd(c->ssl, (int)c->sock);
    SSL_set_tlsext_host_name(c->ssl, host);
#if defined(__GNUC__)
  #pragma GCC diagnostic push
  #pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    SSL_set1_host(c->ssl, host);
#if defined(__GNUC__)
  #pragma GCC diagnostic pop
#endif

    if (SSL_connect(c->ssl) <= 0) return 0;
    c->use_ssl = 1;
    return 1;
#else
    (void)c; (void)host;
    return 0;
#endif
}

static void smtp_close(AgamSmtpConn *c) {
#ifdef AGAM_ENABLE_SSL
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
        c->ssl_ctx = NULL;
    }
#endif
    if (c->sock != AGAM_INVALID_SOCK) {
        agam_close_sock(c->sock);
        c->sock = AGAM_INVALID_SOCK;
    }
    c->use_ssl = 0;
}

/* Normalisasi \n / \r\n menjadi CRLF dan lakukan dot-stuffing RFC 5321 */
static char *smtp_prepare_body(const char *body) {
    size_t cap = strlen(body ? body : "") * 2 + 64;
    char *out = (char *)malloc(cap);
    size_t o = 0;
    const char *p = body ? body : "";
    int at_line_start = 1;

    if (!out) return NULL;
    while (*p) {
        if (at_line_start && *p == '.') {
            if (o + 2 >= cap) { cap *= 2; out = (char *)realloc(out, cap); if (!out) return NULL; }
            out[o++] = '.';
        }
        if (*p == '\r' && p[1] == '\n') {
            if (o + 3 >= cap) { cap *= 2; out = (char *)realloc(out, cap); if (!out) return NULL; }
            out[o++] = '\r'; out[o++] = '\n';
            p += 2;
            at_line_start = 1;
            continue;
        }
        if (*p == '\n') {
            if (o + 3 >= cap) { cap *= 2; out = (char *)realloc(out, cap); if (!out) return NULL; }
            out[o++] = '\r'; out[o++] = '\n';
            p += 1;
            at_line_start = 1;
            continue;
        }
        if (o + 2 >= cap) { cap *= 2; out = (char *)realloc(out, cap); if (!out) return NULL; }
        out[o++] = *p;
        at_line_start = 0;
        p++;
    }
    out[o] = '\0';
    return out;
}

AgamValue *agam_kirim_email_smtp_arena(
    AgamContext *ctx,
    const char *host,
    int port,
    const char *user,
    const char *pass,
    const char *dari,
    const char *ke,
    const char *subjek,
    const char *tubuh,
    int tls_mode,
    int timeout_ms
) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res = val_new_map(ar);
    AgamSmtpConn conn;
    struct addrinfo hints, *ai = NULL, *rp = NULL;
    char port_str[16];
    char reply[2048];
    int code = 0;
    const char *err_msg = "";

    memset(&conn, 0, sizeof(conn));
    conn.sock = AGAM_INVALID_SOCK;

    if (!host || !host[0] || port <= 0 || !dari || !dari[0] || !ke || !ke[0]) {
        err_msg = "parameter SMTP tidak lengkap";
        goto fail;
    }
    if (smtp_has_crlf(dari) || smtp_has_crlf(ke) || smtp_has_crlf(subjek)) {
        err_msg = "header email mengandung karakter CR/LF tidak valid";
        goto fail;
    }

#ifdef _WIN32
    {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
#endif

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port_str, sizeof(port_str), "%d", port);

    if (getaddrinfo(host, port_str, &hints, &ai) != 0 || !ai) {
        err_msg = "gagal resolusi DNS host SMTP";
        goto fail;
    }

    for (rp = ai; rp != NULL; rp = rp->ai_next) {
        conn.sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (conn.sock == AGAM_INVALID_SOCK) continue;
        smtp_set_timeout(conn.sock, timeout_ms);
        if (connect(conn.sock, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        agam_close_sock(conn.sock);
        conn.sock = AGAM_INVALID_SOCK;
    }
    freeaddrinfo(ai);

    if (conn.sock == AGAM_INVALID_SOCK) {
        err_msg = "gagal koneksi TCP ke server SMTP";
        goto fail;
    }

    if (tls_mode == 2) {
        if (!smtp_upgrade_tls(&conn, host)) {
            err_msg = "gagal TLS handshake (SMTPS)";
            goto fail;
        }
    }

    if (!smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 220) {
        err_msg = "greeting SMTP gagal";
        goto fail;
    }

    if (!smtp_send_line(&conn, "EHLO agamtama.local") ||
        !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 250) {
        err_msg = "EHLO ditolak server SMTP";
        goto fail;
    }

    if (tls_mode == 1) {
        if (!smtp_send_line(&conn, "STARTTLS") ||
            !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 220) {
            err_msg = "STARTTLS ditolak server SMTP";
            goto fail;
        }
        if (!smtp_upgrade_tls(&conn, host)) {
            err_msg = "gagal TLS handshake (STARTTLS)";
            goto fail;
        }
        if (!smtp_send_line(&conn, "EHLO agamtama.local") ||
            !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 250) {
            err_msg = "EHLO ulang setelah STARTTLS gagal";
            goto fail;
        }
    }

    if (user && user[0] != '\0') {
        char *b64_user = smtp_base64_encode((const unsigned char *)user, strlen(user));
        char *b64_pass = smtp_base64_encode((const unsigned char *)(pass ? pass : ""), strlen(pass ? pass : ""));
        if (!b64_user || !b64_pass) {
            free(b64_user); free(b64_pass);
            err_msg = "memori tidak cukup untuk AUTH LOGIN";
            goto fail;
        }
        if (!smtp_send_line(&conn, "AUTH LOGIN") ||
            !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 334) {
            free(b64_user); free(b64_pass);
            err_msg = "AUTH LOGIN tidak didukung/ditolak";
            goto fail;
        }
        if (!smtp_send_line(&conn, b64_user) ||
            !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 334) {
            free(b64_user); free(b64_pass);
            err_msg = "username SMTP ditolak";
            goto fail;
        }
        if (!smtp_send_line(&conn, b64_pass) ||
            !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 235) {
            free(b64_user); free(b64_pass);
            err_msg = "autentikasi SMTP gagal";
            goto fail;
        }
        free(b64_user);
        free(b64_pass);
    }

    {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>", dari);
        if (!smtp_send_line(&conn, cmd) || !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 250) {
            err_msg = "MAIL FROM ditolak";
            goto fail;
        }
        snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>", ke);
        if (!smtp_send_line(&conn, cmd) || !smtp_read_reply(&conn, reply, sizeof(reply), &code) || (code != 250 && code != 251)) {
            err_msg = "RCPT TO ditolak";
            goto fail;
        }
    }

    if (!smtp_send_line(&conn, "DATA") || !smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 354) {
        err_msg = "DATA ditolak";
        goto fail;
    }

    {
        char hdr[1536];
        char *body_crlf = smtp_prepare_body(tubuh);
        if (!body_crlf) {
            err_msg = "memori tidak cukup untuk body email";
            goto fail;
        }
        snprintf(hdr, sizeof(hdr),
                 "From: <%s>\r\n"
                 "To: <%s>\r\n"
                 "Subject: %s\r\n"
                 "MIME-Version: 1.0\r\n"
                 "Content-Type: text/plain; charset=UTF-8\r\n"
                 "\r\n",
                 dari, ke, subjek ? subjek : "");
        if (!smtp_raw_send(&conn, hdr, strlen(hdr)) ||
            !smtp_raw_send(&conn, body_crlf, strlen(body_crlf)) ||
            !smtp_raw_send(&conn, "\r\n.\r\n", 5)) {
            free(body_crlf);
            err_msg = "gagal mengirim isi email";
            goto fail;
        }
        free(body_crlf);
    }

    if (!smtp_read_reply(&conn, reply, sizeof(reply), &code) || code != 250) {
        err_msg = "server menolak email setelah DATA";
        goto fail;
    }

    smtp_send_line(&conn, "QUIT");
    smtp_close(&conn);

    map_set(ar, res, "ok", val_new_int(ar, 1));
    map_set(ar, res, "code", val_new_int(ar, code));
    map_set(ar, res, "error", val_new_str(ar, ""));
    map_set(ar, res, "reply", val_new_str(ar, reply));
    return res;

fail:
    smtp_close(&conn);
    map_set(ar, res, "ok", val_new_int(ar, 0));
    map_set(ar, res, "code", val_new_int(ar, code));
    map_set(ar, res, "error", val_new_str(ar, err_msg));
    map_set(ar, res, "reply", val_new_str(ar, reply));
    return res;
}