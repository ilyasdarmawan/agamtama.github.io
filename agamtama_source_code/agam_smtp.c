#include "agam_smtp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    typedef SOCKET AgamSmtpSock;
    #define AGAM_SMTP_INVALID INVALID_SOCKET
    #define agam_smtp_close_sock(s) closesocket(s)
#else
    #include <sys/types.h>
    #include <sys/socket.h>
    #include <netdb.h>
    #include <unistd.h>
    typedef int AgamSmtpSock;
    #define AGAM_SMTP_INVALID (-1)
    #define agam_smtp_close_sock(s) close(s)
#endif

#ifdef AGAM_ENABLE_SSL
    #include <openssl/ssl.h>
    #include <openssl/err.h>
    #include <openssl/x509v3.h>
#endif

typedef struct {
    AgamSmtpSock sock;
    int use_tls;
#ifdef AGAM_ENABLE_SSL
    SSL_CTX *ctx;
    SSL *ssl;
#endif
    char rbuf[4096];
    size_t rlen;
    size_t rpos;
} AgamSmtpConn;

static const char B64_TABLE[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *smtp_base64_encode_arena(AgamArena *ar, const unsigned char *data, size_t len) {
    size_t out_len = 4 * ((len + 2) / 3);
    char *out = (char *)arena_alloc(ar, out_len + 1);
    size_t i = 0, o = 0;

    if (!out) return NULL;
    while (i < len) {
        unsigned int a = data[i++];
        unsigned int b = (i < len) ? data[i++] : 0;
        unsigned int c = (i < len) ? data[i++] : 0;
        unsigned int triple = (a << 16) | (b << 8) | c;

        out[o++] = B64_TABLE[(triple >> 18) & 0x3F];
        out[o++] = B64_TABLE[(triple >> 12) & 0x3F];
        out[o++] = (i - 1 > len) ? '=' : B64_TABLE[(triple >> 6) & 0x3F];
        out[o++] = (i > len) ? '=' : B64_TABLE[triple & 0x3F];
    }
    if (len % 3 == 1) {
        out[out_len - 2] = '=';
        out[out_len - 1] = '=';
    } else if (len % 3 == 2) {
        out[out_len - 1] = '=';
    }
    out[out_len] = '\0';
    return out;
}

static int smtp_has_crlf(const char *s) {
    if (!s) return 0;
    return (strchr(s, '\r') != NULL || strchr(s, '\n') != NULL) ? 1 : 0;
}

static void smtp_trim_crlf(char *s) {
    size_t n;
    if (!s) return;
    n = strlen(s);
    while (n > 0 && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

#ifdef AGAM_ENABLE_SSL
static void agam_smtp_ssl_once(void) {
    static volatile long s_ssl_inited = 0;
    if (agam_atomic_inc32(&s_ssl_inited) == 1) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
        SSL_library_init();
        SSL_load_error_strings();
#else
        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
#endif
    }
}
#endif

static void smtp_conn_init(AgamSmtpConn *c) {
    memset(c, 0, sizeof(*c));
    c->sock = AGAM_SMTP_INVALID;
}

static void smtp_conn_close(AgamSmtpConn *c) {
    if (!c) return;
#ifdef AGAM_ENABLE_SSL
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
#endif
    if (c->sock != AGAM_SMTP_INVALID) {
        agam_smtp_close_sock(c->sock);
        c->sock = AGAM_SMTP_INVALID;
    }
    c->use_tls = 0;
    c->rlen = 0;
    c->rpos = 0;
}

static int smtp_sock_connect(const char *host, int port, int timeout_ms, AgamSmtpSock *out_sock, char *err, size_t err_sz) {
    char port_str[16];
    struct addrinfo hints, *res = NULL, *rp = NULL;
    int rc;
    int eff_ms = (timeout_ms > 0) ? timeout_ms : 15000;
    AgamSmtpSock s = AGAM_SMTP_INVALID;

    snprintf(port_str, sizeof(port_str), "%d", port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    rc = getaddrinfo(host, port_str, &hints, &res);
    if (rc != 0 || !res) {
        snprintf(err, err_sz, "DNS SMTP gagal untuk %s:%d", host, port);
        return 0;
    }

    for (rp = res; rp != NULL; rp = rp->ai_next) {
        s = (AgamSmtpSock)socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == AGAM_SMTP_INVALID) continue;

#ifdef _WIN32
        {
            DWORD tv = (DWORD)eff_ms;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        }
#else
        {
            struct timeval tv;
            tv.tv_sec = eff_ms / 1000;
            tv.tv_usec = (eff_ms % 1000) * 1000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }
#endif

        if (connect(s, rp->ai_addr, (int)rp->ai_addrlen) == 0) {
            break;
        }
        agam_smtp_close_sock(s);
        s = AGAM_SMTP_INVALID;
    }

    freeaddrinfo(res);
    if (s == AGAM_SMTP_INVALID) {
        snprintf(err, err_sz, "gagal koneksi TCP ke SMTP %s:%d", host, port);
        return 0;
    }
    *out_sock = s;
    return 1;
}

static int smtp_upgrade_tls(AgamSmtpConn *c, const char *host, int verify_peer, char *err, size_t err_sz) {
#ifndef AGAM_ENABLE_SSL
    (void)c; (void)host; (void)verify_peer;
    snprintf(err, err_sz, "dukungan TLS/SSL SMTP belum dikompilasi (-DAGAM_ENABLE_SSL)");
    return 0;
#else
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;

    agam_smtp_ssl_once();
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        snprintf(err, err_sz, "gagal membuat SSL_CTX SMTP");
        return 0;
    }

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (verify_peer) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            SSL_CTX_free(ctx);
            snprintf(err, err_sz, "gagal memuat CA bundle default OpenSSL untuk SMTP");
            return 0;
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        snprintf(err, err_sz, "gagal membuat objek SSL SMTP");
        return 0;
    }

    SSL_set_fd(ssl, (int)c->sock);
    SSL_set_tlsext_host_name(ssl, host);
    if (verify_peer) {
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        X509_VERIFY_PARAM_set1_host(param, host, strlen(host));
    }

    if (SSL_connect(ssl) != 1) {
        unsigned long e = ERR_get_error();
        char ebuf[160] = "handshake TLS gagal";
        if (e) ERR_error_string_n(e, ebuf, sizeof(ebuf));
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        snprintf(err, err_sz, "SMTP TLS connect gagal: %s", ebuf);
        return 0;
    }

    c->ctx = ctx;
    c->ssl = ssl;
    c->use_tls = 1;
    c->rpos = 0;
    c->rlen = 0;
    return 1;
#endif
}

static int smtp_raw_write(AgamSmtpConn *c, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = 0;
#ifdef AGAM_ENABLE_SSL
        if (c->use_tls && c->ssl) {
            n = SSL_write(c->ssl, data + sent, (int)(len - sent));
            if (n <= 0) return 0;
        } else
#endif
        {
#ifdef _WIN32
            n = send(c->sock, data + sent, (int)(len - sent), 0);
#else
            n = (int)send(c->sock, data + sent, len - sent, 0);
#endif
            if (n <= 0) return 0;
        }
        sent += (size_t)n;
    }
    return 1;
}

static int smtp_read_line(AgamSmtpConn *c, char *out, size_t out_sz) {
    size_t o = 0;
    if (!out || out_sz < 2) return 0;

    for (;;) {
        while (c->rpos < c->rlen) {
            char ch = c->rbuf[c->rpos++];
            if (ch == '\n') {
                if (o > 0 && out[o - 1] == '\r') o--;
                out[o] = '\0';
                return 1;
            }
            if (o < out_sz - 1) out[o++] = ch;
        }
        c->rpos = 0;
        c->rlen = 0;
        {
            int n = 0;
#ifdef AGAM_ENABLE_SSL
            if (c->use_tls && c->ssl) {
                n = SSL_read(c->ssl, c->rbuf, (int)sizeof(c->rbuf));
            } else
#endif
            {
#ifdef _WIN32
                n = recv(c->sock, c->rbuf, (int)sizeof(c->rbuf), 0);
#else
                n = (int)recv(c->sock, c->rbuf, sizeof(c->rbuf), 0);
#endif
            }
            if (n <= 0) {
                out[o] = '\0';
                return (o > 0) ? 1 : 0;
            }
            c->rlen = (size_t)n;
        }
    }
}

static int smtp_read_response(AgamSmtpConn *c, int *out_code, char *last_line, size_t last_sz) {
    char line[1024];
    int code = 0;
    int got_any = 0;

    while (smtp_read_line(c, line, sizeof(line))) {
        got_any = 1;
        if (last_line && last_sz > 0) {
            snprintf(last_line, last_sz, "%s", line);
        }
        if (strlen(line) >= 3 &&
            isdigit((unsigned char)line[0]) &&
            isdigit((unsigned char)line[1]) &&
            isdigit((unsigned char)line[2])) {
            code = atoi(line);
            if (line[3] != '-') break;
        } else {
            break;
        }
    }
    if (!got_any) return 0;
    if (out_code) *out_code = code;
    return 1;
}

static int smtp_cmd_expect(AgamSmtpConn *c, const char *cmd, int expected_code, char *err, size_t err_sz) {
    int code = 0;
    char reply[512] = "";
    size_t clen = strlen(cmd);
    char *line = (char *)malloc(clen + 4);

    if (!line) {
        snprintf(err, err_sz, "memori habis saat mengirim perintah SMTP");
        return 0;
    }
    memcpy(line, cmd, clen);
    line[clen] = '\r';
    line[clen + 1] = '\n';
    line[clen + 2] = '\0';

    if (!smtp_raw_write(c, line, clen + 2)) {
        free(line);
        snprintf(err, err_sz, "gagal mengirim perintah SMTP");
        return 0;
    }
    free(line);

    if (!smtp_read_response(c, &code, reply, sizeof(reply))) {
        snprintf(err, err_sz, "tidak ada balasan dari server SMTP");
        return 0;
    }
    if (code != expected_code) {
        smtp_trim_crlf(reply);
        snprintf(err, err_sz, "SMTP balasan %d (diharapkan %d): %s", code, expected_code, reply);
        return 0;
    }
    return 1;
}

static int smtp_auth_login(AgamArena *ar, AgamSmtpConn *c, const char *user, const char *pass, char *err, size_t err_sz) {
    char *u_b64 = smtp_base64_encode_arena(ar, (const unsigned char *)user, strlen(user));
    char *p_b64 = smtp_base64_encode_arena(ar, (const unsigned char *)pass, strlen(pass));
    char cmd[1024];

    if (!u_b64 || !p_b64) {
        snprintf(err, err_sz, "gagal encode kredensial SMTP base64");
        return 0;
    }
    if (!smtp_cmd_expect(c, "AUTH LOGIN", 334, err, err_sz)) return 0;
    snprintf(cmd, sizeof(cmd), "%s", u_b64);
    if (!smtp_cmd_expect(c, cmd, 334, err, err_sz)) return 0;
    snprintf(cmd, sizeof(cmd), "%s", p_b64);
    if (!smtp_cmd_expect(c, cmd, 235, err, err_sz)) return 0;
    return 1;
}

static int smtp_body_looks_html(const char *body) {
    if (!body) return 0;
    return (strstr(body, "<html") != NULL ||
            strstr(body, "<HTML") != NULL ||
            strstr(body, "<body") != NULL ||
            strstr(body, "<br") != NULL ||
            strstr(body, "<p>") != NULL ||
            strstr(body, "<div") != NULL) ? 1 : 0;
}

static int smtp_send_data_body(AgamSmtpConn *c, const char *from_addr, const char *to_addr,
                               const char *subject, const char *body,
                               char *err, size_t err_sz) {
    int code = 0;
    char reply[512] = "";
    char hdr[2048];
    const char *ctype = smtp_body_looks_html(body)
        ? "text/html; charset=utf-8"
        : "text/plain; charset=utf-8";

    if (!smtp_cmd_expect(c, "DATA", 354, err, err_sz)) return 0;

    snprintf(hdr, sizeof(hdr),
             "From: <%s>\r\n"
             "To: <%s>\r\n"
             "Subject: %s\r\n"
             "MIME-Version: 1.0\r\n"
             "Content-Type: %s\r\n"
             "\r\n",
             from_addr, to_addr, subject ? subject : "", ctype);

    if (!smtp_raw_write(c, hdr, strlen(hdr))) {
        snprintf(err, err_sz, "gagal mengirim header email");
        return 0;
    }

    {
        const char *p = body ? body : "";
        int at_line_start = 1;
        while (*p) {
            if (at_line_start && *p == '.') {
                if (!smtp_raw_write(c, ".", 1)) {
                    snprintf(err, err_sz, "gagal mengirim isi email (dot-stuffing)");
                    return 0;
                }
            }
            if (*p == '\n') {
                if (!smtp_raw_write(c, "\r\n", 2)) {
                    snprintf(err, err_sz, "gagal mengirim newline email");
                    return 0;
                }
                at_line_start = 1;
            } else if (*p != '\r') {
                if (!smtp_raw_write(c, p, 1)) {
                    snprintf(err, err_sz, "gagal mengirim isi email");
                    return 0;
                }
                at_line_start = 0;
            }
            p++;
        }
    }

    if (!smtp_raw_write(c, "\r\n.\r\n", 5)) {
        snprintf(err, err_sz, "gagal mengirim terminator DATA SMTP");
        return 0;
    }

    if (!smtp_read_response(c, &code, reply, sizeof(reply)) || code != 250) {
        smtp_trim_crlf(reply);
        snprintf(err, err_sz, "SMTP DATA ditolak (%d): %s", code, reply);
        return 0;
    }
    return 1;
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
    AgamArena *ar = ctx ? &ctx->arena : NULL;
    AgamSmtpConn conn;
    int code = 0;
    char reply[512] = "";
    char err[512] = "";
    char ehlo[320];
    int verify_peer = 1;
    int ok = 0;

    if (!ar) {
        return NULL;
    }

    if (!host || !host[0] || port <= 0 || !dari || !dari[0] || !ke || !ke[0]) {
        return val_new_str(ar, "ERROR: parameter SMTP wajib tidak lengkap");
    }
    if (smtp_has_crlf(dari) || smtp_has_crlf(ke) || smtp_has_crlf(subjek)) {
        return val_new_str(ar, "ERROR: header email mengandung karakter CRLF tidak valid");
    }

    smtp_conn_init(&conn);
    if (!smtp_sock_connect(host, port, timeout_ms, &conn.sock, err, sizeof(err))) {
        return val_new_str(ar, err);
    }

    /* tls_mode: 0 = plaintext, 1 = STARTTLS, 2 = SMTPS langsung */
    if (tls_mode == 2) {
        if (!smtp_upgrade_tls(&conn, host, verify_peer, err, sizeof(err))) {
            smtp_conn_close(&conn);
            return val_new_str(ar, err);
        }
    }

    if (!smtp_read_response(&conn, &code, reply, sizeof(reply)) || code != 220) {
        smtp_trim_crlf(reply);
        snprintf(err, sizeof(err), "greeting SMTP gagal (%d): %s", code, reply);
        smtp_conn_close(&conn);
        return val_new_str(ar, err);
    }

    snprintf(ehlo, sizeof(ehlo), "EHLO agamtama.local");
    if (!smtp_cmd_expect(&conn, ehlo, 250, err, sizeof(err))) {
        smtp_conn_close(&conn);
        return val_new_str(ar, err);
    }

    if (tls_mode == 1 && !conn.use_tls) {
        if (!smtp_cmd_expect(&conn, "STARTTLS", 220, err, sizeof(err))) {
            smtp_conn_close(&conn);
            return val_new_str(ar, err);
        }
        if (!smtp_upgrade_tls(&conn, host, verify_peer, err, sizeof(err))) {
            smtp_conn_close(&conn);
            return val_new_str(ar, err);
        }
        if (!smtp_cmd_expect(&conn, ehlo, 250, err, sizeof(err))) {
            smtp_conn_close(&conn);
            return val_new_str(ar, err);
        }
    }

    if (user && user[0] != '\0') {
        if (!smtp_auth_login(ar, &conn, user, pass ? pass : "", err, sizeof(err))) {
            smtp_conn_close(&conn);
            return val_new_str(ar, err);
        }
    }

    {
        char cmd[600];
        snprintf(cmd, sizeof(cmd), "MAIL FROM:<%s>", dari);
        if (!smtp_cmd_expect(&conn, cmd, 250, err, sizeof(err))) goto cleanup;

        snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>", ke);
        if (!smtp_cmd_expect(&conn, cmd, 250, err, sizeof(err))) goto cleanup;

        if (!smtp_send_data_body(&conn, dari, ke, subjek, tubuh, err, sizeof(err))) {
            goto cleanup;
        }

        smtp_cmd_expect(&conn, "QUIT", 221, reply, sizeof(reply));
        ok = 1;
    }

cleanup:
    smtp_conn_close(&conn);
    if (ok) {
        return val_new_str(ar, "OK");
    }
    return val_new_str(ar, err[0] ? err : "ERROR: gagal mengirim email SMTP");
}