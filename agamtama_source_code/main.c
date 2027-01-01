/*
 * AGAMTAMA ENGINE v3.6.0 (Modular Multi-Translation-Unit Architecture)
 * Main Orchestrator: Winsock HTTP Server, SSE Multiplexer, Worker Pool, Cron Scheduler & IoT CLI
 */

#define _WIN32_WINNT 0x0601
#include "agam_mcp.h"
#include "agam_core.h"
#include "agam_crypto_sess.h"
#include "agam_compiler.h"
#include "agam_vm.h"
#include "agam_http_net.h"
#include "agam_iot_transpile.h"
#include <signal.h>
#include "agam_ws.h"
#include "agam_db.h"
#ifndef AGAM_TANPA_ZLIB
#include <zlib.h>
#endif

#ifdef _WIN32
  #include <ws2tcpip.h>
  #include <stdlib.h>
#else
  #include <arpa/inet.h>
  #include <limits.h>
  #include <poll.h>
  #include <stdlib.h>
  #include <sys/resource.h>
#endif

#ifdef _WIN32
  typedef int agam_socklen_t;
  #define AGAM_NET_CLEANUP() WSACleanup()
#else
  typedef socklen_t agam_socklen_t;
  #define AGAM_NET_CLEANUP() ((void)0)
#endif

#ifndef AGAM_PUBLIC_DIR
  #define AGAM_PUBLIC_DIR "public"
#endif

static volatile sig_atomic_t g_server_running = 1;
static volatile AgamSocket g_server_sock_stop = AGAM_INVALID_SOCKET;
static volatile long g_sse_loop_active = 0;

static void agam_request_stop(void) {
    AgamSocket s;
    g_server_running = 0;
    s = g_server_sock_stop;
    if (s != AGAM_INVALID_SOCKET) {
#ifdef _WIN32
        shutdown(s, SD_BOTH);
        closesocket(s);
#else
        shutdown(s, SHUT_RDWR);
#endif
    }
}

#ifndef _WIN32
static void agam_handle_stop_signal(int sig) {
    (void)sig;
    agam_request_stop();
}
#else
static BOOL WINAPI agam_console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            agam_request_stop();
            return TRUE;
        default:
            return FALSE;
    }
}
#endif

#ifdef AGAM_ENABLE_SSL
static SSL_CTX *g_ssl_ctx = NULL;
#endif

typedef struct {
    AgamSocket sock;
#ifdef AGAM_ENABLE_SSL
    SSL *ssl;
#endif
    char ip[46];
    int ip_counted;
} AgamConn;

static const char *teks_status_http(int st);
static void bangun_csp(char *out, size_t cap);
static void bangun_header_cors(const AgamContext *ctx, char *out, size_t cap);

/* --- BATAS KONEKSI PER IP (loopback dikecualikan agar reverse proxy lokal tidak terblokir) --- */
#define AGAM_IP_SLOTS 4096
typedef struct { char ip[46]; int count; } IpSlot;
static IpSlot g_ip_tbl[AGAM_IP_SLOTS];
static AgamMutex g_ip_lock;

static int ip_adalah_loopback(const char *ip) {
    return ip && (strncmp(ip, "127.", 4) == 0 || strcmp(ip, "::1") == 0);
}
static int ip_valid_format(const char *ip) {
    struct in_addr a4;
    struct in6_addr a6;
    if (!ip || !ip[0]) return 0;
    return (inet_pton(AF_INET, ip, &a4) == 1) || (inet_pton(AF_INET6, ip, &a6) == 1);
}
static unsigned ip_hash(const char *ip) {
    unsigned h = 2166136261u;
    for (; *ip; ip++) { h ^= (unsigned char)*ip; h *= 16777619u; }
    return h;
}
static int ip_acquire(const char *ip, int limit, int *counted) {
    int p, ok = 1;
    unsigned h = ip_hash(ip);
    *counted = 0;
    agam_mutex_lock(&g_ip_lock);
    for (p = 0; p < 16; p++) {
        IpSlot *s = &g_ip_tbl[(h + (unsigned)p) % AGAM_IP_SLOTS];
        if (s->count > 0 && strcmp(s->ip, ip) == 0) {
            if (s->count >= limit) { ok = 0; } else { s->count++; *counted = 1; }
            goto selesai;
        }
    }
    for (p = 0; p < 16; p++) {
        IpSlot *s = &g_ip_tbl[(h + (unsigned)p) % AGAM_IP_SLOTS];
        if (s->count == 0) { snprintf(s->ip, sizeof(s->ip), "%s", ip); s->count = 1; *counted = 1; goto selesai; }
    }
selesai:
    agam_mutex_unlock(&g_ip_lock);
    return ok;
}
static void ip_release(const char *ip) {
    int p;
    unsigned h = ip_hash(ip);
    agam_mutex_lock(&g_ip_lock);
    for (p = 0; p < 16; p++) {
        IpSlot *s = &g_ip_tbl[(h + (unsigned)p) % AGAM_IP_SLOTS];
        if (s->count > 0 && strcmp(s->ip, ip) == 0) { s->count--; break; }
    }
    agam_mutex_unlock(&g_ip_lock);
}

#ifdef AGAM_ENABLE_SSL
static void log_ssl_error_detail(const char *konteks, SSL *ssl, int ret_val) {
    unsigned long err_code;
    char ebuf[256];
    char log_msg[384];
    int serr = ssl ? SSL_get_error(ssl, ret_val) : SSL_ERROR_SSL;

    snprintf(log_msg, sizeof(log_msg), "[SSL] %s gagal (ssl_err=%d, ret=%d, wsa=%d)",
             konteks ? konteks : "Operasi SSL", serr, ret_val, agam_last_sock_err());
    fprintf(stderr, "%s\n", log_msg);
    tulis_log_error(log_msg);

    while ((err_code = ERR_get_error()) != 0) {
        ERR_error_string_n(err_code, ebuf, sizeof(ebuf));
        snprintf(log_msg, sizeof(log_msg), "  OpenSSL: %s", ebuf);
        fprintf(stderr, "%s\n", log_msg);
        tulis_log_error(log_msg);
    }
}

static int wait_socket_ssl_io(AgamSocket s, int want_write, int timeout_ms) {
#ifndef _WIN32
    struct pollfd pfd;
    pfd.fd = s;
    pfd.events = want_write ? POLLOUT : POLLIN;
    pfd.revents = 0;
    return poll(&pfd, 1, timeout_ms) > 0;
#else
    fd_set rfds, wfds;
    struct timeval tv;
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    if (want_write) FD_SET(s, &wfds); else FD_SET(s, &rfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    return select(0, want_write ? NULL : &rfds, want_write ? &wfds : NULL, NULL, &tv) > 0;
#endif
}
#endif

static int conn_recv(AgamConn *c, char *buf, int len) {
    if (!c || !buf || len <= 0) return -1;
#ifdef AGAM_ENABLE_SSL
    if (c->ssl) {
        int retries = 0;
        for (;;) {
            int r = SSL_read(c->ssl, buf, len);
            if (r > 0) return r;
            {
                int serr = SSL_get_error(c->ssl, r);
                if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                    if (++retries > 120) return -1;
                    if (!wait_socket_ssl_io(c->sock, serr == SSL_ERROR_WANT_WRITE, 50)) {
                        agam_sleep_ms(5);
                    }
                    continue;
                }
                if (serr == SSL_ERROR_ZERO_RETURN) return 0;
                return -1;
            }
        }
    }
#endif
    return recv(c->sock, buf, len, 0);
}

static int conn_send(AgamConn *c, const char *buf, int len) {
    int sent = 0;
    if (!c || !buf || len <= 0) return 0;
    while (sent < len) {
        int r;
#ifdef AGAM_ENABLE_SSL
        if (c->ssl) {
            int retries = 0;
            for (;;) {
                r = SSL_write(c->ssl, buf + sent, len - sent);
                if (r > 0) break;
                {
                    int serr = SSL_get_error(c->ssl, r);
                    if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                        if (++retries > 120) {
                            r = -1;
                            break;
                        }
                        if (!wait_socket_ssl_io(c->sock, serr == SSL_ERROR_WANT_WRITE, 50)) {
                            agam_sleep_ms(5);
                        }
                        continue;
                    }
                    r = -1;
                    break;
                }
            }
        } else
#endif
        {
            r = send(c->sock, buf + sent, len - sent, 0);
        }
        if (r <= 0) break;
        sent += r;
    }
    return sent;
}

static void conn_tutup(AgamConn *c) {
    if (!c) return;
#ifdef AGAM_ENABLE_SSL
    if (c->ssl) {
        SSL_set_quiet_shutdown(c->ssl, 1);
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
#endif
    if (c->sock != AGAM_INVALID_SOCKET) {
        agam_close_socket(c->sock);
        c->sock = AGAM_INVALID_SOCKET;
    }
}

#ifdef AGAM_ENABLE_SSL
static void agam_ssl_once_init(void) {
    static volatile long s_inited = 0;
    if (agam_atomic_inc32(&s_inited) == 1) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
        SSL_library_init();
        OpenSSL_add_all_algorithms();
        SSL_load_error_strings();
#else
        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
#endif
    }
}

static int init_ssl_server(const char *cert_path, const char *key_path) {
    SSL_CTX *ctx;
    agam_ssl_once_init();

    ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 0;
    }

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) <= 0 &&
        SSL_CTX_use_certificate_file(ctx, cert_path, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "Gagal memuat sertifikat SSL: %s\n", cert_path);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 0;
    }

    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "Gagal memuat private key SSL: %s\n", key_path);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 0;
    }

    if (!SSL_CTX_check_private_key(ctx)) {
        fprintf(stderr, "Private key tidak cocok dengan sertifikat SSL.\n");
        SSL_CTX_free(ctx);
        return 0;
    }

    g_ssl_ctx = ctx;
    return 1;
}

static void cleanup_ssl_server(void) {
    if (g_ssl_ctx) {
        SSL_CTX_free(g_ssl_ctx);
        g_ssl_ctx = NULL;
    }
#if OPENSSL_VERSION_NUMBER < 0x10100000L
    ERR_free_strings();
    EVP_cleanup();
#endif
}
#endif

typedef struct {
    int active;
    AgamSocket sock;
#ifdef AGAM_ENABLE_SSL
    SSL *ssl;
#endif
    char channel[64];
    char *send_buf;
    int send_cap;
    int send_len;
    int want_write;
    AgamTickMs last_ping_ms;
    char ip[46];
} SseClient;

static SseClient g_sse_clients[AGAM_MAX_SSE_CLIENTS];

/* --- FILE STATIS TERISOLASI DI FOLDER public/ & SERVER HTTP / SSE MULTIPLEX --- */
static const char *mime_dari_ekstensi_publik(const char *path) {
    const char *dot;
    if (!path || !path[0]) return NULL;
    if (agam_stricmp(path, "robots.txt") == 0) return "text/plain; charset=utf-8";
    if (agam_stricmp(path, "sitemap.xml") == 0) return "application/xml; charset=utf-8";
    dot = strrchr(path, '.');
    if (!dot) return NULL;
    if (agam_stricmp(dot, ".html") == 0 || agam_stricmp(dot, ".htm") == 0) return "text/html; charset=utf-8";
    if (agam_stricmp(dot, ".css") == 0)  return "text/css; charset=utf-8";
    if (agam_stricmp(dot, ".js") == 0 || agam_stricmp(dot, ".mjs") == 0) return "application/javascript; charset=utf-8";
    if (agam_stricmp(dot, ".map") == 0)  return "application/json; charset=utf-8";
    if (agam_stricmp(dot, ".svg") == 0)  return "image/svg+xml";
    if (agam_stricmp(dot, ".png") == 0)  return "image/png";
    if (agam_stricmp(dot, ".jpg") == 0 || agam_stricmp(dot, ".jpeg") == 0) return "image/jpeg";
    if (agam_stricmp(dot, ".gif") == 0)  return "image/gif";
    if (agam_stricmp(dot, ".webp") == 0) return "image/webp";
    if (agam_stricmp(dot, ".avif") == 0) return "image/avif";
    if (agam_stricmp(dot, ".bmp") == 0)  return "image/bmp";
    if (agam_stricmp(dot, ".ico") == 0)  return "image/x-icon";
    if (agam_stricmp(dot, ".woff") == 0) return "font/woff";
    if (agam_stricmp(dot, ".woff2") == 0) return "font/woff2";
    if (agam_stricmp(dot, ".ttf") == 0)  return "font/ttf";
    if (agam_stricmp(dot, ".otf") == 0)  return "font/otf";
    if (agam_stricmp(dot, ".eot") == 0)  return "application/vnd.ms-fontobject";
    if (agam_stricmp(dot, ".mp4") == 0)  return "video/mp4";
    if (agam_stricmp(dot, ".webm") == 0) return "video/webm";
    if (agam_stricmp(dot, ".ogg") == 0 || agam_stricmp(dot, ".oga") == 0) return "audio/ogg";
    if (agam_stricmp(dot, ".mp3") == 0)  return "audio/mpeg";
    if (agam_stricmp(dot, ".wav") == 0)  return "audio/wav";
    if (agam_stricmp(dot, ".m4a") == 0)  return "audio/mp4";
    if (agam_stricmp(dot, ".webmanifest") == 0) return "application/manifest+json";
    if (agam_stricmp(dot, ".pdf") == 0)  return "application/pdf";
    if (agam_stricmp(dot, ".zip") == 0)  return "application/zip";
    if (agam_stricmp(dot, ".csv") == 0)  return "text/csv; charset=utf-8";
    return NULL; /* .agam, .db, .sqlite, .ini, .env, .log, .json mentah DITOLAK */
}

static int ekstensi_statis_aman(const char *path) {
    const char *seg = path;
    if (!path || !path[0]) return 0;
    if (strchr(path, '\\') != NULL || strstr(path, "..") != NULL) return 0;
    for (;;) {
        if (*seg == '.') return 0;
        seg = strchr(seg, '/');
        if (!seg) break;
        seg++;
    }
    return mime_dari_ekstensi_publik(path) != NULL;
}

static int resolve_file_di_public(const char *rel, char *resolved_out, size_t cap, const char **mime_out) {
    char rel_pub[AGAM_MAX_PATH];
    char candidate[AGAM_MAX_PATH];
    const char *mime;

    if (!ekstensi_statis_aman(rel)) return 0;
    mime = mime_dari_ekstensi_publik(rel);
    if (!mime) return 0;

    snprintf(rel_pub, sizeof(rel_pub), "%s/%s", AGAM_PUBLIC_DIR, rel);
    if (!path_aman_di_dalam_root(rel_pub, NULL, candidate, sizeof(candidate))) return 0;

#ifdef _WIN32
    {
        char real_root[AGAM_MAX_PATH];
        char real_file[AGAM_MAX_PATH];
        size_t rlen;
        if (!_fullpath(real_root, AGAM_PUBLIC_DIR, sizeof(real_root))) return 0;
        if (!_fullpath(real_file, candidate, sizeof(real_file))) return 0;
        rlen = strlen(real_root);
        if (_strnicmp(real_root, real_file, rlen) != 0) return 0;
        if (real_file[rlen] != '\\' && real_file[rlen] != '/') return 0;
        if (strlen(real_file) >= cap) return 0;
        memcpy(resolved_out, real_file, strlen(real_file) + 1);
    }
#else
    {
        char real_root[PATH_MAX];
        char real_file[PATH_MAX];
        size_t rlen;
        if (!realpath(AGAM_PUBLIC_DIR, real_root)) return 0;
        if (!realpath(candidate, real_file)) return 0;
        rlen = strlen(real_root);
        if (strncmp(real_root, real_file, rlen) != 0) return 0;
        if (real_file[rlen] != '/') return 0;
        if (strlen(real_file) >= cap) return 0;
        memcpy(resolved_out, real_file, strlen(real_file) + 1);
    }
#endif
    if (mime_out) *mime_out = mime;
    return 1;
}

/* --- KOMPRESI GZIP --- */
#define AGAM_GZIP_MIN 1024
#define AGAM_GZIP_MAKS (8 * 1024 * 1024)

/* Teks saja: gambar, video, font woff, dan arsip sudah terkompresi. */
static int mime_bisa_gzip(const char *m) {
    return strncmp(m, "text/", 5) == 0 || strncmp(m, "application/json", 16) == 0 ||
           strncmp(m, "application/javascript", 22) == 0 || strncmp(m, "application/xml", 15) == 0 ||
           strncmp(m, "image/svg+xml", 13) == 0;
}

static int klien_terima_gzip(const AgamContext *ctx) {
    char ae[256] = "";
    const char *p, *q;
    ambil_header_val(ctx->req_buf, "Accept-Encoding", ae, sizeof(ae));
    p = strstr(ae, "gzip");
    if (!p) return 0;
    for (q = p + 4; *q == ' '; q++) {}
    if (*q != ';') return 1;
    for (q++; *q == ' '; q++) {}
    return !(q[0] == 'q' && q[1] == '=' && atof(q + 2) <= 0.0); /* gzip;q=0 = menolak */
}

static int layak_gzip(const AgamContext *ctx, const char *mime, long long n, int tingkat) {
    AgamIniConfig cfg;
#ifdef AGAM_TANPA_ZLIB
    return 0;
#endif
    agam_get_config_snapshot(&cfg);
    return cfg.kompresi >= tingkat && n >= AGAM_GZIP_MIN && n <= AGAM_GZIP_MAKS &&
           mime_bisa_gzip(mime) && klien_terima_gzip(ctx);
}

/* Mengembalikan buffer malloc, atau NULL bila gagal / hasilnya tidak lebih kecil. */
static char *gzip_buat(const char *data, int n, int *hasil_n) {
#ifdef AGAM_TANPA_ZLIB
    (void)data; (void)n; (void)hasil_n;
    return NULL;
#else
    z_stream z;
    uLong cap;
    char *out;
    memset(&z, 0, sizeof(z));
    if (deflateInit2(&z, 6, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return NULL;
    cap = deflateBound(&z, (uLong)n) + 32;
    out = (char *)malloc(cap);
    if (!out) { deflateEnd(&z); return NULL; }
    z.next_in = (Bytef *)data;
    z.avail_in = (uInt)n;
    z.next_out = (Bytef *)out;
    z.avail_out = (uInt)cap;
    if (deflate(&z, Z_FINISH) != Z_STREAM_END || z.total_out >= (uLong)n) {
        deflateEnd(&z);
        free(out);
        return NULL;
    }
    *hasil_n = (int)z.total_out;
    deflateEnd(&z);
    return out;
#endif
}

static int kirim_file_statis(AgamConn *c, AgamContext *ctx, const char *rel) {
    char resolved[AGAM_MAX_PATH];
    const char *mime = NULL;
    char hdr[4096], csp_hdr[640], cors_hdr[512], range[160] = "", inm[160] = "", extra[160] = "", etag[80];
    const char *hsts = ctx->is_https_proxy ? "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n" : "";
    uint64_t fsize = 0, fmtime = 0;
    long long start = 0, end = -1, len;
    int status = 200;
    FILE *f;
    char *gz = NULL;
    int pakai_gz = 0, gz_n = 0;

    if (!resolve_file_di_public(rel, resolved, sizeof(resolved), &mime)) return 0;
    if (!agam_is_regular_file(resolved)) return 0;
    if (!agam_file_sig(resolved, &fsize, &fmtime)) return 0;

    snprintf(etag, sizeof(etag), "\"%llx-%llx\"", (unsigned long long)fsize, (unsigned long long)fmtime);
    ambil_header_val(ctx->req_buf, "If-None-Match", inm, sizeof(inm));
    ambil_header_val(ctx->req_buf, "Range", range, sizeof(range));
    pakai_gz = !range[0] && layak_gzip(ctx, mime, (long long)fsize, 1);
    if (pakai_gz)
        snprintf(etag, sizeof(etag), "\"%llx-%llx-gz\"", (unsigned long long)fsize, (unsigned long long)fmtime);

    if (inm[0] && strstr(inm, etag)) {
        status = 304;
    } else if (strncmp(range, "bytes=", 6) == 0 && strchr(range, ',') == NULL && fsize > 0) {
        const char *r = range + 6;
        const char *dash = strchr(r, '-');
        if (dash) {
            long long a = -1, b = -1;
            if (dash == r) {
                long long suffix = atoll(dash + 1);
                if (suffix > 0) { a = ((long long)fsize > suffix) ? (long long)fsize - suffix : 0; b = (long long)fsize - 1; }
            } else {
                a = atoll(r);
                b = (dash[1] == '\0') ? (long long)fsize - 1 : atoll(dash + 1);
                if (b >= (long long)fsize) b = (long long)fsize - 1;
            }
            if (a < 0 || a >= (long long)fsize || a > b) {
                status = 416;
            } else {
                start = a; end = b; status = 206;
            }
        }
    }
    if (status == 200) { start = 0; end = (long long)fsize - 1; }
    len = (fsize == 0 || status == 304 || status == 416) ? 0 : (end - start + 1);

    if (status == 206) snprintf(extra, sizeof(extra), "Content-Range: bytes %lld-%lld/%llu\r\n", start, end, (unsigned long long)fsize);
    else if (status == 416) snprintf(extra, sizeof(extra), "Content-Range: bytes */%llu\r\n", (unsigned long long)fsize);

    const char *cache_ctl = (strncmp(mime, "video/", 6) == 0)
        ? "public, max-age=3600"
        : "no-cache";

    if (pakai_gz && status == 200 && (f = fopen(resolved, "rb")) != NULL) {
        char *isi = (char *)malloc((size_t)fsize);
        if (isi && fread(isi, 1, (size_t)fsize, f) == (size_t)fsize) gz = gzip_buat(isi, (int)fsize, &gz_n);
        free(isi);
        fclose(f);
        if (gz) len = gz_n;
    }
    if (gz) snprintf(extra, sizeof(extra), "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n");
    else if (mime_bisa_gzip(mime) && status != 206 && status != 416)
        snprintf(extra, sizeof(extra), "Vary: Accept-Encoding\r\n");

    bangun_csp(csp_hdr, sizeof(csp_hdr));
    bangun_header_cors(ctx, cors_hdr, sizeof(cors_hdr));
    snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Accept-Ranges: bytes\r\n"
        "ETag: %s\r\n"
        "Cache-Control: %s\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: SAMEORIGIN\r\n"
        "Referrer-Policy: strict-origin-when-cross-origin\r\n"
        "Permissions-Policy: geolocation=(), microphone=(), camera=()\r\n"
        "%s%s%s%s"
        "Content-Length: %lld\r\n"
        "Connection: close\r\n\r\n",
        status, teks_status_http(status), mime, etag, cache_ctl,
        csp_hdr, hsts, cors_hdr, extra, (long long)len);
    conn_send(c, hdr, (int)strlen(hdr));

    if (gz) {
        if (!ctx->is_head_request) conn_send(c, gz, gz_n);
        free(gz);
        return 1;
    }

    if (len > 0 && !ctx->is_head_request) {
        char buf[131072];
        long long remaining = len;
        AgamTickMs t0 = agam_tick_ms();
        f = fopen(resolved, "rb");
        if (f) {
            if (agam_fseek64(f, (uint64_t)start, SEEK_SET) == 0) {
                while (remaining > 0) {
                    size_t want = (remaining > (long long)sizeof(buf)) ? sizeof(buf) : (size_t)remaining;
                    size_t got = fread(buf, 1, want, f);
                    if (got == 0) break;
                    if (conn_send(c, buf, (int)got) <= 0) break;
                    remaining -= (long long)got;
                    if ((agam_tick_ms() - t0) > 600000) break;
                }
            }
            fclose(f);
        }
    }

    return 1;
}

static const char *teks_status_http(int st) {
    switch (st) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 304: return "Not Modified";
        case 408: return "Request Timeout";
        case 416: return "Range Not Satisfiable";
        case 429: return "Too Many Requests";
        case 501: return "Not Implemented";
        case 504: return "Gateway Timeout";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        case 507: return "Insufficient Storage";
        default:  return "OK";
    }
}

static void kirim_respons_mentah_conn(AgamConn *c, const char *raw) {
    if (!c || !raw) return;
    conn_send(c, raw, (int)strlen(raw));
}

static void kirim_error_sederhana(AgamConn *c, int status, const char *pesan) {
    char buf[512];
    snprintf(buf, sizeof(buf),
        "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
        status, teks_status_http(status), (int)strlen(pesan), pesan);
    conn_send(c, buf, (int)strlen(buf));
}

static void worker_keluar(AgamConn *c) {
    if (c) {
        if (c->ip_counted) ip_release(c->ip);
        free(c);
    }
    agam_sem_post(&g_worker_sem);
}

static void sanitasi_nilai_header_satu_baris(const char *src, char *dst, size_t cap) {
    size_t i = 0, o = 0;
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src) return;
    while (src[i] && o + 1 < cap) {
        char c = src[i++];
        if (c == '\r' || c == '\n' || c == '\0') break;
        dst[o++] = c;
    }
    dst[o] = '\0';
}

static int origin_diizinkan(const char *origin, const char *allowlist) {
    char list_copy[512];
    char *tok, *save = NULL;
    int wildcard = 0;
    if (!allowlist || allowlist[0] == '\0') return 0;
    snprintf(list_copy, sizeof(list_copy), "%s", allowlist);
    for (tok = strtok_r(list_copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        trim_inplace(tok);
        if (strcmp(tok, "*") == 0) { wildcard = 1; continue; }
        if (tok[0] != '\0' && agam_stricmp(tok, origin) == 0) return 1;
    }
    return wildcard ? 2 : 0;
}

static void bangun_header_cors(const AgamContext *ctx, char *out, size_t cap) {
    char origin[256] = "";
    AgamIniConfig cfg;
    int izin;
    if (!out || cap == 0) return;
    out[0] = '\0';
    agam_get_config_snapshot(&cfg);
    if (ctx && ctx->req_buf) ambil_header_val(ctx->req_buf, "Origin", origin, sizeof(origin));
    if (origin[0] == '\0' || strpbrk(origin, "\r\n") != NULL) return;
    izin = origin_diizinkan(origin, cfg.cors_allowed_origins);
    if (izin == 1) {
        snprintf(out, cap,
            "Access-Control-Allow-Origin: %s\r\n"
            "Vary: Origin\r\n"
            "Access-Control-Allow-Credentials: true\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Content-Type, X-CSRF-Token, X-Requested-With\r\n", origin);
    } else if (izin == 2) {
        snprintf(out, cap,
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Content-Type, X-CSRF-Token\r\n");
    }
}

static void bangun_csp(char *out, size_t cap) {
    static const char *DEF =
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self'; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'";
    AgamIniConfig cfg;
    const char *src;
    size_t n, i, o;
    if (!out || cap < 32) return;
    out[0] = '\0';
    agam_get_config_snapshot(&cfg);
    if (agam_stricmp(cfg.csp, "off") == 0) return;
    src = cfg.csp[0] ? cfg.csp : DEF;
    snprintf(out, cap, "Content-Security-Policy: ");
    o = strlen(out);
    n = strlen(src);
    for (i = 0; i < n && o + 4 < cap; i++) {
        char ch = src[i];
        if (ch == '\r' || ch == '\n') continue;
        if (ch == '|') { out[o++] = ';'; continue; }
        out[o++] = ch;
    }
    if (o + 3 < cap) { out[o++] = '\r'; out[o++] = '\n'; }
    out[o] = '\0';
}

static void sse_tutup_slot_terkunci(int idx) {
    if (idx < 0 || idx >= AGAM_MAX_SSE_CLIENTS) return;
    if (g_sse_clients[idx].active) {
#ifdef AGAM_ENABLE_SSL
        if (g_sse_clients[idx].ssl) {
            SSL_set_quiet_shutdown(g_sse_clients[idx].ssl, 1);
            SSL_shutdown(g_sse_clients[idx].ssl);
            SSL_free(g_sse_clients[idx].ssl);
            g_sse_clients[idx].ssl = NULL;
        }
#endif
        agam_close_socket(g_sse_clients[idx].sock);
        g_sse_clients[idx].sock = AGAM_INVALID_SOCKET;
        g_sse_clients[idx].active = 0;
        g_sse_clients[idx].send_len = 0;
        g_sse_clients[idx].want_write = 0;
        free(g_sse_clients[idx].send_buf);
        g_sse_clients[idx].send_buf = NULL;
        g_sse_clients[idx].send_cap = 0;
    }
}

static int nama_channel_valid(const char *s) {
    size_t n = s ? strlen(s) : 0, i;
    if (n == 0 || n > 63) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.' || ch == ':')) return 0;
    }
    return 1;
}

static void sse_tambah_klien(AgamConn *c, const char *channel, const AgamContext *ctx) {
    char hdr[1024];
    char cors_hdr[512];
    char safe_ch[64];
    const char *ch = (channel && channel[0] != '\0') ? channel : "global";
    AgamIniConfig cfg;
    int sse_cap_bytes;
    int i, slot = -1;

    if (!c || c->sock == AGAM_INVALID_SOCKET) return;

    sanitasi_nilai_header_satu_baris(ch, safe_ch, sizeof(safe_ch));
    if (safe_ch[0] == '\0') strcpy(safe_ch, "global");

    agam_get_config_snapshot(&cfg);

    if (!nama_channel_valid(safe_ch)) {
        kirim_error_sederhana(c, 400, "Nama channel tidak valid");
        conn_tutup(c);
        return;
    }
    if (strncmp(safe_ch, "log:", 4) == 0 && !cfg.sse_allow_log_channel) {
        kirim_error_sederhana(c, 403, "Channel ini tidak diizinkan");
        conn_tutup(c);
        return;
    }
    if (!ip_adalah_loopback(c->ip)) {
        int same = 0, k;
        agam_mutex_lock(&g_sse_lock);
        for (k = 0; k < AGAM_MAX_SSE_CLIENTS; k++) {
            if (g_sse_clients[k].active && strcmp(g_sse_clients[k].ip, c->ip) == 0) same++;
        }
        agam_mutex_unlock(&g_sse_lock);
        if (same >= 8) {
            kirim_error_sederhana(c, 429, "Terlalu banyak koneksi SSE dari alamat ini");
            conn_tutup(c);
            return;
        }
    }
    sse_cap_bytes = resolve_cfg_cap_bytes(cfg.sse_send_cap_kb, AGAM_DEFAULT_SSE_BUF_KB, AGAM_HARD_MAX_SSE_CAP);

    bangun_header_cors(ctx, cors_hdr, sizeof(cors_hdr));
    snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream; charset=utf-8\r\n"
        "Cache-Control: no-cache\r\n"
        "Connection: keep-alive\r\n"
        "X-Accel-Buffering: no\r\n"
        "%s"
        "\r\n"
        ": terhubung ke channel %s\n\n",
        cors_hdr, safe_ch);

    {
        int nodelay = 1;
        setsockopt(c->sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
    }
    conn_send(c, hdr, (int)strlen(hdr));
    agam_set_nonblocking(c->sock);

    agam_mutex_lock(&g_sse_lock);
    for (i = 0; i < AGAM_MAX_SSE_CLIENTS; i++) {
        if (!g_sse_clients[i].active) {
            slot = i;
            break;
        }
    }
    if (slot >= 0) {
        char *sbuf = (char *)malloc((size_t)sse_cap_bytes);
        if (!sbuf) {
            conn_tutup(c);
        } else {
            g_sse_clients[slot].active = 1;
            g_sse_clients[slot].sock = c->sock;
#ifdef AGAM_ENABLE_SSL
            g_sse_clients[slot].ssl = c->ssl;
            c->ssl = NULL;
#endif
            c->sock = AGAM_INVALID_SOCKET;
            snprintf(g_sse_clients[slot].channel, sizeof(g_sse_clients[slot].channel), "%s", safe_ch);
            g_sse_clients[slot].send_buf = sbuf;
            g_sse_clients[slot].send_cap = sse_cap_bytes;
            g_sse_clients[slot].send_len = 0;
            g_sse_clients[slot].want_write = 0;
            g_sse_clients[slot].last_ping_ms = agam_tick_ms();
            snprintf(g_sse_clients[slot].ip, sizeof(g_sse_clients[slot].ip), "%s", c->ip);
        }
    } else {
        conn_tutup(c);
    }
    agam_mutex_unlock(&g_sse_lock);
}

static volatile long g_sse_event_seq = 0;

static void sse_siarkan_internal(const char *channel, const char *event_name, const char *pesan) {
    const char *ch = (channel && channel[0] != '\0') ? channel : "global";
    const char *msg = pesan ? pesan : "";
    long eid = agam_atomic_inc32(&g_sse_event_seq);
    AgamIniConfig cfg;
    size_t max_msg_bytes, mlen, cap, out_len = 0;
    char *frame;
    int i;

    agam_get_config_snapshot(&cfg);
    max_msg_bytes = (size_t)resolve_cfg_cap_bytes(cfg.sse_max_msg_kb, 128, AGAM_HARD_MAX_SSE_CAP / 2);

    mlen = strlen(msg);
    if (mlen > max_msg_bytes) {
        mlen = max_msg_bytes;
    }

    cap = mlen + 256;
    frame = (char *)malloc(cap);
    if (!frame) return;

    if (event_name && event_name[0] != '\0') {
        char safe_ev[64];
        sanitasi_nilai_header_satu_baris(event_name, safe_ev, sizeof(safe_ev));
        out_len += (size_t)snprintf(frame + out_len, cap - out_len, "id: %ld\nevent: %s\ndata: ", (long)eid, safe_ev);
    } else {
        out_len += (size_t)snprintf(frame + out_len, cap - out_len, "id: %ld\ndata: ", (long)eid);
    }

    for (i = 0; i < (int)mlen; i++) {
        char c = msg[i];
        if (c == '\r') continue;
        if (c == '\n') {
            if (out_len + 8 >= cap) {
                size_t ncap = cap * 2 + 256;
                char *grown = (char *)realloc(frame, ncap);
                if (!grown) break;
                frame = grown;
                cap = ncap;
            }
            memcpy(frame + out_len, "\ndata: ", 7);
            out_len += 7;
        } else {
            if (out_len + 4 >= cap) {
                size_t ncap = cap * 2 + 256;
                char *grown = (char *)realloc(frame, ncap);
                if (!grown) break;
                frame = grown;
                cap = ncap;
            }
            frame[out_len++] = c;
        }
    }
    if (out_len + 3 < cap) {
        frame[out_len++] = '\n';
        frame[out_len++] = '\n';
        frame[out_len] = '\0';
    }

    agam_mutex_lock(&g_sse_lock);
    for (i = 0; i < AGAM_MAX_SSE_CLIENTS; i++) {
        if (g_sse_clients[i].active &&
            (strcmp(g_sse_clients[i].channel, ch) == 0 || strcmp(g_sse_clients[i].channel, "all") == 0)) {
            int rem = g_sse_clients[i].send_cap - g_sse_clients[i].send_len - 1;
            if ((int)out_len <= rem && g_sse_clients[i].send_buf) {
                memcpy(g_sse_clients[i].send_buf + g_sse_clients[i].send_len, frame, out_len);
                g_sse_clients[i].send_len += (int)out_len;
                g_sse_clients[i].send_buf[g_sse_clients[i].send_len] = '\0';
                g_sse_clients[i].want_write = 1;
            } else {
                sse_tutup_slot_terkunci(i);
            }
        }
    }
    agam_mutex_unlock(&g_sse_lock);
    free(frame);
}

void sse_siarkan_pesan(const char *channel, const char *pesan) {
    sse_siarkan_internal(channel, NULL, pesan);
}

void sse_siarkan_event(const char *channel, const char *event_name, const char *pesan) {
    sse_siarkan_internal(channel, event_name, pesan);
}

typedef struct {
    int slot;
    AgamSocket sock;
#ifdef AGAM_ENABLE_SSL
    SSL *ssl;
#endif
    int check_read;
    int check_write;
    int send_len;
    char *copy_buf;
    int written_bytes;
    int close_slot;
    int did_write;
} SseIoJob;

static AgamThreadRet AGAM_THREAD_CALL sse_multiplex_loop_thread(AgamThreadArg lpParam) {
    (void)lpParam;
    g_sse_loop_active = 1;
    while (g_server_running) {
        SseIoJob jobs[AGAM_MAX_SSE_CLIENTS];
        int job_count = 0;
        int i, active_count = 0;
        AgamTickMs now = agam_tick_ms();
        int ready = 0;
#ifndef _WIN32
        struct pollfd pfds[AGAM_MAX_SSE_CLIENTS];
        int pmap[AGAM_MAX_SSE_CLIENTS];
        int pcount = 0;
#else
        fd_set readfds, writefds;
        struct timeval tv;
        AgamSocket maxfd = 0;
        FD_ZERO(&readfds);
        FD_ZERO(&writefds);
#endif

        agam_mutex_lock(&g_sse_lock);
        for (i = 0; i < AGAM_MAX_SSE_CLIENTS; i++) {
            if (!g_sse_clients[i].active) continue;
            active_count++;
            if (g_sse_clients[i].send_len == 0 && (now - g_sse_clients[i].last_ping_ms) >= 15000) {
                const char *ping = ": ping\n\n";
                int plen = (int)strlen(ping);
                if (g_sse_clients[i].send_buf && g_sse_clients[i].send_cap > plen) {
                    memcpy(g_sse_clients[i].send_buf, ping, (size_t)plen);
                    g_sse_clients[i].send_len = plen;
                    g_sse_clients[i].want_write = 1;
                    g_sse_clients[i].last_ping_ms = now;
                }
            }
#ifndef _WIN32
            if (pcount < AGAM_MAX_SSE_CLIENTS) {
                pfds[pcount].fd = g_sse_clients[i].sock;
                pfds[pcount].events = POLLIN | ((g_sse_clients[i].want_write && g_sse_clients[i].send_len > 0) ? POLLOUT : 0);
                pfds[pcount].revents = 0;
                pmap[pcount] = i;
                pcount++;
            }
#else
            FD_SET(g_sse_clients[i].sock, &readfds);
            if (g_sse_clients[i].sock > maxfd) maxfd = g_sse_clients[i].sock;
            if (g_sse_clients[i].want_write && g_sse_clients[i].send_len > 0) {
                FD_SET(g_sse_clients[i].sock, &writefds);
            }
#endif
        }
        agam_mutex_unlock(&g_sse_lock);

        if (active_count == 0) {
            agam_sleep_ms(50);
            continue;
        }

#ifndef _WIN32
        ready = poll(pfds, (nfds_t)pcount, 50);
        if (ready < 0) { agam_sleep_ms(50); continue; }
#else
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
        ready = select((int)maxfd + 1, &readfds, &writefds, NULL, &tv);
        if (ready == AGAM_SOCKET_ERROR) { agam_sleep_ms(50); continue; }
#endif

        agam_mutex_lock(&g_sse_lock);
#ifndef _WIN32
        for (i = 0; i < pcount; i++) {
            int idx = pmap[i];
            int want_r, want_w;
            if (!g_sse_clients[idx].active) continue;
            if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                memset(&jobs[job_count], 0, sizeof(SseIoJob));
                jobs[job_count].slot = idx;
                jobs[job_count].sock = g_sse_clients[idx].sock;
#ifdef AGAM_ENABLE_SSL
                jobs[job_count].ssl = g_sse_clients[idx].ssl;
#endif
                jobs[job_count].close_slot = 1;
                job_count++;
                continue;
            }
            want_r = (pfds[i].revents & POLLIN) ? 1 : 0;
            want_w = (g_sse_clients[idx].want_write && g_sse_clients[idx].send_len > 0 && g_sse_clients[idx].send_buf && (pfds[i].revents & POLLOUT)) ? 1 : 0;
            if (!want_r && !want_w) continue;
            memset(&jobs[job_count], 0, sizeof(SseIoJob));
            jobs[job_count].slot = idx;
            jobs[job_count].sock = g_sse_clients[idx].sock;
#ifdef AGAM_ENABLE_SSL
            jobs[job_count].ssl = g_sse_clients[idx].ssl;
#endif
            jobs[job_count].check_read = want_r;
            jobs[job_count].check_write = want_w;
            if (want_w) {
                jobs[job_count].send_len = g_sse_clients[idx].send_len;
                jobs[job_count].copy_buf = (char *)malloc((size_t)g_sse_clients[idx].send_len);
                if (jobs[job_count].copy_buf) memcpy(jobs[job_count].copy_buf, g_sse_clients[idx].send_buf, (size_t)g_sse_clients[idx].send_len);
                else jobs[job_count].close_slot = 1;
            }
            job_count++;
        }
#else
        for (i = 0; i < AGAM_MAX_SSE_CLIENTS; i++) {
            AgamSocket s;
            int want_r, want_w;
            if (!g_sse_clients[i].active) continue;
            s = g_sse_clients[i].sock;
            want_r = FD_ISSET(s, &readfds) ? 1 : 0;
            want_w = (g_sse_clients[i].want_write && g_sse_clients[i].send_len > 0 && g_sse_clients[i].send_buf && FD_ISSET(s, &writefds)) ? 1 : 0;
            if (!want_r && !want_w) continue;
            memset(&jobs[job_count], 0, sizeof(SseIoJob));
            jobs[job_count].slot = i;
            jobs[job_count].sock = s;
#ifdef AGAM_ENABLE_SSL
            jobs[job_count].ssl = g_sse_clients[i].ssl;
#endif
            jobs[job_count].check_read = want_r;
            jobs[job_count].check_write = want_w;
            if (want_w) {
                jobs[job_count].send_len = g_sse_clients[i].send_len;
                jobs[job_count].copy_buf = (char *)malloc((size_t)g_sse_clients[i].send_len);
                if (jobs[job_count].copy_buf) memcpy(jobs[job_count].copy_buf, g_sse_clients[i].send_buf, (size_t)g_sse_clients[i].send_len);
                else jobs[job_count].close_slot = 1;
            }
            job_count++;
        }
#endif
        agam_mutex_unlock(&g_sse_lock);

        for (i = 0; i < job_count; i++) {
            if (jobs[i].close_slot) continue;
            if (jobs[i].check_read) {
                char drain[64];
                int r;
#ifdef AGAM_ENABLE_SSL
                if (jobs[i].ssl) {
                    r = SSL_read(jobs[i].ssl, drain, sizeof(drain));
                    if (r <= 0) {
                        int serr = SSL_get_error(jobs[i].ssl, r);
                        if (serr != SSL_ERROR_WANT_READ && serr != SSL_ERROR_WANT_WRITE) { jobs[i].close_slot = 1; continue; }
                    }
                } else
#endif
                {
                    r = recv(jobs[i].sock, drain, sizeof(drain), 0);
                    if (r <= 0) {
                        int err = agam_last_sock_err();
                        if (r == 0 || !agam_would_block(err)) { jobs[i].close_slot = 1; continue; }
                    }
                }
            }
            if (!jobs[i].close_slot && jobs[i].check_write && jobs[i].copy_buf && jobs[i].send_len > 0) {
                int w;
#ifdef AGAM_ENABLE_SSL
                if (jobs[i].ssl) {
                    w = SSL_write(jobs[i].ssl, jobs[i].copy_buf, jobs[i].send_len);
                    if (w > 0) { jobs[i].written_bytes = w; jobs[i].did_write = 1; }
                    else {
                        int serr = SSL_get_error(jobs[i].ssl, w);
                        if (serr != SSL_ERROR_WANT_READ && serr != SSL_ERROR_WANT_WRITE) jobs[i].close_slot = 1;
                    }
                } else
#endif
                {
                    w = send(jobs[i].sock, jobs[i].copy_buf, jobs[i].send_len, 0);
                    if (w > 0) { jobs[i].written_bytes = w; jobs[i].did_write = 1; }
                    else {
                        int err = agam_last_sock_err();
                        if (!agam_would_block(err)) jobs[i].close_slot = 1;
                    }
                }
            }
        }

        agam_mutex_lock(&g_sse_lock);
        for (i = 0; i < job_count; i++) {
            int idx = jobs[i].slot;
            if (idx < 0 || idx >= AGAM_MAX_SSE_CLIENTS) { free(jobs[i].copy_buf); continue; }
            if (g_sse_clients[idx].active && g_sse_clients[idx].sock == jobs[i].sock) {
                if (jobs[i].close_slot) {
                    sse_tutup_slot_terkunci(idx);
                } else if (jobs[i].did_write && jobs[i].written_bytes > 0 && g_sse_clients[idx].send_buf) {
                    int w = jobs[i].written_bytes;
                    if (w > g_sse_clients[idx].send_len) w = g_sse_clients[idx].send_len;
                    if (w < g_sse_clients[idx].send_len) {
                        memmove(g_sse_clients[idx].send_buf, g_sse_clients[idx].send_buf + w, (size_t)(g_sse_clients[idx].send_len - w));
                        g_sse_clients[idx].send_len -= w;
                        g_sse_clients[idx].send_buf[g_sse_clients[idx].send_len] = '\0';
                    } else {
                        g_sse_clients[idx].send_len = 0;
                        g_sse_clients[idx].want_write = 0;
                    }
                    g_sse_clients[idx].last_ping_ms = now;
                }
            }
            free(jobs[i].copy_buf);
        }
        agam_mutex_unlock(&g_sse_lock);
    }
    g_sse_loop_active = 0;
    return AGAM_THREAD_RET(0);
}

static void kirim_respons_http(AgamConn *c, const AgamContext *ctx) {
    char header[4096];
    char cors_hdr[512];
    char csp_hdr[640];
    const char *ctype = ctx->custom_content_type[0] != '\0'
        ? ctx->custom_content_type
        : (ctx->is_json ? "application/json; charset=utf-8" : "text/html; charset=utf-8");
    const char *body_ptr = ctx->html_buf ? ctx->html_buf : "";
    const char *hsts_hdr = ctx->is_https_proxy ? "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n" : "";
    int body_len = ctx->html_len;
    int status = ctx->http_status ? ctx->http_status : 200;

    bangun_header_cors(ctx, cors_hdr, sizeof(cors_hdr));
    bangun_csp(csp_hdr, sizeof(csp_hdr));

    if (ctx->redirect_url[0] != '\0') {
        char safe_redir[512];
        sanitasi_nilai_header_satu_baris(ctx->redirect_url, safe_redir, sizeof(safe_redir));
        snprintf(header, sizeof(header),
            "HTTP/1.1 302 Found\r\nLocation: %s\r\nCache-Control: no-store\r\n%s%s%s%sContent-Length: 0\r\nConnection: close\r\n\r\n",
            safe_redir, hsts_hdr, cors_hdr, ctx->set_cookie_header, ctx->custom_headers);
        conn_send(c, header, (int)strlen(header));
        return;
    }

    char *gz = NULL;
    int gz_n = 0;
    if (status == 200 && layak_gzip(ctx, ctype, body_len, 2) && !strstr(ctx->custom_headers, "Content-Encoding") &&
        (gz = gzip_buat(body_ptr, body_len, &gz_n)) != NULL) {
        body_ptr = gz;
        body_len = gz_n;
    }

    snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: SAMEORIGIN\r\n"
        "Referrer-Policy: strict-origin-when-cross-origin\r\nPermissions-Policy: geolocation=(), microphone=(), camera=()\r\n"
        "%s%s%s%s%s%sContent-Length: %d\r\nConnection: close\r\n\r\n",
        status, teks_status_http(status), ctype, csp_hdr, hsts_hdr, cors_hdr, ctx->set_cookie_header, ctx->custom_headers,
        gz ? "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n" : "", body_len);

    conn_send(c, header, (int)strlen(header));
    if (body_len > 0 && !ctx->is_head_request) conn_send(c, body_ptr, body_len);
    free(gz);
}

static int ambil_content_length(const char *headers, int max_allowed) {
    const char *p = headers;
    int found = 0, result = 0;
    while (*p) {
        if (agam_strnicmp(p, "Content-Length:", 15) == 0) {
            const char *val_p = p + 15;
            char *end_p = NULL;
            long long parsed;
            while (*val_p == ' ' || *val_p == '\t') val_p++;
            if (*val_p < '0' || *val_p > '9') return -1;
            errno = 0;
            parsed = strtoll(val_p, &end_p, 10);
            while (end_p && (*end_p == ' ' || *end_p == '\t' || *end_p == '\r')) end_p++;
            if (errno == ERANGE || !end_p || (*end_p != '\n' && *end_p != '\0')) return -1;
            if (parsed < 0 || parsed > (long long)max_allowed) return -1;
            if (found && (int)parsed != result) return -1;
            found = 1;
            result = (int)parsed;
        }
        p = strchr(p, '\n');
        if (!p) break;
        p++;
    }
    return result;
}

static int baca_request_lengkap(AgamConn *c, AgamContext *ctx) {
    char tmp[8192];
    int header_end = -1, content_len = 0;
    AgamIniConfig cfg;
    int max_req_cap;
    AgamTickMs t_start = agam_tick_ms();

    agam_get_config_snapshot(&cfg);
    max_req_cap = resolve_cfg_cap_bytes(cfg.max_req_kb, AGAM_DEFAULT_MAX_REQ_KB, AGAM_HARD_MAX_REQ_CAP);

    while (1) {
        int r = conn_recv(c, tmp, sizeof(tmp) - 1);
        AgamTickMs elapsed;
        if (r <= 0) break;
        tmp[r] = '\0';
        elapsed = agam_tick_ms() - t_start;
        if ((header_end < 0 && elapsed > (AgamTickMs)cfg.header_timeout_ms) || elapsed > (AgamTickMs)cfg.request_timeout_ms) {
            ctx->http_status = 408;
            return 0;
        }
        if (ctx->req_len + r + 1 > ctx->req_cap) {
            int max_total_cap = (header_end >= 0 ? header_end : AGAM_MAX_HEADER_CAP) + max_req_cap + 16;
            int ncap = ctx->req_cap * 2 + r + 1;
            char *grown;
            if (ncap > max_total_cap) ncap = max_total_cap;
            if (ctx->req_len + r + 1 > ncap) { ctx->http_status = 413; return 0; }
            grown = (char *)realloc(ctx->req_buf, (size_t)ncap);
            if (!grown) return 0;
            ctx->req_buf = grown;
            ctx->req_cap = ncap;
        }
        memcpy(ctx->req_buf + ctx->req_len, tmp, (size_t)r);
        ctx->req_len += r;
        ctx->req_buf[ctx->req_len] = '\0';

        if (header_end < 0) {
            char *sep = strstr(ctx->req_buf, "\r\n\r\n");
            if (sep) {
                header_end = (int)(sep - ctx->req_buf) + 4;
                if (header_end > AGAM_MAX_HEADER_CAP) { ctx->http_status = 431; return 0; }
                {
                    char te[64] = "";
                    ambil_header_val(ctx->req_buf, "Transfer-Encoding", te, sizeof(te));
                    if (te[0] != '\0') { ctx->http_status = 501; return 0; }
                }
                content_len = ambil_content_length(ctx->req_buf, max_req_cap);
                if (content_len < 0) { ctx->http_status = 413; return 0; }
                agam_set_socket_timeouts_ms(c->sock, AGAM_SOCKET_TIMEOUT_MS);
            } else if (ctx->req_len > AGAM_MAX_HEADER_CAP) {
                ctx->http_status = 431;
                return 0;
            }
        }
        if (header_end >= 0 && (ctx->req_len - header_end) >= content_len) break;
    }

    if (ctx->req_len <= 0) return 0;

    if (header_end >= 0 && content_len > 0) {
        int have_body = ctx->req_len - header_end;
        if (have_body > content_len) have_body = content_len;
        if (have_body + 1 > ctx->body_cap) {
            char *grown = (char *)realloc(ctx->body_buf, (size_t)have_body + 1);
            if (!grown) return 0;
            ctx->body_buf = grown;
            ctx->body_cap = have_body + 1;
        }
        memcpy(ctx->body_buf, ctx->req_buf + header_end, (size_t)have_body);
        ctx->body_buf[have_body] = '\0';
        ctx->body_len = have_body;
    }

    {
        char real_ip[64] = "";
        snprintf(ctx->client_ip, sizeof(ctx->client_ip), "%s", c->ip);
        if (cfg.trust_proxy && ip_adalah_loopback(c->ip)) {
            /* hanya entri terakhir X-Forwarded-For, yaitu yang ditambahkan proxy */
            char xff[256] = "";
            const char *last;
            ambil_header_val(ctx->req_buf, "X-Forwarded-For", xff, sizeof(xff));
            last = strrchr(xff, ',');
            snprintf(real_ip, sizeof(real_ip), "%s", last ? last + 1 : xff);
            trim_inplace(real_ip);
            if (ip_valid_format(real_ip)) {
                snprintf(ctx->client_ip, sizeof(ctx->client_ip), "%s", real_ip);
            }
        }
    }

    {
        char xf_proto[64] = "";
        ambil_header_val(ctx->req_buf, "X-Forwarded-Proto", xf_proto, sizeof(xf_proto));
        if (agam_stricmp(xf_proto, "https") == 0) ctx->is_https_proxy = 1;
#ifdef AGAM_ENABLE_SSL
        if (c && c->ssl) ctx->is_https_proxy = 1;
#endif
    }

    {
        const char *sp1 = strchr(ctx->req_buf, ' ');
        if (sp1) {
            size_t mlen = (size_t)(sp1 - ctx->req_buf);
            const char *pstart = sp1 + 1;
            const char *sp2 = strchr(pstart, ' ');
            if (mlen >= sizeof(ctx->http_method)) mlen = sizeof(ctx->http_method) - 1;
            memcpy(ctx->http_method, ctx->req_buf, mlen);
            ctx->http_method[mlen] = '\0';
            if (agam_stricmp(ctx->http_method, "HEAD") == 0) ctx->is_head_request = 1;
            if (agam_stricmp(ctx->http_method, "GET") != 0 && agam_stricmp(ctx->http_method, "HEAD") != 0 &&
                agam_stricmp(ctx->http_method, "POST") != 0 && agam_stricmp(ctx->http_method, "OPTIONS") != 0) {
                ctx->http_status = 405;
                return 0;
            }
            if (sp2) {
                size_t plen = (size_t)(sp2 - pstart);
                const char *qmark = (const char *)memchr(pstart, '?', plen);
                if (qmark) plen = (size_t)(qmark - pstart);
                if (plen >= sizeof(ctx->path_req)) plen = sizeof(ctx->path_req) - 1;
                memcpy(ctx->path_req, pstart, plen);
                ctx->path_req[plen] = '\0';
            }
        }
    }
    return 1;
}

static int sse_channel_diizinkan(AgamContext *ctx, const char *ch) {
    char sid[128] = "";
    char daftar[1024] = "";
    const char *p;
    size_t n = strlen(ch);

    if (strcmp(ch, "global") == 0 || strncmp(ch, "publik-", 7) == 0) return 1;

    ambil_cookie_val(ctx->req_buf, "AGAM_SESSID", sid, sizeof(sid));
    if (sid[0] == '\0') return 0;

    session_get_helper(ctx, "sse_channels", daftar, sizeof(daftar));
    for (p = daftar; *p; ) {
        size_t len = strcspn(p, ",");
        if (len == n && strncmp(p, ch, n) == 0) return 1;
        p += len;
        if (*p == ',') p++;
    }
    return 0;
}

static int ws_conn_recv_cb(void *ctx_ptr, char *buf, int len) {
    return conn_recv((AgamConn *)ctx_ptr, buf, len);
}

static int ws_conn_send_cb(void *ctx_ptr, const char *buf, int len) {
    return conn_send((AgamConn *)ctx_ptr, buf, len);
}
static void ws_default_on_msg(void *ctx_ptr, int opcode, const uint8_t *payload, size_t len, void *ud) {
    (void)ud;
    if (opcode == 0x1) {
        agam_ws_broadcast_text((const char *)payload, len, ((AgamConn *)ctx_ptr)->sock);
    }
}

/* Skrip cron tidak boleh dipanggil lewat web. Bandingkan path asli, bukan teks URL. */
static int skrip_privat(const char *rel) {
    char a[AGAM_MAX_PATH], b[AGAM_MAX_PATH];
    AgamIniConfig cfg;
    agam_get_config_snapshot(&cfg);
    if (!path_aman_di_dalam_root(rel, NULL, a, sizeof(a))) return 0;
    if (!path_aman_di_dalam_root(cfg.cron_script, NULL, b, sizeof(b))) return 0;
    if (agam_stricmp(a, b) == 0) return 1;
    {
        /* folder pengembangan tidak boleh dipanggil dari web */
        static const char *const folder[] = { "tests", "contoh_sync", "deploy" };
        size_t i, n;
        for (i = 0; i < sizeof(folder) / sizeof(folder[0]); i++) {
            if (!path_aman_di_dalam_root(folder[i], NULL, b, sizeof(b))) continue;
            n = strlen(b);
            if (agam_strnicmp(a, b, n) == 0 && (a[n] == '/' || a[n] == '\\')) return 1;
        }
    }
    return 0;
}

static AgamThreadRet AGAM_THREAD_CALL tangani_klien_thread(AgamThreadArg lpParam) {
    AgamConn *c = (AgamConn *)lpParam;
    AgamContext *ctx = NULL;

    if (!c) { agam_sem_post(&g_worker_sem); return AGAM_THREAD_RET(0); }

    {
        int nodelay = 1;
        setsockopt(c->sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
    }
    {
        AgamIniConfig tcfg;
        agam_get_config_snapshot(&tcfg);
        agam_set_socket_timeouts_ms(c->sock, (unsigned)tcfg.header_timeout_ms);
    }

#ifdef AGAM_ENABLE_SSL
    if (g_ssl_ctx) {
        c->ssl = SSL_new(g_ssl_ctx);
        if (!c->ssl) { log_ssl_error_detail("SSL_new", NULL, 0); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0); }
        SSL_set_fd(c->ssl, (int)c->sock);
        {
            int acc_ret = 0, retries = 0, accepted = 0;
            for (;;) {
                acc_ret = SSL_accept(c->ssl);
                if (acc_ret == 1) { accepted = 1; break; }
                {
                    int serr = SSL_get_error(c->ssl, acc_ret);
                    if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                        if (++retries <= 120) {
                            if (!wait_socket_ssl_io(c->sock, serr == SSL_ERROR_WANT_WRITE, 50)) agam_sleep_ms(5);
                            continue;
                        }
                    }
                    log_ssl_error_detail("SSL_accept", c->ssl, acc_ret);
                    break;
                }
            }
            if (!accepted) { conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0); }
        }
    }
#endif

    ctx = agam_ctx_create();
    if (!ctx) { conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0); }

    if (!baca_request_lengkap(c, ctx)) {
        if (ctx->http_status >= 400) {
            tambah_html(ctx, "<h1>Permintaan Ditolak</h1>");
            kirim_respons_http(c, ctx);
        }
        agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
    }

    if (strcmp(ctx->path_req, "/ws") == 0 && agam_ws_is_upgrade_request(ctx->req_buf)) {
        char origin[256] = "", host[256] = "";
        AgamIniConfig wcfg;
        const char *o;
        agam_get_config_snapshot(&wcfg);
        ambil_header_val(ctx->req_buf, "Origin", origin, sizeof(origin));
        ambil_header_val(ctx->req_buf, "Host", host, sizeof(host));
        o = strstr(origin, "://");
        if (!wcfg.ws_aktif || (origin[0] && !(o && agam_stricmp(o + 3, host) == 0) &&
                               !origin_diizinkan(origin, wcfg.cors_allowed_origins))) {
            kirim_error_sederhana(c, 403, "WebSocket tidak diizinkan");
            agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
        }
        if (wcfg.ws_wajib_login) {
            char sid[128] = "", izin[8] = "";
            ambil_cookie_val(ctx->req_buf, "AGAM_SESSID", sid, sizeof(sid));
            if (sid[0]) session_get_helper(ctx, "ws_ok", izin, sizeof(izin));
            if (strcmp(izin, "1") != 0) {
                kirim_error_sederhana(c, 403, "Login diperlukan");
                agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
            }
        }
        if (agam_ws_handshake(c, ws_conn_send_cb, ctx->req_buf)) {
            agam_ws_serve_client(
                c, c->sock,
#ifdef AGAM_ENABLE_SSL
                c->ssl,
#endif
                ws_conn_recv_cb, ws_conn_send_cb, ws_default_on_msg, ctx
            );
        }
        agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
    }

    if (agam_stricmp(ctx->http_method, "OPTIONS") == 0) {
        ctx->http_status = 204;
        kirim_respons_http(c, ctx);
        agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
    }

    if (strcmp(ctx->path_req, "/events") == 0) {
        char ch[64] = "global";
        ambil_query_str(ctx->req_buf, "channel", ch, sizeof(ch));
        if (strcmp(ch, "global") == 0) ambil_query_str(ctx->req_buf, "room", ch, sizeof(ch));
        if (!sse_channel_diizinkan(ctx, ch)) {
            kirim_error_sederhana(c, 403, "Channel ini tidak diizinkan");
            agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
        }
        sse_tambah_klien(c, ch, ctx);
        agam_ctx_destroy(ctx); worker_keluar(c); return AGAM_THREAD_RET(0);
    }

    {
        const char *rel = ctx->path_req;
        while (*rel == '/') rel++;
        if (*rel == '\0') {
            jalankan_file_agam(ctx, "index.agam");
        } else {
            const char *dot = strrchr(rel, '.');
            if (dot && agam_stricmp(dot, ".agam") == 0) {
                if (skrip_privat(rel)) {
                    ctx->http_status = 404;
                    tambah_html(ctx, "<h1>404 - Tidak Ditemukan</h1>");
                } else {
                    jalankan_file_agam(ctx, rel);
                }
            } else if (kirim_file_statis(c, ctx, rel)) {
                agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
            } else if (dot && mime_dari_ekstensi_publik(rel) == NULL) {
                ctx->http_status = 404;
                tambah_html(ctx, "<h1>404 - Tidak Ditemukan</h1>");
            } else {
                char try_agam[300];
                snprintf(try_agam, sizeof(try_agam), "%s.agam", rel);
                if (skrip_privat(try_agam)) {
                    ctx->http_status = 404;
                    tambah_html(ctx, "<h1>404 - Tidak Ditemukan</h1>");
                } else {
                    jalankan_file_agam(ctx, try_agam);
                }
            }
        }
    }

    if (ctx->has_runtime_err) {
        char safe_err[1024];
        escape_html_str(ctx->runtime_err, safe_err, sizeof(safe_err));
        ctx->html_len = 0;
        if (ctx->html_buf) ctx->html_buf[0] = '\0';
        if (ctx->http_status != 429 && ctx->http_status != 504 && ctx->http_status != 507) ctx->http_status = 500;
        if (ctx->is_json) {
            char jerr[1280];
            snprintf(jerr, sizeof(jerr), "{\"ok\":false,\"error\":\"%s\"}", escape_json_arena(&ctx->arena, ctx->runtime_err));
            tambah_html(ctx, jerr);
        } else {
            tambah_html(ctx, "<h2>Kesalahan Runtime Agamtama</h2><pre>");
            tambah_html(ctx, safe_err);
            tambah_html(ctx, "</pre>");
        }
    }

    kirim_respons_http(c, ctx);
    agam_ctx_destroy(ctx); conn_tutup(c); worker_keluar(c); return AGAM_THREAD_RET(0);
}

static void jalankan_cron_harian_sekali(const char *script_file, const char *tgl_str) {
    AgamContext *ctx = agam_ctx_create();
    if (!ctx) return;
    ctx->is_cron_job = 1;
    strcpy(ctx->http_method, "CRON");
    snprintf(ctx->path_req, sizeof(ctx->path_req), "/%s", script_file ? script_file : "cron_harian.agam");
    printf("[CRON %s] Menjalankan skrip terjadwal: %s\n", tgl_str, script_file);
    jalankan_file_agam(ctx, script_file);
    if (ctx->has_runtime_err) printf("[CRON ERROR] %s\n", ctx->runtime_err);
    else printf("[CRON %s] Selesai dijalankan.\n", tgl_str);
    agam_ctx_destroy(ctx);
}

static AgamThreadRet AGAM_THREAD_CALL daily_scheduler_thread(AgamThreadArg lpParam) {
    char last_run_date[16] = "";
    char last_backup_date[16] = "";
    time_t ulang_backup = 0, sync_berikut = 0;
    (void)lpParam;
    while (g_server_running) {
        AgamIniConfig cfg;
        time_t now_t;
        struct tm tm_now;
        char today_str[16];
        int s;
        for (s = 0; s < 30 && g_server_running; s++) {
            agam_sleep_ms(500);
        }
        if (!g_server_running) break;
        agam_get_config_snapshot(&cfg);
        if (!cfg.cron_aktif && !cfg.backup_aktif && !cfg.sync_aktif) continue;
        now_t = time(NULL);
#ifdef _WIN32
        if (localtime_s(&tm_now, &now_t) != 0) continue;
#else
        if (localtime_r(&now_t, &tm_now) == NULL) continue;
#endif
        snprintf(today_str, sizeof(today_str), "%04d-%02d-%02d", tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday);
        /* backup: sekali sehari; bila gagal diulang tiap 10 menit sampai berhasil */
        if (cfg.backup_aktif) {
            int waktunya = strcmp(last_backup_date, today_str) != 0 &&
                tm_now.tm_hour * 60 + tm_now.tm_min >= cfg.backup_jam * 60 + cfg.backup_menit;
            if (waktunya || (ulang_backup && now_t >= ulang_backup)) {
                int gagal;
                snprintf(last_backup_date, sizeof(last_backup_date), "%s", today_str);
                gagal = agam_backup_jalankan(&cfg);
                if (gagal < 0) printf("[BACKUP] backup_db masih kosong di agam.ini\n");
                ulang_backup = gagal > 0 ? time(NULL) + 600 : 0;
                if (gagal > 0) printf("[BACKUP] akan dicoba lagi 10 menit lagi\n");
                fflush(stdout);
            }
        }
        if (cfg.sync_aktif && now_t >= sync_berikut) {
            agam_sync_jalankan(&cfg);
            sync_berikut = time(NULL) + cfg.sync_menit * 60;
        }
        if (cfg.cron_aktif && tm_now.tm_hour == cfg.cron_jam && tm_now.tm_min == cfg.cron_menit && strcmp(last_run_date, today_str) != 0) {
            snprintf(last_run_date, sizeof(last_run_date), "%s", today_str);
            jalankan_cron_harian_sekali(cfg.cron_script, today_str);
        }
    }
    return AGAM_THREAD_RET(0);
}

static volatile long g_gc_running = 0;
static int g_gc_ttl = 3600;
static AgamThreadRet AGAM_THREAD_CALL sess_gc_thread(AgamThreadArg lpParam) {
    (void)lpParam;
    bersihkan_session_kedaluwarsa(g_gc_ttl);
    g_gc_running = 0;
    return AGAM_THREAD_RET(0);
}

static void print_iot_cli_usage(const char *prog) {
    fprintf(stderr,
        "Penggunaan IoT Transpiler Agamtama:\n"
        "  %s --ke-ino <input.agam> [--target esp32|arduino] [-o <output.ino>] [--no-comments] [--no-strict]\n",
        prog ? prog : "agamtama");
}

static int run_iot_cli(int argc, char **argv) {
    const char *input_path = NULL;
    const char *output_path = "sketch_agam.ino";
    AgamIotOptions opts;
    char err_buf[512] = "";
    int rc;

    memset(&opts, 0, sizeof(opts));
    opts.target = AGAM_IOT_TARGET_ESP32;
    opts.emit_comments = 1;
    opts.strict_mode = 1;

    for (int i = 1; i < argc; i++) {
        if (agam_iot_is_cli_flag(argv[i])) {
            if (i + 1 >= argc) {
                print_iot_cli_usage(argv[0]);
                return 2;
            }
            input_path = argv[++i];
        } else if (strcmp(argv[i], "--target") == 0 || strcmp(argv[i], "-t") == 0) {
            if (i + 1 >= argc || !agam_iot_parse_target(argv[++i], &opts.target)) {
                fprintf(stderr, "Target tidak valid. Gunakan: esp32 atau arduino\n");
                return 2;
            }
        } else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
            if (i + 1 >= argc) {
                print_iot_cli_usage(argv[0]);
                return 2;
            }
            output_path = argv[++i];
        } else if (strcmp(argv[i], "--no-comments") == 0) {
            opts.emit_comments = 0;
        } else if (strcmp(argv[i], "--no-strict") == 0) {
            opts.strict_mode = 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_iot_cli_usage(argv[0]);
            return 0;
        }
    }

    if (!input_path) {
        print_iot_cli_usage(argv[0]);
        return 2;
    }

    rc = agam_iot_transpile_file(input_path, output_path, &opts, err_buf, sizeof(err_buf));
    if (rc != 0) {
        fprintf(stderr, "Gagal transpile IoT (%d): %s\n", rc, err_buf[0] ? err_buf : "error tidak diketahui");
        return (rc == -3) ? 3 : 1;
    }

    printf("Berhasil mengonversi '%s' -> '%s' (target: %s)\n",
           input_path, output_path,
           (opts.target == AGAM_IOT_TARGET_ESP32) ? "esp32" : "arduino");
    return 0;
}


static void print_cli_usage(const char *prog) {
    fprintf(stderr,
        "Penggunaan Agamtama Engine:\n"
        "  %s                                  Jalankan server HTTP/SSE/WS\n"
        "  %s run <file.agam> [--json]         Jalankan skrip .agam tanpa server\n"
        "  %s --check <file.agam>              Cek sintaks / validasi file .agam\n"
        "  %s --ke-ino <input.agam> [--target esp32|arduino] [-o <output.ino>]\n",
        prog ? prog : "agamtama",
        prog ? prog : "agamtama",
        prog ? prog : "agamtama",
        prog ? prog : "agamtama");
}

/* --check: hanya preprocess + kompilasi ke bytecode. Tidak ada satu pun instruksi yang dijalankan. */
static int cek_sintaks_saja(AgamContext *ctx, const char *path) {
    FILE *f = fopen(path, "rb");
    char *raw = NULL, *proc = NULL;
    AgamChunk *ch = NULL;
    long sz;

    if (f && fseek(f, 0, SEEK_END) == 0 && (sz = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0 &&
        (raw = (char *)malloc((size_t)sz + 1)) != NULL) {
        raw[fread(raw, 1, (size_t)sz, f)] = '\0';
        proc = preprocess_agam_source(raw);
    }
    if (f) fclose(f);
    ctx->check_ketat = 2; /* 2 = --check: termasuk pemeriksaan variabel */
    if (raw) {
        const char *p = raw;
        while ((p = strstr(p, "[@")) != NULL) {
            const char *tutup = strstr(p + 2, "@]");
            if (!tutup) {
                snprintf(ctx->check_msg, sizeof(ctx->check_msg), "tag [@ tidak ditutup dengan @]");
                break;
            }
            p = tutup + 2;
        }
    }
    if (proc && !ctx->check_msg[0]) ch = compile_source_to_chunk(ctx, path, proc);
    free(raw);
    free(proc);
    if (!ch || ctx->has_runtime_err) {
        fprintf(stderr, "[CHECK GAGAL] %s: %s\n", path, ctx->check_msg[0] ? ctx->check_msg :
                (ctx->has_runtime_err ? ctx->runtime_err : "skrip tidak dapat dikompilasi"));
        agam_chunk_release(ch);
        return 1;
    }
    agam_chunk_release(ch);
    printf("[CHECK OK] %s\n", path);
    return 0;
}

static int run_script_cli(const char *script_path, int check_only, int raw_json) {
    AgamContext *ctx;
    int rc = 0;

    if (!script_path || !script_path[0]) {
        fprintf(stderr, "Path skrip .agam wajib diisi.\n");
        return 2;
    }
    if (!agam_is_regular_file(script_path)) {
        fprintf(stderr, "File tidak ditemukan: %s\n", script_path);
        return 2;
    }

    ctx = agam_ctx_create();
    if (!ctx) {
        fprintf(stderr, "Gagal membuat AgamContext.\n");
        return 1;
    }

    ctx->is_cron_job = 1;
    snprintf(ctx->http_method, sizeof(ctx->http_method), "%s", check_only ? "CHECK" : "CLI");
    snprintf(ctx->path_req, sizeof(ctx->path_req), "/%s", script_path);

    if (check_only) {
        rc = cek_sintaks_saja(ctx, script_path);
        agam_ctx_destroy(ctx);
        return rc;
    }

    jalankan_file_agam(ctx, script_path);
    if (ctx->has_runtime_err) {
        fprintf(stderr, "[CLI ERROR] %s\n", ctx->runtime_err);
        rc = 1;
    } else if (ctx->html_buf && ctx->html_len > 0) {
        if (raw_json) {
            fwrite(ctx->html_buf, 1, (size_t)ctx->html_len, stdout);
            if (ctx->html_buf[ctx->html_len - 1] != '\n') fputc('\n', stdout);
        } else {
            fwrite(ctx->html_buf, 1, (size_t)ctx->html_len, stdout);
        }
    }

    agam_ctx_destroy(ctx);
    return rc;
}

int main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA wsa;
    int wsa_ready = 0;
#endif
    AgamSocket server_sock;
    struct sockaddr_in addr;
    AgamIniConfig cfg;
    AgamTickMs last_sess_gc_ms = 0;

    /* agamtama sync : kirim data sekarang */
    if (argc >= 2 && strcmp(argv[1], "sync") == 0) {
        int n;
        agam_mutex_init(&g_ini_lock);
        agam_get_config_snapshot(&cfg);
        agam_sem_init(&g_http_client_sem, AGAM_MAX_HTTP_CALLS, AGAM_MAX_HTTP_CALLS);
        agam_http_global_init();
        n = agam_sync_jalankan(&cfg);
        if (n == 0) printf("[SYNC] tidak ada transaksi baru\n");
        agam_http_global_cleanup();
        return n < 0 ? 1 : 0;
    }

    /* agamtama backup : jalankan backup sekarang (untuk tes atau Task Scheduler) */
    if (argc >= 2 && strcmp(argv[1], "backup") == 0) {
        int gagal;
        agam_mutex_init(&g_ini_lock);
        agam_get_config_snapshot(&cfg);
        gagal = agam_backup_jalankan(&cfg);
        if (gagal < 0) printf("[BACKUP] backup_db masih kosong di agam.ini\n");
        return gagal == 0 ? 0 : 1;
    }
    int rc_cli = 0;

    if (argc >= 2 && strcmp(argv[1], "mcp") == 0) {
        return agam_mcp_main(argc, argv);
    }

    for (int i = 1; i < argc; i++) {
        if (agam_iot_is_cli_flag(argv[i])) {
            return run_iot_cli(argc, argv);
        }
    }

    if (argc >= 2 && (
        strcmp(argv[1], "run") == 0 ||
        strcmp(argv[1], "--check") == 0 ||
        strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "-h") == 0
    )) {
        int check_only = (strcmp(argv[1], "--check") == 0);
        int raw_json = 0;
        const char *target_file = NULL;

        if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
            print_cli_usage(argv[0]);
            return 0;
        }

        if (check_only) {
            if (argc < 3) {
                print_cli_usage(argv[0]);
                return 2;
            }
            target_file = argv[2];
        } else {
            for (int i = 2; i < argc; i++) {
                if (strcmp(argv[i], "--json") == 0) raw_json = 1;
                else if (!target_file) target_file = argv[i];
            }
            if (!target_file) {
                print_cli_usage(argv[0]);
                return 2;
            }
        }

        agam_mutex_init(&g_ini_lock);
        agam_mutex_init(&g_sse_lock);
        agam_mutex_init(&g_cache_lock);
        agam_mutex_init(&g_log_lock);
        agam_mutex_init(&g_session_lock);
        agam_mutex_init(&g_ip_lock);
        agam_rate_limit_init();
        agam_sem_init(&g_http_client_sem, AGAM_MAX_HTTP_CALLS, AGAM_MAX_HTTP_CALLS);
#ifdef _WIN32
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) wsa_ready = 1;
#endif
        agam_http_global_init();

        rc_cli = run_script_cli(target_file, check_only, raw_json);

        agam_http_global_cleanup();
#ifdef _WIN32
        if (wsa_ready) WSACleanup();
#endif
        return rc_cli;
    }

    agam_mutex_init(&g_ini_lock);
    agam_mutex_init(&g_sse_lock);
    agam_mutex_init(&g_cache_lock);
    agam_mutex_init(&g_log_lock);
    agam_mutex_init(&g_session_lock);
    agam_mutex_init(&g_ip_lock);
    agam_rate_limit_init();
    agam_sem_init(&g_http_client_sem, AGAM_MAX_HTTP_CALLS, AGAM_MAX_HTTP_CALLS);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, agam_handle_stop_signal);
    signal(SIGTERM, agam_handle_stop_signal);
#else
    SetConsoleCtrlHandler(agam_console_ctrl_handler, TRUE);
#endif

    agam_get_config_snapshot(&cfg);
    agam_sem_init(&g_worker_sem, cfg.max_workers, AGAM_MAX_WORKERS);
    agam_mkdir(AGAM_SESSION_DIR);
    agam_mkdir(AGAM_PUBLIC_DIR);
    agam_mkdir(cfg.upload_dir);
    bersihkan_session_kedaluwarsa(cfg.session_ttl_sec);
    last_sess_gc_ms = agam_tick_ms();

#ifdef _WIN32
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { printf("Gagal inisialisasi Winsock.\n"); return 1; }
#endif
    agam_http_global_init();
    agam_ws_init();

#ifdef AGAM_ENABLE_SSL
    if (cfg.ssl_enable) {
        const char *cert_p = (cfg.ssl_cert[0] != '\0') ? cfg.ssl_cert : AGAM_SSL_CERT_FILE;
        const char *key_p  = (cfg.ssl_key[0]  != '\0') ? cfg.ssl_key  : AGAM_SSL_KEY_FILE;
        if (!init_ssl_server(cert_p, key_p)) {
            printf("Peringatan: SSL tidak aktif (sertifikat/key gagal dimuat dari %s / %s), berjalan mode HTTP.\n", cert_p, key_p);
        }
    }
#endif

    agam_thread_spawn_detached(sse_multiplex_loop_thread, NULL);
    agam_thread_spawn_detached(log_watcher_thread, NULL);
    agam_thread_spawn_detached(daily_scheduler_thread, NULL);

    server_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (server_sock == AGAM_INVALID_SOCKET) { printf("Gagal membuat socket server.\n"); AGAM_NET_CLEANUP(); return 1; }
    g_server_sock_stop = server_sock;

    {
        int opt = 1;
        setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    if (cfg.bind_address[0] != '\0' && strcmp(cfg.bind_address, "0.0.0.0") != 0) {
        if (inet_pton(AF_INET, cfg.bind_address, &addr.sin_addr) != 1) {
            printf("bind_address tidak valid: %s\n", cfg.bind_address);
            g_server_sock_stop = AGAM_INVALID_SOCKET;
            agam_close_socket(server_sock); AGAM_NET_CLEANUP(); return 1;
        }
    }
    addr.sin_port = htons((uint16_t)cfg.port);

    if (bind(server_sock, (struct sockaddr *)&addr, sizeof(addr)) == AGAM_SOCKET_ERROR) {
        printf("Gagal bind ke port %d.\n", cfg.port);
        g_server_sock_stop = AGAM_INVALID_SOCKET;
        agam_close_socket(server_sock); AGAM_NET_CLEANUP(); return 1;
    }
    if (listen(server_sock, SOMAXCONN) == AGAM_SOCKET_ERROR) {
        printf("Gagal listen pada port %d.\n", cfg.port);
        g_server_sock_stop = AGAM_INVALID_SOCKET;
        agam_close_socket(server_sock); AGAM_NET_CLEANUP(); return 1;
    }

    printf("============================================================\n");
    printf("  Agamtama Engine 3.6 | Dibuat Oleh Ilyas Darmawan | Email: ilyas.darmawan@gmail.com\n");
#ifdef AGAM_ENABLE_SSL
    if (g_ssl_ctx) printf("  Berjalan pada https://localhost:%d (SSL/TLS Aktif)\n", cfg.port);
    else
#endif
    printf("  Berjalan pada http://localhost:%d\n", cfg.port);
    printf("  Batas INI: req=%dKB | html/json=%dKB | sse=%dKB | db=%dms\n", cfg.max_req_kb, cfg.max_html_kb, cfg.sse_send_cap_kb, cfg.db_busy_timeout_ms);
    printf("  Kapasitas: worker=%d | koneksi/IP=%d | bind=%s\n", cfg.max_workers, cfg.max_conn_per_ip, cfg.bind_address);
    printf("============================================================\n");

#ifndef _WIN32
    {
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
            rlim_t want = rl.rlim_max;
            if (want > 65536) want = 65536;
            if (rl.rlim_cur < want) { rl.rlim_cur = want; setrlimit(RLIMIT_NOFILE, &rl); }
        }
    }
#endif

    while (g_server_running) {
        struct sockaddr_in caddr;
        agam_socklen_t clen = (agam_socklen_t)sizeof(caddr);
        AgamSocket cs;
        AgamTickMs now_ms;
        char ipbuf[46] = "";
        int counted = 0;
        AgamConn *c;

#ifndef _WIN32
        {
            struct pollfd lpfd;
            lpfd.fd = server_sock;
            lpfd.events = POLLIN;
            lpfd.revents = 0;
            int pr = poll(&lpfd, 1, 250);
            if (!g_server_running) break;
            if (pr <= 0) continue;
        }
#endif
        cs = accept(server_sock, (struct sockaddr *)&caddr, &clen);
        if (!g_server_running) { if (cs != AGAM_INVALID_SOCKET) agam_close_socket(cs); break; }
        if (cs == AGAM_INVALID_SOCKET) { agam_sleep_ms(5); continue; }

        now_ms = agam_tick_ms();
        if ((now_ms - last_sess_gc_ms) >= 60000 && agam_atomic_inc32(&g_gc_running) == 1) {
            agam_get_config_snapshot(&cfg);
            g_gc_ttl = cfg.session_ttl_sec;
            if (!agam_thread_spawn_detached(sess_gc_thread, NULL)) g_gc_running = 0;
            last_sess_gc_ms = now_ms;
        }

        inet_ntop(AF_INET, &caddr.sin_addr, ipbuf, sizeof(ipbuf));
        agam_get_config_snapshot(&cfg);
        if (cfg.max_conn_per_ip > 0 && !ip_adalah_loopback(ipbuf)) {
            if (!ip_acquire(ipbuf, cfg.max_conn_per_ip, &counted)) {
                AgamConn tmp_c;
                const char *lim =
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain; charset=utf-8\r\n"
                    "Content-Length: 39\r\nConnection: close\r\n\r\nTerlalu banyak koneksi dari alamat ini.\r\n";
                memset(&tmp_c, 0, sizeof(tmp_c));
                tmp_c.sock = cs;
                kirim_respons_mentah_conn(&tmp_c, lim);
                agam_close_socket(cs);
                continue;
            }
        }

        if (!agam_sem_wait_ms(&g_worker_sem, 50)) {
            AgamConn tmp_c;
            const char *busy =
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n"
                "Retry-After: 2\r\nContent-Length: 22\r\nConnection: close\r\n\r\nServer sedang sibuk.\r\n";
            memset(&tmp_c, 0, sizeof(tmp_c));
            tmp_c.sock = cs;
            kirim_respons_mentah_conn(&tmp_c, busy);
            agam_close_socket(cs);
            if (counted) ip_release(ipbuf);
            continue;
        }

        c = (AgamConn *)calloc(1, sizeof(AgamConn));
        if (!c) {
            agam_close_socket(cs);
            if (counted) ip_release(ipbuf);
            agam_sem_post(&g_worker_sem);
            continue;
        }
        c->sock = cs;
        snprintf(c->ip, sizeof(c->ip), "%s", ipbuf);
        c->ip_counted = counted;
        if (!agam_thread_spawn_detached(tangani_klien_thread, c)) {
            conn_tutup(c);
            worker_keluar(c);
        }
    }

    g_server_running = 0;
    g_server_sock_stop = AGAM_INVALID_SOCKET;
    agam_close_socket(server_sock);

    {
        int wait_loop = 0;
        while (g_sse_loop_active && wait_loop < 40) {
            agam_sleep_ms(25);
            wait_loop++;
        }
    }

    agam_mutex_lock(&g_sse_lock);
    {
        int i;
        for (i = 0; i < AGAM_MAX_SSE_CLIENTS; i++) {
            sse_tutup_slot_terkunci(i);
        }
    }
    agam_mutex_unlock(&g_sse_lock);

#ifdef AGAM_ENABLE_SSL
    cleanup_ssl_server();
#endif
    agam_ws_cleanup();
    agam_http_global_cleanup();
    AGAM_NET_CLEANUP();
    return 0;
}