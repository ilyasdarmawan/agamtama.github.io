#include "agam_ws.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#ifdef _WIN32
  #include <winsock2.h>
#else
  #include <unistd.h>
#endif

#define AGAM_WS_MAX_CLIENTS 256
#define AGAM_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define AGAM_WS_MAX_FRAME_BYTES (4ULL * 1024ULL * 1024ULL)

typedef struct {
    int active;
    AgamSocket sock;
#ifdef AGAM_ENABLE_SSL
    SSL *ssl;
#endif
    void *conn_ctx;
    agam_ws_send_fn send_fn;
    AgamMutex send_lock;
} AgamWsSlot;

static AgamWsSlot g_ws_slots[AGAM_WS_MAX_CLIENTS];
static AgamMutex g_ws_tbl_lock;
static int g_ws_inited = 0;

static int ci_contains(const char *haystack, const char *needle) {
    size_t nlen;
    const char *p;
    if (!haystack || !needle) return 0;
    nlen = strlen(needle);
    for (p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i], b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int extract_header_value(const char *headers, const char *name, char *out, size_t out_sz) {
    size_t nlen = strlen(name);
    const char *p = headers;
    if (!headers || !name || !out || out_sz == 0) return 0;
    out[0] = '\0';

    while (p && *p) {
        const char *line_end = strstr(p, "\r\n");
        size_t line_len = line_end ? (size_t)(line_end - p) : strlen(p);

        if (line_len > nlen + 1 && p[nlen] == ':') {
            int match = 1;
            size_t i;
            for (i = 0; i < nlen; ++i) {
                char a = p[i], b = name[i];
                if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
                if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
                if (a != b) { match = 0; break; }
            }
            if (match) {
                const char *v = p + nlen + 1;
                const char *end = line_end ? line_end : (p + line_len);
                size_t vlen;
                while (v < end && (*v == ' ' || *v == '\t')) ++v;
                while (end > v && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r')) --end;
                vlen = (size_t)(end - v);
                if (vlen >= out_sz) vlen = out_sz - 1;
                memcpy(out, v, vlen);
                out[vlen] = '\0';
                return 1;
            }
        }
        if (!line_end) break;
        p = line_end + 2;
    }
    return 0;
}

static int recv_exact_cb(void *conn_ctx, agam_ws_recv_fn recv_fn, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int chunk = (len - got > 65536) ? 65536 : (int)(len - got);
        int n = recv_fn(conn_ctx, (char *)(buf + got), chunk);
        if (n <= 0) return 0;
        got += (size_t)n;
    }
    return 1;
}

static int send_exact_cb(void *conn_ctx, agam_ws_send_fn send_fn, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int chunk = (len - sent > 65536) ? 65536 : (int)(len - sent);
        int n = send_fn(conn_ctx, (const char *)(buf + sent), chunk);
        if (n <= 0) return 0;
        sent += (size_t)n;
    }
    return 1;
}

void agam_ws_init(void) {
    int i;
    if (g_ws_inited) return;
    agam_mutex_init(&g_ws_tbl_lock);
    memset(g_ws_slots, 0, sizeof(g_ws_slots));
    for (i = 0; i < AGAM_WS_MAX_CLIENTS; ++i) {
        agam_mutex_init(&g_ws_slots[i].send_lock);
    }
    g_ws_inited = 1;
}

void agam_ws_cleanup(void) {
    int i;
    if (!g_ws_inited) return;
    agam_mutex_lock(&g_ws_tbl_lock);
    for (i = 0; i < AGAM_WS_MAX_CLIENTS; ++i) {
        g_ws_slots[i].active = 0;
        g_ws_slots[i].sock = AGAM_INVALID_SOCKET;
#ifdef AGAM_ENABLE_SSL
        g_ws_slots[i].ssl = NULL;
#endif
        g_ws_slots[i].conn_ctx = NULL;
        g_ws_slots[i].send_fn = NULL;
    }
    agam_mutex_unlock(&g_ws_tbl_lock);
}

int agam_ws_is_upgrade_request(const char *raw_headers) {
    char upgrade[64] = {0};
    char conn[128] = {0};
    char key[128] = {0};

    if (!extract_header_value(raw_headers, "Upgrade", upgrade, sizeof(upgrade))) return 0;
    if (!extract_header_value(raw_headers, "Connection", conn, sizeof(conn))) return 0;
    if (!extract_header_value(raw_headers, "Sec-WebSocket-Key", key, sizeof(key))) return 0;

    return ci_contains(upgrade, "websocket") && ci_contains(conn, "upgrade") && key[0] != '\0';
}

int agam_ws_handshake(void *conn_ctx, agam_ws_send_fn send_fn, const char *raw_headers) {
    char key[128] = {0};
    char combined[256];
    uint8_t sha1[20];
    unsigned int sha1_len = 0;
    EVP_MD_CTX *ctx;
    char b64[64] = {0};
    int b64_len;
    char resp[512];
    int rlen;

    if (!conn_ctx || !send_fn) return 0;
    if (!extract_header_value(raw_headers, "Sec-WebSocket-Key", key, sizeof(key))) return 0;

    snprintf(combined, sizeof(combined), "%s%s", key, AGAM_WS_GUID);

    ctx = EVP_MD_CTX_new();
    if (!ctx) return 0;
    if (EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, combined, strlen(combined)) != 1 ||
        EVP_DigestFinal_ex(ctx, sha1, &sha1_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return 0;
    }
    EVP_MD_CTX_free(ctx);

    b64_len = EVP_EncodeBlock((uint8_t *)b64, sha1, (int)sha1_len);
    if (b64_len <= 0 || b64_len >= (int)sizeof(b64)) return 0;
    b64[b64_len] = '\0';

    rlen = snprintf(
        resp, sizeof(resp),
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: %s\r\n\r\n",
        b64
    );
    return send_exact_cb(conn_ctx, send_fn, (const uint8_t *)resp, (size_t)rlen);
}

static int ws_register_slot(
    void *conn_ctx,
    AgamSocket sock,
#ifdef AGAM_ENABLE_SSL
    SSL *ssl,
#endif
    agam_ws_send_fn send_fn
) {
    int i, slot = -1;
    if (!g_ws_inited) agam_ws_init();
    agam_mutex_lock(&g_ws_tbl_lock);
    for (i = 0; i < AGAM_WS_MAX_CLIENTS; ++i) {
        if (!g_ws_slots[i].active) {
            g_ws_slots[i].active = 1;
            g_ws_slots[i].sock = sock;
#ifdef AGAM_ENABLE_SSL
            g_ws_slots[i].ssl = ssl;
#endif
            g_ws_slots[i].conn_ctx = conn_ctx;
            g_ws_slots[i].send_fn = send_fn;
            slot = i;
            break;
        }
    }
    agam_mutex_unlock(&g_ws_tbl_lock);
    return slot;
}

static void ws_unregister_slot(int slot) {
    if (slot < 0 || slot >= AGAM_WS_MAX_CLIENTS) return;
    agam_mutex_lock(&g_ws_slots[slot].send_lock);
    agam_mutex_lock(&g_ws_tbl_lock);
    g_ws_slots[slot].active = 0;
    g_ws_slots[slot].sock = AGAM_INVALID_SOCKET;
#ifdef AGAM_ENABLE_SSL
    g_ws_slots[slot].ssl = NULL;
#endif
    g_ws_slots[slot].conn_ctx = NULL;
    g_ws_slots[slot].send_fn = NULL;
    agam_mutex_unlock(&g_ws_tbl_lock);
    agam_mutex_unlock(&g_ws_slots[slot].send_lock);
}

static int ws_build_frame(uint8_t opcode, const uint8_t *payload, size_t len, uint8_t **out_buf, size_t *out_len) {
    uint8_t hdr[10];
    size_t hlen = 0;
    uint8_t *buf;

    hdr[0] = (uint8_t)(0x80 | (opcode & 0x0F));
    if (len < 126) {
        hdr[1] = (uint8_t)len;
        hlen = 2;
    } else if (len <= 0xFFFF) {
        hdr[1] = 126;
        hdr[2] = (uint8_t)((len >> 8) & 0xFF);
        hdr[3] = (uint8_t)(len & 0xFF);
        hlen = 4;
    } else {
        hdr[1] = 127;
        for (int i = 0; i < 8; ++i) {
            hdr[2 + i] = (uint8_t)((len >> ((7 - i) * 8)) & 0xFF);
        }
        hlen = 10;
    }

    buf = (uint8_t *)malloc(hlen + len);
    if (!buf) return 0;
    memcpy(buf, hdr, hlen);
    if (len > 0 && payload) memcpy(buf + hlen, payload, len);
    *out_buf = buf;
    *out_len = hlen + len;
    return 1;
}

static int ws_send_frame_locked(
    int slot,
    void *conn_ctx,
    agam_ws_send_fn send_fn,
    uint8_t opcode,
    const uint8_t *payload,
    size_t len
) {
    uint8_t *frame = NULL;
    size_t flen = 0;
    int ok = 0;

    if (!ws_build_frame(opcode, payload, len, &frame, &flen)) return 0;

    if (slot >= 0 && slot < AGAM_WS_MAX_CLIENTS) {
        agam_mutex_lock(&g_ws_slots[slot].send_lock);
        if (g_ws_slots[slot].active && g_ws_slots[slot].send_fn && g_ws_slots[slot].conn_ctx) {
            ok = send_exact_cb(g_ws_slots[slot].conn_ctx, g_ws_slots[slot].send_fn, frame, flen);
        }
        agam_mutex_unlock(&g_ws_slots[slot].send_lock);
    } else if (conn_ctx && send_fn) {
        ok = send_exact_cb(conn_ctx, send_fn, frame, flen);
    }

    free(frame);
    return ok;
}

int agam_ws_send_text(void *conn_ctx, agam_ws_send_fn send_fn, const char *text, size_t len) {
    return ws_send_frame_locked(-1, conn_ctx, send_fn, 0x1, (const uint8_t *)text, len);
}

int agam_ws_broadcast_text(const char *text, size_t len, AgamSocket exclude_sock) {
    uint8_t *frame = NULL;
    size_t flen = 0;
    int i, ok_count = 0;

    if (!g_ws_inited) return 0;
    if (!ws_build_frame(0x1, (const uint8_t *)text, len, &frame, &flen)) return 0;

    for (i = 0; i < AGAM_WS_MAX_CLIENTS; ++i) {
        int active = 0;
        agam_mutex_lock(&g_ws_tbl_lock);
        active = (g_ws_slots[i].active && g_ws_slots[i].sock != exclude_sock &&
                  g_ws_slots[i].conn_ctx && g_ws_slots[i].send_fn);
        agam_mutex_unlock(&g_ws_tbl_lock);
        if (!active) continue;

        agam_mutex_lock(&g_ws_slots[i].send_lock);
        if (g_ws_slots[i].active && g_ws_slots[i].conn_ctx && g_ws_slots[i].send_fn) {
            if (send_exact_cb(g_ws_slots[i].conn_ctx, g_ws_slots[i].send_fn, frame, flen)) {
                ok_count++;
            }
        }
        agam_mutex_unlock(&g_ws_slots[i].send_lock);
    }

    free(frame);
    return ok_count;
}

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
) {
    int slot;
    if (!conn_ctx || !recv_fn || !send_fn) return;

#ifdef AGAM_ENABLE_SSL
    slot = ws_register_slot(conn_ctx, sock, ssl, send_fn);
#else
    slot = ws_register_slot(conn_ctx, sock, send_fn);
#endif
    if (slot < 0) return;

    for (;;) {
        uint8_t hdr[2];
        int opcode, masked;
        uint64_t payload_len;
        uint8_t mask_key[4] = {0};
        uint8_t *data;

        if (!recv_exact_cb(conn_ctx, recv_fn, hdr, 2)) break;

        opcode = hdr[0] & 0x0F;
        masked = (hdr[1] & 0x80) != 0;
        payload_len = hdr[1] & 0x7F;

        if (payload_len == 126) {
            uint8_t ext[2];
            if (!recv_exact_cb(conn_ctx, recv_fn, ext, 2)) break;
            payload_len = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (payload_len == 127) {
            uint8_t ext[8];
            int i;
            if (!recv_exact_cb(conn_ctx, recv_fn, ext, 8)) break;
            payload_len = 0;
            for (i = 0; i < 8; ++i) payload_len = (payload_len << 8) | ext[i];
        }

        if (payload_len > AGAM_WS_MAX_FRAME_BYTES) break;
        if (masked && !recv_exact_cb(conn_ctx, recv_fn, mask_key, 4)) break;

        data = (uint8_t *)malloc((size_t)payload_len + 1);
        if (!data) break;

        if (payload_len > 0 && !recv_exact_cb(conn_ctx, recv_fn, data, (size_t)payload_len)) {
            free(data);
            break;
        }
        if (masked) {
            uint64_t i;
            for (i = 0; i < payload_len; ++i) data[i] ^= mask_key[i % 4];
        }
        data[payload_len] = '\0';

        if (opcode == 0x8) {
            ws_send_frame_locked(slot, conn_ctx, send_fn, 0x8, data, (size_t)payload_len);
            free(data);
            break;
        } else if (opcode == 0x9) {
            ws_send_frame_locked(slot, conn_ctx, send_fn, 0xA, data, (size_t)payload_len);
        } else if ((opcode == 0x1 || opcode == 0x2) && on_msg) {
            on_msg(conn_ctx, opcode, data, (size_t)payload_len, user_data);
        }

        free(data);
    }

    ws_unregister_slot(slot);
}