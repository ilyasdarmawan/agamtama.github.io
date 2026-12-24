#include "agam_http_net.h"

static int header_line_terlarang(const char *line) {
    if (agam_strnicmp(line, "Host:", 5) == 0) return 1;
    if (agam_strnicmp(line, "Content-Length:", 15) == 0) return 1;
    if (agam_strnicmp(line, "Transfer-Encoding:", 18) == 0) return 1;
    if (agam_strnicmp(line, "Connection:", 11) == 0) return 1;
    return 0;
}

static void sanitasi_extra_headers(const char *src, char *dst, size_t cap) {
    const char *p = src;
    size_t o = 0;
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src) return;

    while (*p && o + 1 < cap) {
        const char *eol = strpbrk(p, "\r\n");
        size_t line_len = eol ? (size_t)(eol - p) : strlen(p);

        if (line_len == 0) break;

        if (line_len < 512) {
            char line[512];
            char *colon;
            memcpy(line, p, line_len);
            line[line_len] = '\0';
            trim_inplace(line);

            colon = strchr(line, ':');
            if (colon && colon > line && !header_line_terlarang(line)) {
                int valid_name = 1;
                const char *c;
                for (c = line; c < colon; c++) {
                    unsigned char uc = (unsigned char)*c;
                    if (uc <= 32 || uc >= 127) {
                        valid_name = 0;
                        break;
                    }
                }
                if (valid_name) {
                    size_t l_out = strlen(line);
                    if (o + l_out + 2 < cap) {
                        memcpy(dst + o, line, l_out);
                        o += l_out;
                        dst[o++] = '\r';
                        dst[o++] = '\n';
                        dst[o] = '\0';
                    }
                }
            }
        }

        if (!eol) break;
        p = eol;
        if (*p == '\r' && *(p + 1) == '\n') p += 2;
        else p += 1;
    }
}

#if defined(_WIN32) && defined(AGAM_USE_WINHTTP)
/* Jalur LEGACY WinHTTP: hanya bila dikompilasi dengan -DAGAM_USE_WINHTTP (tanpa penjaga SSRF). */

char *ambil_url_winhttp_arena(AgamArena *ar, const char *url, size_t max_bytes, int *out_ok) {
    wchar_t wurl[1536];
    URL_COMPONENTSW uc;
    wchar_t host[256];
    wchar_t path[1280];
    HINTERNET hSession = NULL, hConnect = NULL, hRequest = NULL;
    DWORD dwSize = 0, dwDownloaded = 0;
    DWORD flags;
    size_t cap = 4096, total = 0;
    char *buf = NULL;
    int ok = 0;

    if (out_ok) *out_ok = 0;
    if (!ar || !url) return arena_strdup(ar, "");
    if (agam_strnicmp(url, "http://", 7) != 0 && agam_strnicmp(url, "https://", 8) != 0) return arena_strdup(ar, "");
    if (MultiByteToWideChar(CP_UTF8, 0, url, -1, wurl, 1536) <= 0) return arena_strdup(ar, "");

    if (g_http_client_sem && WaitForSingleObject(g_http_client_sem, 3000) != WAIT_OBJECT_0) {
        return arena_strdup(ar, "");
    }

    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1280;
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) {
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }

    hSession = WinHttpOpen(L"AgamtamaClient/3.6", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }
    WinHttpSetTimeouts(hSession, 3000, 3000, 5000, 5000);

    hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }

    buf = (char *)malloc(cap);
    if (!buf) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }
    buf[0] = '\0';

    flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    hRequest = WinHttpOpenRequest(hConnect, L"GET", (path[0] != L'\0') ? path : L"/",
                                  NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (hRequest &&
        WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, NULL)) {
        do {
            dwSize = 0;
            if (!WinHttpQueryDataAvailable(hRequest, &dwSize)) break;
            if (dwSize == 0) {
                ok = 1;
                break;
            }
            {
                char *tmp = (char *)malloc((size_t)dwSize + 1);
                if (!tmp) break;
                if (WinHttpReadData(hRequest, tmp, dwSize, &dwDownloaded) && dwDownloaded > 0) {
                    size_t copy_n = (size_t)dwDownloaded;
                    if (total + copy_n > max_bytes) copy_n = max_bytes - total;
                    if (total + copy_n + 1 > cap) {
                        size_t ncap = cap;
                        char *grown;
                        while (ncap < total + copy_n + 1) ncap *= 2;
                        grown = (char *)realloc(buf, ncap);
                        if (!grown) {
                            free(tmp);
                            break;
                        }
                        buf = grown;
                        cap = ncap;
                    }
                    if (copy_n > 0) {
                        memcpy(buf + total, tmp, copy_n);
                        total += copy_n;
                        buf[total] = '\0';
                    }
                }
                free(tmp);
            }
            if (total >= max_bytes) {
                ok = 1;
                break;
            }
        } while (dwSize > 0);
    }

    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);
    if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);

    if (out_ok) *out_ok = ok;
    {
        char *res = arena_strdup(ar, buf);
        free(buf);
        return res ? res : arena_strdup(ar, "");
    }
}

char *kirim_http_json_winhttp_arena(AgamArena *ar, const char *method, const char *url,
                                    const char *json_body, const char *extra_headers,
                                    size_t max_bytes, int timeout_ms,
                                    int *out_status, int *out_ok) {
    wchar_t wurl[1536];
    wchar_t wmethod[32];
    URL_COMPONENTSW uc;
    wchar_t host[256];
    wchar_t path[1280];
    HINTERNET hSession = NULL, hConnect = NULL, hRequest = NULL;
    DWORD dwSize = 0, dwDownloaded = 0, statusCode = 0, statusSize = sizeof(statusCode);
    DWORD flags;
    size_t cap = 4096, total = 0, body_len = 0;
    char *buf = NULL;
    int ok = 0;

    if (out_status) *out_status = 0;
    if (out_ok) *out_ok = 0;
    if (!ar || !url) return arena_strdup(ar, "");
    if (agam_strnicmp(url, "http://", 7) != 0 && agam_strnicmp(url, "https://", 8) != 0) return arena_strdup(ar, "");
    if (MultiByteToWideChar(CP_UTF8, 0, url, -1, wurl, 1536) <= 0) return arena_strdup(ar, "");
    if (MultiByteToWideChar(CP_UTF8, 0, (method && method[0]) ? method : "POST", -1, wmethod, 32) <= 0) {
        wcscpy(wmethod, L"POST");
    }

    if (g_http_client_sem && WaitForSingleObject(g_http_client_sem, 3000) != WAIT_OBJECT_0) {
        return arena_strdup(ar, "");
    }

    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1280;
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) {
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }

    hSession = WinHttpOpen(L"AgamtamaClient/3.6", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }
    if (timeout_ms < 1000) timeout_ms = 5000;
    WinHttpSetTimeouts(hSession, 4000, 4000, timeout_ms, timeout_ms);

    hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }

    buf = (char *)malloc(cap);
    if (!buf) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);
        return arena_strdup(ar, "");
    }
    buf[0] = '\0';

    flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    hRequest = WinHttpOpenRequest(hConnect, wmethod, (path[0] != L'\0') ? path : L"/",
                                  NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (hRequest) {
        char safe_extra[1536];
        char hdr_utf8[2048];
        wchar_t whdr[2048];
        BOOL sent = FALSE;
        sanitasi_extra_headers(extra_headers, safe_extra, sizeof(safe_extra));
        if (safe_extra[0] != '\0') {
            snprintf(hdr_utf8, sizeof(hdr_utf8), "Content-Type: application/json; charset=utf-8\r\n%s", safe_extra);
        } else {
            snprintf(hdr_utf8, sizeof(hdr_utf8), "Content-Type: application/json; charset=utf-8\r\n");
        }
        MultiByteToWideChar(CP_UTF8, 0, hdr_utf8, -1, whdr, 2048);
        WinHttpAddRequestHeaders(hRequest, whdr, (DWORD)-1L, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

        body_len = json_body ? strlen(json_body) : 0;
        sent = WinHttpSendRequest(
            hRequest,
            WINHTTP_NO_ADDITIONAL_HEADERS,
            0,
            (body_len > 0) ? (LPVOID)json_body : WINHTTP_NO_REQUEST_DATA,
            (DWORD)body_len,
            (DWORD)body_len,
            0
        );
        if (sent && WinHttpReceiveResponse(hRequest, NULL)) {
            if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
                if (out_status) *out_status = (int)statusCode;
            }
            do {
                dwSize = 0;
                if (!WinHttpQueryDataAvailable(hRequest, &dwSize)) break;
                if (dwSize == 0) {
                    ok = 1;
                    break;
                }
                {
                    char *tmp = (char *)malloc((size_t)dwSize + 1);
                    if (!tmp) break;
                    if (WinHttpReadData(hRequest, tmp, dwSize, &dwDownloaded) && dwDownloaded > 0) {
                        size_t copy_n = (size_t)dwDownloaded;
                        if (total + copy_n > max_bytes) copy_n = max_bytes - total;
                        if (total + copy_n + 1 > cap) {
                            size_t ncap = cap;
                            char *grown;
                            while (ncap < total + copy_n + 1) ncap *= 2;
                            grown = (char *)realloc(buf, ncap);
                            if (!grown) {
                                free(tmp);
                                break;
                            }
                            buf = grown;
                            cap = ncap;
                        }
                        if (copy_n > 0) {
                            memcpy(buf + total, tmp, copy_n);
                            total += copy_n;
                            buf[total] = '\0';
                        }
                    }
                    free(tmp);
                }
                if (total >= max_bytes) {
                    ok = 1;
                    break;
                }
            } while (dwSize > 0);
        }
    }

    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    if (hSession) WinHttpCloseHandle(hSession);
    if (g_http_client_sem) ReleaseSemaphore(g_http_client_sem, 1, NULL);

    if (out_ok) *out_ok = ok;
    {
        char *res = arena_strdup(ar, buf);
        free(buf);
        return res ? res : arena_strdup(ar, "");
    }
}

#else /* ---------- libcurl (Windows & Linux, satu jalur kode) ---------- */

#include <curl/curl.h>
#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <netinet/in.h>
  #include <sys/socket.h>
#endif

void agam_http_global_init(void) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
}
void agam_http_global_cleanup(void) {
    curl_global_cleanup();
}

static int ipv4_privat(uint32_t a) {
    unsigned b0 = (a >> 24) & 255u, b1 = (a >> 16) & 255u, b2 = (a >> 8) & 255u;
    if (b0 == 0 || b0 == 10 || b0 == 127) return 1;
    if (b0 == 100 && (b1 & 0xC0u) == 64u) return 1;
    if (b0 == 169 && b1 == 254) return 1;
    if (b0 == 172 && (b1 & 0xF0u) == 16u) return 1;
    if (b0 == 192 && b1 == 168) return 1;
    if (b0 == 192 && b1 == 0 && b2 == 0) return 1;
    if (b0 == 198 && (b1 & 0xFEu) == 18u) return 1;
    if (b0 >= 224) return 1;
    return 0;
}

static int ip_tujuan_privat(const struct sockaddr *sa) {
    if (!sa) return 1;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)sa;
        return ipv4_privat(ntohl(a4->sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6) {
        const unsigned char *b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
        int i, nol12 = 1;
        for (i = 0; i < 12; i++) if (b[i] != 0) { nol12 = 0; break; }
        if (nol12) return 1;
        if ((b[0] & 0xFEu) == 0xFCu) return 1;
        if (b[0] == 0xFE && (b[1] & 0xC0u) == 0x80u) return 1;
        if (b[0] == 0xFF) return 1;
        {
            int mapped = 1;
            for (i = 0; i < 10; i++) if (b[i] != 0) { mapped = 0; break; }
            if (mapped && b[10] == 0xFF && b[11] == 0xFF) {
                uint32_t v4 = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) | ((uint32_t)b[14] << 8) | (uint32_t)b[15];
                return ipv4_privat(v4);
            }
        }
        return 0;
    }
    return 1;
}

static curl_socket_t agam_opensocket_cb(void *clientp, curlsocktype purpose, struct curl_sockaddr *address) {
    int allow = clientp ? *(int *)clientp : 0;
    (void)purpose;
    if (!allow && ip_tujuan_privat(&address->addr)) return CURL_SOCKET_BAD;
    return socket(address->family, address->socktype, address->protocol);
}

typedef struct {
    char *buf;
    size_t total;
    size_t cap;
    size_t max;
    int truncated;
    int oom;
} AgamCurlBuf;

static size_t agam_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    AgamCurlBuf *b = (AgamCurlBuf *)userdata;
    size_t n = size * nmemb;
    size_t copy = n;

    if (b->total >= b->max) {
        b->truncated = 1;
        return 0;
    }
    if (b->total + copy > b->max) copy = b->max - b->total;
    if (copy > 0) {
        if (b->total + copy + 1 > b->cap) {
            size_t ncap = b->cap;
            char *grown;
            while (ncap < b->total + copy + 1) ncap *= 2;
            grown = (char *)realloc(b->buf, ncap);
            if (!grown) {
                b->oom = 1;
                return 0;
            }
            b->buf = grown;
            b->cap = ncap;
        }
        memcpy(b->buf + b->total, ptr, copy);
        b->total += copy;
        b->buf[b->total] = '\0';
    }
    if (copy < n) {
        b->truncated = 1;
        return 0;
    }
    return n;
}

static char *agam_curl_request(AgamArena *ar, const char *method, const char *url,
                               const char *body, const char *extra_headers,
                               size_t max_bytes, int total_timeout_ms,
                               int *out_status, int *out_ok) {
    CURL *curl = NULL;
    struct curl_slist *hdrs = NULL;
    AgamCurlBuf cb;
    CURLcode rc;
    int ok = 0;
    int have_sem = 0;
    int allow_priv = 0;
    long status = 0;
    char *res;

    if (out_status) *out_status = 0;
    if (out_ok) *out_ok = 0;
    if (!ar || !url) return arena_strdup(ar, "");
    if (agam_strnicmp(url, "http://", 7) != 0 && agam_strnicmp(url, "https://", 8) != 0) return arena_strdup(ar, "");

    if (!agam_sem_wait_ms(&g_http_client_sem, 3000)) return arena_strdup(ar, "");
    have_sem = 1;

    curl = curl_easy_init();
    if (!curl) {
        agam_sem_post(&g_http_client_sem);
        return arena_strdup(ar, "");
    }
    {
        AgamIniConfig scfg;
        agam_get_config_snapshot(&scfg);
        allow_priv = scfg.url_allow_private;
    }
    curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, agam_opensocket_cb);
    curl_easy_setopt(curl, CURLOPT_OPENSOCKETDATA, &allow_priv);

    memset(&cb, 0, sizeof(cb));
    cb.cap = 4096;
    cb.max = max_bytes ? max_bytes : 1;
    cb.buf = (char *)malloc(cb.cap);
    if (!cb.buf) {
        curl_easy_cleanup(curl);
        agam_sem_post(&g_http_client_sem);
        return arena_strdup(ar, "");
    }
    cb.buf[0] = '\0';

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "AgamtamaClient/3.6");
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 10L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
#if defined(_WIN32) && defined(CURLSSLOPT_NATIVE_CA)
    curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA);
#endif
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 4000L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)(total_timeout_ms > 0 ? total_timeout_ms : 5000));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, agam_curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &cb);

    if (method && agam_stricmp(method, "GET") != 0) {
        size_t body_len = body ? strlen(body) : 0;
        char safe_extra[1536];
        char *line, *save = NULL;

        if (agam_stricmp(method, "POST") == 0) {
            curl_easy_setopt(curl, CURLOPT_POST, 1L);
        } else {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
        }
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)body_len);

        if (body_len > 0) {
            hdrs = curl_slist_append(hdrs, "Content-Type: application/json; charset=utf-8");
        }
        sanitasi_extra_headers(extra_headers, safe_extra, sizeof(safe_extra));
        for (line = strtok_r(safe_extra, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
            if (line[0] != '\0') hdrs = curl_slist_append(hdrs, line);
        }
        hdrs = curl_slist_append(hdrs, "Expect:");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    }

    rc = curl_easy_perform(curl);
    if (!cb.oom && (rc == CURLE_OK || cb.truncated)) {
        ok = 1;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (out_status) *out_status = (int)status;
    }

    if (hdrs) curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    if (have_sem) agam_sem_post(&g_http_client_sem);

    if (out_ok) *out_ok = ok;
    res = arena_strdup(ar, cb.buf);
    free(cb.buf);
    return res ? res : arena_strdup(ar, "");
}

char *ambil_url_winhttp_arena(AgamArena *ar, const char *url, size_t max_bytes, int *out_ok) {
    return agam_curl_request(ar, "GET", url, NULL, NULL, max_bytes, 30000, NULL, out_ok);
}

char *kirim_http_json_winhttp_arena(AgamArena *ar, const char *method, const char *url,
                                    const char *json_body, const char *extra_headers,
                                    size_t max_bytes, int timeout_ms,
                                    int *out_status, int *out_ok) {
    if (timeout_ms < 1000) timeout_ms = 5000;
    return agam_curl_request(ar, (method && method[0]) ? method : "POST", url, json_body,
                             extra_headers, max_bytes, timeout_ms, out_status, out_ok);
}

#endif /* WinHTTP legacy / libcurl */

/* --- STRUCTURAL JSON KEY EXTRACTOR --- */
const char *json_skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

const char *json_skip_string(const char *p) {
    if (!p || *p != '"') return p;
    p++;
    while (*p) {
        if (*p == '\\' && *(p + 1) != '\0') {
            p += 2;
            continue;
        }
        if (*p == '"') return p + 1;
        p++;
    }
    return p;
}

const char *json_skip_value(const char *p) {
    p = json_skip_ws(p);
    if (!p || *p == '\0') return p;
    if (*p == '"') return json_skip_string(p);
    if (*p == '{' || *p == '[') {
        char open_c = *p;
        char close_c = (open_c == '{') ? '}' : ']';
        int depth = 1;
        p++;
        while (*p && depth > 0) {
            if (*p == '"') {
                p = json_skip_string(p);
                continue;
            }
            if (*p == open_c) depth++;
            else if (*p == close_c) depth--;
            p++;
        }
        return p;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

int json_parse_string_unescaped(const char *p, char *out, size_t cap, const char **next_out) {
    size_t oi = 0;
    if (!p || *p != '"' || !out || cap == 0) return 0;
    out[0] = '\0';
    p++;
    while (*p) {
        if (*p == '\\' && *(p + 1) != '\0') {
            char esc = *(p + 1);
            char ch = esc;
            if (esc == 'n') ch = '\n';
            else if (esc == 'r') ch = '\r';
            else if (esc == 't') ch = '\t';
            else if (esc == 'b') ch = '\b';
            else if (esc == 'f') ch = '\f';
            else if (esc == '"') ch = '"';
            else if (esc == '\'') ch = '\'';
            else if (esc == '\\') ch = '\\';
            else if (esc == '/') ch = '/';
            if (oi < cap - 1) out[oi++] = ch;
            p += 2;
            continue;
        }
        if (*p == '"') {
            out[oi] = '\0';
            if (next_out) *next_out = p + 1;
            return 1;
        }
        if (oi < cap - 1) out[oi++] = *p;
        p++;
    }
    out[oi] = '\0';
    if (next_out) *next_out = p;
    return 0;
}

static int json_parse_string_unescaped_unicode(const char *p, char *out, size_t cap, const char **next_out) {
    size_t oi = 0;
    if (!p || *p != '"' || !out || cap == 0) return 0;
    out[0] = '\0';
    p++;
    while (*p) {
        if (*p == '\\' && *(p + 1) != '\0') {
            char esc = *(p + 1);
            if (esc == 'u' && p[2] && p[3] && p[4] && p[5]) {
                char hex[5];
                unsigned int code;
                hex[0] = p[2]; hex[1] = p[3]; hex[2] = p[4]; hex[3] = p[5]; hex[4] = '\0';
                code = (unsigned int)strtoul(hex, NULL, 16);
                p += 6;
                if (code < 0x80) {
                    if (oi + 1 < cap) out[oi++] = (char)code;
                } else if (code < 0x800) {
                    if (oi + 2 < cap) {
                        out[oi++] = (char)(0xC0 | (code >> 6));
                        out[oi++] = (char)(0x80 | (code & 0x3F));
                    }
                } else {
                    if (oi + 3 < cap) {
                        out[oi++] = (char)(0xE0 | (code >> 12));
                        out[oi++] = (char)(0x80 | ((code >> 6) & 0x3F));
                        out[oi++] = (char)(0x80 | (code & 0x3F));
                    }
                }
                continue;
            }
            {
                char ch = esc;
                if (esc == 'n') ch = '\n';
                else if (esc == 'r') ch = '\r';
                else if (esc == 't') ch = '\t';
                else if (esc == 'b') ch = '\b';
                else if (esc == 'f') ch = '\f';
                else if (esc == '"') ch = '"';
                else if (esc == '\'') ch = '\'';
                else if (esc == '\\') ch = '\\';
                else if (esc == '/') ch = '/';
                if (oi + 1 < cap) out[oi++] = ch;
            }
            p += 2;
            continue;
        }
        if (*p == '"') {
            out[oi] = '\0';
            if (next_out) *next_out = p + 1;
            return 1;
        }
        if (oi + 1 < cap) out[oi++] = *p;
        p++;
    }
    out[oi] = '\0';
    if (next_out) *next_out = p;
    return 0;
}

static const char *json_find_object_member(const char *obj_p, const char *key) {
    const char *p = json_skip_ws(obj_p);
    if (!p || *p != '{' || !key) return NULL;
    p++;
    while (*p) {
        char cur_key[256];
        const char *after_key = NULL;
        p = json_skip_ws(p);
        if (*p == '}' || *p == '\0') break;
        if (*p == ',') { p++; continue; }
        if (*p != '"') break;
        if (!json_parse_string_unescaped_unicode(p, cur_key, sizeof(cur_key), &after_key)) break;
        p = json_skip_ws(after_key);
        if (*p != ':') break;
        p = json_skip_ws(p + 1);
        if (strcmp(cur_key, key) == 0) return p;
        p = json_skip_value(p);
    }
    return NULL;
}

static const char *json_find_array_element(const char *arr_p, int target_idx) {
    const char *p = json_skip_ws(arr_p);
    int idx = 0;
    if (!p || *p != '[' || target_idx < 0) return NULL;
    p++;
    while (*p) {
        p = json_skip_ws(p);
        if (*p == ']' || *p == '\0') break;
        if (*p == ',') { p++; continue; }
        if (idx == target_idx) return p;
        p = json_skip_value(p);
        idx++;
    }
    return NULL;
}

void ekstrak_json_path(const char *json, const char *path, char *out, size_t cap) {
    const char *cur = json_skip_ws(json);
    const char *seg = path;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!cur || !path || path[0] == '\0') return;

    while (*seg && cur) {
        char key_buf[256];
        size_t klen = 0;

        while (*seg == '.') seg++;
        if (*seg == '\0') break;

        while (*seg && *seg != '.' && *seg != '[') {
            if (klen + 1 < sizeof(key_buf)) key_buf[klen++] = *seg;
            seg++;
        }
        key_buf[klen] = '\0';

        if (klen > 0) {
            cur = json_find_object_member(cur, key_buf);
            if (!cur) return;
        }

        while (*seg == '[') {
            char *end_idx = NULL;
            long idx = strtol(seg + 1, &end_idx, 10);
            if (!end_idx || *end_idx != ']' || idx < 0) return;
            cur = json_find_array_element(cur, (int)idx);
            if (!cur) return;
            seg = end_idx + 1;
        }
    }

    if (!cur) return;
    cur = json_skip_ws(cur);
    if (*cur == '"') {
        json_parse_string_unescaped_unicode(cur, out, cap, NULL);
    } else {
        const char *vend = json_skip_value(cur);
        size_t vlen = (size_t)(vend - cur);
        size_t safe_len;
        if (vlen >= cap) vlen = cap - 1;
        safe_len = vlen;
        while (safe_len > 0 && (((unsigned char)cur[safe_len] & 0xC0) == 0x80)) {
            safe_len--;
        }
        memcpy(out, cur, safe_len);
        out[safe_len] = '\0';
        trim_inplace(out);
    }
}

void ekstrak_json_key(const char *json, const char *key, char *out, size_t cap) {
    ekstrak_json_path(json, key, out, cap);
}