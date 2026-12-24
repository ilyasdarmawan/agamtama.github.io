#ifndef AGAM_HTTP_NET_H
#define AGAM_HTTP_NET_H

#include "agam_core.h"

/* Panggil sekali saat start (setelah Winsock siap) dan sekali saat berhenti. */
void agam_http_global_init(void);
void agam_http_global_cleanup(void);

char *ambil_url_winhttp_arena(AgamArena *ar, const char *url, size_t max_bytes, int *out_ok);
char *kirim_http_json_winhttp_arena(
    AgamArena *ar,
    const char *method,
    const char *url,
    const char *json_body,
    const char *extra_headers,
    size_t max_bytes,
    int timeout_ms,
    int *out_status,
    int *out_ok
);

const char *json_skip_ws(const char *p);
const char *json_skip_string(const char *p);
const char *json_skip_value(const char *p);
int json_parse_string_unescaped(const char *p, char *out, size_t cap, const char **next_out);
void ekstrak_json_key(const char *json, const char *key, char *out, size_t cap);
void ekstrak_json_path(const char *json, const char *path, char *out, size_t cap);

#endif /* AGAM_HTTP_NET_H */
