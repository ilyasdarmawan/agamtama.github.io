#include "agam_core.h"
#include <limits.h>
#include "agam_db.h"

AgamIniConfig g_ini = {
    .port = 8080,
    .session_ttl_sec = 3600,
    .upload_max_kb = 8192,
    .upload_video_max_kb = 51200,
    .upload_allowed_ext = ".jpg,.jpeg,.png,.gif,.webp,.mp4,.webm,.ogg,.mp3,.wav,.zip,.pdf,.txt,.csv,.json",
    .upload_dir = "uploads",
    .max_script_kb = 512,
    .max_req_kb = AGAM_DEFAULT_MAX_REQ_KB,
    .max_html_kb = AGAM_DEFAULT_MAX_HTML_KB,
    .max_url_resp_kb = AGAM_DEFAULT_MAX_URL_KB,
    .sse_send_cap_kb = AGAM_DEFAULT_SSE_BUF_KB,
    .sse_max_msg_kb = 128,
    .db_busy_timeout_ms = 5000,
    .debug_error = 0,
    .cron_aktif = 1,
    .cron_jam = 20,
    .cron_menit = 0,
    .cron_script = "cron_harian.agam",
    .sintaks_ketat = 1,
    .backup_jam = 1,
    .backup_simpan_hari = 7,
    .backup_dir = "backups",
    .sync_menit = 5,
    .kompresi = 2,
    .ws_wajib_login = 1,
    .redis_port = 6379,
    .ssl_enable = 0,
    .ssl_cert = "cert.pem",
    .ssl_key = "key.pem",
    .mysql_host = "127.0.0.1",
    .mysql_port = 3306,
    .mysql_user = "root",
    .mysql_pass = "",
    .mysql_db = "",
    .mysql_ssl_disabled = 1,
    .analitik_max_baris = 100,
    .ai_provider = "gemini",
    .ai_endpoint = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
    .ai_model = "gemini-2.5-flash",
    .ai_api_key = "",
    .ai_timeout_ms = 15000,
    .cors_allowed_origins = "",
    .pbkdf2_iterations = 600000,
    .max_new_sessions_per_min = 120,
    .max_workers = 128,
    .max_conn_per_ip = 40,
    .header_timeout_ms = 10000,
    .request_timeout_ms = 60000,
    .url_allow_private = 0,
    .sse_allow_log_channel = 0,
    .bind_address = "0.0.0.0",
    .csp = ""
};

AgamMutex g_ini_lock;
AgamMutex g_sse_lock;
AgamMutex g_cache_lock;
AgamMutex g_log_lock;
AgamMutex g_session_lock;
AgamSem g_worker_sem;
AgamSem g_http_client_sem;

void agam_mutex_init(AgamMutex *m) {
    if (!m) return;
#ifdef _WIN32
    InitializeCriticalSection(m);
#else
    pthread_mutex_init(m, NULL);
#endif
}

void agam_mutex_destroy(AgamMutex *m) {
    if (!m) return;
#ifdef _WIN32
    DeleteCriticalSection(m);
#else
    pthread_mutex_destroy(m);
#endif
}

void agam_mutex_lock(AgamMutex *m) {
    if (!m) return;
#ifdef _WIN32
    EnterCriticalSection(m);
#else
    pthread_mutex_lock(m);
#endif
}

void agam_mutex_unlock(AgamMutex *m) {
    if (!m) return;
#ifdef _WIN32
    LeaveCriticalSection(m);
#else
    pthread_mutex_unlock(m);
#endif
}

int agam_sem_init(AgamSem *s, int initial_count, int max_count) {
    if (!s || max_count <= 0) return 0;
    if (initial_count < 0) initial_count = 0;
    if (initial_count > max_count) initial_count = max_count;
#ifdef _WIN32
    *s = CreateSemaphoreA(NULL, initial_count, max_count, NULL);
    return (*s != NULL) ? 1 : 0;
#else
    if (pthread_mutex_init(&s->mtx, NULL) != 0) return 0;
    if (pthread_cond_init(&s->cv, NULL) != 0) {
        pthread_mutex_destroy(&s->mtx);
        return 0;
    }
    s->count = initial_count;
    s->max_count = max_count;
    return 1;
#endif
}

void agam_sem_destroy(AgamSem *s) {
    if (!s) return;
#ifdef _WIN32
    if (*s) {
        CloseHandle(*s);
        *s = NULL;
    }
#else
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mtx);
#endif
}

int agam_sem_wait_ms(AgamSem *s, unsigned int timeout_ms) {
    if (!s) return 0;
#ifdef _WIN32
    if (!*s) return 0;
    return (WaitForSingleObject(*s, (DWORD)timeout_ms) == WAIT_OBJECT_0) ? 1 : 0;
#else
    struct timespec ts;
    int rc = 0;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(timeout_ms / 1000U);
    ts.tv_nsec += (long)((timeout_ms % 1000U) * 1000000L);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&s->mtx);
    while (s->count <= 0) {
        rc = pthread_cond_timedwait(&s->cv, &s->mtx, &ts);
        if (rc != 0) break;
    }
    if (rc == 0 && s->count > 0) {
        s->count--;
        pthread_mutex_unlock(&s->mtx);
        return 1;
    }
    pthread_mutex_unlock(&s->mtx);
    return 0;
#endif
}

void agam_sem_post(AgamSem *s) {
    if (!s) return;
#ifdef _WIN32
    if (*s) ReleaseSemaphore(*s, 1, NULL);
#else
    pthread_mutex_lock(&s->mtx);
    if (s->count < s->max_count) {
        s->count++;
        pthread_cond_signal(&s->cv);
    }
    pthread_mutex_unlock(&s->mtx);
#endif
}

/* --- ARENA & NILAI KAYA --- */
void arena_init(AgamArena *ar) {
    ar->ptrs = NULL;
    ar->count = 0;
    ar->cap = 0;
    ar->sizes = NULL;
    ar->bytes = 0;
}

void *arena_alloc(AgamArena *ar, size_t sz) {
    void *p;
    if (sz == 0) sz = 1;
    p = malloc(sz);
    if (!p) return NULL;
    if (ar->count >= ar->cap) {
        int next_cap = (ar->cap == 0) ? 64 : ar->cap * 2;
        size_t *ukuran = (size_t *)realloc(ar->sizes, sizeof(size_t) * (size_t)next_cap);
        void **grown = NULL;
        if (ukuran) {
            ar->sizes = ukuran;
            grown = (void **)realloc(ar->ptrs, sizeof(void *) * (size_t)next_cap);
        }
        if (!grown) {
            free(p);
            return NULL;
        }
        ar->ptrs = grown;
        ar->cap = next_cap;
    }
    ar->sizes[ar->count] = sz;
    ar->bytes += sz;
    ar->ptrs[ar->count++] = p;
    return p;
}

char *arena_strdup(AgamArena *ar, const char *s) {
    size_t n;
    char *d;
    if (!s) s = "";
    n = strlen(s);
    d = (char *)arena_alloc(ar, n + 1);
    if (!d) return NULL;
    memcpy(d, s, n + 1);
    return d;
}

void arena_free_all(AgamArena *ar) {
    int i;
    if (!ar) return;
    for (i = 0; i < ar->count; i++) {
        free(ar->ptrs[i]);
    }
    free(ar->ptrs);
    free(ar->sizes);
    ar->sizes = NULL;
    ar->bytes = 0;
    ar->ptrs = NULL;
    ar->count = 0;
    ar->cap = 0;
}

/* --- PEMBERSIHAN KONSERVATIF (mark & sweep) ---
 * Setiap kata di akar dan di blok hidup yang menunjuk ke dalam sebuah blok membuat blok itu hidup.
 * Salah tebak hanya membuat memori tertahan, tidak pernah membebaskan yang masih dipakai. */
typedef struct { uintptr_t awal; size_t n; int idx; char hidup; } GcBlok;

static int gc_urut(const void *a, const void *b) {
    uintptr_t x = ((const GcBlok *)a)->awal, y = ((const GcBlok *)b)->awal;
    return x < y ? -1 : x > y;
}

static void gc_pindai(GcBlok *b, int nb, int *antre, int *na, const void *p, size_t n) {
    const unsigned char *d = (const unsigned char *)p;
    size_t i;
    for (i = 0; i + sizeof(uintptr_t) <= n; i += sizeof(uintptr_t)) {
        uintptr_t v;
        int lo = 0, hi = nb - 1, k = -1;
        memcpy(&v, d + i, sizeof(v));
        if (v < b[0].awal || v >= b[nb - 1].awal + b[nb - 1].n) continue;
        while (lo <= hi) {
            int m = lo + (hi - lo) / 2;
            if (b[m].awal <= v) { k = m; lo = m + 1; }
            else hi = m - 1;
        }
        if (k >= 0 && !b[k].hidup && v < b[k].awal + b[k].n) {
            b[k].hidup = 1;
            antre[(*na)++] = k;
        }
    }
}

void arena_gc(AgamArena *ar, int lantai, const AgamGcAkar *akar, int jumlah_akar) {
    int nb, i, na = 0, baru, *antre;
    GcBlok *b;
    if (!ar || lantai < 0 || ar->count - lantai < 2) return;
    nb = ar->count - lantai;
    b = (GcBlok *)malloc(sizeof(GcBlok) * (size_t)nb);
    antre = (int *)malloc(sizeof(int) * (size_t)nb);
    if (!b || !antre) { free(b); free(antre); return; }
    for (i = 0; i < nb; i++) {
        b[i].awal = (uintptr_t)ar->ptrs[lantai + i];
        b[i].n = ar->sizes[lantai + i];
        b[i].idx = lantai + i;
        b[i].hidup = 0;
    }
    qsort(b, (size_t)nb, sizeof(GcBlok), gc_urut);
    for (i = 0; i < jumlah_akar; i++) gc_pindai(b, nb, antre, &na, akar[i].p, akar[i].n);
    /* blok lama (di bawah lantai) juga bisa diisi ulang dengan penunjuk ke blok baru */
    for (i = 0; i < lantai; i++) gc_pindai(b, nb, antre, &na, ar->ptrs[i], ar->sizes[i]);
    while (na > 0) {
        int k = antre[--na];
        gc_pindai(b, nb, antre, &na, (const void *)b[k].awal, b[k].n);
    }
    for (i = 0; i < nb; i++) {
        if (b[i].hidup) continue;
        ar->bytes -= b[i].n;
        free((void *)b[i].awal);
        ar->ptrs[b[i].idx] = NULL;
    }
    for (i = lantai, baru = lantai; i < ar->count; i++) {
        if (!ar->ptrs[i]) continue;
        ar->ptrs[baru] = ar->ptrs[i];
        ar->sizes[baru] = ar->sizes[i];
        baru++;
    }
    ar->count = baru;
    free(b);
    free(antre);
}

AgamValue *val_new_nil(AgamArena *ar) {
    AgamValue *v = (AgamValue *)arena_alloc(ar, sizeof(AgamValue));
    if (!v) return NULL;
    v->kind = VAL_NIL;
    return v;
}

AgamValue *val_new_int(AgamArena *ar, long long i) {
    AgamValue *v = (AgamValue *)arena_alloc(ar, sizeof(AgamValue));
    if (!v) return NULL;
    v->kind = VAL_INT;
    v->as.i_val = i;
    return v;
}

AgamValue *val_new_float(AgamArena *ar, double f) {
    AgamValue *v = (AgamValue *)arena_alloc(ar, sizeof(AgamValue));
    if (!v) return NULL;
    v->kind = VAL_FLOAT;
    v->as.f_val = f;
    return v;
}

AgamValue *val_new_str(AgamArena *ar, const char *s) {
    AgamValue *v = (AgamValue *)arena_alloc(ar, sizeof(AgamValue));
    if (!v) return NULL;
    v->kind = VAL_STRING;
    v->as.s_val = arena_strdup(ar, s ? s : "");
    if (!v->as.s_val) return NULL;
    return v;
}

AgamValue *val_new_list(AgamArena *ar) {
    AgamValue *v = (AgamValue *)arena_alloc(ar, sizeof(AgamValue));
    if (!v) return NULL;
    v->kind = VAL_LIST;
    v->as.list.items = NULL;
    v->as.list.count = 0;
    v->as.list.cap = 0;
    return v;
}

AgamValue *val_new_map(AgamArena *ar) {
    AgamValue *v = (AgamValue *)arena_alloc(ar, sizeof(AgamValue));
    if (!v) return NULL;
    v->kind = VAL_MAP;
    v->as.map.entries = NULL;
    v->as.map.count = 0;
    v->as.map.cap = 0;
    return v;
}

void list_push(AgamArena *ar, AgamValue *lst, AgamValue *item) {
    if (!lst || lst->kind != VAL_LIST || !item) return;
    if (lst->as.list.count >= lst->as.list.cap) {
        int ncap = (lst->as.list.cap == 0) ? 8 : lst->as.list.cap * 2;
        AgamValue **arr = (AgamValue **)arena_alloc(ar, sizeof(AgamValue *) * (size_t)ncap);
        if (!arr) return;
        if (lst->as.list.count > 0 && lst->as.list.items) {
            memcpy(arr, lst->as.list.items, sizeof(AgamValue *) * (size_t)lst->as.list.count);
        }
        lst->as.list.items = arr;
        lst->as.list.cap = ncap;
    }
    lst->as.list.items[lst->as.list.count++] = item;
}

void map_set(AgamArena *ar, AgamValue *mp, const char *key, AgamValue *val) {
    int i;
    if (!mp || mp->kind != VAL_MAP || !key || !val) return;
    for (i = 0; i < mp->as.map.count; i++) {
        if (strcmp(mp->as.map.entries[i].key, key) == 0) {
            mp->as.map.entries[i].val = val;
            return;
        }
    }
    if (mp->as.map.count >= mp->as.map.cap) {
        int ncap = (mp->as.map.cap == 0) ? 8 : mp->as.map.cap * 2;
        AgamMapEntry *ent = (AgamMapEntry *)arena_alloc(ar, sizeof(AgamMapEntry) * (size_t)ncap);
        if (!ent) return;
        if (mp->as.map.count > 0 && mp->as.map.entries) {
            memcpy(ent, mp->as.map.entries, sizeof(AgamMapEntry) * (size_t)mp->as.map.count);
        }
        mp->as.map.entries = ent;
        mp->as.map.cap = ncap;
    }
    mp->as.map.entries[mp->as.map.count].key = arena_strdup(ar, key);
    mp->as.map.entries[mp->as.map.count].val = val;
    mp->as.map.count++;
}

AgamValue *map_get(AgamArena *ar, const AgamValue *mp, const char *key) {
    int i;
    if (!mp || mp->kind != VAL_MAP || !key) return val_new_nil(ar);
    for (i = 0; i < mp->as.map.count; i++) {
        if (strcmp(mp->as.map.entries[i].key, key) == 0) {
            return mp->as.map.entries[i].val ? mp->as.map.entries[i].val : val_new_nil(ar);
        }
    }
    return val_new_nil(ar);
}

int val_is_truthy(const AgamValue *v) {
    if (!v) return 0;
    switch (v->kind) {
        case VAL_NIL:    return 0;
        case VAL_INT:    return v->as.i_val != 0;
        case VAL_FLOAT:  return v->as.f_val != 0.0;
        case VAL_STRING: return (v->as.s_val && v->as.s_val[0] != '\0');
        case VAL_LIST:   return v->as.list.count > 0;
        case VAL_MAP:    return v->as.map.count > 0;
        default:         return 0;
    }
}

double val_to_float(const AgamValue *v) {
    if (!v) return 0.0;
    switch (v->kind) {
        case VAL_INT:    return (double)v->as.i_val;
        case VAL_FLOAT:  return v->as.f_val;
        case VAL_STRING: return v->as.s_val ? atof(v->as.s_val) : 0.0;
        default:         return val_is_truthy(v) ? 1.0 : 0.0;
    }
}

long long val_to_i64(const AgamValue *v) {
    if (!v) return 0;
    switch (v->kind) {
        case VAL_INT:    return v->as.i_val;
        case VAL_FLOAT: {
            double f = v->as.f_val;
            if (f != f) return 0;
            if (f >= 9223372036854775807.0) return LLONG_MAX;
            if (f <= -9223372036854775808.0) return LLONG_MIN;
            return (long long)f;
        }
        case VAL_STRING: return v->as.s_val ? strtoll(v->as.s_val, NULL, 10) : 0; /* saturasi bila di luar rentang */
        default:         return val_is_truthy(v) ? 1 : 0;
    }
}

int val_to_int(const AgamValue *v) {
    long long x = val_to_i64(v);
    if (x > INT_MAX) return INT_MAX;
    if (x < INT_MIN) return INT_MIN;
    return (int)x;
}

void format_float_clean(double d, char *out, size_t cap) {
    size_t len;
    snprintf(out, cap, "%.4f", d);
    len = strlen(out);
    if (strchr(out, '.') != NULL) {
        while (len > 0 && out[len - 1] == '0') {
            out[--len] = '\0';
        }
        if (len > 0 && out[len - 1] == '.') {
            out[--len] = '\0';
        }
    }
    if (strcmp(out, "-0") == 0) {
        snprintf(out, cap, "0");
    }
}

char *escape_json_arena(AgamArena *ar, const char *src) {
    size_t i = 0, o = 0, slen, cap;
    char *dst;
    if (!src) return arena_strdup(ar, "");
    slen = strlen(src);
    cap = slen * 6 + 1;
    dst = (char *)arena_alloc(ar, cap);
    if (!dst) return arena_strdup(ar, "");
    while (src[i] != '\0') {
        unsigned char c = (unsigned char)src[i++];
        if (c == '\\') { memcpy(dst + o, "\\\\", 2); o += 2; }
        else if (c == '"') { memcpy(dst + o, "\\\"", 2); o += 2; }
        else if (c == '\b') { memcpy(dst + o, "\\b", 2); o += 2; }
        else if (c == '\f') { memcpy(dst + o, "\\f", 2); o += 2; }
        else if (c == '\n') { memcpy(dst + o, "\\n", 2); o += 2; }
        else if (c == '\r') { memcpy(dst + o, "\\r", 2); o += 2; }
        else if (c == '\t') { memcpy(dst + o, "\\t", 2); o += 2; }
        else if (c < 0x20) {
            o += (size_t)snprintf(dst + o, cap - o, "\\u%04x", (unsigned int)c);
        } else {
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
    return dst;
}


static const char *val_to_json_arena_isi(AgamArena *ar, const AgamValue *v);
const char *val_to_json_arena(AgamArena *ar, const AgamValue *v) {
    static __thread int dalam = 0; /* List/Map yang sangat dalam atau berisi dirinya sendiri */
    const char *hasil;
    if (dalam >= 64) return "null";
    dalam++;
    hasil = val_to_json_arena_isi(ar, v);
    dalam--;
    return hasil;
}

static const char *val_to_json_arena_isi(AgamArena *ar, const AgamValue *v) {
    if (!v || v->kind == VAL_NIL) return "null";
    switch (v->kind) {
        case VAL_INT: {
            char tmp[64];
            snprintf(tmp, sizeof(tmp), "%lld", (long long)v->as.i_val);
            return arena_strdup(ar, tmp);
        }
        case VAL_FLOAT: {
            char tmp[64];
            format_float_clean(v->as.f_val, tmp, sizeof(tmp));
            return arena_strdup(ar, tmp);
        }
        case VAL_STRING: {
            const char *esc = escape_json_arena(ar, v->as.s_val ? v->as.s_val : "");
            size_t elen = strlen(esc);
            char *q = (char *)arena_alloc(ar, elen + 3);
            if (!q) return "\"\"";
            q[0] = '"';
            memcpy(q + 1, esc, elen);
            q[elen + 1] = '"';
            q[elen + 2] = '\0';
            return q;
        }
        case VAL_LIST: {
            size_t cap = 256, len = 0;
            char *buf = (char *)arena_alloc(ar, cap);
            int i;
            if (!buf) return "[]";
            buf[len++] = '[';
            for (i = 0; i < v->as.list.count; i++) {
                const char *item_s = val_to_json_arena(ar, v->as.list.items[i]);
                size_t ilen = strlen(item_s);
                size_t sep_len = (i > 0) ? 1 : 0;
                if (len + sep_len + ilen + 2 >= cap) {
                    size_t ncap = cap * 2 + ilen + 64;
                    char *grown = (char *)arena_alloc(ar, ncap);
                    if (!grown) break;
                    memcpy(grown, buf, len);
                    buf = grown;
                    cap = ncap;
                }
                if (i > 0) buf[len++] = ',';
                memcpy(buf + len, item_s, ilen);
                len += ilen;
            }
            buf[len++] = ']';
            buf[len] = '\0';
            return buf;
        }
        case VAL_MAP: {
            size_t cap = 256, len = 0;
            char *buf = (char *)arena_alloc(ar, cap);
            int i;
            if (!buf) return "{}";
            buf[len++] = '{';
            for (i = 0; i < v->as.map.count; i++) {
                const char *k = v->as.map.entries[i].key ? v->as.map.entries[i].key : "";
                const char *val_s = val_to_json_arena(ar, v->as.map.entries[i].val);
                const char *ek = escape_json_arena(ar, k);
                size_t need = strlen(ek) + strlen(val_s) + 8 + ((i > 0) ? 1 : 0);
                if (len + need + 2 >= cap) {
                    size_t ncap = cap * 2 + need + 64;
                    char *grown = (char *)arena_alloc(ar, ncap);
                    if (!grown) break;
                    memcpy(grown, buf, len);
                    buf = grown;
                    cap = ncap;
                }
                if (i > 0) buf[len++] = ',';
                len += (size_t)snprintf(buf + len, cap - len, "\"%s\":%s", ek, val_s);
            }
            buf[len++] = '}';
            buf[len] = '\0';
            return buf;
        }
        default:
            return "null";
    }
}

static const char *val_to_cstr_arena_isi(AgamArena *ar, const AgamValue *v);
const char *val_to_cstr_arena(AgamArena *ar, const AgamValue *v) {
    static __thread int dalam = 0; /* List/Map yang sangat dalam atau berisi dirinya sendiri */
    const char *hasil;
    if (dalam >= 64) return "";
    dalam++;
    hasil = val_to_cstr_arena_isi(ar, v);
    dalam--;
    return hasil;
}

static const char *val_to_cstr_arena_isi(AgamArena *ar, const AgamValue *v) {
    if (!v || v->kind == VAL_NIL) return "";
    switch (v->kind) {
        case VAL_INT: {
            char tmp[64];
            snprintf(tmp, sizeof(tmp), "%lld", (long long)v->as.i_val);
            return arena_strdup(ar, tmp);
        }
        case VAL_FLOAT: {
            char tmp[64];
            format_float_clean(v->as.f_val, tmp, sizeof(tmp));
            return arena_strdup(ar, tmp);
        }
        case VAL_STRING:
            return v->as.s_val ? v->as.s_val : "";
        case VAL_LIST: {
            size_t cap = 256, len = 0;
            char *buf = (char *)arena_alloc(ar, cap);
            int i;
            if (!buf) return "[]";
            buf[len++] = '[';
            for (i = 0; i < v->as.list.count; i++) {
                const char *item_s = val_to_cstr_arena(ar, v->as.list.items[i]);
                size_t ilen = strlen(item_s);
                size_t sep_len = (i > 0) ? 2 : 0;
                if (len + sep_len + ilen + 2 >= cap) {
                    size_t ncap = cap * 2 + ilen + 64;
                    char *grown = (char *)arena_alloc(ar, ncap);
                    if (!grown) break;
                    memcpy(grown, buf, len);
                    buf = grown;
                    cap = ncap;
                }
                if (i > 0) { buf[len++] = ','; buf[len++] = ' '; }
                memcpy(buf + len, item_s, ilen);
                len += ilen;
            }
            buf[len++] = ']';
            buf[len] = '\0';
            return buf;
        }
        case VAL_MAP: {
            size_t cap = 256, len = 0;
            char *buf = (char *)arena_alloc(ar, cap);
            int i;
            if (!buf) return "{}";
            buf[len++] = '{';
            for (i = 0; i < v->as.map.count; i++) {
                const char *k = v->as.map.entries[i].key ? v->as.map.entries[i].key : "";
                const char *val_s = val_to_cstr_arena(ar, v->as.map.entries[i].val);
                const char *ek = escape_json_arena(ar, k);
                size_t need = strlen(ek) + strlen(val_s) + 8 + ((i > 0) ? 2 : 0);
                if (len + need + 2 >= cap) {
                    size_t ncap = cap * 2 + need + 64;
                    char *grown = (char *)arena_alloc(ar, ncap);
                    if (!grown) break;
                    memcpy(grown, buf, len);
                    buf = grown;
                    cap = ncap;
                }
                if (i > 0) { buf[len++] = ','; buf[len++] = ' '; }
                len += (size_t)snprintf(buf + len, cap - len, "\"%s\": %s", ek, val_s);
            }
            buf[len++] = '}';
            buf[len] = '\0';
            return buf;
        }
        default:
            return "";
    }
}

void val_to_string(AgamArena *ar, const AgamValue *v, char *out, size_t cap) {
    const char *s;
    if (!out || cap == 0) return;
    s = val_to_cstr_arena(ar, v);
    snprintf(out, cap, "%s", s ? s : "");
}

int resolve_cfg_cap_bytes(int cfg_kb, int default_kb, int hard_max_bytes) {
    long long bytes;
    if (cfg_kb <= 0) cfg_kb = default_kb;
    bytes = (long long)cfg_kb * 1024LL;
    if (bytes < 4096LL) bytes = 4096LL;
    if (bytes > (long long)hard_max_bytes) bytes = (long long)hard_max_bytes;
    return (int)bytes;
}

void muat_konfigurasi_ini(const char *path, AgamIniConfig *out_cfg);

/* --- KONTEKS & PEMBERSIHAN --- */
void agam_ctx_destroy(AgamContext *ctx) {
    if (!ctx) return;
    db_tutup_helper(ctx);
    arena_free_all(&ctx->arena);
    free(ctx->html_buf);
    free(ctx->req_buf);
    free(ctx->body_buf);
    free(ctx);
}

AgamContext *agam_ctx_create(void) {
    AgamIniConfig cfg;
    AgamContext *ctx = (AgamContext *)calloc(1, sizeof(AgamContext));
    if (!ctx) return NULL;
    agam_get_config_snapshot(&cfg);
    arena_init(&ctx->arena);
    ctx->html_cap = AGAM_INIT_BUF_CAP;
    ctx->req_cap  = AGAM_INIT_BUF_CAP;
    ctx->body_cap = AGAM_INIT_BUF_CAP;
    ctx->max_html_cap = resolve_cfg_cap_bytes(cfg.max_html_kb, AGAM_DEFAULT_MAX_HTML_KB, AGAM_HARD_MAX_HTML_CAP);

    ctx->html_buf = (char *)malloc((size_t)ctx->html_cap);
    ctx->req_buf  = (char *)malloc((size_t)ctx->req_cap);
    ctx->body_buf = (char *)malloc((size_t)ctx->body_cap);
    if (!ctx->html_buf || !ctx->req_buf || !ctx->body_buf) {
        agam_ctx_destroy(ctx);
        return NULL;
    }
    ctx->html_buf[0] = '\0';
    ctx->req_buf[0] = '\0';
    ctx->body_buf[0] = '\0';
    ctx->http_status = 200;
    ctx->input_valid = 1;
    strcpy(ctx->http_method, "GET");
    strcpy(ctx->path_req, "/");
    strcpy(ctx->current_file, "index.agam");
    return ctx;
}


char *escape_html_arena(AgamArena *ar, const char *src) {
    size_t i = 0, o = 0, slen, cap;
    char *dst;
    if (!src) return arena_strdup(ar, "");
    slen = strlen(src);
    cap = slen * 6 + 1;
    dst = (char *)arena_alloc(ar, cap);
    if (!dst) return arena_strdup(ar, "");
    while (src[i] != '\0') {
        const char *rep = NULL;
        size_t rlen = 0;
        switch (src[i]) {
            case '&':  rep = "&amp;";  rlen = 5; break;
            case '<':  rep = "&lt;";   rlen = 4; break;
            case '>':  rep = "&gt;";   rlen = 4; break;
            case '"':  rep = "&quot;"; rlen = 6; break;
            case '\'': rep = "&#39;";  rlen = 5; break;
            default:   break;
        }
        if (rep) {
            memcpy(dst + o, rep, rlen);
            o += rlen;
        } else {
            dst[o++] = src[i];
        }
        i++;
    }
    dst[o] = '\0';
    return dst;
}

void escape_html_str(const char *src, char *dst, size_t cap) {
    size_t i = 0, o = 0;
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && o < cap - 1) {
        const char *rep = NULL;
        size_t rlen = 0;
        switch (src[i]) {
            case '&':  rep = "&amp;";  rlen = 5; break;
            case '<':  rep = "&lt;";   rlen = 4; break;
            case '>':  rep = "&gt;";   rlen = 4; break;
            case '"':  rep = "&quot;"; rlen = 6; break;
            case '\'': rep = "&#39;";  rlen = 5; break;
            default:   break;
        }
        if (rep) {
            if (o + rlen >= cap) break;
            memcpy(dst + o, rep, rlen);
            o += rlen;
        } else {
            dst[o++] = src[i];
        }
        i++;
    }
    dst[o] = '\0';
}

void trim_inplace(char *s) {
    size_t start = 0;
    size_t len;
    if (!s) return;
    while (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
        start++;
    }
    if (start > 0) {
        memmove(s, s + start, strlen(s + start) + 1);
    }
    len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
}

void append_str(char *dst, size_t cap, const char *src) {
    size_t cur, n;
    if (!dst || !src || cap == 0) return;
    cur = strlen(dst);
    n = strlen(src);
    if (cur >= cap - 1) return;
    if (cur + n > cap - 1) n = cap - 1 - cur;
    memcpy(dst + cur, src, n);
    dst[cur + n] = '\0';
}

void tulis_log_error(const char *msg) {
    FILE *lf;
    agam_mutex_lock(&g_log_lock);
    lf = fopen(AGAM_ERROR_LOG, "ab");
    if (lf) {
        fprintf(lf, "[tick=%lu] %s\n", (unsigned long)agam_tick_ms(), msg ? msg : "");
        fclose(lf);
    }
    agam_mutex_unlock(&g_log_lock);
}

void set_script_error_ex(AgamContext *ctx, const char *file, int line, const char *msg, const char *hint) {
    const char *fn = (file && file[0]) ? file : ctx->current_file;
    char full_detail[768];
    AgamIniConfig cfg;
    tulis_log_error(msg);

    agam_mutex_lock(&g_ini_lock);
    cfg = g_ini;
    agam_mutex_unlock(&g_ini_lock);

    if (hint && hint[0] != '\0') {
        snprintf(full_detail, sizeof(full_detail), "[%s:%d] %s (Saran: %s)", fn, line, msg, hint);
    } else {
        snprintf(full_detail, sizeof(full_detail), "[%s:%d] %s", fn, line, msg);
    }

    if (!ctx->has_runtime_err) {
        ctx->has_runtime_err = 1;
        if (cfg.debug_error) {
            snprintf(ctx->runtime_err, sizeof(ctx->runtime_err), "%s", full_detail);
        } else {
            snprintf(ctx->runtime_err, sizeof(ctx->runtime_err),
                "Terjadi kesalahan saat memproses skrip. Detail tercatat di log server.");
        }
    }
}

void set_script_error(AgamContext *ctx, int line, const char *msg) {
    set_script_error_ex(ctx, ctx->current_file, line, msg, NULL);
}

void catat_error_input(AgamContext *ctx, const char *msg) {
    ctx->input_valid = 0;
    if (ctx->pesan_error[0] == '\0') {
        snprintf(ctx->pesan_error, sizeof(ctx->pesan_error), "%s", msg);
    }
}

void tambah_html_n(AgamContext *ctx, const char *chunk, int add) {
    int max_cap;
    if (!chunk || !ctx || !ctx->html_buf || add <= 0) return;

    max_cap = (ctx->max_html_cap > 0) ? ctx->max_html_cap : (AGAM_DEFAULT_MAX_HTML_KB * 1024);

    if (ctx->html_len + add + 1 > ctx->html_cap) {
        int new_cap = ctx->html_cap;
        while (new_cap < ctx->html_len + add + 1 && new_cap < max_cap) {
            int doubled = (new_cap > max_cap / 2) ? max_cap : (new_cap * 2);
            if (doubled <= new_cap) {
                new_cap = max_cap;
                break;
            }
            new_cap = doubled;
        }
        if (new_cap > ctx->html_cap) {
            char *grown = (char *)realloc(ctx->html_buf, (size_t)new_cap);
            if (!grown) {
                ctx->html_truncated = 1;
                set_script_error_ex(ctx, ctx->current_file, 1,
                    "gagal mengalokasi memori buffer respons besar",
                    "kurangi ukuran keluaran atau gunakan paginasi LIMIT/OFFSET");
                return;
            }
            ctx->html_buf = grown;
            ctx->html_cap = new_cap;
        }
    }

    if (ctx->html_len + add < ctx->html_cap) {
        memcpy(ctx->html_buf + ctx->html_len, chunk, (size_t)add);
        ctx->html_len += add;
        ctx->html_buf[ctx->html_len] = '\0';
    } else if (!ctx->html_truncated) {
        ctx->html_truncated = 1;
        set_script_error_ex(ctx, ctx->current_file, 1,
            "ukuran respons melebihi batas max_html_kb pada agam.ini",
            "naikkan max_html_kb di agam.ini atau gunakan paginasi kueri");
    }
}

void tambah_html(AgamContext *ctx, const char *chunk) {
    if (!chunk) return;
    tambah_html_n(ctx, chunk, (int)strlen(chunk));
}

/* --- KONFIGURASI INI --- */
void muat_konfigurasi_ini(const char *path, AgamIniConfig *out_cfg) {
    FILE *f;
    char line[512];

    agam_mutex_lock(&g_ini_lock);
    f = fopen(path, "rb");
    if (!f) {
        FILE *w = fopen(path, "wb");
        if (w) {
            fprintf(w,
                "; Konfigurasi Agamtama Runtime (Siap Data Besar & Real-Time)\n"
                "port = %d\n"
                "session_ttl_sec = %d\n"
                "upload_max_kb = %d\n"
                "upload_video_max_kb = %d\n"
                "upload_allowed_ext = %s\n"
                "upload_dir = %s\n"
                "max_script_kb = %d\n"
                "max_req_kb = %d\n"
                "max_html_kb = %d\n"
                "max_url_resp_kb = %d\n"
                "sse_send_cap_kb = %d\n"
                "sse_max_msg_kb = %d\n"
                "db_busy_timeout_ms = %d\n"
                "debug_error = %d\n"
                "cron_aktif = %d\n"
                "cron_jam = %d\n"
                "cron_menit = %d\n"
                "cron_script = %s\n"
                "ssl_enable = %d\n"
                "ssl_cert = %s\n"
                "ssl_key = %s\n"
                "mysql_host = %s\n"
                "mysql_port = %d\n"
                "mysql_user = %s\n"
                "mysql_pass = %s\n"
                "mysql_db = %s\n"
                "analitik_max_baris = %d\n"
                "ai_provider = %s\n"
                "ai_endpoint = %s\n"
                "ai_model = %s\n"
                "ai_api_key = %s\n"
                "ai_timeout_ms = %d\n",
                g_ini.port,
                g_ini.session_ttl_sec,
                g_ini.upload_max_kb,
                g_ini.upload_video_max_kb,
                g_ini.upload_allowed_ext,
                g_ini.upload_dir,
                g_ini.max_script_kb,
                g_ini.max_req_kb,
                g_ini.max_html_kb,
                g_ini.max_url_resp_kb,
                g_ini.sse_send_cap_kb,
                g_ini.sse_max_msg_kb,
                g_ini.db_busy_timeout_ms,
                g_ini.debug_error,
                g_ini.cron_aktif,
                g_ini.cron_jam,
                g_ini.cron_menit,
                g_ini.cron_script,
                g_ini.ssl_enable,
                g_ini.ssl_cert,
                g_ini.ssl_key,
                g_ini.mysql_host,
                g_ini.mysql_port,
                g_ini.mysql_user,
                g_ini.mysql_pass,
                g_ini.mysql_db,
                g_ini.analitik_max_baris,
                g_ini.ai_provider,
                g_ini.ai_endpoint,
                g_ini.ai_model,
                g_ini.ai_api_key,
                g_ini.ai_timeout_ms
            );
            fclose(w);
        }
        if (out_cfg) *out_cfg = g_ini;
        agam_mutex_unlock(&g_ini_lock);
        return;
    }

    while (fgets(line, sizeof(line), f)) {
        char *comment = NULL;
        char *eq;
        {
            /* komentar hanya jika ; atau # ada di awal baris atau didahului spasi/tab,
               agar password/CSP yang mengandung ; atau # tidak terpotong */
            char *q;
            for (q = line; *q; q++) {
                if ((*q == ';' || *q == '#') && (q == line || q[-1] == ' ' || q[-1] == '\t')) { comment = q; break; }
            }
        }
        if (comment) *comment = '\0';
        trim_inplace(line);
        if (line[0] == '\0' || line[0] == '[') continue;

        eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        trim_inplace(line);
        trim_inplace(eq + 1);

        if (strcmp(line, "port") == 0) {
            int p = atoi(eq + 1);
            if (p > 0 && p <= 65535) g_ini.port = p;
        } else if (strcmp(line, "session_ttl_sec") == 0) {
            int ttl = atoi(eq + 1);
            if (ttl >= 60) g_ini.session_ttl_sec = ttl;
        } else if (strcmp(line, "upload_max_kb") == 0) {
            int v = atoi(eq + 1);
            if (v > 0) g_ini.upload_max_kb = v;
        } else if (strcmp(line, "upload_video_max_kb") == 0) {
            int v = atoi(eq + 1);
            if (v > 0) g_ini.upload_video_max_kb = v;
        } else if (strcmp(line, "upload_allowed_ext") == 0) {
            if (eq[1] != '\0') snprintf(g_ini.upload_allowed_ext, sizeof(g_ini.upload_allowed_ext), "%s", eq + 1);
        } else if (strcmp(line, "upload_dir") == 0) {
            if (eq[1] != '\0' && strstr(eq + 1, "..") == NULL) snprintf(g_ini.upload_dir, sizeof(g_ini.upload_dir), "%s", eq + 1);
        } else if (strcmp(line, "max_script_kb") == 0) {
            int v = atoi(eq + 1);
            if (v > 0) g_ini.max_script_kb = v;
        } else if (strcmp(line, "max_req_kb") == 0) {
            int v = atoi(eq + 1);
            if (v >= 16 && v <= 131072) g_ini.max_req_kb = v;
        } else if (strcmp(line, "max_html_kb") == 0) {
            int v = atoi(eq + 1);
            if (v >= 16 && v <= 131072) g_ini.max_html_kb = v;
        } else if (strcmp(line, "max_url_resp_kb") == 0) {
            int v = atoi(eq + 1);
            if (v >= 16 && v <= 16384) g_ini.max_url_resp_kb = v;
        } else if (strcmp(line, "sse_send_cap_kb") == 0) {
            int v = atoi(eq + 1);
            if (v >= 16 && v <= 2048) g_ini.sse_send_cap_kb = v;
        } else if (strcmp(line, "sse_max_msg_kb") == 0) {
            int v = atoi(eq + 1);
            if (v >= 4 && v <= 1024) g_ini.sse_max_msg_kb = v;
        } else if (strcmp(line, "db_busy_timeout_ms") == 0) {
            int v = atoi(eq + 1);
            if (v >= 500 && v <= 60000) g_ini.db_busy_timeout_ms = v;
        } else if (strcmp(line, "debug_error") == 0) {
            g_ini.debug_error = (atoi(eq + 1) != 0) ? 1 : 0;
        } else if (strcmp(line, "cron_aktif") == 0) {
            g_ini.cron_aktif = (atoi(eq + 1) != 0) ? 1 : 0;
        } else if (strcmp(line, "cron_jam") == 0) {
            int h = atoi(eq + 1);
            if (h >= 0 && h <= 23) g_ini.cron_jam = h;
        } else if (strcmp(line, "cron_menit") == 0) {
            int m = atoi(eq + 1);
            if (m >= 0 && m <= 59) g_ini.cron_menit = m;
        } else if (strcmp(line, "exec_aktif") == 0) {
            g_ini.exec_aktif = (atoi(eq + 1) == 1) ? 1 : 0;
        } else if (strcmp(line, "exec_web") == 0) {
            g_ini.exec_web = (atoi(eq + 1) == 1) ? 1 : 0;
        } else if (strcmp(line, "trust_proxy") == 0) {
            g_ini.trust_proxy = (atoi(eq + 1) == 1) ? 1 : 0;
        } else if (strcmp(line, "ws_wajib_login") == 0) {
            g_ini.ws_wajib_login = (atoi(eq + 1) != 0) ? 1 : 0;
        } else if (strcmp(line, "kompresi") == 0) {
            int v = atoi(eq + 1);
            if (v >= 0 && v <= 2) g_ini.kompresi = v;
        } else if (strcmp(line, "ws_aktif") == 0) {
            g_ini.ws_aktif = (atoi(eq + 1) == 1) ? 1 : 0;
        } else if (strcmp(line, "backup_aktif") == 0) {
            g_ini.backup_aktif = (atoi(eq + 1) == 1) ? 1 : 0;
        } else if (strcmp(line, "backup_jam") == 0) {
            int v = atoi(eq + 1);
            if (v >= 0 && v <= 23) g_ini.backup_jam = v;
        } else if (strcmp(line, "backup_menit") == 0) {
            int v = atoi(eq + 1);
            if (v >= 0 && v <= 59) g_ini.backup_menit = v;
        } else if (strcmp(line, "backup_simpan_hari") == 0) {
            int v = atoi(eq + 1);
            if (v >= 1 && v <= 3650) g_ini.backup_simpan_hari = v;
        } else if (strcmp(line, "backup_db") == 0) {
            snprintf(g_ini.backup_db, sizeof(g_ini.backup_db), "%s", eq + 1);
        } else if (strcmp(line, "backup_dir") == 0) {
            if (eq[1]) snprintf(g_ini.backup_dir, sizeof(g_ini.backup_dir), "%s", eq + 1);
        } else if (strcmp(line, "sintaks_ketat") == 0) {
            {
                int v = atoi(eq + 1);
                g_ini.sintaks_ketat = (v >= 0 && v <= 2) ? v : 1;
            }
        } else if (strcmp(line, "sync_aktif") == 0) {
            g_ini.sync_aktif = (atoi(eq + 1) == 1) ? 1 : 0;
        } else if (strcmp(line, "sync_menit") == 0) {
            int v = atoi(eq + 1);
            if (v >= 1 && v <= 1440) g_ini.sync_menit = v;
        } else if (strcmp(line, "sync_db") == 0) {
            snprintf(g_ini.sync_db, sizeof(g_ini.sync_db), "%s", eq + 1);
        } else if (strcmp(line, "sync_tabel") == 0) {
            snprintf(g_ini.sync_tabel, sizeof(g_ini.sync_tabel), "%s", eq + 1);
        } else if (strcmp(line, "sync_url") == 0) {
            snprintf(g_ini.sync_url, sizeof(g_ini.sync_url), "%s", eq + 1);
        } else if (strcmp(line, "sync_token") == 0) {
            snprintf(g_ini.sync_token, sizeof(g_ini.sync_token), "%s", eq + 1);
        } else if (strcmp(line, "master_url") == 0) {
            snprintf(g_ini.master_url, sizeof(g_ini.master_url), "%s", eq + 1);
        } else if (strcmp(line, "master_tabel") == 0) {
            snprintf(g_ini.master_tabel, sizeof(g_ini.master_tabel), "%s", eq + 1);
        } else if (strcmp(line, "redis_host") == 0) {
            snprintf(g_ini.redis_host, sizeof(g_ini.redis_host), "%s", eq + 1);
        } else if (strcmp(line, "redis_password") == 0) {
            snprintf(g_ini.redis_password, sizeof(g_ini.redis_password), "%s", eq + 1);
        } else if (strcmp(line, "redis_port") == 0) {
            int v = atoi(eq + 1);
            if (v > 0 && v <= 65535) g_ini.redis_port = v;
        } else if (strcmp(line, "cron_script") == 0) {
            if (eq[1] != '\0' && strstr(eq + 1, "..") == NULL)
                snprintf(g_ini.cron_script, sizeof(g_ini.cron_script), "%s", eq + 1);
        } else if (strcmp(line, "ssl_enable") == 0) {
            g_ini.ssl_enable = (atoi(eq + 1) != 0) ? 1 : 0;
        } else if (strcmp(line, "ssl_cert") == 0) {
            if (eq[1] != '\0' && strstr(eq + 1, "..") == NULL)
                snprintf(g_ini.ssl_cert, sizeof(g_ini.ssl_cert), "%s", eq + 1);
        } else if (strcmp(line, "ssl_key") == 0) {
            if (eq[1] != '\0' && strstr(eq + 1, "..") == NULL)
                snprintf(g_ini.ssl_key, sizeof(g_ini.ssl_key), "%s", eq + 1);
        } else if (strcmp(line, "mysql_host") == 0) {
            if (eq[1] != '\0') snprintf(g_ini.mysql_host, sizeof(g_ini.mysql_host), "%s", eq + 1);
        } else if (strcmp(line, "mysql_port") == 0) {
            int mp = atoi(eq + 1);
            if (mp > 0 && mp <= 65535) g_ini.mysql_port = mp;
        } else if (strcmp(line, "mysql_user") == 0) {
            snprintf(g_ini.mysql_user, sizeof(g_ini.mysql_user), "%s", eq + 1);
        } else if (strcmp(line, "mysql_pass") == 0) {
            snprintf(g_ini.mysql_pass, sizeof(g_ini.mysql_pass), "%s", eq + 1);
        } else if (strcmp(line, "mysql_db") == 0) {
            snprintf(g_ini.mysql_db, sizeof(g_ini.mysql_db), "%s", eq + 1);
        } else if (strcmp(line, "analitik_max_baris") == 0) {
            int rows = atoi(eq + 1);
            if (rows > 0 && rows <= 100000) g_ini.analitik_max_baris = rows;
        } else if (strcmp(line, "ai_provider") == 0 || strcmp(line, "llm_provider") == 0) {
            if (eq[1] != '\0') snprintf(g_ini.ai_provider, sizeof(g_ini.ai_provider), "%s", eq + 1);
        } else if (strcmp(line, "ai_endpoint") == 0 || strcmp(line, "llm_endpoint") == 0) {
            if (eq[1] != '\0') snprintf(g_ini.ai_endpoint, sizeof(g_ini.ai_endpoint), "%s", eq + 1);
        } else if (strcmp(line, "ai_model") == 0 || strcmp(line, "llm_model") == 0) {
            if (eq[1] != '\0') snprintf(g_ini.ai_model, sizeof(g_ini.ai_model), "%s", eq + 1);
        } else if (strcmp(line, "ai_api_key") == 0 || strcmp(line, "llm_api_key") == 0) {
            snprintf(g_ini.ai_api_key, sizeof(g_ini.ai_api_key), "%s", eq + 1);
        } else if (strcmp(line, "ai_timeout_ms") == 0 || strcmp(line, "llm_timeout_ms") == 0) {
            int t = atoi(eq + 1);
            if (t >= 1000 && t <= 120000) g_ini.ai_timeout_ms = t;
        } else if (strcmp(line, "cors_allowed_origins") == 0) {
            snprintf(g_ini.cors_allowed_origins, sizeof(g_ini.cors_allowed_origins), "%s", eq + 1);
        } else if (strcmp(line, "max_new_sessions_per_min") == 0) {
            int v = atoi(eq + 1);
            if (v >= 0 && v <= 100000) g_ini.max_new_sessions_per_min = v;
        } else if (strcmp(line, "pbkdf2_iterations") == 0) {
            int v = atoi(eq + 1);
            if (v >= 10000 && v <= 5000000) g_ini.pbkdf2_iterations = v;
        } else if (strcmp(line, "max_workers") == 0) {
            int v = atoi(eq + 1);
            if (v >= 8 && v <= AGAM_MAX_WORKERS) g_ini.max_workers = v;
        } else if (strcmp(line, "max_conn_per_ip") == 0) {
            int v = atoi(eq + 1);
            if (v >= 0 && v <= 100000) g_ini.max_conn_per_ip = v;
        } else if (strcmp(line, "header_timeout_ms") == 0) {
            int v = atoi(eq + 1);
            if (v >= 1000 && v <= 60000) g_ini.header_timeout_ms = v;
        } else if (strcmp(line, "request_timeout_ms") == 0) {
            int v = atoi(eq + 1);
            if (v >= 5000 && v <= 600000) g_ini.request_timeout_ms = v;
        } else if (strcmp(line, "url_allow_private") == 0) {
            g_ini.url_allow_private = (atoi(eq + 1) != 0) ? 1 : 0;
        } else if (strcmp(line, "sse_allow_log_channel") == 0) {
            g_ini.sse_allow_log_channel = (atoi(eq + 1) != 0) ? 1 : 0;
        } else if (strcmp(line, "bind_address") == 0) {
            if (eq[1] != '\0') snprintf(g_ini.bind_address, sizeof(g_ini.bind_address), "%s", eq + 1);
        } else if (strcmp(line, "csp") == 0) {
            snprintf(g_ini.csp, sizeof(g_ini.csp), "%s", eq + 1);
        }
    }
    fclose(f);
    if (out_cfg) *out_cfg = g_ini;
    agam_mutex_unlock(&g_ini_lock);
}

void agam_get_config_snapshot(AgamIniConfig *out_cfg) {
    static int s_ini_loaded = 0;
    int need_reload = 0;
#ifdef _WIN32
    static FILETIME s_last_wt = {0, 0};
    static DWORD s_last_sz_lo = 0;
    static DWORD s_last_sz_hi = 0;
    WIN32_FILE_ATTRIBUTE_DATA fad;
#else
    static time_t s_last_mtime = 0;
    static off_t s_last_size = 0;
    struct stat st;
#endif

    if (!out_cfg) return;

    agam_mutex_lock(&g_ini_lock);
    if (!s_ini_loaded) {
        need_reload = 1;
    } else {
#ifdef _WIN32
        if (GetFileAttributesExA(AGAM_INI_FILE, GetFileExInfoStandard, &fad)) {
            if (fad.ftLastWriteTime.dwLowDateTime != s_last_wt.dwLowDateTime ||
                fad.ftLastWriteTime.dwHighDateTime != s_last_wt.dwHighDateTime ||
                fad.nFileSizeLow != s_last_sz_lo ||
                fad.nFileSizeHigh != s_last_sz_hi) {
                need_reload = 1;
            }
        }
#else
        if (stat(AGAM_INI_FILE, &st) == 0) {
            if (st.st_mtime != s_last_mtime || st.st_size != s_last_size) {
                need_reload = 1;
            }
        }
#endif
    }
    agam_mutex_unlock(&g_ini_lock);

    if (need_reload) {
        muat_konfigurasi_ini(AGAM_INI_FILE, out_cfg);
        agam_mutex_lock(&g_ini_lock);
#ifdef _WIN32
        if (GetFileAttributesExA(AGAM_INI_FILE, GetFileExInfoStandard, &fad)) {
            s_last_wt = fad.ftLastWriteTime;
            s_last_sz_lo = fad.nFileSizeLow;
            s_last_sz_hi = fad.nFileSizeHigh;
        }
#else
        if (stat(AGAM_INI_FILE, &st) == 0) {
            s_last_mtime = st.st_mtime;
            s_last_size = st.st_size;
        }
#endif
        s_ini_loaded = 1;
        agam_mutex_unlock(&g_ini_lock);
        return;
    }

    agam_mutex_lock(&g_ini_lock);
    *out_cfg = g_ini;
    agam_mutex_unlock(&g_ini_lock);
}

/* --- PATH TRAVERSAL & HANDLE/SYMLINK REPARSE GUARD --- */
int path_aman_di_dalam_root(const char *rel_or_subpath, const char *subdir_opt, char *resolved_out, size_t cap) {
    char base_dir[AGAM_MAX_PATH];
    char candidate[AGAM_MAX_PATH];
    char norm_base[AGAM_MAX_PATH];
    char norm_target[AGAM_MAX_PATH];
    size_t blen;

    if (!rel_or_subpath || rel_or_subpath[0] == '\0') return 0;
    if (strstr(rel_or_subpath, "..") != NULL) return 0;
    if (strchr(rel_or_subpath, ':') != NULL) return 0;

#ifdef _WIN32
    {
        HANDLE hFile;
        DWORD flen;
        if (!GetCurrentDirectoryA(AGAM_MAX_PATH, base_dir)) return 0;
        if (subdir_opt && subdir_opt[0] != '\0') {
            snprintf(candidate, sizeof(candidate), "%s\\%s\\%s", base_dir, subdir_opt, rel_or_subpath);
            snprintf(norm_base, sizeof(norm_base), "%s\\%s", base_dir, subdir_opt);
        } else {
            snprintf(candidate, sizeof(candidate), "%s\\%s", base_dir, rel_or_subpath);
            snprintf(norm_base, sizeof(norm_base), "%s", base_dir);
        }

        if (GetFullPathNameA(norm_base, AGAM_MAX_PATH, norm_base, NULL) == 0) return 0;
        if (GetFullPathNameA(candidate, AGAM_MAX_PATH, norm_target, NULL) == 0) return 0;

        blen = strlen(norm_base);
        if (blen > 0 && norm_base[blen - 1] != '\\') {
            norm_base[blen++] = '\\';
            norm_base[blen] = '\0';
        }
        if (agam_strnicmp(norm_target, norm_base, blen) != 0) return 0;

        hFile = CreateFileA(norm_target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE) {
            char final_path[AGAM_MAX_PATH];
            flen = GetFinalPathNameByHandleA(hFile, final_path, AGAM_MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
            CloseHandle(hFile);
            if (flen > 0 && flen < AGAM_MAX_PATH) {
                const char *fp = final_path;
                if (strncmp(fp, "\\\\?\\", 4) == 0) fp += 4;
                if (agam_strnicmp(fp, norm_base, blen) != 0) return 0;
                snprintf(norm_target, sizeof(norm_target), "%s", fp);
            }
        }
    }
#else
    {
        char real_base[PATH_MAX];
        char real_target[PATH_MAX];
        if (!getcwd(base_dir, sizeof(base_dir))) return 0;
        if (subdir_opt && subdir_opt[0] != '\0') {
            snprintf(norm_base, sizeof(norm_base), "%s/%s", base_dir, subdir_opt);
            snprintf(candidate, sizeof(candidate), "%s/%s/%s", base_dir, subdir_opt, rel_or_subpath);
        } else {
            snprintf(norm_base, sizeof(norm_base), "%s", base_dir);
            snprintf(candidate, sizeof(candidate), "%s/%s", base_dir, rel_or_subpath);
        }

        if (!realpath(norm_base, real_base)) {
            if (subdir_opt && subdir_opt[0] != '\0') {
                agam_mkdir(norm_base);
            }
            if (!realpath(norm_base, real_base)) return 0;
        }

        if (realpath(candidate, real_target) != NULL) {
            blen = strlen(real_base);
            if (strncmp(real_target, real_base, blen) != 0) return 0;
            if (real_target[blen] != '\0' && real_target[blen] != '/') return 0;
            snprintf(norm_target, sizeof(norm_target), "%s", real_target);
        } else {
            char parent_buf[PATH_MAX];
            char real_parent[PATH_MAX];
            char *slash;
            snprintf(parent_buf, sizeof(parent_buf), "%s", candidate);
            slash = strrchr(parent_buf, '/');
            if (slash) {
                *slash = '\0';
                if (!realpath(parent_buf, real_parent)) return 0;
                blen = strlen(real_base);
                if (strncmp(real_parent, real_base, blen) != 0) return 0;
                if (real_parent[blen] != '\0' && real_parent[blen] != '/') return 0;
                snprintf(norm_target, sizeof(norm_target), "%s/%s", real_parent, slash + 1);
            } else {
                snprintf(norm_target, sizeof(norm_target), "%s", candidate);
            }
        }
    }
#endif

    if (resolved_out && cap > 0) {
        snprintf(resolved_out, cap, "%s", norm_target);
    }
    return 1;
}


/* --- HELPER FILE & DIREKTORI LINTAS-PLATFORM --- */
int agam_file_sig(const char *path, uint64_t *out_size, uint64_t *out_mtime) {
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!path || !GetFileAttributesExA(path, GetFileExInfoStandard, &fad)) return 0;
    if (out_size) *out_size = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    if (out_mtime) *out_mtime = ((uint64_t)fad.ftLastWriteTime.dwHighDateTime << 32) | fad.ftLastWriteTime.dwLowDateTime;
    return 1;
#else
    struct stat st;
    if (!path || stat(path, &st) != 0) return 0;
    if (out_size) *out_size = (uint64_t)st.st_size;
    if (out_mtime) *out_mtime = (uint64_t)st.st_mtim.tv_sec * 1000000000ULL + (uint64_t)st.st_mtim.tv_nsec;
    return 1;
#endif
}

int agam_getcwd(char *buf, size_t cap) {
    if (!buf || cap == 0) return 0;
#ifdef _WIN32
    return GetCurrentDirectoryA((DWORD)cap, buf) != 0;
#else
    return getcwd(buf, cap) != NULL;
#endif
}

struct AgamDir {
#ifdef _WIN32
    HANDLE h;
    WIN32_FIND_DATAA wfd;
    int first;
#else
    DIR *d;
    char path[AGAM_MAX_PATH];
#endif
};

AgamDir *agam_dir_open(const char *path) {
    AgamDir *d = (AgamDir *)calloc(1, sizeof(AgamDir));
    if (!d) return NULL;
#ifdef _WIN32
    {
        char pat[AGAM_MAX_PATH];
        snprintf(pat, sizeof(pat), "%s\\*", path);
        d->h = FindFirstFileA(pat, &d->wfd);
        if (d->h == INVALID_HANDLE_VALUE) { free(d); return NULL; }
        d->first = 1;
    }
#else
    d->d = opendir(path);
    if (!d->d) { free(d); return NULL; }
    snprintf(d->path, sizeof(d->path), "%s", path);
#endif
    return d;
}

int agam_dir_next(AgamDir *d, char *name, size_t cap, int *is_dir, int *is_link) {
    if (!d || !name || cap == 0) return 0;
#ifdef _WIN32
    if (d->first) d->first = 0;
    else if (!FindNextFileA(d->h, &d->wfd)) return 0;
    snprintf(name, cap, "%s", d->wfd.cFileName);
    if (is_dir) *is_dir = (d->wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
    if (is_link) *is_link = (d->wfd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ? 1 : 0;
    return 1;
#else
    {
        struct dirent *e = readdir(d->d);
        struct stat st;
        char full[AGAM_MAX_PATH * 2];
        if (!e) return 0;
        snprintf(name, cap, "%s", e->d_name);
        snprintf(full, sizeof(full), "%s/%s", d->path, e->d_name);
        if (is_dir) *is_dir = 0;
        if (is_link) *is_link = 0;
        if (lstat(full, &st) == 0) {
            if (is_link && S_ISLNK(st.st_mode)) *is_link = 1;
            if (is_dir && S_ISDIR(st.st_mode)) *is_dir = 1;
        }
        return 1;
    }
#endif
}

void agam_dir_close(AgamDir *d) {
    if (!d) return;
#ifdef _WIN32
    FindClose(d->h);
#else
    closedir(d->d);
#endif
    free(d);
}

int agam_thread_spawn_detached(AgamThreadRet (AGAM_THREAD_CALL *fn)(AgamThreadArg), AgamThreadArg arg) {
#ifdef _WIN32
    HANDLE th = CreateThread(NULL, 2u * 1024u * 1024u, fn, arg, 0x00010000u /* STACK_SIZE_PARAM_IS_A_RESERVATION */, NULL); /* 2 MB, sama dengan Linux */
    if (!th) return 0;
    CloseHandle(th);
    return 1;
#else
    pthread_t th;
    pthread_attr_t attr;
    int rc;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 2u * 1024u * 1024u); /* 2 MB: cukup untuk VM, hemat memori saat ratusan thread */
    rc = pthread_create(&th, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc == 0;
#endif
}

int agam_set_nonblocking(AgamSocket s) {
#ifdef _WIN32
    u_long nb = 1;
    return ioctlsocket(s, FIONBIO, &nb) == 0;
#else
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0) return 0;
    return fcntl(s, F_SETFL, fl | O_NONBLOCK) == 0;
#endif
}

void agam_set_socket_timeouts_ms(AgamSocket s, unsigned int ms) {
#ifdef _WIN32
    DWORD t = (DWORD)ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof(t));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof(t));
#else
    struct timeval tv;
    tv.tv_sec = (time_t)(ms / 1000U);
    tv.tv_usec = (suseconds_t)((ms % 1000U) * 1000U);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}


/* --- PEMBATAS LAJU (rate limit) dalam memori, jendela tetap --- */
#define AGAM_RL_SLOTS 8192
#define AGAM_RL_PROBE 16
typedef struct {
    char key[96];
    int used;
    int count;
    int window_ms;
    uint64_t win_start_ms;
} AgamRlSlot;
static AgamRlSlot g_rl[AGAM_RL_SLOTS];
static AgamMutex g_rl_lock;

void agam_rate_limit_init(void) {
    agam_mutex_init(&g_rl_lock);
}

int agam_rate_limit_hit(const char *key, int max_hits, int window_sec) {
    uint64_t now = (uint64_t)agam_tick_ms();
    uint32_t h = 2166136261u;
    int p, found = -1, freeslot = -1, oldest = -1, allowed;
    const char *k = (key && key[0]) ? key : "-";
    char kc[96];
    AgamRlSlot *s;

    if (max_hits < 1) max_hits = 1;
    if (max_hits > 1000000) max_hits = 1000000;
    if (window_sec < 1) window_sec = 1;
    if (window_sec > 86400) window_sec = 86400;
    snprintf(kc, sizeof(kc), "%s", k);
    {
        const unsigned char *u;
        for (u = (const unsigned char *)kc; *u; u++) { h ^= *u; h *= 16777619u; }
    }

    agam_mutex_lock(&g_rl_lock);
    for (p = 0; p < AGAM_RL_PROBE; p++) {
        int idx = (int)((h + (uint32_t)p) % AGAM_RL_SLOTS);
        s = &g_rl[idx];
        if (s->used && strcmp(s->key, kc) == 0) { found = idx; break; }
        if (!s->used || (now - s->win_start_ms) > (uint64_t)s->window_ms) {
            if (freeslot < 0) freeslot = idx;
        }
        if (s->used && (oldest < 0 || s->win_start_ms < g_rl[oldest].win_start_ms)) oldest = idx;
    }
    if (found >= 0) {
        s = &g_rl[found];
        if ((now - s->win_start_ms) > (uint64_t)window_sec * 1000ULL) {
            s->count = 0;
            s->win_start_ms = now;
        }
        s->window_ms = window_sec * 1000;
        s->count++;
        allowed = (s->count <= max_hits);
    } else {
        int idx = (freeslot >= 0) ? freeslot : ((oldest >= 0) ? oldest : (int)(h % AGAM_RL_SLOTS));
        s = &g_rl[idx];
        memset(s, 0, sizeof(*s));
        snprintf(s->key, sizeof(s->key), "%s", kc);
        s->used = 1;
        s->count = 1;
        s->window_ms = window_sec * 1000;
        s->win_start_ms = now;
        allowed = 1;
    }
    agam_mutex_unlock(&g_rl_lock);
    return allowed;
}

int agam_is_regular_file(const char *path) {
#ifdef _WIN32
    DWORD a;
    if (!path) return 0;
    a = GetFileAttributesA(path);
    return (a != INVALID_FILE_ATTRIBUTES) && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    if (!path || stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) ? 1 : 0;
#endif
}
