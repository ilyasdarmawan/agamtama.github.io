#include <time.h>
#include <math.h>
#include <errno.h>
#include <ctype.h>
#include "agam_exec.h"
#include "agam_vm.h"
#include <limits.h>
#include "agam_crypto_sess.h"
#include "agam_http_net.h"
#include "agam_db.h"
#include "agam_ai_analitik.h"
#include "agam_smtp.h"
#include "agam_ws.h"

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
#else
    #include <unistd.h>
    #include <dirent.h>
    #include <sys/stat.h>
#endif

#ifndef AGAM_DEFAULT_MAX_INSTRUCTIONS
    #define AGAM_DEFAULT_MAX_INSTRUCTIONS 50000000ULL
#endif
#ifndef AGAM_DEFAULT_SCRIPT_TIMEOUT_MS
    #define AGAM_DEFAULT_SCRIPT_TIMEOUT_MS 10000ULL
#endif
#ifndef AGAM_DEFAULT_REQ_MEM_BYTES
    #define AGAM_DEFAULT_REQ_MEM_BYTES (64ULL * 1024ULL * 1024ULL)
#endif
#ifndef AGAM_GUARD_CTX_SLOTS
    #define AGAM_GUARD_CTX_SLOTS 512
#endif

typedef struct {
    const AgamContext *ctx;
    AgamExecGuard guard;
    int in_use;
} AgamCtxGuardSlot;

static AgamCtxGuardSlot g_ctx_guards[AGAM_GUARD_CTX_SLOTS];
static AgamMutex g_guard_lock;
static volatile long g_guard_lock_inited = 0;

static void agam_guard_ensure_lock(void) {
    if (agam_atomic_inc32(&g_guard_lock_inited) == 1) {
        agam_mutex_init(&g_guard_lock);
    }
}

static uint64_t agam_vm_monotonic_ms(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq = {0};
    LARGE_INTEGER counter;
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    return (uint64_t)((counter.QuadPart * 1000ULL) / (uint64_t)freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

static void agam_guard_init_ex(AgamExecGuard *g, uint64_t max_instructions, uint64_t timeout_ms, uint64_t max_mem_bytes) {
    if (!g) return;
    memset(g, 0, sizeof(*g));
    g->max_instructions = max_instructions;
    g->check_mask = 1023ULL;
    g->max_mem_bytes = max_mem_bytes;
    g->deadline_ms = (timeout_ms > 0) ? (agam_vm_monotonic_ms() + timeout_ms) : 0;
    g->active = 1;
}

static AgamExecGuard *agam_guard_acquire_request(
    const AgamContext *ctx,
    uint64_t max_instructions,
    uint64_t timeout_ms,
    uint64_t max_mem_bytes,
    int *is_owner
) {
    int i, free_idx = -1;
    agam_guard_ensure_lock();
    agam_mutex_lock(&g_guard_lock);
    for (i = 0; i < AGAM_GUARD_CTX_SLOTS; i++) {
        if (g_ctx_guards[i].in_use && g_ctx_guards[i].ctx == ctx) {
            if (is_owner) *is_owner = 0;
            agam_mutex_unlock(&g_guard_lock);
            return &g_ctx_guards[i].guard;
        }
        if (free_idx < 0 && !g_ctx_guards[i].in_use) {
            free_idx = i;
        }
    }
    if (free_idx < 0) free_idx = 0;
    g_ctx_guards[free_idx].ctx = ctx;
    g_ctx_guards[free_idx].in_use = 1;
    agam_guard_init_ex(&g_ctx_guards[free_idx].guard, max_instructions, timeout_ms, max_mem_bytes);
    if (is_owner) *is_owner = 1;
    agam_mutex_unlock(&g_guard_lock);
    return &g_ctx_guards[free_idx].guard;
}

static AgamExecGuard *agam_guard_lookup_request(const AgamContext *ctx) {
    int i;
    if (!ctx) return NULL;
    agam_guard_ensure_lock();
    agam_mutex_lock(&g_guard_lock);
    for (i = 0; i < AGAM_GUARD_CTX_SLOTS; i++) {
        if (g_ctx_guards[i].in_use && g_ctx_guards[i].ctx == ctx) {
            AgamExecGuard *g = &g_ctx_guards[i].guard;
            agam_mutex_unlock(&g_guard_lock);
            return g;
        }
    }
    agam_mutex_unlock(&g_guard_lock);
    return NULL;
}

static void agam_guard_release_request(const AgamContext *ctx) {
    int i;
    if (!ctx) return;
    agam_guard_ensure_lock();
    agam_mutex_lock(&g_guard_lock);
    for (i = 0; i < AGAM_GUARD_CTX_SLOTS; i++) {
        if (g_ctx_guards[i].in_use && g_ctx_guards[i].ctx == ctx) {
            g_ctx_guards[i].in_use = 0;
            g_ctx_guards[i].ctx = NULL;
            memset(&g_ctx_guards[i].guard, 0, sizeof(AgamExecGuard));
            break;
        }
    }
    agam_mutex_unlock(&g_guard_lock);
}

static int agam_guard_check_deadline_now(AgamExecGuard *g) {
    if (!g || !g->active) return 0;
    if (g->abort_flag) {
        if (g->exceeded_mem) return -3;
        if (g->exceeded_steps) return -1;
        g->timed_out = 1;
        return -2;
    }
    if (g->deadline_ms > 0 && agam_vm_monotonic_ms() >= g->deadline_ms) {
        g->timed_out = 1;
        g->abort_flag = 1;
        return -2;
    }
    return 0;
}

static int agam_guard_charge_mem(AgamExecGuard *g, size_t bytes) {
    if (!g || !g->active || g->max_mem_bytes == 0) return 0;
    if ((uint64_t)bytes > g->max_mem_bytes || g->mem_used_bytes > g->max_mem_bytes - (uint64_t)bytes) {
        g->exceeded_mem = 1;
        g->abort_flag = 1;
        return -3;
    }
    g->mem_used_bytes += (uint64_t)bytes;
    return 0;
}

static int agam_guard_tick(AgamExecGuard *g) {
    if (!g || !g->active) return 0;
    if (g->abort_flag) {
        if (g->exceeded_mem) return -3;
        if (g->exceeded_steps) return -1;
        g->timed_out = 1;
        return -2;
    }
    g->instruction_count++;
    if (g->max_instructions > 0 && g->instruction_count > g->max_instructions) {
        g->exceeded_steps = 1;
        g->abort_flag = 1;
        return -1;
    }
    if (g->deadline_ms > 0 && (g->instruction_count & g->check_mask) == 0) {
        if (agam_vm_monotonic_ms() >= g->deadline_ms) {
            g->timed_out = 1;
            g->abort_flag = 1;
            return -2;
        }
    }
    return 0;
}

static int agam_vm_apply_guard_err(AgamContext *ctx, const AgamChunk *ch, int ln, int guard_rc) {
    if (guard_rc == 0) return 0;
    if (guard_rc == -3) {
        ctx->http_status = 507;
        set_script_error_ex(ctx, ch ? ch->filename : ctx->current_file, ln,
            "batas memori per request terlampaui",
            "kurangi penggabungan string di dalam loop atau pecah proses");
    } else if (guard_rc == -1) {
        ctx->http_status = 504;
        set_script_error_ex(ctx, ch ? ch->filename : ctx->current_file, ln,
            "batas jumlah instruksi VM terlampaui",
            "periksa loop atau rekursi pada skrip .agam");
    } else {
        ctx->http_status = 504;
        set_script_error_ex(ctx, ch ? ch->filename : ctx->current_file, ln,
            "batas waktu (deadline) eksekusi skrip terlampaui",
            "optimalkan panggilan API/database atau naikkan request_timeout_ms");
    }
    return 1;
}

static uint64_t agam_resolve_req_mem_limit(void) {
    uint64_t max_mem = AGAM_DEFAULT_REQ_MEM_BYTES;
    const char *env_mem = getenv("AGAM_MAX_REQ_MEM_BYTES");
    if (env_mem && env_mem[0]) {
        unsigned long long parsed = strtoull(env_mem, NULL, 10);
        if (parsed >= (1ULL * 1024ULL * 1024ULL)) {
            max_mem = (uint64_t)parsed;
        }
    }
    return max_mem;
}

/* --- EKSEKUSI BYTECODE VM & FUNGSI BAWAAN --- */
static Symbol *find_symbol_in_frame(SymbolTable *st, const char *name, int call_depth) {
    int i;
    if (!st || !name) return NULL;
    for (i = st->count - 1; i >= 0; i--) {
        if (st->items[i].active &&
            st->items[i].call_depth == call_depth &&
            strcmp(st->items[i].name, name) == 0) {
            return &st->items[i];
        }
    }
    return NULL;
}

static Symbol *find_symbol_mut(SymbolTable *st, const char *name) {
    Symbol *local_hit;
    if (!st || !name) return NULL;
    local_hit = find_symbol_in_frame(st, name, st->current_call_depth);
    if (local_hit) return local_hit;
    if (st->current_call_depth > 0) {
        return find_symbol_in_frame(st, name, 0);
    }
    return NULL;
}

static Symbol *ensure_symbol_in_frame(AgamContext *ctx, SymbolTable *st, const char *name, int is_mut, int max_len, int scope_depth, int call_depth, int force_new_local, int line) {
    Symbol *s = force_new_local
        ? find_symbol_in_frame(st, name, call_depth)
        : find_symbol_mut(st, name);
    if (s) return s;
    if (st->count >= AGAM_MAX_SYMBOLS) {
        set_script_error_ex(ctx, ctx->current_file, line,
            "batas maksimum simbol / kedalaman rekursi tercapai",
            "periksa kondisi berhenti (base case) pada fungsi rekursif");
        return NULL;
    }
    s = &st->items[st->count++];
    memset(s, 0, sizeof(*s));
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->is_mutable = is_mut;
    s->max_len = (max_len > 0 && max_len < 65535) ? max_len : 0;
    s->scope_depth = scope_depth;
    s->call_depth = call_depth;
    s->active = 1;
    s->val = val_new_nil(&ctx->arena);
    return s;
}

static Symbol *ensure_symbol(AgamContext *ctx, SymbolTable *st, const char *name, int is_mut, int max_len, int scope_depth, int line) {
    return ensure_symbol_in_frame(ctx, st, name, is_mut, max_len, scope_depth, st ? st->current_call_depth : 0, 0, line);
}

static int sumber_butuh_session(const char *src) {
    static const char *kunci[] = { "session", "csrf", "logout", NULL };
    const char *p;
    int k;
    if (!src) return 0;
    for (k = 0; kunci[k]; k++) {
        size_t kl = strlen(kunci[k]);
        for (p = src; *p; p++) {
            if ((*p | 0x20) == kunci[k][0] && agam_strnicmp(p, kunci[k], kl) == 0) return 1;
        }
    }
    return 0;
}

static void sync_csrf_symbol(AgamContext *ctx, SymbolTable *symtab) {
    Symbol *sym_csrf;
    if (!ctx || !symtab) return;
    sym_csrf = find_symbol_in_frame(symtab, "csrf_token", 0);
    if (sym_csrf && sym_csrf->active) {
        sym_csrf->val = val_new_str(&ctx->arena, ctx->csrf_token);
    }
}

static const char *val_to_sse_payload_arena(AgamArena *ar, const AgamValue *v) {
    if (!v) return "";
    if (v->kind == VAL_MAP || v->kind == VAL_LIST) {
        return val_to_json_arena(ar, v);
    }
    return val_to_cstr_arena(ar, v);
}

static int header_name_has_invalid_char(const char *s) {
    if (!s || !*s) return 1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c <= 32 || c >= 127 || c == ':') return 1;
    }
    return 0;
}

static void strip_crlf_copy(const char *in, char *out, size_t cap) {
    size_t o = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!in) return;
    for (size_t i = 0; in[i] && o + 1 < cap; i++) {
        if (in[i] == '\r' || in[i] == '\n') continue;
        out[o++] = in[i];
    }
    out[o] = '\0';
}

static void set_custom_http_header(AgamContext *ctx, const char *name, const char *val) {
    char clean_name[128];
    char clean_val[512];
    if (!ctx || !name || !val) return;
    strip_crlf_copy(name, clean_name, sizeof(clean_name));
    strip_crlf_copy(val, clean_val, sizeof(clean_val));
    while (clean_name[0] == ' ' || clean_name[0] == '\t') {
        memmove(clean_name, clean_name + 1, strlen(clean_name));
    }
    if (header_name_has_invalid_char(clean_name)) return;

    if (agam_stricmp(clean_name, "Content-Type") == 0) {
        snprintf(ctx->custom_content_type, sizeof(ctx->custom_content_type), "%s", clean_val);
        return;
    }

    {
        char prefix[140];
        char *existing = ctx->custom_headers;
        snprintf(prefix, sizeof(prefix), "%s:", clean_name);
        while (*existing) {
            char *eol = strstr(existing, "\r\n");
            size_t line_len = eol ? (size_t)(eol - existing) : strlen(existing);
            if (line_len >= strlen(prefix) && agam_strnicmp(existing, prefix, strlen(prefix)) == 0) {
                size_t rem_start = eol ? (size_t)((eol + 2) - ctx->custom_headers) : strlen(ctx->custom_headers);
                size_t rem_len = strlen(ctx->custom_headers + rem_start);
                memmove(existing, ctx->custom_headers + rem_start, rem_len + 1);
                continue;
            }
            if (!eol) break;
            existing = eol + 2;
        }
    }

    {
        char line[700];
        snprintf(line, sizeof(line), "%s: %s\r\n", clean_name, clean_val);
        append_str(ctx->custom_headers, sizeof(ctx->custom_headers), line);
    }
}

/* --- FITUR LOG FILE, FOLDER LISTING & LIVE TAIL SSE --- */
void sse_siarkan_event(const char *channel, const char *event_name, const char *pesan);
#define AGAM_LOG_DIR "logs"
#define AGAM_MAX_WATCHED_LOGS 64

static int log_path_aman(const char *rel_or_name, char *resolved_out, size_t cap) {
    char clean[256] = "";
    size_t i = 0, o = 0;
    const char *dot;

    if (!rel_or_name || rel_or_name[0] == '\0') return 0;
    while (rel_or_name[i] && o < sizeof(clean) - 1) {
        char ch = rel_or_name[i++];
        if (ch == '\\') ch = '/';
        clean[o++] = ch;
    }
    clean[o] = '\0';
    trim_inplace(clean);

    if (clean[0] == '/' || strstr(clean, "..") != NULL || strchr(clean, ':') != NULL) return 0;
    dot = strrchr(clean, '.');
    if (!dot || agam_stricmp(dot, ".log") != 0) return 0;

    if (strchr(clean, '/') == NULL) {
        return path_aman_di_dalam_root(clean, AGAM_LOG_DIR, resolved_out, cap);
    }
    return path_aman_di_dalam_root(clean, NULL, resolved_out, cap);
}

static int tulis_ke_file_log(const char *rel_or_name, const char *teks, int append_mode) {
    char resolved[AGAM_MAX_PATH];
    FILE *f;
    size_t tlen;
    if (!teks) teks = "";
    agam_mkdir(AGAM_LOG_DIR);
    if (!log_path_aman(rel_or_name, resolved, sizeof(resolved))) return 0;
    agam_mutex_lock(&g_log_lock);
    f = fopen(resolved, append_mode ? "ab" : "wb");
    if (!f) {
        agam_mutex_unlock(&g_log_lock);
        return 0;
    }
    tlen = strlen(teks);
    fwrite(teks, 1, tlen, f);
    if (tlen > 0 && teks[tlen - 1] != '\n') {
        fwrite("\n", 1, 1, f);
    }
    fclose(f);
    agam_mutex_unlock(&g_log_lock);
    return 1;
}

static AgamValue *daftar_file_log_arena(AgamArena *ar, const char *folder_opt) {
    AgamValue *lst = val_new_list(ar);
    char resolved_dir[AGAM_MAX_PATH];
    char name[256];
    int is_dir = 0, is_link = 0;
    AgamDir *dir;
    const char *target_rel = (folder_opt && folder_opt[0] != '\0') ? folder_opt : AGAM_LOG_DIR;

    if (!lst) return val_new_nil(ar);
    agam_mkdir(AGAM_LOG_DIR);
    if (!path_aman_di_dalam_root(target_rel, NULL, resolved_dir, sizeof(resolved_dir))) return lst;

    dir = agam_dir_open(resolved_dir);
    if (!dir) return lst;

    while (agam_dir_next(dir, name, sizeof(name), &is_dir, &is_link)) {
        const char *dot;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        if (is_dir || is_link) continue;
        dot = strrchr(name, '.');
        if (dot && agam_stricmp(dot, ".log") == 0) {
            char rel_item[320];
            if (agam_stricmp(target_rel, AGAM_LOG_DIR) == 0) {
                snprintf(rel_item, sizeof(rel_item), "%s", name);
            } else {
                snprintf(rel_item, sizeof(rel_item), "%s/%s", target_rel, name);
            }
            list_push(ar, lst, val_new_str(ar, rel_item));
        }
    }
    agam_dir_close(dir);
    return lst;
}

static char *baca_ekor_log_arena(AgamArena *ar, const char *rel_or_name, int max_lines) {
    char resolved[AGAM_MAX_PATH];
    FILE *f;
    long sz;
    size_t to_read;
    char *raw;
    const char *p, *end_p;
    int newlines = 0;

    if (max_lines <= 0 || max_lines > 2000) max_lines = 150;
    if (!log_path_aman(rel_or_name, resolved, sizeof(resolved))) {
        return arena_strdup(ar, "");
    }
    agam_mutex_lock(&g_log_lock);
    f = fopen(resolved, "rb");
    if (!f) {
        agam_mutex_unlock(&g_log_lock);
        return arena_strdup(ar, "");
    }

    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    if (sz <= 0) {
        fclose(f);
        agam_mutex_unlock(&g_log_lock);
        return arena_strdup(ar, "");
    }

    to_read = (sz > 524288L) ? 524288U : (size_t)sz;
    fseek(f, -(long)to_read, SEEK_END);
    raw = (char *)malloc(to_read + 1);
    if (!raw) {
        fclose(f);
        agam_mutex_unlock(&g_log_lock);
        return arena_strdup(ar, "");
    }
    to_read = fread(raw, 1, to_read, f);
    raw[to_read] = '\0';
    fclose(f);
    agam_mutex_unlock(&g_log_lock);

    end_p = raw + to_read;
    if (end_p > raw && end_p[-1] == '\n') end_p--;
    p = end_p;
    while (p > raw) {
        p--;
        if (*p == '\n') {
            newlines++;
            if (newlines >= max_lines) {
                p++;
                break;
            }
        }
    }
    {
        char *res = arena_strdup(ar, p);
        free(raw);
        return res ? res : arena_strdup(ar, "");
    }
}

AgamThreadRet AGAM_THREAD_CALL log_watcher_thread(AgamThreadArg lpParam) {
    typedef struct {
        char path[AGAM_MAX_PATH];
        char channel[64];
        uint64_t offset;
        int initialized;
    } WatchedLog;
    WatchedLog items[AGAM_MAX_WATCHED_LOGS];
    int count = 0;
    (void)lpParam;

    memset(items, 0, sizeof(items));
    agam_mkdir(AGAM_LOG_DIR);

    for (;;) {
        char name[256];
        int is_dir = 0, is_link = 0;
        AgamDir *dir = agam_dir_open(AGAM_LOG_DIR);
        if (dir) {
            while (agam_dir_next(dir, name, sizeof(name), &is_dir, &is_link)) {
                char full[AGAM_MAX_PATH];
                const char *dot;
                uint64_t cur_sz = 0;
                int idx = -1, i;

                if (is_dir || is_link) continue;
                dot = strrchr(name, '.');
                if (!dot || agam_stricmp(dot, ".log") != 0) continue;
                snprintf(full, sizeof(full), "%s/%s", AGAM_LOG_DIR, name);
                if (!agam_file_sig(full, &cur_sz, NULL)) continue;

                for (i = 0; i < count; i++) {
                    if (agam_stricmp(items[i].path, full) == 0) {
                        idx = i;
                        break;
                    }
                }
                if (idx < 0 && count < AGAM_MAX_WATCHED_LOGS) {
                    idx = count++;
                    snprintf(items[idx].path, sizeof(items[idx].path), "%s", full);
                    snprintf(items[idx].channel, sizeof(items[idx].channel), "log:%s", name);
                    items[idx].offset = cur_sz;
                    items[idx].initialized = 1;
                    continue;
                }
                if (idx >= 0) {
                    if (cur_sz < items[idx].offset) {
                        items[idx].offset = 0;
                    }
                    if (cur_sz > items[idx].offset) {
                        uint64_t delta = cur_sz - items[idx].offset;
                        size_t chunk_sz = (delta > 65536ULL) ? 65536U : (size_t)delta;
                        char *buf = (char *)malloc(chunk_sz + 1);
                        size_t nread = 0;
                        if (buf) {
                            FILE *f;
                            agam_mutex_lock(&g_log_lock);
                            f = fopen(items[idx].path, "rb");
                            if (f) {
                                if (agam_fseek64(f, items[idx].offset, SEEK_SET) == 0) {
                                    nread = fread(buf, 1, chunk_sz, f);
                                }
                                fclose(f);
                            }
                            agam_mutex_unlock(&g_log_lock);
                            buf[nread] = '\0';
                            if (nread > 0) {
                                sse_siarkan_event(items[idx].channel, "log_line", buf);
                                items[idx].offset += (uint64_t)nread;
                            }
                            free(buf);
                        }
                    }
                }
            }
            agam_dir_close(dir);
        }
        agam_sleep_ms(400);
    }
    return AGAM_THREAD_RET(0);
}

static void buat_uuid_v4_str(char *out, size_t cap) {
    unsigned char b[16];
    if (!out || cap < 37) return;
    if (!csprng_bytes(b, sizeof(b))) {
        int i;
        for (i = 0; i < 16; i++) b[i] = (unsigned char)(rand() & 0xFF);
    }
    b[6] = (unsigned char)((b[6] & 0x0F) | 0x40);
    b[8] = (unsigned char)((b[8] & 0x3F) | 0x80);
    snprintf(out, cap,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* --- FIXED-POINT 64-BIT & TANGGAL/ZONA WAKTU (WIB DEFAULT + OFFSET KUSTOM) --- */
#define AGAM_WIB_OFFSET_SEC 25200LL
#define AGAM_SECS_PER_DAY   86400LL

static int agam_is_leap_year(int y) {
    return (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
}

static int agam_days_in_month(int y, int m) {
    static const int md[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (m < 1 || m > 12) return 30;
    if (m == 2 && agam_is_leap_year(y)) return 29;
    return md[m - 1];
}

static long long agam_days_from_civil(int y, int m, int d) {
    y -= (m <= 2) ? 1 : 0;
    {
        int era = (y >= 0 ? y : y - 399) / 400;
        unsigned yoe = (unsigned)(y - era * 400);
        unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
        unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        return (long long)era * 146097LL + (long long)doe - 719468LL;
    }
}

static void agam_civil_from_days(long long z, int *y, int *m, int *d) {
    z += 719468LL;
    {
        long long era = (z >= 0 ? z : z - 146096LL) / 146097LL;
        unsigned doe = (unsigned)(z - era * 146097LL);
        unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        int yr = (int)yoe + (int)(era * 400);
        unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        unsigned mp = (5 * doy + 2) / 153;
        unsigned day = doy - (153 * mp + 2) / 5 + 1;
        unsigned mo = mp + (mp < 10 ? 3 : -9);
        yr += (mo <= 2) ? 1 : 0;
        if (y) *y = yr;
        if (m) *m = (int)mo;
        if (d) *d = (int)day;
    }
}

static int agam_parse_round_mode(const char *s) {
    if (!s || !*s) return 0;
    if (agam_stricmp(s, "half_even") == 0 || agam_stricmp(s, "banker") == 0) return 1;
    if (agam_stricmp(s, "floor") == 0) return 2;
    if (agam_stricmp(s, "ceil") == 0) return 3;
    return 0;
}

static AgamValue *agam_fp_mul_div_val(AgamArena *ar, long long a, long long b, long long den, int mode) {
#if defined(__SIZEOF_INT128__)
    __int128 prod, d, q, r, ar_r, twice_r;
    int neg;
    if (den == 0) return val_new_int(ar, 0);
    prod = (__int128)a * (__int128)b;
    d = (__int128)den;
    if (d < 0) { prod = -prod; d = -d; }
    neg = (prod < 0);
    q = prod / d;
    r = prod % d;
    ar_r = (r < 0) ? -r : r;
    twice_r = ar_r * 2;
    if (r != 0) {
        if (mode == 2) { if (neg) q -= 1; }
        else if (mode == 3) { if (!neg) q += 1; }
        else if (mode == 1) {
            if (twice_r > d || (twice_r == d && ((q & 1) != 0))) q += (neg ? -1 : 1);
        } else {
            if (twice_r >= d) q += (neg ? -1 : 1);
        }
    }
    if (q < (__int128)LLONG_MIN || q > (__int128)LLONG_MAX) return val_new_float(ar, (double)q);
    return val_new_int(ar, (long long)q);
#else
    (void)mode;
    return val_new_float(ar, ((double)a * (double)b) / (double)den);
#endif
}

static AgamValue *agam_make_ymd_map(AgamArena *ar, int y, int m, int d) {
    AgamValue *mp = val_new_map(ar);
    char ymd[32];
    snprintf(ymd, sizeof(ymd), "%04d-%02d-%02d", y, m, d);
    map_set(ar, mp, "tahun", val_new_int(ar, y));
    map_set(ar, mp, "bulan", val_new_int(ar, m));
    map_set(ar, mp, "tanggal", val_new_int(ar, d));
    map_set(ar, mp, "ymd", val_new_str(ar, ymd));
    return mp;
}

static AgamValue *agam_format_epoch_offset(AgamArena *ar, long long ep, long long offset_sec, const char *fmt) {
    long long local = ep + offset_sec;
    long long days = local / AGAM_SECS_PER_DAY;
    long long rem = local % AGAM_SECS_PER_DAY;
    int y, m, d, hh, mm, ss;
    int sign_neg = (offset_sec < 0);
    long long abs_off = sign_neg ? -offset_sec : offset_sec;
    int off_h = (int)(abs_off / 3600LL);
    int off_m = (int)((abs_off % 3600LL) / 60LL);
    char out[64];

    if (rem < 0) { rem += AGAM_SECS_PER_DAY; days -= 1; }
    agam_civil_from_days(days, &y, &m, &d);
    hh = (int)(rem / 3600LL);
    mm = (int)((rem % 3600LL) / 60LL);
    ss = (int)(rem % 60LL);

    if (fmt && agam_stricmp(fmt, "ymd") == 0) {
        snprintf(out, sizeof(out), "%04d-%02d-%02d", y, m, d);
    } else if (fmt && agam_stricmp(fmt, "ym") == 0) {
        snprintf(out, sizeof(out), "%04d-%02d", y, m);
    } else if (fmt && agam_stricmp(fmt, "jam") == 0) {
        snprintf(out, sizeof(out), "%02d:%02d:%02d", hh, mm, ss);
    } else {
        snprintf(out, sizeof(out), "%04d-%02d-%02d %02d:%02d:%02d%c%02d:%02d",
                 y, m, d, hh, mm, ss, sign_neg ? '-' : '+', off_h, off_m);
    }
    return val_new_str(ar, out);
}

static int agam_extract_yyyymmdd(const char *fname, long long *out_ymd) {
    size_t n;
    if (!fname || !out_ymd) return 0;
    n = strlen(fname);
    for (size_t i = 0; i + 8 <= n; i++) {
        int ok = 1;
        for (size_t k = 0; k < 8; k++) {
            if (fname[i + k] < '0' || fname[i + k] > '9') { ok = 0; break; }
        }
        if (ok) {
            char buf[9];
            memcpy(buf, fname + i, 8);
            buf[8] = '\0';
            long long v = strtoll(buf, NULL, 10);
            int y = (int)(v / 10000LL), m = (int)((v / 100LL) % 100LL), d = (int)(v % 100LL);
            if (y >= 1970 && y <= 2999 && m >= 1 && m <= 12 && d >= 1 && d <= 31) {
                *out_ymd = v;
                return 1;
            }
        }
    }
    return 0;
}

static AgamValue *agam_hapus_file_rentang_arena(AgamContext *ctx, const char *folder_rel,
                                                const char *prefix, long long tgl_awal,
                                                long long tgl_akhir, int dry_run) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res = val_new_map(ar);
    AgamValue *files = val_new_list(ar);
    char base_dir[AGAM_MAX_PATH];
    int cocok = 0, terhapus = 0;

    if (tgl_awal > tgl_akhir) { long long t = tgl_awal; tgl_awal = tgl_akhir; tgl_akhir = t; }
    if (!folder_rel || !folder_rel[0] || !path_aman_di_dalam_root(folder_rel, NULL, base_dir, sizeof(base_dir))) {
        map_set(ar, res, "ok", val_new_int(ar, 0));
        map_set(ar, res, "error", val_new_str(ar, "folder tidak valid atau di luar root"));
        map_set(ar, res, "files", files);
        return res;
    }

#ifndef _WIN32
    {
        DIR *dir = opendir(base_dir);
        struct dirent *ent;
        if (dir) {
            while ((ent = readdir(dir)) != NULL) {
                struct stat st;
                char full[AGAM_MAX_PATH];
                long long ymd = 0;
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                if (prefix && prefix[0] && strncmp(ent->d_name, prefix, strlen(prefix)) != 0) continue;
                snprintf(full, sizeof(full), "%s/%s", base_dir, ent->d_name);
                if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
                if (agam_extract_yyyymmdd(ent->d_name, &ymd) && ymd >= tgl_awal && ymd <= tgl_akhir) {
                    cocok++;
                    list_push(ar, files, val_new_str(ar, ent->d_name));
                    if (!dry_run && unlink(full) == 0) terhapus++;
                }
            }
            closedir(dir);
        }
    }
#else
    {
        char pat[AGAM_MAX_PATH + 8];
        WIN32_FIND_DATAA ffd;
        snprintf(pat, sizeof(pat), "%s\\*", base_dir);
        HANDLE h = FindFirstFileA(pat, &ffd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                long long ymd = 0;
                if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                if (prefix && prefix[0] && agam_strnicmp(ffd.cFileName, prefix, strlen(prefix)) != 0) continue;
                if (agam_extract_yyyymmdd(ffd.cFileName, &ymd) && ymd >= tgl_awal && ymd <= tgl_akhir) {
                    char full[AGAM_MAX_PATH];
                    cocok++;
                    list_push(ar, files, val_new_str(ar, ffd.cFileName));
                    snprintf(full, sizeof(full), "%s\\%s", base_dir, ffd.cFileName);
                    if (!dry_run && DeleteFileA(full)) terhapus++;
                }
            } while (FindNextFileA(h, &ffd));
            FindClose(h);
        }
    }
#endif

    map_set(ar, res, "ok", val_new_int(ar, 1));
    map_set(ar, res, "dry_run", val_new_int(ar, dry_run ? 1 : 0));
    map_set(ar, res, "jumlah_cocok", val_new_int(ar, cocok));
    map_set(ar, res, "jumlah_terhapus", val_new_int(ar, terhapus));
    map_set(ar, res, "files", files);
    return res;
}

static AgamValue *eval_builtin(AgamContext *ctx, SymbolTable *symtab, const char *fname, AgamValue **args, int argc, int line) {
    AgamArena *ar = &ctx->arena;
    AgamExecGuard *guard = agam_guard_lookup_request(ctx);

    if (agam_stricmp(fname, "cari_db") == 0 || agam_stricmp(fname, "daftar_db") == 0) {
        char dir_s[256] = ".";
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], dir_s, sizeof(dir_s));
        return agam_cari_db_list_helper(ctx, dir_s, line);
    }
    if (agam_stricmp(fname, "ambil_file") == 0) {
        char fname_s[128] = "foto";
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], fname_s, sizeof(fname_s));
        return proses_ambil_file_helper(ctx, fname_s, line);
    }
    if (agam_stricmp(fname, "csrf_token") == 0) {
        pastikan_session_aktif(ctx);
        sync_csrf_symbol(ctx, symtab);
        return val_new_str(ar, ctx->csrf_token);
    }
    if (agam_stricmp(fname, "validasi_csrf") == 0) {
        return val_new_int(ar, validasi_csrf_request(ctx));
    }
    if (agam_stricmp(fname, "session_regenerasi") == 0 || agam_stricmp(fname, "rotasi_sesi") == 0) {
        session_regenerasi_helper(ctx, line);
        sync_csrf_symbol(ctx, symtab);
        return val_new_str(ar, ctx->csrf_token);
    }
    if (agam_stricmp(fname, "waktu_unix") == 0) {
        time_t now = time(NULL);
        return val_new_int(ar, (now != (time_t)-1) ? (long long)now : 0);
    }
    if (agam_stricmp(fname, "fp_kali_bagi") == 0 && argc >= 3) {
        long long a = val_to_i64(args[0]);
        long long b = val_to_i64(args[1]);
        long long den = val_to_i64(args[2]);
        char m_s[32] = "half_up";
        if (argc >= 4 && args[3]) val_to_string(ar, args[3], m_s, sizeof(m_s));
        return agam_fp_mul_div_val(ar, a, b, den, agam_parse_round_mode(m_s));
    }
    if (agam_stricmp(fname, "fp_persen") == 0 && argc >= 2) {
        long long amt = val_to_i64(args[0]);
        long long bps = val_to_i64(args[1]);
        char m_s[32] = "half_up";
        if (argc >= 3 && args[2]) val_to_string(ar, args[2], m_s, sizeof(m_s));
        return agam_fp_mul_div_val(ar, amt, bps, 10000LL, agam_parse_round_mode(m_s));
    }
    if (agam_stricmp(fname, "tgl_wib") == 0) {
        long long ep = (argc >= 1 && args[0] && args[0]->kind != VAL_NIL) ? val_to_i64(args[0]) : (long long)time(NULL);
        char fmt[32] = "iso_wib";
        if (argc >= 2 && args[1]) val_to_string(ar, args[1], fmt, sizeof(fmt));
        return agam_format_epoch_offset(ar, ep, AGAM_WIB_OFFSET_SEC, fmt);
    }
    if (agam_stricmp(fname, "tgl_tz") == 0) {
        long long ep = (argc >= 1 && args[0] && args[0]->kind != VAL_NIL) ? val_to_i64(args[0]) : (long long)time(NULL);
        long long off_min = (argc >= 2 && args[1] && args[1]->kind != VAL_NIL) ? val_to_i64(args[1]) : 420LL;
        char fmt[32] = "iso_wib";
        if (argc >= 3 && args[2]) val_to_string(ar, args[2], fmt, sizeof(fmt));
        return agam_format_epoch_offset(ar, ep, off_min * 60LL, fmt);
    }
    if (agam_stricmp(fname, "tambah_hari_wib") == 0 && argc >= 4) {
        int y = val_to_int(args[0]), m = val_to_int(args[1]), d = val_to_int(args[2]);
        long long z = agam_days_from_civil(y, m, d) + val_to_i64(args[3]);
        agam_civil_from_days(z, &y, &m, &d);
        return agam_make_ymd_map(ar, y, m, d);
    }
    if (agam_stricmp(fname, "tambah_bulan_wib") == 0 && argc >= 4) {
        int y = val_to_int(args[0]), m = val_to_int(args[1]), d = val_to_int(args[2]);
        int dm = val_to_int(args[3]);
        int total_m = (y * 12 + (m - 1)) + dm;
        int ny = total_m / 12, rem = total_m % 12, nm, max_d;
        if (rem < 0) { rem += 12; ny -= 1; }
        nm = rem + 1;
        max_d = agam_days_in_month(ny, nm);
        if (d > max_d) d = max_d;
        return agam_make_ymd_map(ar, ny, nm, d);
    }
    if (agam_stricmp(fname, "selisih_hari_wib") == 0 && argc >= 6) {
        long long d1 = agam_days_from_civil(val_to_int(args[0]), val_to_int(args[1]), val_to_int(args[2]));
        long long d2 = agam_days_from_civil(val_to_int(args[3]), val_to_int(args[4]), val_to_int(args[5]));
        return val_new_int(ar, d2 - d1);
    }
    if (agam_stricmp(fname, "verifikasi_pass") == 0) {
        char pw[2048] = "", st[400] = "";
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], pw, sizeof(pw));
        if (argc >= 2 && args[1]) val_to_string(ar, args[1], st, sizeof(st));
        return val_new_int(ar, verify_password_pbkdf2(pw, st));
    }
    if (agam_stricmp(fname, "batas_laju") == 0) {
        char key[128] = "";
        int mx = 10, win = 60;
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], key, sizeof(key));
        if (argc >= 2 && args[1]) mx = val_to_int(args[1]);
        if (argc >= 3 && args[2]) win = val_to_int(args[2]);
        return val_new_int(ar, agam_rate_limit_hit(key, mx, win));
    }
    if ((agam_stricmp(fname, "jalankan_program") == 0 ||
         agam_stricmp(fname, "buka_program") == 0) && argc >= 1) {
        /* CLI/cron selalu lokal; dari web hanya boleh dari komputer ini */
        int lokal = ctx->is_cron_job ||
                    strcmp(ctx->client_ip, "127.0.0.1") == 0 ||
                    strcmp(ctx->client_ip, "::1") == 0 ||
                    strcmp(ctx->client_ip, "::ffff:127.0.0.1") == 0;
        const char *cmd = val_to_cstr_arena(ar, args[0]);
        char *hasil;
        AgamValue *v;
        if (!g_ini.exec_aktif || (!ctx->is_cron_job && (!g_ini.exec_web || !lokal))) {
            return val_new_str(ar, "[ditolak] butuh exec_aktif = 1 (dari web: juga exec_web = 1 dan akses lokal)");
        }
        if (agam_stricmp(fname, "buka_program") == 0) {
            return val_new_int(ar, agam_buka_program(cmd));
        }
        hasil = malloc(65536);
        if (!hasil) return val_new_str(ar, "");
        agam_jalankan_program(cmd, hasil, 65536);
        v = val_new_str(ar, hasil);
        free(hasil);
        return v;
    }
    if (agam_stricmp(fname, "ip_klien") == 0) {
        return val_new_str(ar, ctx->client_ip[0] ? ctx->client_ip : "");
    }
    if (agam_stricmp(fname, "uuid_acak") == 0) {
        char ubuf[40];
        buat_uuid_v4_str(ubuf, sizeof(ubuf));
        return val_new_str(ar, ubuf);
    }
    if (agam_stricmp(fname, "bulatkan") == 0 && argc >= 1) {
        double v = val_to_float(args[0]);
        int des = (argc >= 2 && args[1]) ? val_to_int(args[1]) : 0;
        if (des <= 0) {
            double rd = (v >= 0.0) ? floor(v + 0.5) : ceil(v - 0.5);
            if (rd != rd || rd >= 9.2e18 || rd <= -9.2e18) return val_new_float(ar, rd);
            return val_new_int(ar, (long long)rd);
        }
        if (des > 9) des = 9;
        {
            double scale = pow(10.0, (double)des);
            double r = (v >= 0.0)
                ? floor(v * scale + 0.5) / scale
                : ceil(v * scale - 0.5) / scale;
            return val_new_float(ar, r);
        }
    }
    if (agam_stricmp(fname, "metode_http") == 0) {
        return val_new_str(ar, ctx->http_method);
    }
    if (agam_stricmp(fname, "ambil_header") == 0 && argc >= 1) {
        char hname[128];
        char hval[512];
        val_to_string(ar, args[0], hname, sizeof(hname));
        ambil_header_val(ctx->req_buf, hname, hval, sizeof(hval));
        return val_new_str(ar, hval);
    }
    if (agam_stricmp(fname, "banding_aman") == 0 && argc >= 2) {
        const char *sa = val_to_cstr_arena(ar, args[0]);
        const char *sb = val_to_cstr_arena(ar, args[1]);
        return val_new_int(ar, constant_time_streq(sa, sb));
    }
    if (agam_stricmp(fname, "body_mentah") == 0) {
        return val_new_str(ar, ctx->body_buf ? ctx->body_buf : "");
    }
    if (agam_stricmp(fname, "cache_simpan") == 0 && argc >= 2) {
        const char *k = val_to_cstr_arena(ar, args[0]);
        const char *v = (args[1] && (args[1]->kind == VAL_MAP || args[1]->kind == VAL_LIST))
                        ? val_to_json_arena(ar, args[1]) : val_to_cstr_arena(ar, args[1]);
        return val_new_int(ar, agam_cache_simpan(k, v, argc >= 3 ? val_to_int(args[2]) : 60));
    }
    if (agam_stricmp(fname, "cache_ambil") == 0 && argc >= 1) {
        char *v = agam_cache_ambil(ar, val_to_cstr_arena(ar, args[0]));
        return v ? val_new_str(ar, v) : val_new_nil(ar);
    }
    if (agam_stricmp(fname, "cache_hapus") == 0 && argc >= 1) {
        return val_new_int(ar, agam_cache_hapus(val_to_cstr_arena(ar, args[0])));
    }
    if (agam_stricmp(fname, "ke_json") == 0 && argc >= 1) {
        return val_new_str(ar, val_to_json_arena(ar, args[0]));
    }
    if (agam_stricmp(fname, "db_semua_json") == 0 && argc >= 1) {
        const char *sql_s = val_to_cstr_arena(ar, args[0]);
        char *jarr = db_semua_json_arena(ctx, sql_s, (argc > 1) ? (args + 1) : NULL, (argc > 1) ? (argc - 1) : 0, line);
        return val_new_str(ar, jarr);
    }
    if (agam_stricmp(fname, "mysql_buka") == 0) {
        char host_s[128] = "", user_s[64] = "", pass_s[128] = "", db_s[128] = "";
        int port_v = 0;
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], host_s, sizeof(host_s));
        if (argc >= 2 && args[1]) port_v = val_to_int(args[1]);
        if (argc >= 3 && args[2]) val_to_string(ar, args[2], user_s, sizeof(user_s));
        if (argc >= 4 && args[3]) val_to_string(ar, args[3], pass_s, sizeof(pass_s));
        if (argc >= 5 && args[4]) val_to_string(ar, args[4], db_s, sizeof(db_s));
        mysql_buka_helper(ctx, host_s, port_v, user_s, (argc >= 4) ? pass_s : NULL, db_s, line);
        return val_new_int(ar, ctx->has_runtime_err ? 0 : 1);
    }
    if (agam_stricmp(fname, "mysql_tutup") == 0) {
        db_tutup_helper(ctx);
        return val_new_int(ar, 1);
    }
    if (agam_stricmp(fname, "db_transaksi_mulai") == 0) {
        db_jalan_helper(ctx, "BEGIN IMMEDIATE TRANSACTION;", line);
        return val_new_int(ar, ctx->has_runtime_err ? 0 : 1);
    }
    if (agam_stricmp(fname, "db_transaksi_simpan") == 0) {
        db_jalan_helper(ctx, "COMMIT;", line);
        return val_new_int(ar, ctx->has_runtime_err ? 0 : 1);
    }
    if (agam_stricmp(fname, "db_transaksi_batal") == 0) {
        db_jalan_helper(ctx, "ROLLBACK;", line);
        return val_new_int(ar, 1);
    }
    if (agam_stricmp(fname, "siarkan_event") == 0 && argc >= 3) {
        char ch_s[64], ev_s[64];
        const char *msg_s;
        val_to_string(ar, args[0], ch_s, sizeof(ch_s));
        val_to_string(ar, args[1], ev_s, sizeof(ev_s));
        msg_s = val_to_sse_payload_arena(ar, args[2]);
        sse_siarkan_event(ch_s, ev_s, msg_s);
        return val_new_int(ar, 1);
    }
    if (agam_stricmp(fname, "status_http") == 0 && argc >= 1) {
        int st = val_to_int(args[0]);
        if (st >= 100 && st <= 599) ctx->http_status = st;
        return val_new_int(ar, ctx->http_status);
    }
    if (agam_stricmp(fname, "header_http") == 0 && argc >= 2) {
        const char *hname = val_to_cstr_arena(ar, args[0]);
        const char *hval = val_to_cstr_arena(ar, args[1]);
        set_custom_http_header(ctx, hname, hval);
        return val_new_int(ar, 1);
    }
    if (agam_stricmp(fname, "berhenti") == 0) {
        ctx->stop_output = 1;
        return val_new_int(ar, 1);
    }
    if (agam_stricmp(fname, "escape_json") == 0 && argc >= 1) {
        const char *raw = val_to_cstr_arena(ar, args[0]);
        return val_new_str(ar, escape_json_arena(ar, raw));
    }
    if (agam_stricmp(fname, "db_jalan_param") == 0 && argc >= 1) {
        const char *sql_s = val_to_cstr_arena(ar, args[0]);
        db_jalan_param_helper(ctx, sql_s, (argc > 1) ? (args + 1) : NULL, (argc > 1) ? (argc - 1) : 0, line);
        return val_new_int(ar, ctx->has_runtime_err ? 0 : 1);
    }
    if (agam_stricmp(fname, "db_kueri_param") == 0 && argc >= 2) {
        char qn_s[64];
        const char *sql_s = val_to_cstr_arena(ar, args[1]);
        val_to_string(ar, args[0], qn_s, sizeof(qn_s));
        db_kueri_param_helper(ctx, qn_s, sql_s, (argc > 2) ? (args + 2) : NULL, (argc > 2) ? (argc - 2) : 0, line);
        return val_new_int(ar, ctx->has_runtime_err ? 0 : 1);
    }
    if (agam_stricmp(fname, "panjang") == 0 && argc >= 1) {
        AgamValue *a = args[0];
        if (!a) return val_new_int(ar, 0);
        if (a->kind == VAL_STRING) return val_new_int(ar, a->as.s_val ? (int)strlen(a->as.s_val) : 0);
        if (a->kind == VAL_LIST) return val_new_int(ar, a->as.list.count);
        if (a->kind == VAL_MAP) return val_new_int(ar, a->as.map.count);
        return val_new_int(ar, 0);
    }
    if (agam_stricmp(fname, "hapus_indeks") == 0 && argc >= 2) {
        AgamValue *lst = args[0];
        int idx = val_to_int(args[1]);
        if (lst && lst->kind == VAL_LIST && idx >= 0 && idx < lst->as.list.count) {
            AgamValue *removed = lst->as.list.items[idx];
            int i;
            for (i = idx; i < lst->as.list.count - 1; i++) {
                lst->as.list.items[i] = lst->as.list.items[i + 1];
            }
            lst->as.list.count--;
            return removed ? removed : val_new_nil(ar);
        }
        return val_new_nil(ar);
    }
    if (agam_stricmp(fname, "sisip_indeks") == 0 && argc >= 3) {
        AgamValue *lst = args[0];
        int idx = val_to_int(args[1]);
        AgamValue *val = args[2];
        if (lst && lst->kind == VAL_LIST) {
            int i;
            if (idx < 0) idx = 0;
            if (idx > lst->as.list.count) idx = lst->as.list.count;
            list_push(ar, lst, val);
            for (i = lst->as.list.count - 1; i > idx; i--) {
                lst->as.list.items[i] = lst->as.list.items[i - 1];
            }
            lst->as.list.items[idx] = val;
            return lst;
        }
        return val_new_nil(ar);
    }
    if (agam_stricmp(fname, "balik") == 0 && argc >= 1) {
        AgamValue *a = args[0];
        if (a && a->kind == VAL_LIST) {
            AgamValue *rev = val_new_list(ar);
            int i;
            for (i = a->as.list.count - 1; i >= 0; i--) {
                list_push(ar, rev, a->as.list.items[i]);
            }
            return rev;
        } else {
            const char *s = val_to_cstr_arena(ar, a);
            size_t slen = strlen(s), i;
            char *rbuf;
            if (agam_vm_apply_guard_err(ctx, NULL, line, agam_guard_charge_mem(guard, slen + 1))) {
                return val_new_nil(ar);
            }
            rbuf = (char *)arena_alloc(ar, slen + 1);
            if (!rbuf) return val_new_str(ar, "");
            for (i = 0; i < slen; i++) rbuf[i] = s[slen - 1 - i];
            rbuf[slen] = '\0';
            return val_new_str(ar, rbuf);
        }
    }
    if (agam_stricmp(fname, "urutkan") == 0 && argc >= 1) {
        AgamValue *a = args[0];
        AgamValue *sorted = val_new_list(ar);
        if (a && a->kind == VAL_LIST) {
            int i, j, n = a->as.list.count;
            for (i = 0; i < n; i++) list_push(ar, sorted, a->as.list.items[i]);
            for (i = 0; i < n - 1; i++) {
                for (j = 0; j < n - 1 - i; j++) {
                    AgamValue *x = sorted->as.list.items[j];
                    AgamValue *y = sorted->as.list.items[j + 1];
                    int swap = 0;
                    if ((x && x->kind == VAL_STRING) || (y && y->kind == VAL_STRING)) {
                        swap = (strcmp(val_to_cstr_arena(ar, x), val_to_cstr_arena(ar, y)) > 0);
                    } else {
                        swap = (val_to_float(x) > val_to_float(y));
                    }
                    if (swap) {
                        sorted->as.list.items[j] = y;
                        sorted->as.list.items[j + 1] = x;
                    }
                }
            }
        }
        return sorted;
    }
    if (agam_stricmp(fname, "cari_indeks") == 0 && argc >= 2) {
        AgamValue *hay = args[0];
        AgamValue *needle = args[1];
        if (hay && hay->kind == VAL_LIST) {
            int i;
            for (i = 0; i < hay->as.list.count; i++) {
                AgamValue *it = hay->as.list.items[i];
                if ((it && it->kind == VAL_STRING) || (needle && needle->kind == VAL_STRING)) {
                    if (strcmp(val_to_cstr_arena(ar, it), val_to_cstr_arena(ar, needle)) == 0) return val_new_int(ar, i);
                } else {
                    if (val_to_float(it) == val_to_float(needle)) return val_new_int(ar, i);
                }
            }
            return val_new_int(ar, -1);
        } else {
            const char *s = val_to_cstr_arena(ar, hay);
            const char *sub = val_to_cstr_arena(ar, needle);
            const char *pos = strstr(s, sub);
            return val_new_int(ar, pos ? (int)(pos - s) : -1);
        }
    }
    if (agam_stricmp(fname, "kunci_map") == 0 && argc >= 1) {
        AgamValue *lst = val_new_list(ar);
        if (args[0] && args[0]->kind == VAL_MAP) {
            int i;
            for (i = 0; i < args[0]->as.map.count; i++) {
                list_push(ar, lst, val_new_str(ar, args[0]->as.map.entries[i].key));
            }
        }
        return lst;
    }
    if (agam_stricmp(fname, "ada_kunci") == 0 && argc >= 2) {
        const char *k = val_to_cstr_arena(ar, args[1]);
        if (args[0] && args[0]->kind == VAL_MAP) {
            int i;
            for (i = 0; i < args[0]->as.map.count; i++) {
                if (strcmp(args[0]->as.map.entries[i].key, k) == 0) return val_new_int(ar, 1);
            }
        }
        return val_new_int(ar, 0);
    }
    if (agam_stricmp(fname, "huruf_besar") == 0 && argc >= 1) {
        char *s = arena_strdup(ar, val_to_cstr_arena(ar, args[0]));
        size_t i;
        for (i = 0; s[i]; i++) s[i] = (char)toupper((unsigned char)s[i]);
        return val_new_str(ar, s);
    }
    if (agam_stricmp(fname, "huruf_kecil") == 0 && argc >= 1) {
        char *s = arena_strdup(ar, val_to_cstr_arena(ar, args[0]));
        size_t i;
        for (i = 0; s[i]; i++) s[i] = (char)tolower((unsigned char)s[i]);
        return val_new_str(ar, s);
    }
    if (agam_stricmp(fname, "mutlak") == 0 && argc >= 1) {
        if (args[0] && args[0]->kind == VAL_FLOAT) {
            double v = args[0]->as.f_val;
            return val_new_float(ar, v < 0.0 ? -v : v);
        } else {
            long long v = val_to_i64(args[0]);
            if (v == LLONG_MIN) return val_new_float(ar, -(double)v);
            return val_new_int(ar, v < 0 ? -v : v);
        }
    }
    if (agam_stricmp(fname, "pangkat") == 0 && argc >= 2) {
        int both_int = args[0] && args[0]->kind == VAL_INT && args[1] && args[1]->kind == VAL_INT;
        long long e = val_to_i64(args[1]);
        double r;
        if (both_int && e >= 0) {
            long long base_i = args[0]->as.i_val, result = 1, ee = e;
            int overflow = 0;
            while (ee > 0 && !overflow) {
                if (ee & 1) { if (__builtin_mul_overflow(result, base_i, &result)) overflow = 1; }
                ee >>= 1;
                if (ee > 0 && !overflow && __builtin_mul_overflow(base_i, base_i, &base_i)) overflow = 1;
            }
            if (!overflow) return val_new_int(ar, result);
        }
        r = pow(val_to_float(args[0]), (double)e);
        if (r != r || r > 1.0e308 || r < -1.0e308) r = 0.0;
        return val_new_float(ar, r);
    }
    if (agam_stricmp(fname, "akar") == 0 && argc >= 1) {
        double x = val_to_float(args[0]);
        double g = (x > 0.0) ? x : 0.0;
        int i;
        if (x <= 0.0) return val_new_float(ar, 0.0);
        for (i = 0; i < 32; i++) g = 0.5 * (g + x / g);
        return val_new_float(ar, g);
    }
    if (agam_stricmp(fname, "acak") == 0 && argc >= 2) {
        long long mn = val_to_i64(args[0]);
        long long mx = val_to_i64(args[1]);
        unsigned long long rv = 0, range;
        if (mx < mn) { long long t = mn; mn = mx; mx = t; }
        csprng_bytes((unsigned char *)&rv, sizeof(rv));
        range = (unsigned long long)mx - (unsigned long long)mn + 1ULL;
        if (range == 0ULL) return val_new_int(ar, (long long)rv);
        return val_new_int(ar, (long long)((unsigned long long)mn + (rv % range)));
    }
    if (agam_stricmp(fname, "tambah") == 0 && argc >= 2) {
        if (args[0] && args[0]->kind == VAL_LIST) {
            list_push(ar, args[0], args[1]);
        }
        return args[0] ? args[0] : val_new_nil(ar);
    }
    if (agam_stricmp(fname, "ke_int") == 0 && argc >= 1) {
        return val_new_int(ar, val_to_i64(args[0]));
    }
    if (agam_stricmp(fname, "ke_float") == 0 && argc >= 1) {
        return val_new_float(ar, val_to_float(args[0]));
    }
    if (agam_stricmp(fname, "ke_string") == 0 && argc >= 1) {
        return val_new_str(ar, val_to_cstr_arena(ar, args[0]));
    }
    if (agam_stricmp(fname, "trim") == 0 && argc >= 1) {
        char *buf = arena_strdup(ar, val_to_cstr_arena(ar, args[0]));
        trim_inplace(buf);
        return val_new_str(ar, buf);
    }
    if (agam_stricmp(fname, "potong") == 0 && argc >= 3) {
        const char *s = val_to_cstr_arena(ar, args[0]);
        int start = val_to_int(args[1]);
        int jml = val_to_int(args[2]);
        const unsigned char *p = (const unsigned char *)s;
        const unsigned char *start_ptr = NULL;
        const unsigned char *end_ptr = NULL;
        int cp_idx = 0;

        if (start < 0) start = 0;
        if (jml <= 0) return val_new_str(ar, "");

        while (*p) {
            if (cp_idx == start) start_ptr = p;
            if (cp_idx == start + jml) {
                end_ptr = p;
                break;
            }
            if ((*p & 0x80) == 0) p += 1;
            else if ((*p & 0xE0) == 0xC0 && p[1]) p += 2;
            else if ((*p & 0xF0) == 0xE0 && p[1] && p[2]) p += 3;
            else if ((*p & 0xF8) == 0xF0 && p[1] && p[2] && p[3]) p += 4;
            else p += 1;
            cp_idx++;
        }
        if (!start_ptr) return val_new_str(ar, "");
        if (!end_ptr) end_ptr = p;

        {
            size_t blen = (size_t)(end_ptr - start_ptr);
            char *sub;
            AgamValue *rv;
            if (agam_vm_apply_guard_err(ctx, NULL, line, agam_guard_charge_mem(guard, blen + 1))) {
                return val_new_nil(ar);
            }
            sub = (char *)arena_alloc(ar, blen + 1);
            if (!sub) return val_new_str(ar, "");
            memcpy(sub, start_ptr, blen);
            sub[blen] = '\0';
            rv = val_new_nil(ar);
            if (rv) { rv->kind = VAL_STRING; rv->as.s_val = sub; }
            return rv;
        }
    }
    if (agam_stricmp(fname, "ganti") == 0 && argc >= 3) {
        const char *src = val_to_cstr_arena(ar, args[0]);
        const char *find_s = val_to_cstr_arena(ar, args[1]);
        const char *rep_s = val_to_cstr_arena(ar, args[2]);
        size_t flen = strlen(find_s), rlen = strlen(rep_s), slen = strlen(src);
        size_t cap = slen + 64, oi = 0, i = 0;
        char *out;
        if (flen == 0) return val_new_str(ar, src);
        out = (char *)malloc(cap);
        if (!out) return val_new_str(ar, src);
        while (i < slen) {
            if (strncmp(src + i, find_s, flen) == 0) {
                if (oi + rlen + 1 >= cap) {
                    size_t ncap = cap * 2 + rlen + 64;
                    char *grown = (char *)realloc(out, ncap);
                    if (!grown) break;
                    out = grown;
                    cap = ncap;
                }
                memcpy(out + oi, rep_s, rlen);
                oi += rlen;
                i += flen;
            } else {
                if (oi + 2 >= cap) {
                    size_t ncap = cap * 2;
                    char *grown = (char *)realloc(out, ncap);
                    if (!grown) break;
                    out = grown;
                    cap = ncap;
                }
                out[oi++] = src[i++];
            }
        }
        out[oi] = '\0';
        if (agam_vm_apply_guard_err(ctx, NULL, line, agam_guard_charge_mem(guard, oi + 1))) {
            free(out);
            return val_new_nil(ar);
        }
        {
            AgamValue *rv = val_new_str(ar, out);
            free(out);
            return rv;
        }
    }
    if (agam_stricmp(fname, "pecah") == 0 && argc >= 2) {
        const char *src = val_to_cstr_arena(ar, args[0]);
        const char *sep = val_to_cstr_arena(ar, args[1]);
        AgamValue *lst = val_new_list(ar);
        size_t seplen = strlen(sep);
        const char *p = src, *hit;
        if (seplen == 0) {
            list_push(ar, lst, val_new_str(ar, src));
            return lst;
        }
        while ((hit = strstr(p, sep)) != NULL) {
            size_t part_len = (size_t)(hit - p);
            char *part;
            if (agam_vm_apply_guard_err(ctx, NULL, line, agam_guard_charge_mem(guard, part_len + 1))) {
                return val_new_nil(ar);
            }
            part = (char *)arena_alloc(ar, part_len + 1);
            if (part) {
                memcpy(part, p, part_len);
                part[part_len] = '\0';
                AgamValue *sv = val_new_nil(ar);
                if (sv) { sv->kind = VAL_STRING; sv->as.s_val = part; }
                list_push(ar, lst, sv);
            }
            p = hit + seplen;
        }
        list_push(ar, lst, val_new_str(ar, p));
        return lst;
    }
    if (agam_stricmp(fname, "gabung") == 0 && argc >= 2) {
        const char *sep = val_to_cstr_arena(ar, args[1]);
        size_t seplen = strlen(sep), cap = 256, len = 0;
        char *out = (char *)malloc(cap);
        if (!out) return val_new_str(ar, "");
        out[0] = '\0';
        if (args[0] && args[0]->kind == VAL_LIST) {
            int i;
            for (i = 0; i < args[0]->as.list.count; i++) {
                const char *item_s = val_to_cstr_arena(ar, args[0]->as.list.items[i]);
                size_t ilen = strlen(item_s);
                size_t need = ilen + ((i > 0) ? seplen : 0) + 1;
                if (agam_vm_apply_guard_err(ctx, NULL, line, agam_guard_charge_mem(guard, need))) {
                    free(out);
                    return val_new_nil(ar);
                }
                if (len + need >= cap) {
                    size_t ncap = cap * 2 + need + 64;
                    char *grown = (char *)realloc(out, ncap);
                    if (!grown) break;
                    out = grown;
                    cap = ncap;
                }
                if (i > 0 && seplen > 0) {
                    memcpy(out + len, sep, seplen);
                    len += seplen;
                }
                memcpy(out + len, item_s, ilen);
                len += ilen;
                out[len] = '\0';
            }
        }
        {
            AgamValue *rv = val_new_str(ar, out);
            free(out);
            return rv;
        }
    }
    if (agam_stricmp(fname, "bersih_sql") == 0 && argc >= 1) {
        const char *raw = val_to_cstr_arena(ar, args[0]);
        size_t rlen, oi = 0, i = 0;
        char *out;
        if (!raw || strcmp(raw, "nil") == 0) raw = "";
        rlen = strlen(raw);
        if (agam_vm_apply_guard_err(ctx, NULL, line, agam_guard_charge_mem(guard, rlen * 2 + 1))) {
            return val_new_nil(ar);
        }
        out = (char *)arena_alloc(ar, rlen * 2 + 1);
        if (!out) return val_new_str(ar, "");
        while (i < rlen) {
            char c = raw[i++];
            if (c == '\'') {
                out[oi++] = '\'';
                out[oi++] = '\'';
            } else {
                out[oi++] = c;
            }
        }
        out[oi] = '\0';
        {
            AgamValue *rv = val_new_nil(ar);
            if (rv) { rv->kind = VAL_STRING; rv->as.s_val = out; }
            return rv;
        }
    }
    if (agam_stricmp(fname, "tulis_log") == 0 && argc >= 2) {
        const char *fn = val_to_cstr_arena(ar, args[0]);
        const char *txt = val_to_cstr_arena(ar, args[1]);
        return val_new_int(ar, tulis_ke_file_log(fn, txt, 0));
    }
    if (agam_stricmp(fname, "tambah_log") == 0 && argc >= 2) {
        const char *fn = val_to_cstr_arena(ar, args[0]);
        const char *txt = val_to_cstr_arena(ar, args[1]);
        return val_new_int(ar, tulis_ke_file_log(fn, txt, 1));
    }
    if (agam_stricmp(fname, "daftar_log") == 0) {
        char d[256] = "logs";
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], d, sizeof(d));
        return daftar_file_log_arena(ar, d);
    }
    if (agam_stricmp(fname, "baca_ekor_log") == 0 && argc >= 1) {
        const char *fn = val_to_cstr_arena(ar, args[0]);
        int lines = (argc >= 2) ? val_to_int(args[1]) : 150;
        return val_new_str(ar, baca_ekor_log_arena(ar, fn, lines));
    }
    if (agam_stricmp(fname, "kirim_json") == 0 && argc >= 2) {
        const char *url_s = val_to_cstr_arena(ar, args[0]);
        const char *json_s = (args[1] && (args[1]->kind == VAL_MAP || args[1]->kind == VAL_LIST))
                             ? val_to_json_arena(ar, args[1])
                             : val_to_cstr_arena(ar, args[1]);
        const char *hdr_s = (argc >= 3) ? val_to_cstr_arena(ar, args[2]) : "";
        AgamIniConfig cfg;
        AgamValue *rmap = val_new_map(ar);
        int st = 0, ok = 0;
        char *resp;
        agam_get_config_snapshot(&cfg);
        resp = kirim_http_json_winhttp_arena(ar, "POST", url_s, json_s, hdr_s,
                                             (size_t)cfg.max_url_resp_kb * 1024,
                                             cfg.ai_timeout_ms, &st, &ok);
        map_set(ar, rmap, "ok", val_new_int(ar, ok));
        map_set(ar, rmap, "status", val_new_int(ar, st));
        map_set(ar, rmap, "body", val_new_str(ar, resp));
        return rmap;
    }
    if (agam_stricmp(fname, "analitik_rab_rap") == 0) {
        const char *sql_s = (argc >= 1) ? val_to_cstr_arena(ar, args[0]) : "";
        int lim = (argc >= 2) ? val_to_int(args[1]) : 50;
        return analitik_rab_rap_arena(ctx, sql_s, lim, line);
    }
    if (agam_stricmp(fname, "analitik_penjualan") == 0) {
        const char *sql_s = (argc >= 1) ? val_to_cstr_arena(ar, args[0]) : "";
        int batas_stok = (argc >= 2) ? val_to_int(args[1]) : 10;
        int lim = (argc >= 3) ? val_to_int(args[2]) : 10;
        return analitik_penjualan_arena(ctx, sql_s, batas_stok, lim, line);
    }
    if (agam_stricmp(fname, "chatbot_lokal") == 0 && argc >= 1) {
        const char *tanya_s = val_to_cstr_arena(ar, args[0]);
        const char *sql_s = (argc >= 2) ? val_to_cstr_arena(ar, args[1]) : "";
        return chatbot_lokal_arena(ctx, tanya_s, sql_s, line);
    }
    if (agam_stricmp(fname, "tanya_llm") == 0 && argc >= 1) {
        const char *prompt_s = val_to_cstr_arena(ar, args[0]);
        const char *konteks_s = (argc >= 2) ? val_to_cstr_arena(ar, args[1]) : "";
        const char *prov_s = (argc >= 3) ? val_to_cstr_arena(ar, args[2]) : "";
        const char *url_s = (argc >= 4) ? val_to_cstr_arena(ar, args[3]) : "";
        const char *key_s = (argc >= 5) ? val_to_cstr_arena(ar, args[4]) : "";
        const char *mod_s = (argc >= 6) ? val_to_cstr_arena(ar, args[5]) : "";
        return tanya_llm_arena(ctx, prompt_s, konteks_s, prov_s, url_s, key_s, mod_s);
    }
    if (agam_stricmp(fname, "ambil_konteks_rag") == 0 && argc >= 1) {
        const char *q_s = val_to_cstr_arena(ar, args[0]);
        const char *sql_s = (argc >= 2) ? val_to_cstr_arena(ar, args[1]) : "";
        const char *dir_s = (argc >= 3) ? val_to_cstr_arena(ar, args[2]) : "";
        int max_chunks = (argc >= 4) ? val_to_int(args[3]) : 5;
        int max_chars  = (argc >= 5) ? val_to_int(args[4]) : 12000;
        return rag_ambil_konteks_arena(ctx, q_s, sql_s, dir_s, max_chunks, max_chars, line);
    }
    if (agam_stricmp(fname, "tanya_llm_dual") == 0 && argc >= 2) {
        const char *mode_s = val_to_cstr_arena(ar, args[0]);
        const char *prompt_s = val_to_cstr_arena(ar, args[1]);
        const char *konteks_s = (argc >= 3) ? val_to_cstr_arena(ar, args[2]) : "";
        const char *prov_s = (argc >= 4) ? val_to_cstr_arena(ar, args[3]) : "";
        const char *url_s = (argc >= 5) ? val_to_cstr_arena(ar, args[4]) : "";
        const char *key_s = (argc >= 6) ? val_to_cstr_arena(ar, args[5]) : "";
        const char *mod_s = (argc >= 7) ? val_to_cstr_arena(ar, args[6]) : "";
        return tanya_llm_dual_arena(ctx, mode_s, prompt_s, konteks_s, prov_s, url_s, key_s, mod_s);
    }
    if (agam_stricmp(fname, "hapus_file_tgl") == 0 && argc >= 4) {
        const char *folder_s = val_to_cstr_arena(ar, args[0]);
        const char *prefix_s = val_to_cstr_arena(ar, args[1]);
        long long tgl_awal = val_to_i64(args[2]);
        long long tgl_akhir = val_to_i64(args[3]);
        int dry_run = (argc >= 5) ? val_to_int(args[4]) : 1;
        return agam_hapus_file_rentang_arena(ctx, folder_s, prefix_s, tgl_awal, tgl_akhir, dry_run);
    }
    if (agam_stricmp(fname, "kirim_email_smtp") == 0 && argc >= 7) {
        const char *host_s   = val_to_cstr_arena(ar, args[0]);
        int port_v           = val_to_int(args[1]);
        const char *user_s   = val_to_cstr_arena(ar, args[2]);
        const char *pass_s   = val_to_cstr_arena(ar, args[3]);
        const char *dari_s   = val_to_cstr_arena(ar, args[4]);
        const char *ke_s     = val_to_cstr_arena(ar, args[5]);
        const char *subj_s   = val_to_cstr_arena(ar, args[6]);
        const char *body_s   = (argc >= 8) ? val_to_cstr_arena(ar, args[7]) : "";
        int tls_mode         = (argc >= 9) ? val_to_int(args[8]) : 1;
        int timeout_ms       = (argc >= 10) ? val_to_int(args[9]) : 15000;
        return agam_kirim_email_smtp_arena(ctx, host_s, port_v, user_s, pass_s,
                                           dari_s, ke_s, subj_s, body_s, tls_mode, timeout_ms);
    }
	
	if (agam_stricmp(fname, "ws_siarkan") == 0 && argc >= 1) {
        const char *msg_s = val_to_sse_payload_arena(ar, args[0]);
        int terkirim = agam_ws_broadcast_text(msg_s, strlen(msg_s), AGAM_INVALID_SOCKET);
        return val_new_int(ar, terkirim);
    }
    if (agam_stricmp(fname, "ws_kirim_event") == 0 && argc >= 2) {
        char ev_s[64];
        const char *msg_s = val_to_sse_payload_arena(ar, args[1]);
        char *json_wrap;
        int terkirim;
        val_to_string(ar, args[0], ev_s, sizeof(ev_s));
        json_wrap = (char *)malloc(strlen(ev_s) + strlen(msg_s) + 64);
        if (!json_wrap) return val_new_int(ar, 0);
        snprintf(json_wrap, strlen(ev_s) + strlen(msg_s) + 64,
                 "{\"event\":\"%s\",\"data\":%s}",
                 escape_json_arena(ar, ev_s),
                 (args[1] && (args[1]->kind == VAL_MAP || args[1]->kind == VAL_LIST))
                     ? msg_s
                     : escape_json_arena(ar, msg_s));
        terkirim = agam_ws_broadcast_text(json_wrap, strlen(json_wrap), AGAM_INVALID_SOCKET);
        free(json_wrap);
        return val_new_int(ar, terkirim);
    }

    (void)line;
    return NULL;
}

static int vm_push(AgamContext *ctx, AgamChunk *ch, AgamValue **stack, int *sp, AgamValue *val, int line) {
    if (*sp >= AGAM_VM_STACK_CAP) {
        set_script_error_ex(ctx, ch->filename, line,
            "stack VM penuh (stack overflow)",
            "sederhanakan ekspresi bersarang yang terlalu dalam");
        return 0;
    }
    stack[(*sp)++] = val ? val : val_new_nil(&ctx->arena);
    return 1;
}

typedef struct GcFrame {
    AgamValue **stack;
    int *sp;
    SymbolTable *st;
    struct GcFrame *prev;
} GcFrame;

#define AGAM_GC_MIN_BYTES (8u * 1024u * 1024u)

/* Dipanggil di ujung putaran loop: buang nilai sementara yang sudah tidak ditunjuk siapa pun. */
static void vm_gc(AgamContext *ctx) {
    AgamGcAkar akar[2 * 160 + 4];
    int n = 0;
    GcFrame *f;
    SymbolTable *terakhir = NULL;
    for (f = (GcFrame *)ctx->gc_frames; f; f = f->prev) {
        if (n + 2 > (int)(sizeof(akar) / sizeof(akar[0]))) return; /* terlalu dalam: jangan ambil risiko */
        akar[n].p = f->stack;
        akar[n++].n = (size_t)*f->sp * sizeof(AgamValue *);
        if (f->st != terakhir) {
            terakhir = f->st;
            akar[n].p = f->st->items;
            akar[n++].n = (size_t)f->st->count * sizeof(f->st->items[0]);
        }
    }
    arena_gc(&ctx->arena, ctx->gc_lantai, akar, n);
    ctx->gc_batas = ctx->arena.bytes * 2 > AGAM_GC_MIN_BYTES ? ctx->arena.bytes * 2 : AGAM_GC_MIN_BYTES;
#ifdef AGAM_GC_STRESS
    ctx->gc_batas = 0; /* tes: bersihkan di setiap putaran */
#endif
}

static AgamValue *vm_run_range_dalam(AgamContext *ctx, AgamChunk *ch, SymbolTable *symtab,
                                     int start_ip, int stop_on_ret, int line, AgamExecGuard *guard,
                                     AgamValue **stack, int *psp);

static AgamValue *vm_run_range_guarded(AgamContext *ctx, AgamChunk *ch, SymbolTable *symtab,
                                       int start_ip, int stop_on_ret, int line, AgamExecGuard *guard) {
    AgamValue *stack[AGAM_VM_STACK_CAP];
    int sp = 0;
    GcFrame frame;
    AgamValue *hasil;
    frame.stack = stack;
    frame.sp = &sp;
    frame.st = symtab;
    frame.prev = (GcFrame *)ctx->gc_frames;
    ctx->gc_frames = &frame;
    hasil = vm_run_range_dalam(ctx, ch, symtab, start_ip, stop_on_ret, line, guard, stack, &sp);
    ctx->gc_frames = frame.prev;
    return hasil;
}

static AgamValue *vm_run_range_dalam(AgamContext *ctx, AgamChunk *ch, SymbolTable *symtab,
                                       int start_ip, int stop_on_ret, int line, AgamExecGuard *guard,
                                       AgamValue **stack, int *psp) {
    int ip = start_ip;
    AgamArena *ar = &ctx->arena;

#define sp (*psp)
    while (!ctx->has_runtime_err && !ctx->stop_output && ctx->redirect_url[0] == '\0' && ip >= 0 && ip < ch->code_len) {
        AgamInst inst = ch->code[ip++];
        int ln = inst.line ? inst.line : line;
        int guard_rc = agam_guard_tick(guard);

        if (agam_vm_apply_guard_err(ctx, ch, ln, guard_rc)) {
            return val_new_nil(ar);
        }

        switch (inst.op) {
            case OP_NOP:
                break;
            case OP_LOAD_NIL:
                if (!vm_push(ctx, ch, stack, &sp, val_new_nil(ar), ln)) return val_new_nil(ar);
                break;
            case OP_LOAD_INT64: {
                long long lv = (inst.a >= 0 && inst.a < ch->i64_count) ? ch->i64_consts[inst.a] : 0;
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, lv), ln)) return val_new_nil(ar);
                break;
            }
            case OP_LOAD_INT:
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, inst.a), ln)) return val_new_nil(ar);
                break;
            case OP_LOAD_FLOAT: {
                double d = (inst.a >= 0 && inst.a < ch->num_count) ? ch->num_consts[inst.a] : 0.0;
                if (!vm_push(ctx, ch, stack, &sp, val_new_float(ar, d), ln)) return val_new_nil(ar);
                break;
            }
            case OP_LOAD_STR: {
                const char *s = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                if (!vm_push(ctx, ch, stack, &sp, val_new_str(ar, s), ln)) return val_new_nil(ar);
                break;
            }
            case OP_LOAD_VAR: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                Symbol *sym = find_symbol_mut(symtab, vname);
                if (!sym || !sym->active) {
                    if (!vm_push(ctx, ch, stack, &sp, val_new_nil(ar), ln)) return val_new_nil(ar);
                    break;
                }
                if (sym->is_moved) {
                    set_script_error(ctx, ln, "variabel sudah dipindahkan (moved)");
                    return val_new_nil(ar);
                }
                if (!vm_push(ctx, ch, stack, &sp, sym->val ? sym->val : val_new_nil(ar), ln)) return val_new_nil(ar);
                break;
            }
            case OP_STORE_VAR: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                int is_mut = inst.b & 1;
                int is_explicit_decl = (inst.b & 2) ? 1 : 0;
                int mlen = (inst.b >> 8) & 0xFFFF;
                AgamValue *v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                Symbol *sym = is_explicit_decl
                    ? find_symbol_in_frame(symtab, vname, symtab->current_call_depth)
                    : find_symbol_mut(symtab, vname);

                if (sym && sym->active) {
                    if (!sym->is_mutable) {
                        set_script_error_ex(ctx, ch->filename, ln, "variabel bersifat 'let' sehingga tidak bisa diubah", "gunakan 'var' jika nilai perlu diubah");
                        return val_new_nil(ar);
                    }
                    sym->is_moved = 0;
                    if (sym->max_len > 0 && v && v->kind == VAL_STRING && v->as.s_val && (int)strlen(v->as.s_val) > sym->max_len) {
                        char *tr = (char *)arena_alloc(ar, (size_t)sym->max_len + 1);
                        if (tr) {
                            memcpy(tr, v->as.s_val, (size_t)sym->max_len);
                            tr[sym->max_len] = '\0';
                            v = val_new_nil(ar);
                            if (v) { v->kind = VAL_STRING; v->as.s_val = tr; }
                        }
                    }
                    sym->val = v ? v : val_new_nil(ar);
                } else {
                    sym = ensure_symbol_in_frame(ctx, symtab, vname, is_mut, mlen, 0, symtab->current_call_depth, is_explicit_decl, ln);
                    if (sym) {
                        if (sym->max_len > 0 && v && v->kind == VAL_STRING && v->as.s_val && (int)strlen(v->as.s_val) > sym->max_len) {
                            char *tr = (char *)arena_alloc(ar, (size_t)sym->max_len + 1);
                            if (tr) {
                                memcpy(tr, v->as.s_val, (size_t)sym->max_len);
                                tr[sym->max_len] = '\0';
                                v = val_new_nil(ar);
                                if (v) { v->kind = VAL_STRING; v->as.s_val = tr; }
                            }
                        }
                        sym->val = v ? v : val_new_nil(ar);
                    }
                }
                break;
            }
            case OP_NEW_LIST:
                if (!vm_push(ctx, ch, stack, &sp, val_new_list(ar), ln)) return val_new_nil(ar);
                break;
            case OP_LIST_PUSH: {
                AgamValue *item = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *lst = (sp > 0) ? stack[sp - 1] : NULL;
                if (lst && lst->kind == VAL_LIST) list_push(ar, lst, item);
                break;
            }
            case OP_NEW_MAP:
                if (!vm_push(ctx, ch, stack, &sp, val_new_map(ar), ln)) return val_new_nil(ar);
                break;
            case OP_MAP_SET: {
                const char *k = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *mp = (sp > 0) ? stack[sp - 1] : NULL;
                if (mp && mp->kind == VAL_MAP) map_set(ar, mp, k, v);
                break;
            }
            case OP_INDEX_GET: {
                AgamValue *idx_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *obj = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *res = val_new_nil(ar);
                if (obj && obj->kind == VAL_LIST) {
                    int i = val_to_int(idx_v);
                    if (i >= 0 && i < obj->as.list.count) res = obj->as.list.items[i];
                } else if (obj && obj->kind == VAL_MAP) {
                    char kbuf[256];
                    val_to_string(ar, idx_v, kbuf, sizeof(kbuf));
                    res = map_get(ar, obj, kbuf);
                }
                if (!vm_push(ctx, ch, stack, &sp, res, ln)) return val_new_nil(ar);
                break;
            }
            case OP_INDEX_SET: {
                AgamValue *new_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *idx_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *obj = (sp > 0) ? stack[--sp] : NULL;
                if (obj && obj->kind == VAL_LIST) {
                    int i = val_to_int(idx_v);
                    if (i >= 0 && i < obj->as.list.count) obj->as.list.items[i] = new_v;
                } else if (obj && obj->kind == VAL_MAP) {
                    char kbuf[256];
                    val_to_string(ar, idx_v, kbuf, sizeof(kbuf));
                    map_set(ar, obj, kbuf, new_v);
                }
                break;
            }
            case OP_ADD: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if ((a && a->kind == VAL_STRING) || (b && b->kind == VAL_STRING)) {
                    const char *sa = val_to_cstr_arena(ar, a);
                    const char *sb = val_to_cstr_arena(ar, b);
                    size_t la = strlen(sa), lb = strlen(sb);
                    char *joined;
                    AgamValue *rv;
                    if (agam_vm_apply_guard_err(ctx, ch, ln, agam_guard_charge_mem(guard, la + lb + 1))) {
                        return val_new_nil(ar);
                    }
                    joined = (char *)arena_alloc(ar, la + lb + 1);
                    if (!joined) {
                        set_script_error(ctx, ln, "gagal alokasi penggabungan string");
                        return val_new_nil(ar);
                    }
                    rv = val_new_nil(ar);
                    memcpy(joined, sa, la);
                    memcpy(joined + la, sb, lb + 1);
                    if (rv) { rv->kind = VAL_STRING; rv->as.s_val = joined; }
                    if (!vm_push(ctx, ch, stack, &sp, rv, ln)) return val_new_nil(ar);
                } else if ((a && a->kind == VAL_FLOAT) || (b && b->kind == VAL_FLOAT)) {
                    if (!vm_push(ctx, ch, stack, &sp, val_new_float(ar, val_to_float(a) + val_to_float(b)), ln)) return val_new_nil(ar);
                } else {
                    long long ia = val_to_i64(a), ib = val_to_i64(b), ir;
                    AgamValue *res = __builtin_add_overflow(ia, ib, &ir) ? val_new_float(ar, (double)ia + (double)ib) : val_new_int(ar, ir);
                    if (!vm_push(ctx, ch, stack, &sp, res, ln)) return val_new_nil(ar);
                }
                break;
            }
            case OP_SUB: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if ((a && a->kind == VAL_FLOAT) || (b && b->kind == VAL_FLOAT)) {
                    if (!vm_push(ctx, ch, stack, &sp, val_new_float(ar, val_to_float(a) - val_to_float(b)), ln)) return val_new_nil(ar);
                } else {
                    long long ia = val_to_i64(a), ib = val_to_i64(b), ir;
                    AgamValue *res = __builtin_sub_overflow(ia, ib, &ir) ? val_new_float(ar, (double)ia - (double)ib) : val_new_int(ar, ir);
                    if (!vm_push(ctx, ch, stack, &sp, res, ln)) return val_new_nil(ar);
                }
                break;
            }
            case OP_MUL: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if ((a && a->kind == VAL_FLOAT) || (b && b->kind == VAL_FLOAT)) {
                    if (!vm_push(ctx, ch, stack, &sp, val_new_float(ar, val_to_float(a) * val_to_float(b)), ln)) return val_new_nil(ar);
                } else {
                    long long ia = val_to_i64(a), ib = val_to_i64(b), ir;
                    AgamValue *res = __builtin_mul_overflow(ia, ib, &ir) ? val_new_float(ar, (double)ia * (double)ib) : val_new_int(ar, ir);
                    if (!vm_push(ctx, ch, stack, &sp, res, ln)) return val_new_nil(ar);
                }
                break;
            }
            case OP_DIV: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if ((a && a->kind == VAL_FLOAT) || (b && b->kind == VAL_FLOAT)) {
                    double db = val_to_float(b);
                    if (!vm_push(ctx, ch, stack, &sp, val_new_float(ar, (db != 0.0) ? (val_to_float(a) / db) : 0.0), ln)) return val_new_nil(ar);
                } else {
                    long long ia = val_to_i64(a), ib = val_to_i64(b);
                    AgamValue *res;
                    if (ib == 0) res = val_new_int(ar, 0);
                    else if (ib == -1) res = (ia == LLONG_MIN) ? val_new_float(ar, -(double)ia) : val_new_int(ar, -ia);
                    else res = val_new_int(ar, ia / ib);
                    if (!vm_push(ctx, ch, stack, &sp, res, ln)) return val_new_nil(ar);
                }
                break;
            }
            case OP_MOD: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                long long ib = val_to_i64(b);
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, (ib != 0 && ib != -1) ? (val_to_i64(a) % ib) : 0), ln)) return val_new_nil(ar);
                break;
            }
            case OP_NEG: {
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if (a && a->kind == VAL_FLOAT) {
                    if (!vm_push(ctx, ch, stack, &sp, val_new_float(ar, -a->as.f_val), ln)) return val_new_nil(ar);
                } else {
                    long long ia = val_to_i64(a);
                    AgamValue *res = (ia == LLONG_MIN) ? val_new_float(ar, -(double)ia) : val_new_int(ar, -ia);
                    if (!vm_push(ctx, ch, stack, &sp, res, ln)) return val_new_nil(ar);
                }
                break;
            }
            case OP_NOT: {
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, val_is_truthy(a) ? 0 : 1), ln)) return val_new_nil(ar);
                break;
            }
            case OP_CMP_EQ:
            case OP_CMP_NEQ: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                int eq = 0;
                if ((a && a->kind == VAL_STRING) || (b && b->kind == VAL_STRING)) {
                    const char *sa = val_to_cstr_arena(ar, a);
                    const char *sb = val_to_cstr_arena(ar, b);
                    eq = (strcmp(sa, sb) == 0) ? 1 : 0;
                } else if (a && b && a->kind == VAL_INT && b->kind == VAL_INT) {
                    eq = (a->as.i_val == b->as.i_val) ? 1 : 0;
                } else {
                    eq = (val_to_float(a) == val_to_float(b)) ? 1 : 0;
                }
                if (inst.op == OP_CMP_NEQ) eq = !eq;
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, eq), ln)) return val_new_nil(ar);
                break;
            }
            case OP_CMP_GT:
            case OP_CMP_GTE:
            case OP_CMP_LT:
            case OP_CMP_LTE: {
                AgamValue *b = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *a = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                int res = 0;
                if (a && b && a->kind == VAL_INT && b->kind == VAL_INT) {
                    long long xa = a->as.i_val, xb = b->as.i_val;
                    if (inst.op == OP_CMP_GT) res = (xa > xb);
                    else if (inst.op == OP_CMP_GTE) res = (xa >= xb);
                    else if (inst.op == OP_CMP_LT) res = (xa < xb);
                    else res = (xa <= xb);
                } else {
                    double da = val_to_float(a), db = val_to_float(b);
                    if (inst.op == OP_CMP_GT) res = (da > db);
                    else if (inst.op == OP_CMP_GTE) res = (da >= db);
                    else if (inst.op == OP_CMP_LT) res = (da < db);
                    else res = (da <= db);
                }
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, res ? 1 : 0), ln)) return val_new_nil(ar);
                break;
            }
            case OP_JMP:
                if (inst.a < ip && ctx->arena.bytes > ctx->gc_batas) vm_gc(ctx);
                ip = inst.a;
                break;
            case OP_JMP_IF_FALSE: {
                AgamValue *cond = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if (!val_is_truthy(cond)) {
                    if (inst.b) {
                        if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, 0), ln)) return val_new_nil(ar);
                    }
                    ip = inst.a;
                }
                break;
            }
            case OP_JMP_IF_TRUE: {
                AgamValue *cond = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                if (val_is_truthy(cond)) {
                    if (inst.b) {
                        if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, 1), ln)) return val_new_nil(ar);
                    }
                    ip = inst.a;
                }
                break;
            }
            case OP_CALL_FUNC: {
                const char *fname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                int argc = inst.b;
                AgamValue *args[12] = {0};
                int i;
                AgamValue *builtin_res;
                const AgamBcFunc *bfn = NULL;
                AgamChunk *chf = ch;

                if (argc > 12) {
                    set_script_error_ex(ctx, ch->filename, ln,
                        "jumlah argumen fungsi melebihi batas maksimal 12",
                        "kelompokkan parameter ke dalam Map atau List");
                    return val_new_nil(ar);
                }
                for (i = argc - 1; i >= 0; i--) {
                    args[i] = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                }

                builtin_res = eval_builtin(ctx, symtab, fname, args, argc, ln);
                if (builtin_res) {
                    if (agam_vm_apply_guard_err(ctx, ch, ln, agam_guard_check_deadline_now(guard))) {
                        return val_new_nil(ar);
                    }
                    if (!vm_push(ctx, ch, stack, &sp, builtin_res, ln)) return val_new_nil(ar);
                    break;
                }

                for (i = 0; i < ch->func_count; i++) {
                    if (agam_stricmp(ch->funcs[i].name, fname) == 0) {
                        bfn = &ch->funcs[i];
                        break;
                    }
                }
                for (i = 0; !bfn && i < ctx->chunk_fungsi_n; i++) {
                    AgamChunk *lain = (AgamChunk *)ctx->chunk_fungsi[i];
                    int j;
                    for (j = 0; j < lain->func_count; j++) {
                        if (agam_stricmp(lain->funcs[j].name, fname) == 0) {
                            bfn = &lain->funcs[j];
                            chf = lain;
                            break;
                        }
                    }
                }
                if (!bfn) {
                    set_script_error_ex(ctx, ch->filename, ln, "fungsi tidak ditemukan", "periksa nama fungsi atau definisi 'Fungsi'");
                    return val_new_nil(ar);
                }

                {
                    int saved_count = symtab->count;
                    int saved_depth = symtab->current_call_depth;
                    int next_depth = saved_depth + 1;
                    AgamValue *fres;
                    if (next_depth > 128) {
                        set_script_error_ex(ctx, ch->filename, ln,
                            "kedalaman rekursi melebihi batas (maksimal 128 level)",
                            "pastikan fungsi rekursif memiliki kondisi berhenti (base case)");
                        return val_new_nil(ar);
                    }
                    symtab->current_call_depth = next_depth;
                    for (i = 0; i < bfn->param_count; i++) {
                        Symbol *ps = ensure_symbol_in_frame(ctx, symtab, bfn->params[i], 1, 65535, 1, next_depth, 1, ln);
                        if (ps) ps->val = (i < argc && args[i]) ? args[i] : val_new_nil(ar);
                    }
                    fres = vm_run_range_guarded(ctx, chf, symtab, bfn->entry_ip, 1, ln, guard);
                    symtab->count = saved_count;
                    symtab->current_call_depth = saved_depth;
                    if (agam_vm_apply_guard_err(ctx, ch, ln, agam_guard_check_deadline_now(guard))) {
                        return val_new_nil(ar);
                    }
                    if (!vm_push(ctx, ch, stack, &sp, fres, ln)) return val_new_nil(ar);
                }
                break;
            }
            case OP_RET: {
                AgamValue *rv = (sp > 0) ? stack[--sp] : val_new_int(ar, 0);
                (void)stop_on_ret;
                return rv;
            }
            case OP_EMIT_RESPON: {
                AgamValue *v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                const char *raw_s;
                if (inst.a == 2) {
                    ctx->is_json = 1;
                    if (v && (v->kind == VAL_MAP || v->kind == VAL_LIST)) {
                        raw_s = val_to_json_arena(ar, v);
                    } else {
                        raw_s = val_to_cstr_arena(ar, v);
                    }
                } else {
                    raw_s = val_to_cstr_arena(ar, v);
                }
                if (inst.a == 1) {
                    char *esc_s = escape_html_arena(ar, raw_s);
                    tambah_html(ctx, esc_s);
                    tambah_html(ctx, "\n");
                } else {
                    tambah_html(ctx, raw_s);
                    if (inst.a == 2) tambah_html(ctx, "\n");
                }
                break;
            }
            case OP_DB_BUKA: {
                AgamValue *p = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char path_s[512];
                val_to_string(ar, p, path_s, sizeof(path_s));
                db_buka_helper(ctx, path_s, ln);
                break;
            }
            case OP_DB_JALAN: {
                AgamValue *s = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                const char *sql_s = val_to_cstr_arena(ar, s);
                db_jalan_helper(ctx, sql_s, ln);
                break;
            }
            case OP_DB_KUERI: {
                AgamValue *sql_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *qn_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char qn_s[64];
                const char *sql_s = val_to_cstr_arena(ar, sql_v);
                val_to_string(ar, qn_v, qn_s, sizeof(qn_s));
                db_kueri_helper(ctx, qn_s, sql_s, ln);
                break;
            }
            case OP_DB_BARIS: {
                const char *qn = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                if (!vm_push(ctx, ch, stack, &sp, val_new_int(ar, db_baris_helper(ctx, qn)), ln)) return val_new_nil(ar);
                break;
            }
            case OP_DB_AMBIL: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *col_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *qn_v = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char qn_s[64], col_s[128];
                Symbol *dst = find_symbol_mut(symtab, vname);
                val_to_string(ar, qn_v, qn_s, sizeof(qn_s));
                val_to_string(ar, col_v, col_s, sizeof(col_s));
                if (!dst || !dst->is_mutable) {
                    set_script_error_ex(ctx, ch->filename, ln, "variabel tujuan db_ambil tidak valid atau bersifat 'let'", "deklarasikan dengan 'var'");
                    return val_new_nil(ar);
                }
                dst->is_moved = 0;
                dst->val = db_ambil_value_helper(ctx, qn_s, col_s, ln);
                break;
            }
            case OP_DB_TUTUP:
                db_tutup_helper(ctx);
                break;
            case OP_AMBIL_QUERY:
            case OP_AMBIL_POST: {
                int is_post = (inst.op == OP_AMBIL_POST);
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *kv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char key_s[128];
                size_t tmp_cap = (ctx->body_len > 65536) ? (size_t)ctx->body_len + 1 : 65536;
                char *tmp;
                Symbol *dst = find_symbol_mut(symtab, vname);
                val_to_string(ar, kv, key_s, sizeof(key_s));
                if (!dst || !dst->is_mutable) {
                    set_script_error(ctx, ln, "variabel tujuan ambil_query/ambil_post bersifat 'let' atau belum ada");
                    return val_new_nil(ar);
                }
                tmp = (char *)malloc(tmp_cap);
                if (!tmp) {
                    set_script_error(ctx, ln, "memori tidak cukup saat membaca parameter input");
                    return val_new_nil(ar);
                }
                tmp[0] = '\0';
                if (is_post) ambil_form_str_ctx(ctx, key_s, tmp, (int)tmp_cap);
                else ambil_query_str(ctx->req_buf, key_s, tmp, (int)tmp_cap);
                dst->is_moved = 0;
                if (tmp[0] != '\0') {
                    if (dst->val && dst->val->kind == VAL_INT) {
                        char *end_p = NULL;
                        long long iv;
                        errno = 0;
                        iv = strtoll(tmp, &end_p, 10);
                        while (end_p && (*end_p == ' ' || *end_p == '\t')) end_p++;
                        if (errno == 0 && end_p && *end_p == '\0') {
                            dst->val = val_new_int(ar, iv);
                        } else {
                            catat_error_input(ctx, "Input angka bulat tidak valid");
                        }
                    } else if (dst->val && dst->val->kind == VAL_FLOAT) {
                        char *end_p = NULL;
                        double fv;
                        errno = 0;
                        fv = strtod(tmp, &end_p);
                        while (end_p && (*end_p == ' ' || *end_p == '\t')) end_p++;
                        if (errno == 0 && end_p && *end_p == '\0') {
                            dst->val = val_new_float(ar, fv);
                        } else {
                            catat_error_input(ctx, "Input angka desimal tidak valid");
                        }
                    } else {
                        dst->val = val_new_str(ar, tmp);
                    }
                } else if (!dst->val || dst->val->kind == VAL_NIL) {
                    dst->val = val_new_str(ar, "");
                }
                free(tmp);
                break;
            }
            case OP_AMBIL_FILE: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *fv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char fname_s[128] = "foto";
                Symbol *dst = find_symbol_mut(symtab, vname);
                AgamValue *map_res;
                val_to_string(ar, fv, fname_s, sizeof(fname_s));
                map_res = proses_ambil_file_helper(ctx, fname_s, ln);
                if (dst && dst->is_mutable) {
                    dst->is_moved = 0;
                    dst->val = map_res;
                }
                break;
            }
            case OP_AMBIL_URL: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *uv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char url_s[1024];
                int http_ok = 0;
                char *resp_s;
                AgamIniConfig cfg;
                size_t max_url_bytes;
                Symbol *dst = find_symbol_mut(symtab, vname);
                val_to_string(ar, uv, url_s, sizeof(url_s));
                if (!dst || !dst->is_mutable) {
                    set_script_error(ctx, ln, "variabel tujuan ambil_url tidak valid");
                    return val_new_nil(ar);
                }
                agam_get_config_snapshot(&cfg);
                max_url_bytes = (size_t)resolve_cfg_cap_bytes(cfg.max_url_resp_kb, AGAM_DEFAULT_MAX_URL_KB, AGAM_HARD_MAX_URL_CAP);
                resp_s = ambil_url_winhttp_arena(ar, url_s, max_url_bytes, &http_ok);
                (void)http_ok;
                if (agam_vm_apply_guard_err(ctx, ch, ln, agam_guard_check_deadline_now(guard))) {
                    return val_new_nil(ar);
                }
                dst->is_moved = 0;
                dst->val = val_new_str(ar, resp_s ? resp_s : "");
                break;
            }
            case OP_AMBIL_JSON: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *kv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *jv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                const char *json_s = val_to_cstr_arena(ar, jv);
                char key_s[128];
                size_t jlen = json_s ? strlen(json_s) : 0;
                size_t out_cap = (jlen > 65536) ? (jlen + 1) : 65536;
                char *out_s;
                Symbol *dst = find_symbol_mut(symtab, vname);
                val_to_string(ar, kv, key_s, sizeof(key_s));
                if (!dst || !dst->is_mutable) {
                    set_script_error(ctx, ln, "variabel tujuan ambil_json tidak valid");
                    return val_new_nil(ar);
                }
                out_s = (char *)malloc(out_cap);
                if (!out_s) {
                    set_script_error(ctx, ln, "memori tidak cukup saat ekstraksi JSON");
                    return val_new_nil(ar);
                }
                ekstrak_json_key(json_s, key_s, out_s, out_cap);
                dst->is_moved = 0;
                if (dst->val && dst->val->kind == VAL_INT) dst->val = val_new_int(ar, strtoll(out_s, NULL, 10));
                else if (dst->val && dst->val->kind == VAL_FLOAT) dst->val = val_new_float(ar, atof(out_s));
                else dst->val = val_new_str(ar, out_s);
                free(out_s);
                break;
            }
            case OP_SIARKAN: {
                AgamValue *mv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *cv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char ch_s[64];
                const char *msg_s;
                extern void sse_siarkan_pesan(const char *channel, const char *pesan);
                val_to_string(ar, cv, ch_s, sizeof(ch_s));
                msg_s = val_to_sse_payload_arena(ar, mv);
                sse_siarkan_pesan(ch_s, msg_s);
                break;
            }
            case OP_SIARKAN_EVENT: {
                AgamValue *mv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *ev = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *cv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char ch_s[64], ev_s[64];
                const char *msg_s;
                val_to_string(ar, cv, ch_s, sizeof(ch_s));
                val_to_string(ar, ev, ev_s, sizeof(ev_s));
                msg_s = val_to_sse_payload_arena(ar, mv);
                sse_siarkan_event(ch_s, ev_s, msg_s);
                break;
            }
            case OP_SISIPKAN: {
                AgamValue *fv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char f_s[256];
                val_to_string(ar, fv, f_s, sizeof(f_s));
                jalankan_file_agam_internal(ctx, f_s, symtab, 1);
                if (agam_vm_apply_guard_err(ctx, ch, ln, agam_guard_check_deadline_now(guard))) {
                    return val_new_nil(ar);
                }
                break;
            }
            case OP_ALIH_KE: {
                AgamValue *uv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char u_s[512];
                val_to_string(ar, uv, u_s, sizeof(u_s));
                if (strpbrk(u_s, "\r\n") != NULL || agam_strnicmp(u_s, "javascript:", 11) == 0) {
                    set_script_error(ctx, ln, "URL alih_ke tidak aman");
                } else {
                    snprintf(ctx->redirect_url, sizeof(ctx->redirect_url), "%s", u_s);
                    ctx->http_status = 302;
                }
                return val_new_nil(ar);
            }
            case OP_SET_COOKIE: {
                AgamValue *vv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *nv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char n_s[128], v_s[256], hdr[460];
                const char *sec_flag = ctx->is_https_proxy ? "; Secure" : "";
                val_to_string(ar, nv, n_s, sizeof(n_s));
                val_to_string(ar, vv, v_s, sizeof(v_s));
                if (strpbrk(n_s, "\r\n;") == NULL && strpbrk(v_s, "\r\n;") == NULL && n_s[0] != '\0') {
                    snprintf(hdr, sizeof(hdr), "Set-Cookie: %s=%s; Path=/; HttpOnly; SameSite=Lax%s\r\n", n_s, v_s, sec_flag);
                    append_str(ctx->set_cookie_header, sizeof(ctx->set_cookie_header), hdr);
                }
                break;
            }
            case OP_HASH_PASS: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *sv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char raw_s[2048], kdf_s[160];
                Symbol *dst = find_symbol_mut(symtab, vname);
                val_to_string(ar, sv, raw_s, sizeof(raw_s));
                if (!hash_password_pbkdf2_hex(raw_s, kdf_s, sizeof(kdf_s))) {
                    set_script_error_ex(ctx, ch->filename, ln,
                        "gagal melakukan hashing password dengan PBKDF2-SHA256",
                        "periksa ketersediaan OpenSSL (libcrypto) dan sumber acak sistem");
                    return val_new_nil(ar);
                }
                if (dst && dst->is_mutable) {
                    dst->is_moved = 0;
                    dst->val = val_new_str(ar, kdf_s);
                }
                break;
            }
            case OP_SESSION_SET: {
                AgamValue *vv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                AgamValue *kv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char k_s[128], v_s[8192];
                val_to_string(ar, kv, k_s, sizeof(k_s));
                val_to_string(ar, vv, v_s, sizeof(v_s));
                session_set_helper(ctx, k_s, v_s, ln);
                break;
            }
            case OP_SESSION_GET: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                AgamValue *kv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char k_s[128], v_s[8192];
                Symbol *dst = find_symbol_mut(symtab, vname);
                val_to_string(ar, kv, k_s, sizeof(k_s));
                session_get_helper(ctx, k_s, v_s, sizeof(v_s));
                if (dst && dst->is_mutable) {
                    dst->is_moved = 0;
                    dst->val = val_new_str(ar, v_s);
                }
                break;
            }
            case OP_SESSION_HAPUS: {
                AgamValue *kv = (sp > 0) ? stack[--sp] : val_new_nil(ar);
                char k_s[128];
                val_to_string(ar, kv, k_s, sizeof(k_s));
                session_hapus_helper(ctx, k_s);
                break;
            }
            case OP_SESSION_CLEAR: {
                session_clear_all_helper(ctx);
                sync_csrf_symbol(ctx, symtab);
                break;
            }
            case OP_WAJIB: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                Symbol *sym = find_symbol_mut(symtab, vname);
                if (sym && sym->val && sym->val->kind == VAL_STRING) {
                    char *tmp = arena_strdup(ar, sym->val->as.s_val ? sym->val->as.s_val : "");
                    trim_inplace(tmp);
                    if (tmp[0] == '\0') {
                        catat_error_input(ctx, "Field wajib kosong");
                        sym->val = val_new_str(ar, "Tanpa_Input");
                    }
                }
                break;
            }
            case OP_RENTANG: {
                const char *vname = (inst.a >= 0 && inst.a < ch->str_count) ? ch->str_consts[inst.a] : "";
                long long mn = (inst.b >= 0 && inst.b < ch->i64_count) ? ch->i64_consts[inst.b] : 0;
                long long mx = (inst.b >= 0 && inst.b + 1 < ch->i64_count) ? ch->i64_consts[inst.b + 1] : 0;
                Symbol *sym = find_symbol_mut(symtab, vname);
                if (sym) {
                    long long iv = val_to_i64(sym->val);
                    if (iv < mn) { catat_error_input(ctx, "Nilai di bawah rentang"); sym->val = val_new_int(ar, mn); }
                    if (iv > mx) { catat_error_input(ctx, "Nilai di atas rentang"); sym->val = val_new_int(ar, mx); }
                }
                break;
            }
            case OP_HALT:
                return val_new_int(ar, 0);
            default:
                break;
        }
    }
    return val_new_int(ar, 0);
}

#undef sp

void jalankan_file_agam_internal(AgamContext *ctx, const char *nama_file, SymbolTable *shared_symtab, int is_include) {
    char clean_name[256] = "";
    char resolved_path[AGAM_MAX_PATH];
    FILE *f;
    long sz;
    char *raw_src;
    char *proc_src;
    int butuh_sesi = 0;
    AgamChunk *chunk;
    SymbolTable local_symtab;
    SymbolTable *st = shared_symtab ? shared_symtab : &local_symtab;
    AgamIniConfig cfg;
    AgamExecGuard *guard = NULL;
    int guard_owner = 0;
    size_t i = 0, o = 0;

    if (!ctx) return;

    agam_get_config_snapshot(&cfg);

    if (!is_include) {
        uint64_t timeout_ms = (cfg.request_timeout_ms > 0)
            ? (uint64_t)cfg.request_timeout_ms
            : AGAM_DEFAULT_SCRIPT_TIMEOUT_MS;
        memset(&local_symtab, 0, sizeof(local_symtab));
        ctx->include_depth = 0;
        guard = agam_guard_acquire_request(
            ctx,
            AGAM_DEFAULT_MAX_INSTRUCTIONS,
            timeout_ms,
            agam_resolve_req_mem_limit(),
            &guard_owner
        );
    } else {
        if (ctx->include_depth >= AGAM_MAX_INCLUDE_DEPTH) {
            set_script_error(ctx, 1, "kedalaman sisipkan terlalu dalam");
            return;
        }
        ctx->include_depth++;
        guard = agam_guard_lookup_request(ctx);
    }

    if (!nama_file || nama_file[0] == '\0') {
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    while (nama_file[i] && o < sizeof(clean_name) - 1) {
        char ch = nama_file[i++];
        if (ch == '\\') ch = '/';
        clean_name[o++] = ch;
    }
    clean_name[o] = '\0';

    if (strstr(clean_name, "..") != NULL) {
        set_script_error(ctx, 1, "path file mengandung '..' tidak diizinkan");
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    if (!path_aman_di_dalam_root(clean_name, NULL, resolved_path, sizeof(resolved_path))) {
        set_script_error(ctx, 1, "akses file di luar root aplikasi ditolak");
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    f = fopen(resolved_path, "rb");
    if (!f) {
        if (!is_include) {
            ctx->http_status = 404;
            tambah_html(ctx, "<h1>404 - Halaman Tidak Ditemukan</h1>");
        } else {
            set_script_error(ctx, 1, "file pada sisipkan tidak ditemukan");
        }
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (sz < 0 || sz > (long)cfg.max_script_kb * 1024L) {
        fclose(f);
        set_script_error(ctx, 1, "ukuran file skrip melebihi batas max_script_kb");
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    raw_src = (char *)malloc((size_t)sz + 1);
    if (!raw_src) {
        fclose(f);
        set_script_error(ctx, 1, "memori tidak cukup untuk membaca skrip");
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }
    if (sz > 0) {
        size_t nread = fread(raw_src, 1, (size_t)sz, f);
        raw_src[nread] = '\0';
    } else {
        raw_src[0] = '\0';
    }
    fclose(f);

    ctx->check_ketat = cfg.sintaks_ketat;
    ctx->check_msg[0] = '\0';
    if (cfg.sintaks_ketat) {
        const char *p = raw_src;
        while ((p = strstr(p, "[@")) != NULL) {
            const char *tutup = strstr(p + 2, "@]");
            if (!tutup) {
                /* tanpa ini, sisa kode skrip akan tampil ke pengunjung */
                char pesan[400];
                snprintf(pesan, sizeof(pesan), "%s: tag [@ tidak ditutup dengan @]", clean_name);
                free(raw_src);
                set_script_error(ctx, 1, pesan);
                if (is_include) ctx->include_depth--;
                else if (guard_owner) agam_guard_release_request(ctx);
                return;
            }
            p = tutup + 2;
        }
    }
    proc_src = preprocess_agam_source(raw_src);
    free(raw_src);
    if (!proc_src) {
        set_script_error(ctx, 1, "gagal memproses blok [@agam ... @]");
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    snprintf(ctx->current_file, sizeof(ctx->current_file), "%s", clean_name);
    butuh_sesi = sumber_butuh_session(proc_src);
    chunk = get_cached_chunk(ctx, resolved_path, clean_name, proc_src);
    free(proc_src);

    if (!chunk) {
        char pesan[600];
        snprintf(pesan, sizeof(pesan), "%s: %s", clean_name,
                 ctx->check_msg[0] ? ctx->check_msg : "gagal mengompilasi skrip menjadi bytecode");
        set_script_error(ctx, 1, pesan);
        if (is_include) ctx->include_depth--;
        else if (guard_owner) agam_guard_release_request(ctx);
        return;
    }

    if (is_include && butuh_sesi) {
        pastikan_session_aktif(ctx);
        sync_csrf_symbol(ctx, st);
    }
    if (!is_include) {
        if (butuh_sesi) pastikan_session_aktif(ctx);
        {
            Symbol *sym_valid = ensure_symbol(ctx, st, "input_valid", 1, 16, 0, 1);
            Symbol *sym_err   = ensure_symbol(ctx, st, "pesan_error", 1, 256, 0, 1);
            Symbol *sym_csrf  = ensure_symbol(ctx, st, "csrf_token", 0, 128, 0, 1);
            Symbol *sym_meth  = ensure_symbol(ctx, st, "metode_http", 0, 16, 0, 1);
            Symbol *sym_up_ok = ensure_symbol(ctx, st, "upload_ok", 1, 16, 0, 1);
            Symbol *sym_up_fn = ensure_symbol(ctx, st, "uploaded_file", 1, 256, 0, 1);
            Symbol *sym_up_pt = ensure_symbol(ctx, st, "uploaded_path", 1, 320, 0, 1);
            Symbol *sym_up_st = ensure_symbol(ctx, st, "upload_status", 1, 320, 0, 1);

            if (sym_valid) sym_valid->val = val_new_int(&ctx->arena, ctx->input_valid);
            if (sym_err)   sym_err->val   = val_new_str(&ctx->arena, ctx->pesan_error);
            if (sym_csrf)  sym_csrf->val  = val_new_str(&ctx->arena, ctx->csrf_token);
            if (sym_meth)  sym_meth->val  = val_new_str(&ctx->arena, ctx->http_method);
            if (sym_up_ok) sym_up_ok->val = val_new_int(&ctx->arena, ctx->upload_ok);
            if (sym_up_fn) sym_up_fn->val = val_new_str(&ctx->arena, ctx->uploaded_file);
            if (sym_up_pt) sym_up_pt->val = val_new_str(&ctx->arena, ctx->uploaded_path);
            if (sym_up_st) sym_up_st->val = val_new_str(&ctx->arena, ctx->upload_status);
        }
    }

    if (!is_include) {
        ctx->gc_frames = NULL;
        ctx->gc_lantai = ctx->arena.count; /* milik pemanggil tidak disentuh */
        ctx->gc_batas = ctx->arena.bytes + AGAM_GC_MIN_BYTES;
#ifdef AGAM_GC_STRESS
        ctx->gc_batas = 0;
#endif
        ctx->chunk_fungsi_n = 0;
    }
    if (chunk->func_count > 0 && ctx->chunk_fungsi_n < 32) {
        agam_chunk_retain(chunk);
        ctx->chunk_fungsi[ctx->chunk_fungsi_n++] = chunk;
    }

    vm_run_range_guarded(ctx, chunk, st, 0, 0, 1, guard);
    agam_chunk_release(chunk);
    if (!is_include) {
        while (ctx->chunk_fungsi_n > 0)
            agam_chunk_release((AgamChunk *)ctx->chunk_fungsi[--ctx->chunk_fungsi_n]);
    }

    if (is_include) ctx->include_depth--;
    else if (guard_owner) agam_guard_release_request(ctx);
}

void jalankan_file_agam(AgamContext *ctx, const char *nama_file) {
    jalankan_file_agam_internal(ctx, nama_file, NULL, 0);
}