#include "agam_async_task.h"
#include "agam_http_net.h"
#include "agam_ai_analitik.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define AGAM_ASYNC_MAX_TASKS   64
#define AGAM_ASYNC_ID_CAP      44
#define AGAM_ASYNC_TTL_SEC     120

typedef enum {
    AGAM_TASK_NONE = 0,
    AGAM_TASK_PENDING,
    AGAM_TASK_RUNNING,
    AGAM_TASK_DONE,
    AGAM_TASK_FAILED
} AgamTaskState;

typedef enum {
    AGAM_TASK_GET_URL = 1,
    AGAM_TASK_POST_JSON,
    AGAM_TASK_LLM
} AgamTaskKind;

typedef struct {
    int in_use;
    char id[AGAM_ASYNC_ID_CAP];
    AgamTaskKind kind;
    AgamTaskState state;
    char *url;
    char *payload;
    char *headers;
    char *konteks;
    char *provider;
    char *api_key;
    char *model;
    char *result_buf;
    int ok;
    int http_status;
    long long created_at;
    long long finished_at;
} AgamAsyncSlot;

typedef struct {
    int slot_idx;
    AgamIniConfig cfg;
} AgamAsyncWorkerArgs;

static AgamAsyncSlot g_async_slots[AGAM_ASYNC_MAX_TASKS];
static AgamMutex g_async_lock;
static int g_async_initialized = 0;
static unsigned long long g_async_seq = 0;

static char *dup_heap_cstr(const char *s) {
    size_t n;
    char *p;
    if (!s) s = "";
    n = strlen(s);
    p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

static void free_slot_buffers(AgamAsyncSlot *sl) {
    if (!sl) return;
    free(sl->url);
    free(sl->payload);
    free(sl->headers);
    free(sl->konteks);
    free(sl->provider);
    free(sl->api_key);
    free(sl->model);
    free(sl->result_buf);
    memset(sl, 0, sizeof(*sl));
}

static void purge_expired_locked(long long now) {
    int i;
    for (i = 0; i < AGAM_ASYNC_MAX_TASKS; i++) {
        AgamAsyncSlot *sl = &g_async_slots[i];
        if (!sl->in_use) continue;
        if (sl->state == AGAM_TASK_DONE || sl->state == AGAM_TASK_FAILED) {
            if (sl->finished_at > 0 && (now - sl->finished_at) > AGAM_ASYNC_TTL_SEC) {
                free_slot_buffers(sl);
            }
        }
    }
}

static const char *state_to_str(AgamTaskState st) {
    switch (st) {
        case AGAM_TASK_PENDING: return "menunggu";
        case AGAM_TASK_RUNNING: return "berjalan";
        case AGAM_TASK_DONE:    return "selesai";
        case AGAM_TASK_FAILED:  return "gagal";
        default:                return "tidak_ada";
    }
}

static int find_slot_by_id_locked(const char *id) {
    int i;
    if (!id || !*id) return -1;
    for (i = 0; i < AGAM_ASYNC_MAX_TASKS; i++) {
        if (g_async_slots[i].in_use && strcmp(g_async_slots[i].id, id) == 0) {
            return i;
        }
    }
    return -1;
}

static AgamValue *build_task_result_map(AgamArena *ar, const AgamAsyncSlot *sl) {
    AgamValue *m = val_new_map(ar);
    map_set(ar, m, "id", val_new_str(ar, sl->id));
    map_set(ar, m, "ok", val_new_int(ar, sl->ok));
    map_set(ar, m, "status", val_new_str(ar, state_to_str(sl->state)));
    map_set(ar, m, "http_status", val_new_int(ar, sl->http_status));
    map_set(ar, m, "hasil", val_new_str(ar, sl->result_buf ? sl->result_buf : ""));
    return m;
}

void agam_async_init(void) {
    if (g_async_initialized) return;
    agam_mutex_init(&g_async_lock);
    memset(g_async_slots, 0, sizeof(g_async_slots));
    g_async_initialized = 1;
}

void agam_async_shutdown(void) {
    int i;
    if (!g_async_initialized) return;
    agam_mutex_lock(&g_async_lock);
    for (i = 0; i < AGAM_ASYNC_MAX_TASKS; i++) {
        if (g_async_slots[i].in_use) {
            free_slot_buffers(&g_async_slots[i]);
        }
    }
    agam_mutex_unlock(&g_async_lock);
    agam_mutex_destroy(&g_async_lock);
    g_async_initialized = 0;
}

static AgamThreadRet AGAM_THREAD_CALL agam_async_worker_thread(AgamThreadArg arg) {
    AgamAsyncWorkerArgs *w = (AgamAsyncWorkerArgs *)arg;
    int idx;
    AgamIniConfig cfg;
    AgamAsyncSlot snap;
    char *res_copy = NULL;
    int ok = 0;
    int status = 0;

    if (!w) return AGAM_THREAD_RET(0);
    idx = w->slot_idx;
    cfg = w->cfg;
    free(w);

    if (idx < 0 || idx >= AGAM_ASYNC_MAX_TASKS) return AGAM_THREAD_RET(0);

    agam_mutex_lock(&g_async_lock);
    if (!g_async_slots[idx].in_use) {
        agam_mutex_unlock(&g_async_lock);
        return AGAM_THREAD_RET(0);
    }
    g_async_slots[idx].state = AGAM_TASK_RUNNING;
    snap = g_async_slots[idx];
    snap.url = dup_heap_cstr(g_async_slots[idx].url);
    snap.payload = dup_heap_cstr(g_async_slots[idx].payload);
    snap.headers = dup_heap_cstr(g_async_slots[idx].headers);
    snap.konteks = dup_heap_cstr(g_async_slots[idx].konteks);
    snap.provider = dup_heap_cstr(g_async_slots[idx].provider);
    snap.api_key = dup_heap_cstr(g_async_slots[idx].api_key);
    snap.model = dup_heap_cstr(g_async_slots[idx].model);
    snap.result_buf = NULL;
    agam_mutex_unlock(&g_async_lock);

    if (snap.kind == AGAM_TASK_GET_URL) {
        AgamArena tmp_ar;
        size_t max_bytes = (cfg.max_url_resp_kb > 0) ? (size_t)cfg.max_url_resp_kb * 1024U : (512U * 1024U);
        char *out;
        arena_init(&tmp_ar);
        out = ambil_url_winhttp_arena(&tmp_ar, snap.url ? snap.url : "", max_bytes, &ok);
        res_copy = dup_heap_cstr(out ? out : "");
        status = ok ? 200 : 0;
        arena_free_all(&tmp_ar);
    } else if (snap.kind == AGAM_TASK_POST_JSON) {
        AgamArena tmp_ar;
        size_t max_bytes = (cfg.max_url_resp_kb > 0) ? (size_t)cfg.max_url_resp_kb * 1024U : (512U * 1024U);
        int tmo = (cfg.ai_timeout_ms > 0) ? cfg.ai_timeout_ms : 15000;
        char *out;
        arena_init(&tmp_ar);
        out = kirim_http_json_winhttp_arena(&tmp_ar,
                                          "POST",
                                          snap.url ? snap.url : "",
                                          snap.payload ? snap.payload : "{}",
                                          snap.headers ? snap.headers : "",
                                          max_bytes,
                                          tmo,
                                          &status,
                                          &ok);
        res_copy = dup_heap_cstr(out ? out : "");
        arena_free_all(&tmp_ar);
    } else if (snap.kind == AGAM_TASK_LLM) {
        AgamContext tmp_ctx;
        AgamValue *rmap;
        memset(&tmp_ctx, 0, sizeof(tmp_ctx));
        arena_init(&tmp_ctx.arena);
        rmap = tanya_llm_arena(&tmp_ctx,
                               snap.payload ? snap.payload : "",
                               snap.konteks ? snap.konteks : "",
                               snap.provider ? snap.provider : "",
                               (snap.url && snap.url[0]) ? snap.url : NULL,
                               (snap.api_key && snap.api_key[0]) ? snap.api_key : NULL,
                               (snap.model && snap.model[0]) ? snap.model : NULL);
        if (rmap) {
            const char *j = val_to_json_arena(&tmp_ctx.arena, rmap);
            res_copy = dup_heap_cstr(j ? j : "{}");
            ok = 1;
            status = 200;
        } else {
            res_copy = dup_heap_cstr("{\"ok\":0}");
            ok = 0;
        }
        arena_free_all(&tmp_ctx.arena);
    }

    free_slot_buffers(&snap);

    agam_mutex_lock(&g_async_lock);
    if (g_async_slots[idx].in_use) {
        free(g_async_slots[idx].result_buf);
        g_async_slots[idx].result_buf = res_copy ? res_copy : dup_heap_cstr("");
        g_async_slots[idx].ok = ok;
        g_async_slots[idx].http_status = status;
        g_async_slots[idx].finished_at = (long long)time(NULL);
        g_async_slots[idx].state = ok ? AGAM_TASK_DONE : AGAM_TASK_FAILED;
    } else {
        free(res_copy);
    }
    agam_mutex_unlock(&g_async_lock);

    return AGAM_THREAD_RET(0);
}

int agam_async_eval_builtin(AgamContext *ctx,
                            const char *fname,
                            AgamValue **args,
                            int argc,
                            int line,
                            AgamValue **out_val) {
    AgamArena *ar;
    (void)line;

    if (!ctx || !fname || !out_val) return 0;
    ar = &ctx->arena;

    if (agam_stricmp(fname, "mulai_tugas") == 0) {
        char jenis[32] = "";
        AgamTaskKind kind = AGAM_TASK_GET_URL;
        int slot_idx = -1, i;
        long long now = (long long)time(NULL);
        AgamAsyncWorkerArgs *wargs;
        AgamIniConfig cfg;

        agam_async_init();
        if (argc < 2 || !args[0] || !args[1]) {
            *out_val = val_new_str(ar, "");
            return 1;
        }

        val_to_string(ar, args[0], jenis, sizeof(jenis));
        if (agam_stricmp(jenis, "get_url") == 0 || agam_stricmp(jenis, "ambil_url") == 0) {
            kind = AGAM_TASK_GET_URL;
        } else if (agam_stricmp(jenis, "kirim_json") == 0 || agam_stricmp(jenis, "post_json") == 0) {
            kind = AGAM_TASK_POST_JSON;
        } else if (agam_stricmp(jenis, "llm") == 0 || agam_stricmp(jenis, "tanya_llm") == 0) {
            kind = AGAM_TASK_LLM;
        } else {
            *out_val = val_new_str(ar, "");
            return 1;
        }

        agam_get_config_snapshot(&cfg);

        agam_mutex_lock(&g_async_lock);
        purge_expired_locked(now);
        for (i = 0; i < AGAM_ASYNC_MAX_TASKS; i++) {
            if (!g_async_slots[i].in_use) {
                slot_idx = i;
                break;
            }
        }
        if (slot_idx < 0) {
            agam_mutex_unlock(&g_async_lock);
            *out_val = val_new_str(ar, "");
            return 1;
        }

        free_slot_buffers(&g_async_slots[slot_idx]);
        g_async_slots[slot_idx].in_use = 1;
        g_async_slots[slot_idx].kind = kind;
        g_async_slots[slot_idx].state = AGAM_TASK_PENDING;
        g_async_slots[slot_idx].created_at = now;
        snprintf(g_async_slots[slot_idx].id, AGAM_ASYNC_ID_CAP, "task_%lld_%llu", now, ++g_async_seq);

        if (kind == AGAM_TASK_GET_URL) {
            g_async_slots[slot_idx].url = dup_heap_cstr(val_to_cstr_arena(ar, args[1]));
        } else if (kind == AGAM_TASK_POST_JSON) {
            g_async_slots[slot_idx].url = dup_heap_cstr(val_to_cstr_arena(ar, args[1]));
            if (argc >= 3 && args[2]) {
                const char *p = (args[2]->kind == VAL_MAP || args[2]->kind == VAL_LIST)
                                ? val_to_json_arena(ar, args[2])
                                : val_to_cstr_arena(ar, args[2]);
                g_async_slots[slot_idx].payload = dup_heap_cstr(p);
            }
            if (argc >= 4 && args[3]) {
                g_async_slots[slot_idx].headers = dup_heap_cstr(val_to_cstr_arena(ar, args[3]));
            }
        } else if (kind == AGAM_TASK_LLM) {
            g_async_slots[slot_idx].payload = dup_heap_cstr(val_to_cstr_arena(ar, args[1]));
            if (argc >= 3 && args[2]) g_async_slots[slot_idx].konteks = dup_heap_cstr(val_to_cstr_arena(ar, args[2]));
            if (argc >= 4 && args[3]) g_async_slots[slot_idx].provider = dup_heap_cstr(val_to_cstr_arena(ar, args[3]));
            if (argc >= 5 && args[4]) g_async_slots[slot_idx].url = dup_heap_cstr(val_to_cstr_arena(ar, args[4]));
            if (argc >= 6 && args[5]) g_async_slots[slot_idx].api_key = dup_heap_cstr(val_to_cstr_arena(ar, args[5]));
            if (argc >= 7 && args[6]) g_async_slots[slot_idx].model = dup_heap_cstr(val_to_cstr_arena(ar, args[6]));
        }
        agam_mutex_unlock(&g_async_lock);

        wargs = (AgamAsyncWorkerArgs *)malloc(sizeof(*wargs));
        if (!wargs) {
            agam_mutex_lock(&g_async_lock);
            free_slot_buffers(&g_async_slots[slot_idx]);
            agam_mutex_unlock(&g_async_lock);
            *out_val = val_new_str(ar, "");
            return 1;
        }
        wargs->slot_idx = slot_idx;
        wargs->cfg = cfg;

        if (!agam_thread_spawn_detached(agam_async_worker_thread, wargs)) {
            free(wargs);
            agam_mutex_lock(&g_async_lock);
            free_slot_buffers(&g_async_slots[slot_idx]);
            agam_mutex_unlock(&g_async_lock);
            *out_val = val_new_str(ar, "");
            return 1;
        }

        *out_val = val_new_str(ar, g_async_slots[slot_idx].id);
        return 1;
    }

    if (agam_stricmp(fname, "status_tugas") == 0) {
        char id[AGAM_ASYNC_ID_CAP] = "";
        int idx;
        const char *st_str = "tidak_ada";
        agam_async_init();
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], id, sizeof(id));
        agam_mutex_lock(&g_async_lock);
        idx = find_slot_by_id_locked(id);
        if (idx >= 0) st_str = state_to_str(g_async_slots[idx].state);
        agam_mutex_unlock(&g_async_lock);
        *out_val = val_new_str(ar, st_str);
        return 1;
    }

    if (agam_stricmp(fname, "tunggu_tugas") == 0) {
        char id[AGAM_ASYNC_ID_CAP] = "";
        int timeout_ms = 15000;
        int elapsed = 0;
        AgamAsyncSlot snap;
        int found = 0;

        agam_async_init();
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], id, sizeof(id));
        if (argc >= 2 && args[1]) timeout_ms = val_to_int(args[1]);
        if (timeout_ms < 0) timeout_ms = 0;

        memset(&snap, 0, sizeof(snap));
        for (;;) {
            int idx;
            agam_mutex_lock(&g_async_lock);
            idx = find_slot_by_id_locked(id);
            if (idx < 0) {
                agam_mutex_unlock(&g_async_lock);
                break;
            }
            if (g_async_slots[idx].state == AGAM_TASK_DONE ||
                g_async_slots[idx].state == AGAM_TASK_FAILED) {
                snap = g_async_slots[idx];
                snap.result_buf = dup_heap_cstr(g_async_slots[idx].result_buf ? g_async_slots[idx].result_buf : "");
                found = 1;
                agam_mutex_unlock(&g_async_lock);
                break;
            }
            agam_mutex_unlock(&g_async_lock);

            if (elapsed >= timeout_ms) break;
            agam_sleep_ms(25);
            elapsed += 25;
        }

        if (!found) {
            AgamValue *m = val_new_map(ar);
            map_set(ar, m, "id", val_new_str(ar, id));
            map_set(ar, m, "ok", val_new_int(ar, 0));
            map_set(ar, m, "status", val_new_str(ar, "timeout"));
            map_set(ar, m, "http_status", val_new_int(ar, 0));
            map_set(ar, m, "hasil", val_new_str(ar, ""));
            *out_val = m;
            return 1;
        }

        *out_val = build_task_result_map(ar, &snap);
        free(snap.result_buf);
        return 1;
    }

    if (agam_stricmp(fname, "hapus_tugas") == 0) {
        char id[AGAM_ASYNC_ID_CAP] = "";
        int idx, ok = 0;
        agam_async_init();
        if (argc >= 1 && args[0]) val_to_string(ar, args[0], id, sizeof(id));
        agam_mutex_lock(&g_async_lock);
        idx = find_slot_by_id_locked(id);
        if (idx >= 0) {
            free_slot_buffers(&g_async_slots[idx]);
            ok = 1;
        }
        agam_mutex_unlock(&g_async_lock);
        *out_val = val_new_int(ar, ok);
        return 1;
    }

    return 0;
}