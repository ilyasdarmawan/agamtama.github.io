#include "agam_db.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* --- SINKRONISASI TULIS SQLITE (SINGLE-WRITER SAFE) --- */
static AgamMutex g_sqlite_write_lock;
static volatile long g_sqlite_write_lock_state = 0; /* 0 = belum, 1 = sedang init, 2 = siap */

static void agam_db_ensure_locks(void) {
    if (g_sqlite_write_lock_state == 2) return;
    if (agam_atomic_inc32(&g_sqlite_write_lock_state) == 1) {
        agam_mutex_init(&g_sqlite_write_lock);
        g_sqlite_write_lock_state = 2;
    } else {
        int spins = 0;
        while (g_sqlite_write_lock_state != 2 && spins < 5000) {
            agam_sleep_ms(1);
            spins++;
        }
    }
}

static int agam_sql_is_read_only(const char *sql) {
    const char *p = sql;
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == '(')) p++;
    if (!p || !*p) return 0;
    if (agam_strnicmp(p, "SELECT", 6) == 0) return 1;
    if (agam_strnicmp(p, "WITH", 4) == 0) return 1;
    if (agam_strnicmp(p, "EXPLAIN", 7) == 0) return 1;
    if (agam_strnicmp(p, "PRAGMA", 6) == 0 && strchr(p, '=') == NULL) {
        const char *q = p + 6;
        while (*q == ' ' || *q == '\t') q++;
        if (agam_strnicmp(q, "table_info", 10) == 0 ||
            agam_strnicmp(q, "index_list", 10) == 0 ||
            agam_strnicmp(q, "database_list", 13) == 0 ||
            agam_strnicmp(q, "journal_mode", 12) == 0 ||
            agam_strnicmp(q, "busy_timeout", 12) == 0) {
            return 1;
        }
    }
    return 0;
}

/* --- PENELUSURAN FILE DATABASE (.db, .sqlite, .sqlite3) REKURSIF --- */
#define AGAM_MAX_DB_SCAN_FILES 256
#define AGAM_MAX_DB_SCAN_DEPTH 8

static int agam_is_db_filename(const char *name) {
    const char *dot;
    if (!name || name[0] == '\0') return 0;
    dot = strrchr(name, '.');
    if (!dot) return 0;
    return (agam_stricmp(dot, ".db") == 0 ||
            agam_stricmp(dot, ".sqlite") == 0 ||
            agam_stricmp(dot, ".sqlite3") == 0) ? 1 : 0;
}

static void agam_scan_db_recursive(AgamArena *ar, AgamValue *out_list, const char *rel_dir, int depth) {
    char dir_path[AGAM_MAX_PATH];
    char name[256];
    int is_dir = 0, is_link = 0;
    int is_root;
    AgamDir *dir;

    if (!ar || !out_list || depth > AGAM_MAX_DB_SCAN_DEPTH) return;
    if (out_list->as.list.count >= AGAM_MAX_DB_SCAN_FILES) return;

    is_root = (!rel_dir || rel_dir[0] == '\0' || strcmp(rel_dir, ".") == 0 || strcmp(rel_dir, "./") == 0);
    if (is_root) {
        if (!agam_getcwd(dir_path, sizeof(dir_path))) return;
    } else if (!path_aman_di_dalam_root(rel_dir, NULL, dir_path, sizeof(dir_path))) {
        return;
    }

    dir = agam_dir_open(dir_path);
    if (!dir) return;

    while (agam_dir_next(dir, name, sizeof(name), &is_dir, &is_link)) {
        char next_rel[AGAM_MAX_PATH];

        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        if (agam_stricmp(name, ".git") == 0 || agam_stricmp(name, "node_modules") == 0 ||
            agam_stricmp(name, AGAM_SESSION_DIR) == 0 || agam_stricmp(name, "uploads") == 0) {
            continue;
        }
        if (is_link) continue;

        if (is_root) {
            snprintf(next_rel, sizeof(next_rel), "%s", name);
        } else {
            size_t rlen = strlen(rel_dir);
            if (rel_dir[rlen - 1] == '/' || rel_dir[rlen - 1] == '\\') {
                snprintf(next_rel, sizeof(next_rel), "%s%s", rel_dir, name);
            } else {
                snprintf(next_rel, sizeof(next_rel), "%s/%s", rel_dir, name);
            }
        }

        if (is_dir) {
            agam_scan_db_recursive(ar, out_list, next_rel, depth + 1);
            if (out_list->as.list.count >= AGAM_MAX_DB_SCAN_FILES) break;
        } else if (agam_is_db_filename(name)) {
            char verified_path[AGAM_MAX_PATH];
            if (path_aman_di_dalam_root(next_rel, NULL, verified_path, sizeof(verified_path))) {
                list_push(ar, out_list, val_new_str(ar, next_rel));
                if (out_list->as.list.count >= AGAM_MAX_DB_SCAN_FILES) break;
            }
        }
    }
    agam_dir_close(dir);
}

AgamValue *agam_cari_db_list_helper(AgamContext *ctx, const char *folder_opt, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *lst = val_new_list(ar);
    char clean_dir[256] = ".";
    size_t i = 0, o = 0;

    if (!lst) return val_new_nil(ar);

    if (folder_opt && folder_opt[0] != '\0') {
        while (folder_opt[i] && o < sizeof(clean_dir) - 1) {
            char ch = folder_opt[i++];
            if (ch == '\\') ch = '/';
            clean_dir[o++] = ch;
        }
        clean_dir[o] = '\0';
        trim_inplace(clean_dir);
        if (clean_dir[0] == '\0') strcpy(clean_dir, ".");
    }

    if (strstr(clean_dir, "..") != NULL || strchr(clean_dir, ':') != NULL) {
        set_script_error(ctx, line, "path folder pada cari_db mengandung karakter tidak aman");
        return lst;
    }

    agam_scan_db_recursive(ar, lst, clean_dir, 0);
    return lst;
}

/* --- HELPERS INTERNAL --- */
int db_is_open(const AgamContext *ctx) {
    if (!ctx) return 0;
    if (ctx->db_driver == AGAM_DB_SQLITE && ctx->db != NULL) return 1;
#ifdef AGAM_ENABLE_MYSQL
    if (ctx->db_driver == AGAM_DB_MYSQL && ctx->mysql_conn != NULL) return 1;
#endif
    return 0;
}

static int cetak_baris_sql(void *user_ctx, int argc, char **argv, char **azColName) {
    AgamContext *ctx = (AgamContext *)user_ctx;
    int i;
    (void)azColName;

    tambah_html(ctx, "<tr>");
    for (i = 0; i < argc; i++) {
        const char *raw_v = argv[i] ? argv[i] : "";
        char *safe_cell = escape_html_arena(&ctx->arena, raw_v);
        tambah_html(ctx, "<td>");
        tambah_html(ctx, safe_cell);
        tambah_html(ctx, "</td>");
    }
    tambah_html(ctx, "</tr>\n");
    return 0;
}

#ifdef AGAM_ENABLE_MYSQL
typedef struct {
    MYSQL_BIND *binds;
    long long *i_vals;
    double *f_vals;
    char **s_vals;
    unsigned long *s_lens;
    my_bool *is_null;
    int count;
} AgamMysqlBindPack;

static void mysql_bind_pack_free(AgamMysqlBindPack *p) {
    int i;
    if (!p) return;
    if (p->s_vals) {
        for (i = 0; i < p->count; i++) free(p->s_vals[i]);
        free(p->s_vals);
    }
    free(p->binds);
    free(p->i_vals);
    free(p->f_vals);
    free(p->s_lens);
    free(p->is_null);
    memset(p, 0, sizeof(*p));
}

static int mysql_bind_pack_init(AgamContext *ctx, AgamMysqlBindPack *p, AgamValue **params, int param_count, int line) {
    int i;
    memset(p, 0, sizeof(*p));
    if (param_count <= 0) return 1;

    p->count = param_count;
    p->binds = (MYSQL_BIND *)calloc((size_t)param_count, sizeof(MYSQL_BIND));
    p->i_vals = (long long *)calloc((size_t)param_count, sizeof(long long));
    p->f_vals = (double *)calloc((size_t)param_count, sizeof(double));
    p->s_vals = (char **)calloc((size_t)param_count, sizeof(char *));
    p->s_lens = (unsigned long *)calloc((size_t)param_count, sizeof(unsigned long));
    p->is_null = (my_bool *)calloc((size_t)param_count, sizeof(my_bool));
    if (!p->binds || !p->i_vals || !p->f_vals || !p->s_vals || !p->s_lens || !p->is_null) {
        mysql_bind_pack_free(p);
        set_script_error(ctx, line, "memori habis saat menyiapkan parameter MySQL");
        return 0;
    }

    for (i = 0; i < param_count; i++) {
        AgamValue *v = params[i];
        MYSQL_BIND *b = &p->binds[i];
        if (!v || v->kind == VAL_NIL) {
            p->is_null[i] = 1;
            b->buffer_type = MYSQL_TYPE_NULL;
            b->is_null = &p->is_null[i];
        } else if (v->kind == VAL_INT) {
            p->i_vals[i] = (long long)v->as.i_val;
            b->buffer_type = MYSQL_TYPE_LONGLONG;
            b->buffer = &p->i_vals[i];
            b->is_null = &p->is_null[i];
        } else if (v->kind == VAL_FLOAT) {
            p->f_vals[i] = v->as.f_val;
            b->buffer_type = MYSQL_TYPE_DOUBLE;
            b->buffer = &p->f_vals[i];
            b->is_null = &p->is_null[i];
        } else {
            const char *s = val_to_cstr_arena(&ctx->arena, v);
            size_t slen = strlen(s);
            char *copy = (char *)malloc(slen + 1);
            if (!copy) {
                mysql_bind_pack_free(p);
                set_script_error(ctx, line, "memori habis saat menyalin parameter string MySQL");
                return 0;
            }
            memcpy(copy, s, slen + 1);
            p->s_vals[i] = copy;
            p->s_lens[i] = (unsigned long)slen;
            b->buffer_type = MYSQL_TYPE_STRING;
            b->buffer = copy;
            b->buffer_length = (unsigned long)slen;
            b->length = &p->s_lens[i];
            b->is_null = &p->is_null[i];
        }
    }
    return 1;
}

static int mysql_field_is_numeric(enum enum_field_types t) {
    switch (t) {
        case MYSQL_TYPE_TINY:
        case MYSQL_TYPE_SHORT:
        case MYSQL_TYPE_LONG:
        case MYSQL_TYPE_LONGLONG:
        case MYSQL_TYPE_INT24:
        case MYSQL_TYPE_YEAR:
            return 1;
        case MYSQL_TYPE_FLOAT:
        case MYSQL_TYPE_DOUBLE:
        case MYSQL_TYPE_DECIMAL:
        case MYSQL_TYPE_NEWDECIMAL:
            return 2;
        default:
            return 0;
    }
}

typedef struct {
    MYSQL_BIND *binds;
    char **bufs;
    unsigned long *caps;
    unsigned long *lens;
    my_bool *is_null;
    my_bool *err_flags;
    int ncols;
} AgamMysqlResultPack;

static void mysql_result_pack_free(AgamMysqlResultPack *rp) {
    int i;
    if (!rp) return;
    if (rp->bufs) {
        for (i = 0; i < rp->ncols; i++) free(rp->bufs[i]);
        free(rp->bufs);
    }
    free(rp->binds);
    free(rp->caps);
    free(rp->lens);
    free(rp->is_null);
    free(rp->err_flags);
    memset(rp, 0, sizeof(*rp));
}

static int mysql_result_pack_init(MYSQL_STMT *stmt, MYSQL_RES *meta, AgamMysqlResultPack *rp, unsigned long initial_cap) {
    int i, ncols = (int)mysql_num_fields(meta);
    MYSQL_FIELD *fields = mysql_fetch_fields(meta);
    memset(rp, 0, sizeof(*rp));
    if (ncols <= 0) return 1;

    rp->ncols = ncols;
    rp->binds = (MYSQL_BIND *)calloc((size_t)ncols, sizeof(MYSQL_BIND));
    rp->bufs = (char **)calloc((size_t)ncols, sizeof(char *));
    rp->caps = (unsigned long *)calloc((size_t)ncols, sizeof(unsigned long));
    rp->lens = (unsigned long *)calloc((size_t)ncols, sizeof(unsigned long));
    rp->is_null = (my_bool *)calloc((size_t)ncols, sizeof(my_bool));
    rp->err_flags = (my_bool *)calloc((size_t)ncols, sizeof(my_bool));
    if (!rp->binds || !rp->bufs || !rp->caps || !rp->lens || !rp->is_null || !rp->err_flags) {
        mysql_result_pack_free(rp);
        return 0;
    }

    for (i = 0; i < ncols; i++) {
        unsigned long want = initial_cap;
        if (fields && fields[i].length > 0 && fields[i].length < (1024u * 1024u)) {
            if (fields[i].length + 1 > want) want = fields[i].length + 1;
        }
        if (want > 4u * 1024u * 1024u) want = 4u * 1024u * 1024u;
        rp->bufs[i] = (char *)malloc(want);
        if (!rp->bufs[i]) {
            mysql_result_pack_free(rp);
            return 0;
        }
        rp->bufs[i][0] = '\0';
        rp->caps[i] = want;
        rp->binds[i].buffer_type = MYSQL_TYPE_STRING;
        rp->binds[i].buffer = rp->bufs[i];
        rp->binds[i].buffer_length = want - 1;
        rp->binds[i].length = &rp->lens[i];
        rp->binds[i].is_null = &rp->is_null[i];
        rp->binds[i].error = &rp->err_flags[i];
    }

    if (mysql_stmt_bind_result(stmt, rp->binds) != 0) {
        mysql_result_pack_free(rp);
        return 0;
    }
    return 1;
}

static void mysql_result_pack_null_terminate(AgamMysqlResultPack *rp) {
    int i;
    for (i = 0; i < rp->ncols; i++) {
        if (!rp->is_null[i] && rp->bufs[i] && rp->caps[i] > 0) {
            unsigned long pos = rp->lens[i];
            if (pos >= rp->caps[i]) pos = rp->caps[i] - 1;
            rp->bufs[i][pos] = '\0';
        }
    }
}

static int mysql_stmt_fetch_row_safe(MYSQL_STMT *stmt, AgamMysqlResultPack *rp) {
    int fstat = mysql_stmt_fetch(stmt);
    if (fstat == MYSQL_NO_DATA) return 1;
    if (fstat == 1) return -1;

    if (fstat == MYSQL_DATA_TRUNCATED) {
        int i, resized = 0;
        for (i = 0; i < rp->ncols; i++) {
            if (!rp->is_null[i] && (rp->err_flags[i] || rp->lens[i] >= rp->caps[i])) {
                unsigned long need = rp->lens[i] + 1;
                char *grown;
                if (need > 64u * 1024u * 1024u) return -1;
                grown = (char *)realloc(rp->bufs[i], need);
                if (!grown) return -1;
                rp->bufs[i] = grown;
                rp->caps[i] = need;
                rp->binds[i].buffer = rp->bufs[i];
                rp->binds[i].buffer_length = need - 1;
                resized = 1;
            }
        }
        if (resized && mysql_stmt_bind_result(stmt, rp->binds) == 0) {
            int col;
            for (col = 0; col < rp->ncols; col++) {
                if (!rp->is_null[col] && (rp->err_flags[col] || rp->lens[col] >= rp->caps[col] - 1)) {
                    if (mysql_stmt_fetch_column(stmt, &rp->binds[col], (unsigned int)col, 0) != 0) {
                        return -1;
                    }
                }
            }
            mysql_result_pack_null_terminate(rp);
            return 0;
        }
        return -1;
    }
    mysql_result_pack_null_terminate(rp);
    return 0;
}

typedef struct {
    MYSQL_STMT *stmt;
    MYSQL_RES *meta;
    MYSQL_FIELD *fields;
    AgamMysqlBindPack params;
    AgamMysqlResultPack results;
    int has_row;
} AgamMysqlStmtCursor;

static AgamMysqlStmtCursor **mysql_stmt_cursor_table(void) {
    static AgamMysqlStmtCursor *slots[AGAM_MAX_CURSORS];
    return slots;
}

static void mysql_stmt_cursor_free_slot(int slot) {
    AgamMysqlStmtCursor **tbl = mysql_stmt_cursor_table();
    AgamMysqlStmtCursor *sc;
    if (slot < 0 || slot >= AGAM_MAX_CURSORS) return;
    sc = tbl[slot];
    if (!sc) return;
    mysql_result_pack_free(&sc->results);
    mysql_bind_pack_free(&sc->params);
    if (sc->meta) mysql_free_result(sc->meta);
    if (sc->stmt) mysql_stmt_close(sc->stmt);
    free(sc);
    tbl[slot] = NULL;
}
#endif

static void tutup_semua_cursor(AgamContext *ctx) {
    int i;
    if (!ctx) return;
    for (i = 0; i < AGAM_MAX_CURSORS; i++) {
        if (ctx->cursors[i].active) {
            if (ctx->cursors[i].stmt) {
                sqlite3_finalize(ctx->cursors[i].stmt);
                ctx->cursors[i].stmt = NULL;
            }
#ifdef AGAM_ENABLE_MYSQL
            mysql_stmt_cursor_free_slot(i);
            if (ctx->cursors[i].my_res) {
                mysql_free_result(ctx->cursors[i].my_res);
                ctx->cursors[i].my_res = NULL;
            }
            ctx->cursors[i].my_row = NULL;
            ctx->cursors[i].my_lengths = NULL;
            ctx->cursors[i].my_num_fields = 0;
#endif
            ctx->cursors[i].driver = AGAM_DB_NONE;
            ctx->cursors[i].active = 0;
            ctx->cursors[i].done = 0;
            ctx->cursors[i].name[0] = '\0';
        }
    }
}

static int find_cursor_index(AgamContext *ctx, const char *name) {
    int i;
    if (!ctx || !name) return -1;
    for (i = 0; i < AGAM_MAX_CURSORS; i++) {
        if (ctx->cursors[i].active && strcmp(ctx->cursors[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static AgamDbCursor *alloc_cursor_slot_idx(AgamContext *ctx, const char *qname, int line, int *out_idx) {
    AgamDbCursor *cur;
    int i;
    if (out_idx) *out_idx = -1;
    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return NULL;
    }
    if (!qname || qname[0] == '\0') {
        set_script_error(ctx, line, "nama kueri kosong");
        return NULL;
    }
    i = find_cursor_index(ctx, qname);
    if (i >= 0) {
        cur = &ctx->cursors[i];
        if (cur->stmt) sqlite3_finalize(cur->stmt);
        cur->stmt = NULL;
#ifdef AGAM_ENABLE_MYSQL
        mysql_stmt_cursor_free_slot(i);
        if (cur->my_res) mysql_free_result(cur->my_res);
        cur->my_res = NULL;
        cur->my_row = NULL;
        cur->my_lengths = NULL;
        cur->my_num_fields = 0;
#endif
        cur->driver = ctx->db_driver;
        cur->done = 0;
        if (out_idx) *out_idx = i;
        return cur;
    }
    for (i = 0; i < AGAM_MAX_CURSORS; i++) {
        if (!ctx->cursors[i].active) {
            cur = &ctx->cursors[i];
            memset(cur, 0, sizeof(*cur));
            snprintf(cur->name, sizeof(cur->name), "%s", qname);
            cur->driver = ctx->db_driver;
            cur->active = 1;
            if (out_idx) *out_idx = i;
            return cur;
        }
    }
    set_script_error(ctx, line, "batas jumlah kueri aktif tercapai");
    return NULL;
}

static int bind_sqlite_params(AgamContext *ctx, sqlite3_stmt *stmt, AgamValue **params, int param_count, int line) {
    int i;
    for (i = 0; i < param_count; i++) {
        int idx = i + 1;
        AgamValue *v = params[i];
        int rc;
        if (!v || v->kind == VAL_NIL) {
            rc = sqlite3_bind_null(stmt, idx);
        } else if (v->kind == VAL_INT) {
            rc = sqlite3_bind_int64(stmt, idx, (sqlite3_int64)v->as.i_val);
        } else if (v->kind == VAL_FLOAT) {
            rc = sqlite3_bind_double(stmt, idx, v->as.f_val);
        } else {
            const char *s = val_to_cstr_arena(&ctx->arena, v);
            rc = sqlite3_bind_text(stmt, idx, s, -1, SQLITE_TRANSIENT);
        }
        if (rc != SQLITE_OK) {
            char buf[320];
            snprintf(buf, sizeof(buf), "gagal mengikat parameter SQL #%d: %s", idx, sqlite3_errmsg(ctx->db));
            set_script_error(ctx, line, buf);
            return 0;
        }
    }
    return 1;
}

/* --- BUKA & TUTUP DATABASE --- */
void mysql_buka_helper(AgamContext *ctx, const char *host, int port, const char *user, const char *pass, const char *dbname, int line) {
#ifndef AGAM_ENABLE_MYSQL
    (void)host; (void)port; (void)user; (void)pass; (void)dbname;
    set_script_error(ctx, line, "dukungan MySQL belum dikompilasi (aktifkan flag -DAGAM_ENABLE_MYSQL -lmysql)");
#else
    AgamIniConfig cfg;
    const char *use_host;
    int use_port;
    const char *use_user;
    const char *use_pass;
    const char *use_db;
    unsigned int timeout_sec = 5;

    agam_get_config_snapshot(&cfg);
    use_host = (host && host[0]) ? host : (cfg.mysql_host[0] ? cfg.mysql_host : "127.0.0.1");
    use_port = (port > 0) ? port : (cfg.mysql_port > 0 ? cfg.mysql_port : 3306);
    use_user = (user && user[0]) ? user : cfg.mysql_user;
    use_pass = (pass != NULL) ? pass : cfg.mysql_pass;
    use_db   = (dbname && dbname[0]) ? dbname : cfg.mysql_db;

    db_tutup_helper(ctx);

    ctx->mysql_conn = mysql_init(NULL);
    if (!ctx->mysql_conn) {
        set_script_error(ctx, line, "gagal inisialisasi handle MySQL (mysql_init)");
        return;
    }

    if (cfg.db_busy_timeout_ms >= 1000) {
        timeout_sec = (unsigned int)(cfg.db_busy_timeout_ms / 1000);
    }
    mysql_options(ctx->mysql_conn, MYSQL_OPT_CONNECT_TIMEOUT, &timeout_sec);
    mysql_options(ctx->mysql_conn, MYSQL_OPT_READ_TIMEOUT, &timeout_sec);
    mysql_options(ctx->mysql_conn, MYSQL_OPT_WRITE_TIMEOUT, &timeout_sec);
    mysql_options(ctx->mysql_conn, MYSQL_SET_CHARSET_NAME, "utf8mb4");
#ifdef MYSQL_OPT_RECONNECT
    {
        my_bool recon = 0;
        mysql_options(ctx->mysql_conn, MYSQL_OPT_RECONNECT, &recon);
    }
#endif
#ifdef MYSQL_OPT_SSL_MODE
    {
        int ssl_mode = cfg.mysql_ssl_disabled ? 1 : 2;
        mysql_options(ctx->mysql_conn, MYSQL_OPT_SSL_MODE, &ssl_mode);
    }
#endif

    if (!mysql_real_connect(ctx->mysql_conn, use_host, use_user, use_pass,
                            (use_db && use_db[0]) ? use_db : NULL,
                            (unsigned int)use_port, NULL, 0)) {
        char buf[384];
        snprintf(buf, sizeof(buf), "gagal terhubung ke MySQL (%s:%d): %s",
                 use_host, use_port, mysql_error(ctx->mysql_conn));
        mysql_close(ctx->mysql_conn);
        ctx->mysql_conn = NULL;
        set_script_error(ctx, line, buf);
        return;
    }

    mysql_set_character_set(ctx->mysql_conn, "utf8mb4");
    ctx->db_driver = AGAM_DB_MYSQL;
#endif
}

void db_buka_helper(AgamContext *ctx, const char *path, int line) {
    AgamIniConfig cfg;
    if (!path || path[0] == '\0') {
        set_script_error(ctx, line, "nama file database kosong");
        return;
    }

    if (agam_stricmp(path, "mysql") == 0 || agam_stricmp(path, "mariadb") == 0) {
        mysql_buka_helper(ctx, NULL, 0, NULL, NULL, NULL, line);
        return;
    }
    if (agam_strnicmp(path, "mysql://", 8) == 0 || agam_strnicmp(path, "mariadb://", 10) == 0) {
        const char *p = strstr(path, "://") + 3;
        char user[64] = "", pass[128] = "", host[128] = "127.0.0.1", dbname[128] = "";
        int port = 3306;
        const char *at = strchr(p, '@');
        const char *host_part = p;
        const char *slash;

        if (at) {
            char cred[196];
            size_t clen = (size_t)(at - p);
            char *colon;
            if (clen >= sizeof(cred)) clen = sizeof(cred) - 1;
            memcpy(cred, p, clen);
            cred[clen] = '\0';
            colon = strchr(cred, ':');
            if (colon) {
                *colon = '\0';
                snprintf(user, sizeof(user), "%s", cred);
                snprintf(pass, sizeof(pass), "%s", colon + 1);
            } else {
                snprintf(user, sizeof(user), "%s", cred);
            }
            host_part = at + 1;
        }

        slash = strchr(host_part, '/');
        if (slash) {
            char hp[160];
            size_t hlen = (size_t)(slash - host_part);
            char *colon;
            if (hlen >= sizeof(hp)) hlen = sizeof(hp) - 1;
            memcpy(hp, host_part, hlen);
            hp[hlen] = '\0';
            colon = strchr(hp, ':');
            if (colon) {
                *colon = '\0';
                if (hp[0]) snprintf(host, sizeof(host), "%s", hp);
                port = atoi(colon + 1);
                if (port <= 0) port = 3306;
            } else if (hp[0]) {
                snprintf(host, sizeof(host), "%s", hp);
            }
            snprintf(dbname, sizeof(dbname), "%s", slash + 1);
        } else {
            char *colon = strchr((char *)host_part, ':');
            if (colon) {
                size_t hlen = (size_t)(colon - host_part);
                if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
                memcpy(host, host_part, hlen);
                host[hlen] = '\0';
                port = atoi(colon + 1);
                if (port <= 0) port = 3306;
            } else if (host_part[0]) {
                snprintf(host, sizeof(host), "%s", host_part);
            }
        }

        mysql_buka_helper(ctx, host, port, user, pass, dbname, line);
        return;
    }

    agam_db_ensure_locks();
    agam_get_config_snapshot(&cfg);
    db_tutup_helper(ctx);

    if (sqlite3_open(path, &ctx->db) != SQLITE_OK) {
        char buf[300];
        snprintf(buf, sizeof(buf), "gagal membuka database '%s': %s", path, ctx->db ? sqlite3_errmsg(ctx->db) : "error");
        if (ctx->db) {
            sqlite3_close(ctx->db);
            ctx->db = NULL;
        }
        set_script_error(ctx, line, buf);
    } else {
        ctx->db_driver = AGAM_DB_SQLITE;
        sqlite3_busy_timeout(ctx->db, cfg.db_busy_timeout_ms > 0 ? cfg.db_busy_timeout_ms : 5000);
        sqlite3_exec(ctx->db,
            "PRAGMA journal_mode = WAL;"
            "PRAGMA synchronous = NORMAL;"
            "PRAGMA temp_store = MEMORY;"
            "PRAGMA cache_size = -16384;",
            NULL, NULL, NULL);
    }
}

void db_tutup_helper(AgamContext *ctx) {
    if (!ctx) return;
    tutup_semua_cursor(ctx);
    if (ctx->db) {
        sqlite3_close(ctx->db);
        ctx->db = NULL;
    }
#ifdef AGAM_ENABLE_MYSQL
    if (ctx->mysql_conn) {
        mysql_close(ctx->mysql_conn);
        ctx->mysql_conn = NULL;
    }
#endif
    ctx->db_driver = AGAM_DB_NONE;
}

/* --- EKSEKUSI SQL --- */
void db_jalan_helper(AgamContext *ctx, const char *sql, int line) {
    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return;
    }
    if (ctx->db_driver == AGAM_DB_SQLITE) {
        char *err_msg = NULL;
        int is_write = !agam_sql_is_read_only(sql);
        int rc = SQLITE_ERROR, attempt;
        agam_db_ensure_locks();
        if (is_write) agam_mutex_lock(&g_sqlite_write_lock);
        for (attempt = 0; attempt < 5; attempt++) {
            if (err_msg) { sqlite3_free(err_msg); err_msg = NULL; }
            rc = sqlite3_exec(ctx->db, sql, cetak_baris_sql, ctx, &err_msg);
            if (rc != SQLITE_BUSY && rc != SQLITE_LOCKED) break;
            agam_sleep_ms(10 * (attempt + 1));
        }
        if (is_write) agam_mutex_unlock(&g_sqlite_write_lock);
        if (rc != SQLITE_OK) {
            char buf[300];
            snprintf(buf, sizeof(buf), "SQL error: %s", err_msg ? err_msg : "gagal");
            set_script_error(ctx, line, buf);
            if (err_msg) sqlite3_free(err_msg);
        }
        return;
    }
#ifdef AGAM_ENABLE_MYSQL
    if (ctx->db_driver == AGAM_DB_MYSQL) {
        MYSQL_RES *res;
        if (mysql_query(ctx->mysql_conn, sql) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL error: %s", mysql_error(ctx->mysql_conn));
            set_script_error(ctx, line, buf);
            return;
        }
        res = mysql_store_result(ctx->mysql_conn);
        if (res) {
            int ncols = (int)mysql_num_fields(res);
            MYSQL_ROW row;
            while ((row = mysql_fetch_row(res)) != NULL) {
                int i;
                tambah_html(ctx, "<tr>");
                for (i = 0; i < ncols; i++) {
                    char *safe_cell = escape_html_arena(&ctx->arena, row[i] ? row[i] : "");
                    tambah_html(ctx, "<td>");
                    tambah_html(ctx, safe_cell);
                    tambah_html(ctx, "</td>");
                }
                tambah_html(ctx, "</tr>\n");
            }
            mysql_free_result(res);
        } else if (mysql_field_count(ctx->mysql_conn) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL result error: %s", mysql_error(ctx->mysql_conn));
            set_script_error(ctx, line, buf);
        }
    }
#endif
}

void db_jalan_param_helper(AgamContext *ctx, const char *sql, AgamValue **params, int param_count, int line) {
    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return;
    }
    if (ctx->db_driver == AGAM_DB_SQLITE) {
        sqlite3_stmt *stmt = NULL;
        int ncols, rc = SQLITE_ERROR, attempt;
        int is_write = !agam_sql_is_read_only(sql);
        agam_db_ensure_locks();
        if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            char buf[320];
            snprintf(buf, sizeof(buf), "SQL prepare error: %s", sqlite3_errmsg(ctx->db));
            set_script_error(ctx, line, buf);
            return;
        }
        if (!bind_sqlite_params(ctx, stmt, params, param_count, line)) {
            sqlite3_finalize(stmt);
            return;
        }
        ncols = sqlite3_column_count(stmt);
        if (is_write) agam_mutex_lock(&g_sqlite_write_lock);
        for (attempt = 0; attempt < 5; attempt++) {
            sqlite3_reset(stmt);
            rc = sqlite3_step(stmt);
            if (rc != SQLITE_BUSY && rc != SQLITE_LOCKED) break;
            agam_sleep_ms(10 * (attempt + 1));
        }
        if (rc == SQLITE_ROW) {
            do {
                if (ncols > 0) {
                    int i;
                    tambah_html(ctx, "<tr>");
                    for (i = 0; i < ncols; i++) {
                        const unsigned char *txt = sqlite3_column_text(stmt, i);
                        char *safe_cell = escape_html_arena(&ctx->arena, txt ? (const char *)txt : "");
                        tambah_html(ctx, "<td>");
                        tambah_html(ctx, safe_cell);
                        tambah_html(ctx, "</td>");
                    }
                    tambah_html(ctx, "</tr>\n");
                }
                rc = sqlite3_step(stmt);
            } while (rc == SQLITE_ROW);
        }
        if (is_write) agam_mutex_unlock(&g_sqlite_write_lock);
        if (rc != SQLITE_DONE) {
            char buf[320];
            snprintf(buf, sizeof(buf), "SQL step error: %s", sqlite3_errmsg(ctx->db));
            set_script_error(ctx, line, buf);
        }
        sqlite3_finalize(stmt);
        return;
    }
#ifdef AGAM_ENABLE_MYSQL
    if (ctx->db_driver == AGAM_DB_MYSQL) {
        MYSQL_STMT *stmt = mysql_stmt_init(ctx->mysql_conn);
        AgamMysqlBindPack pack;
        if (!stmt) {
            set_script_error(ctx, line, "gagal inisialisasi MYSQL_STMT");
            return;
        }
        if (mysql_stmt_prepare(stmt, sql, (unsigned long)strlen(sql)) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL stmt prepare error: %s", mysql_stmt_error(stmt));
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, buf);
            return;
        }
        if ((int)mysql_stmt_param_count(stmt) != param_count) {
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, "jumlah parameter kueri MySQL tidak sesuai dengan placeholder '?'");
            return;
        }
        if (!mysql_bind_pack_init(ctx, &pack, params, param_count, line)) {
            mysql_stmt_close(stmt);
            return;
        }
        if (param_count > 0 && mysql_stmt_bind_param(stmt, pack.binds) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL bind error: %s", mysql_stmt_error(stmt));
            mysql_bind_pack_free(&pack);
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, buf);
            return;
        }
        if (mysql_stmt_execute(stmt) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL execute error: %s", mysql_stmt_error(stmt));
            mysql_bind_pack_free(&pack);
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, buf);
            return;
        }
        {
            MYSQL_RES *meta = mysql_stmt_result_metadata(stmt);
            if (meta) {
                AgamMysqlResultPack rp;
                if (mysql_result_pack_init(stmt, meta, &rp, 4096) && mysql_stmt_store_result(stmt) == 0) {
                    for (;;) {
                        int fr = mysql_stmt_fetch_row_safe(stmt, &rp);
                        int i;
                        if (fr == 1) break;
                        if (fr < 0) {
                            set_script_error(ctx, line, "gagal mengambil baris hasil MYSQL_STMT (buffer/truncation)");
                            break;
                        }
                        tambah_html(ctx, "<tr>");
                        for (i = 0; i < rp.ncols; i++) {
                            const char *raw_v = rp.is_null[i] ? "" : rp.bufs[i];
                            char *safe_cell = escape_html_arena(&ctx->arena, raw_v);
                            tambah_html(ctx, "<td>");
                            tambah_html(ctx, safe_cell);
                            tambah_html(ctx, "</td>");
                        }
                        tambah_html(ctx, "</tr>\n");
                    }
                }
                mysql_result_pack_free(&rp);
                mysql_free_result(meta);
            }
        }
        mysql_bind_pack_free(&pack);
        mysql_stmt_close(stmt);
    }
#endif
}

void db_kueri_helper(AgamContext *ctx, const char *qname, const char *sql, int line) {
    int slot = -1;
    AgamDbCursor *cur = alloc_cursor_slot_idx(ctx, qname, line, &slot);
    if (!cur) return;

    if (ctx->db_driver == AGAM_DB_SQLITE) {
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            char buf[320];
            snprintf(buf, sizeof(buf), "gagal menyiapkan kueri '%s': %s", qname, sqlite3_errmsg(ctx->db));
            cur->active = 0;
            set_script_error(ctx, line, buf);
            return;
        }
        cur->stmt = stmt;
        cur->done = 0;
        return;
    }
#ifdef AGAM_ENABLE_MYSQL
    if (ctx->db_driver == AGAM_DB_MYSQL) {
        MYSQL_RES *res;
        (void)slot;
        if (mysql_query(ctx->mysql_conn, sql) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "gagal menjalankan kueri MySQL '%s': %s", qname, mysql_error(ctx->mysql_conn));
            cur->active = 0;
            set_script_error(ctx, line, buf);
            return;
        }
        res = mysql_store_result(ctx->mysql_conn);
        if (!res) {
            if (mysql_field_count(ctx->mysql_conn) != 0) {
                char buf[384];
                snprintf(buf, sizeof(buf), "gagal membaca hasil kueri MySQL '%s': %s", qname, mysql_error(ctx->mysql_conn));
                cur->active = 0;
                set_script_error(ctx, line, buf);
                return;
            }
            cur->my_res = NULL;
            cur->my_num_fields = 0;
            cur->done = 1;
            cur->active = 0;
            return;
        }
        cur->my_res = res;
        cur->my_num_fields = (int)mysql_num_fields(res);
        cur->my_row = NULL;
        cur->my_lengths = NULL;
        cur->done = 0;
    }
#endif
}

void db_kueri_param_helper(AgamContext *ctx, const char *qname, const char *sql, AgamValue **params, int param_count, int line) {
    int slot = -1;
    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return;
    }
    if (ctx->db_driver == AGAM_DB_SQLITE) {
        AgamDbCursor *cur = alloc_cursor_slot_idx(ctx, qname, line, &slot);
        sqlite3_stmt *stmt = NULL;
        if (!cur) return;
        if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            char buf[320];
            snprintf(buf, sizeof(buf), "gagal menyiapkan kueri '%s': %s", qname, sqlite3_errmsg(ctx->db));
            cur->active = 0;
            set_script_error(ctx, line, buf);
            return;
        }
        if (!bind_sqlite_params(ctx, stmt, params, param_count, line)) {
            sqlite3_finalize(stmt);
            cur->active = 0;
            return;
        }
        cur->stmt = stmt;
        cur->done = 0;
        return;
    }
#ifdef AGAM_ENABLE_MYSQL
    if (ctx->db_driver == AGAM_DB_MYSQL) {
        AgamDbCursor *cur = alloc_cursor_slot_idx(ctx, qname, line, &slot);
        AgamMysqlStmtCursor *sc;
        AgamMysqlStmtCursor **tbl = mysql_stmt_cursor_table();
        if (!cur || slot < 0) return;

        sc = (AgamMysqlStmtCursor *)calloc(1, sizeof(*sc));
        if (!sc) {
            cur->active = 0;
            set_script_error(ctx, line, "memori habis untuk cursor MYSQL_STMT");
            return;
        }
        sc->stmt = mysql_stmt_init(ctx->mysql_conn);
        if (!sc->stmt) {
            free(sc);
            cur->active = 0;
            set_script_error(ctx, line, "gagal inisialisasi MYSQL_STMT");
            return;
        }
        if (mysql_stmt_prepare(sc->stmt, sql, (unsigned long)strlen(sql)) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL stmt prepare error: %s", mysql_stmt_error(sc->stmt));
            mysql_stmt_close(sc->stmt);
            free(sc);
            cur->active = 0;
            set_script_error(ctx, line, buf);
            return;
        }
        if ((int)mysql_stmt_param_count(sc->stmt) != param_count) {
            mysql_stmt_close(sc->stmt);
            free(sc);
            cur->active = 0;
            set_script_error(ctx, line, "jumlah parameter kueri MySQL tidak sesuai dengan placeholder '?'");
            return;
        }
        if (param_count > 0) {
            if (!mysql_bind_pack_init(ctx, &sc->params, params, param_count, line)) {
                mysql_stmt_close(sc->stmt);
                free(sc);
                cur->active = 0;
                return;
            }
            if (mysql_stmt_bind_param(sc->stmt, sc->params.binds) != 0) {
                char buf[384];
                snprintf(buf, sizeof(buf), "MySQL bind error: %s", mysql_stmt_error(sc->stmt));
                mysql_bind_pack_free(&sc->params);
                mysql_stmt_close(sc->stmt);
                free(sc);
                cur->active = 0;
                set_script_error(ctx, line, buf);
                return;
            }
        }
        if (mysql_stmt_execute(sc->stmt) != 0) {
            char buf[384];
            snprintf(buf, sizeof(buf), "MySQL execute error: %s", mysql_stmt_error(sc->stmt));
            mysql_bind_pack_free(&sc->params);
            mysql_stmt_close(sc->stmt);
            free(sc);
            cur->active = 0;
            set_script_error(ctx, line, buf);
            return;
        }
        sc->meta = mysql_stmt_result_metadata(sc->stmt);
        if (!sc->meta) {
            mysql_bind_pack_free(&sc->params);
            mysql_stmt_close(sc->stmt);
            free(sc);
            cur->done = 1;
            cur->active = 0;
            return;
        }
        sc->fields = mysql_fetch_fields(sc->meta);
        if (!mysql_result_pack_init(sc->stmt, sc->meta, &sc->results, 4096) || mysql_stmt_store_result(sc->stmt) != 0) {
            mysql_result_pack_free(&sc->results);
            mysql_bind_pack_free(&sc->params);
            mysql_free_result(sc->meta);
            mysql_stmt_close(sc->stmt);
            free(sc);
            cur->active = 0;
            set_script_error(ctx, line, "gagal menyiapkan buffer hasil MYSQL_STMT");
            return;
        }
        tbl[slot] = sc;
        cur->my_num_fields = (int)mysql_num_fields(sc->meta);
        cur->done = 0;
    }
#endif
}

int db_baris_helper(AgamContext *ctx, const char *qname) {
    int slot = find_cursor_index(ctx, qname);
    AgamDbCursor *cur = (slot >= 0) ? &ctx->cursors[slot] : NULL;
    if (!cur || cur->done) return 0;

    if (cur->driver == AGAM_DB_SQLITE) {
        int rc;
        if (!cur->stmt) return 0;
        rc = sqlite3_step(cur->stmt);
        if (rc == SQLITE_ROW) return 1;
        cur->done = 1;
        sqlite3_finalize(cur->stmt);
        cur->stmt = NULL;
        cur->active = 0;
        return 0;
    }
#ifdef AGAM_ENABLE_MYSQL
    if (cur->driver == AGAM_DB_MYSQL) {
        AgamMysqlStmtCursor **tbl = mysql_stmt_cursor_table();
        if (tbl[slot]) {
            int fr = mysql_stmt_fetch_row_safe(tbl[slot]->stmt, &tbl[slot]->results);
            if (fr == 0) {
                tbl[slot]->has_row = 1;
                return 1;
            }
            tbl[slot]->has_row = 0;
            cur->done = 1;
            mysql_stmt_cursor_free_slot(slot);
            cur->active = 0;
            return 0;
        }
        if (!cur->my_res) {
            cur->done = 1;
            cur->active = 0;
            return 0;
        }
        cur->my_row = mysql_fetch_row(cur->my_res);
        if (cur->my_row != NULL) {
            cur->my_lengths = mysql_fetch_lengths(cur->my_res);
            return 1;
        }
        cur->done = 1;
        mysql_free_result(cur->my_res);
        cur->my_res = NULL;
        cur->my_row = NULL;
        cur->my_lengths = NULL;
        cur->active = 0;
        return 0;
    }
#endif
    return 0;
}

char *db_semua_json_arena(AgamContext *ctx, const char *sql, AgamValue **params, int param_count, int line) {
    AgamArena *ar = &ctx->arena;

    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return arena_strdup(ar, "[]");
    }

    if (ctx->db_driver == AGAM_DB_SQLITE) {
        sqlite3_stmt *stmt = NULL;
        size_t cap = 4096, len = 0;
        char *buf;
        int row_idx = 0, ncols, rc;

        if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
            char ebuf[320];
            snprintf(ebuf, sizeof(ebuf), "SQL prepare error: %s", sqlite3_errmsg(ctx->db));
            set_script_error(ctx, line, ebuf);
            return arena_strdup(ar, "[]");
        }
        if (param_count > 0 && !bind_sqlite_params(ctx, stmt, params, param_count, line)) {
            sqlite3_finalize(stmt);
            return arena_strdup(ar, "[]");
        }

        buf = (char *)malloc(cap);
        if (!buf) {
            sqlite3_finalize(stmt);
            return arena_strdup(ar, "[]");
        }
        buf[len++] = '[';
        ncols = sqlite3_column_count(stmt);

        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            int i;
            if (row_idx > 0) {
                if (len + 2 >= cap) {
                    size_t ncap = cap * 2;
                    char *grown = (char *)realloc(buf, ncap);
                    if (!grown) { set_script_error(ctx, line, "memori habis saat membangun JSON besar"); break; }
                    buf = grown; cap = ncap;
                }
                buf[len++] = ',';
            }
            buf[len++] = '{';
            for (i = 0; i < ncols; i++) {
                const char *cname = sqlite3_column_name(stmt, i);
                const char *ekey = escape_json_arena(ar, cname ? cname : "col");
                int ctype = sqlite3_column_type(stmt, i);
                char num_part[64];
                const char *val_str = NULL;
                int quote_val = 0;
                size_t vlen = 0, klen = strlen(ekey), need;

                if (ctype == SQLITE_NULL) { val_str = "null"; vlen = 4; }
                else if (ctype == SQLITE_INTEGER) { snprintf(num_part, sizeof(num_part), "%lld", (long long)sqlite3_column_int64(stmt, i)); val_str = num_part; vlen = strlen(num_part); }
                else if (ctype == SQLITE_FLOAT) { format_float_clean(sqlite3_column_double(stmt, i), num_part, sizeof(num_part)); val_str = num_part; vlen = strlen(num_part); }
                else { const unsigned char *txt = sqlite3_column_text(stmt, i); val_str = escape_json_arena(ar, txt ? (const char *)txt : ""); vlen = strlen(val_str); quote_val = 1; }

                need = klen + vlen + (quote_val ? 6 : 4) + ((i > 0) ? 1 : 0);
                if (len + need + 4 >= cap) {
                    size_t ncap = cap * 2 + need + 256;
                    char *grown = (char *)realloc(buf, ncap);
                    if (!grown) { set_script_error(ctx, line, "memori habis saat memperbesar buffer JSON"); break; }
                    buf = grown; cap = ncap;
                }
                if (i > 0) buf[len++] = ',';
                buf[len++] = '"'; memcpy(buf + len, ekey, klen); len += klen; buf[len++] = '"'; buf[len++] = ':';
                if (quote_val) buf[len++] = '"';
                memcpy(buf + len, val_str, vlen); len += vlen;
                if (quote_val) buf[len++] = '"';
            }
            buf[len++] = '}';
            row_idx++;
        }
        buf[len++] = ']';
        buf[len] = '\0';
        sqlite3_finalize(stmt);

        {
            char *res = arena_strdup(ar, buf);
            free(buf);
            return res ? res : arena_strdup(ar, "[]");
        }
    }

#ifdef AGAM_ENABLE_MYSQL
    if (ctx->db_driver == AGAM_DB_MYSQL) {
        MYSQL_STMT *stmt = mysql_stmt_init(ctx->mysql_conn);
        AgamMysqlBindPack pack;
        AgamMysqlResultPack rp;
        MYSQL_RES *meta;
        MYSQL_FIELD *fields;
        size_t cap = 4096, len = 0;
        char *buf;
        int row_idx = 0, i;

        if (!stmt) {
            set_script_error(ctx, line, "gagal inisialisasi MYSQL_STMT");
            return arena_strdup(ar, "[]");
        }
        if (mysql_stmt_prepare(stmt, sql, (unsigned long)strlen(sql)) != 0) {
            char ebuf[384];
            snprintf(ebuf, sizeof(ebuf), "MySQL stmt prepare error: %s", mysql_stmt_error(stmt));
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, ebuf);
            return arena_strdup(ar, "[]");
        }
        if (param_count > 0) {
            if ((int)mysql_stmt_param_count(stmt) != param_count) {
                mysql_stmt_close(stmt);
                set_script_error(ctx, line, "jumlah parameter kueri MySQL tidak sesuai dengan placeholder '?'");
                return arena_strdup(ar, "[]");
            }
            if (!mysql_bind_pack_init(ctx, &pack, params, param_count, line)) {
                mysql_stmt_close(stmt);
                return arena_strdup(ar, "[]");
            }
            if (mysql_stmt_bind_param(stmt, pack.binds) != 0) {
                char ebuf[384];
                snprintf(ebuf, sizeof(ebuf), "MySQL bind error: %s", mysql_stmt_error(stmt));
                mysql_bind_pack_free(&pack);
                mysql_stmt_close(stmt);
                set_script_error(ctx, line, ebuf);
                return arena_strdup(ar, "[]");
            }
        } else {
            memset(&pack, 0, sizeof(pack));
        }

        if (mysql_stmt_execute(stmt) != 0) {
            char ebuf[384];
            snprintf(ebuf, sizeof(ebuf), "MySQL execute error: %s", mysql_stmt_error(stmt));
            mysql_bind_pack_free(&pack);
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, ebuf);
            return arena_strdup(ar, "[]");
        }

        meta = mysql_stmt_result_metadata(stmt);
        if (!meta) {
            mysql_bind_pack_free(&pack);
            mysql_stmt_close(stmt);
            return arena_strdup(ar, "[]");
        }

        fields = mysql_fetch_fields(meta);
        buf = (char *)malloc(cap);
        if (!mysql_result_pack_init(stmt, meta, &rp, 8192) || !buf || mysql_stmt_store_result(stmt) != 0) {
            free(buf);
            mysql_result_pack_free(&rp);
            mysql_free_result(meta);
            mysql_bind_pack_free(&pack);
            mysql_stmt_close(stmt);
            set_script_error(ctx, line, "gagal menyiapkan buffer hasil MYSQL_STMT");
            return arena_strdup(ar, "[]");
        }

        buf[len++] = '[';
        for (;;) {
            int fr = mysql_stmt_fetch_row_safe(stmt, &rp);
            if (fr == 1) break;
            if (fr < 0) {
                set_script_error(ctx, line, "gagal mengambil baris hasil MYSQL_STMT (buffer/truncation)");
                break;
            }
            if (row_idx > 0) {
                if (len + 2 >= cap) {
                    size_t ncap = cap * 2;
                    char *grown = (char *)realloc(buf, ncap);
                    if (!grown) break;
                    buf = grown; cap = ncap;
                }
                buf[len++] = ',';
            }
            buf[len++] = '{';
            for (i = 0; i < rp.ncols; i++) {
                const char *cname = (fields && fields[i].name) ? fields[i].name : "col";
                const char *ekey = escape_json_arena(ar, cname);
                const char *val_str = NULL;
                int quote_val = 0;
                size_t vlen = 0, klen = strlen(ekey), need;

                if (rp.is_null[i]) {
                    val_str = "null"; vlen = 4;
                } else {
                    int num_kind = fields ? mysql_field_is_numeric(fields[i].type) : 0;
                    const char *raw_v = rp.bufs[i];
                    if (num_kind == 1 || num_kind == 2) {
                        val_str = raw_v; vlen = strlen(val_str); quote_val = 0;
                    } else {
                        val_str = escape_json_arena(ar, raw_v); vlen = strlen(val_str); quote_val = 1;
                    }
                }

                need = klen + vlen + (quote_val ? 6 : 4) + ((i > 0) ? 1 : 0);
                if (len + need + 4 >= cap) {
                    size_t ncap = cap * 2 + need + 256;
                    char *grown = (char *)realloc(buf, ncap);
                    if (!grown) break;
                    buf = grown; cap = ncap;
                }
                if (i > 0) buf[len++] = ',';
                buf[len++] = '"'; memcpy(buf + len, ekey, klen); len += klen; buf[len++] = '"'; buf[len++] = ':';
                if (quote_val) buf[len++] = '"';
                memcpy(buf + len, val_str, vlen); len += vlen;
                if (quote_val) buf[len++] = '"';
            }
            buf[len++] = '}';
            row_idx++;
        }
        buf[len++] = ']';
        buf[len] = '\0';

        mysql_result_pack_free(&rp);
        mysql_free_result(meta);
        mysql_bind_pack_free(&pack);
        mysql_stmt_close(stmt);

        {
            char *out_json = arena_strdup(ar, buf);
            free(buf);
            return out_json ? out_json : arena_strdup(ar, "[]");
        }
    }
#endif
    return arena_strdup(ar, "[]");
}

AgamValue *db_ambil_value_helper(AgamContext *ctx, const char *qname, const char *col_spec, int line) {
    int slot = find_cursor_index(ctx, qname);
    AgamDbCursor *cur = (slot >= 0) ? &ctx->cursors[slot] : NULL;
    if (!cur || cur->done) {
        set_script_error(ctx, line, "kueri tidak aktif atau baris sudah habis");
        return val_new_nil(&ctx->arena);
    }

    if (cur->driver == AGAM_DB_SQLITE) {
        int ncols, col_idx = -1, i, ctype;
        if (!cur->stmt) { set_script_error(ctx, line, "kueri SQLite tidak aktif"); return val_new_nil(&ctx->arena); }
        ncols = sqlite3_column_count(cur->stmt);
        {
            int all_digits = (col_spec && col_spec[0] != '\0');
            for (i = 0; col_spec && col_spec[i] && all_digits; i++) {
                if (!isdigit((unsigned char)col_spec[i])) all_digits = 0;
            }
            if (all_digits) col_idx = atoi(col_spec);
            else {
                for (i = 0; i < ncols; i++) {
                    const char *cname = sqlite3_column_name(cur->stmt, i);
                    if (cname && agam_stricmp(cname, col_spec) == 0) { col_idx = i; break; }
                }
            }
        }
        if (col_idx < 0 || col_idx >= ncols) { set_script_error(ctx, line, "kolom pada db_ambil tidak ditemukan"); return val_new_nil(&ctx->arena); }
        ctype = sqlite3_column_type(cur->stmt, col_idx);
        if (ctype == SQLITE_INTEGER) return val_new_int(&ctx->arena, (long long)sqlite3_column_int64(cur->stmt, col_idx));
        if (ctype == SQLITE_FLOAT) return val_new_float(&ctx->arena, sqlite3_column_double(cur->stmt, col_idx));
        {
            const unsigned char *txt = sqlite3_column_text(cur->stmt, col_idx);
            return val_new_str(&ctx->arena, txt ? (const char *)txt : "");
        }
    }

#ifdef AGAM_ENABLE_MYSQL
    if (cur->driver == AGAM_DB_MYSQL) {
        AgamMysqlStmtCursor **tbl = mysql_stmt_cursor_table();
        int ncols, col_idx = -1, i;
        MYSQL_FIELD *fields;

        if (tbl[slot]) {
            AgamMysqlStmtCursor *sc = tbl[slot];
            if (!sc->has_row) {
                set_script_error(ctx, line, "kueri MySQL stmt tidak aktif atau baris belum diambil");
                return val_new_nil(&ctx->arena);
            }
            ncols = sc->results.ncols;
            fields = sc->fields;
            {
                int all_digits = (col_spec && col_spec[0] != '\0');
                for (i = 0; col_spec && col_spec[i] && all_digits; i++) {
                    if (!isdigit((unsigned char)col_spec[i])) all_digits = 0;
                }
                if (all_digits) col_idx = atoi(col_spec);
                else if (fields) {
                    for (i = 0; i < ncols; i++) {
                        if (fields[i].name && agam_stricmp(fields[i].name, col_spec) == 0) { col_idx = i; break; }
                    }
                }
            }
            if (col_idx < 0 || col_idx >= ncols) {
                set_script_error(ctx, line, "kolom pada db_ambil tidak ditemukan");
                return val_new_nil(&ctx->arena);
            }
            if (sc->results.is_null[col_idx]) return val_new_nil(&ctx->arena);
            if (fields) {
                int num_kind = mysql_field_is_numeric(fields[col_idx].type);
                if (num_kind == 1) return val_new_int(&ctx->arena, strtoll(sc->results.bufs[col_idx], NULL, 10));
                if (num_kind == 2) return val_new_float(&ctx->arena, atof(sc->results.bufs[col_idx]));
            }
            return val_new_str(&ctx->arena, sc->results.bufs[col_idx]);
        }

        if (!cur->my_res || !cur->my_row) { set_script_error(ctx, line, "kueri MySQL tidak aktif atau baris belum diambil"); return val_new_nil(&ctx->arena); }
        ncols = cur->my_num_fields;
        fields = mysql_fetch_fields(cur->my_res);
        {
            int all_digits = (col_spec && col_spec[0] != '\0');
            for (i = 0; col_spec && col_spec[i] && all_digits; i++) {
                if (!isdigit((unsigned char)col_spec[i])) all_digits = 0;
            }
            if (all_digits) col_idx = atoi(col_spec);
            else if (fields) {
                for (i = 0; i < ncols; i++) {
                    if (fields[i].name && agam_stricmp(fields[i].name, col_spec) == 0) { col_idx = i; break; }
                }
            }
        }
        if (col_idx < 0 || col_idx >= ncols) { set_script_error(ctx, line, "kolom pada db_ambil tidak ditemukan"); return val_new_nil(&ctx->arena); }
        if (cur->my_row[col_idx] == NULL) return val_new_nil(&ctx->arena);
        if (fields) {
            int num_kind = mysql_field_is_numeric(fields[col_idx].type);
            if (num_kind == 1) return val_new_int(&ctx->arena, strtoll(cur->my_row[col_idx], NULL, 10));
            if (num_kind == 2) return val_new_float(&ctx->arena, atof(cur->my_row[col_idx]));
        }
        return val_new_str(&ctx->arena, cur->my_row[col_idx]);
    }
#endif

    return val_new_nil(&ctx->arena);
}
