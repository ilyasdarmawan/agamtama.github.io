#include "agam_db.h"

/* --- SINKRONISASI TULIS SQLITE (SINGLE-WRITER SAFE) --- */
static AgamMutex g_sqlite_write_lock;
static volatile long g_sqlite_write_lock_inited = 0;

static void agam_db_ensure_locks(void) {
    if (agam_atomic_inc32(&g_sqlite_write_lock_inited) == 1) {
        agam_mutex_init(&g_sqlite_write_lock);
    } else {
        while (!g_sqlite_write_lock_inited) { agam_sleep_ms(1); }
    }
}

static int agam_sql_is_read_only(const char *sql) {
    const char *p = sql;
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == '(')) p++;
    if (!p || !*p) return 0;
    if (agam_strnicmp(p, "SELECT", 6) == 0) return 1;
    if (agam_strnicmp(p, "PRAGMA", 6) == 0 && strchr(p, '=') == NULL) return 1;
    if (agam_strnicmp(p, "EXPLAIN", 7) == 0) return 1;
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

static AgamDbCursor *find_cursor(AgamContext *ctx, const char *name) {
    int i;
    if (!ctx || !name) return NULL;
    for (i = 0; i < AGAM_MAX_CURSORS; i++) {
        if (ctx->cursors[i].active && strcmp(ctx->cursors[i].name, name) == 0) {
            return &ctx->cursors[i];
        }
    }
    return NULL;
}

static AgamDbCursor *alloc_cursor_slot(AgamContext *ctx, const char *qname, int line) {
    AgamDbCursor *cur;
    int i;
    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return NULL;
    }
    if (!qname || qname[0] == '\0') {
        set_script_error(ctx, line, "nama kueri kosong");
        return NULL;
    }
    cur = find_cursor(ctx, qname);
    if (cur) {
        if (cur->stmt) sqlite3_finalize(cur->stmt);
        cur->stmt = NULL;
#ifdef AGAM_ENABLE_MYSQL
        if (cur->my_res) mysql_free_result(cur->my_res);
        cur->my_res = NULL;
        cur->my_row = NULL;
        cur->my_lengths = NULL;
        cur->my_num_fields = 0;
#endif
        cur->driver = ctx->db_driver;
        cur->done = 0;
        return cur;
    }
    for (i = 0; i < AGAM_MAX_CURSORS; i++) {
        if (!ctx->cursors[i].active) {
            cur = &ctx->cursors[i];
            memset(cur, 0, sizeof(*cur));
            snprintf(cur->name, sizeof(cur->name), "%s", qname);
            cur->driver = ctx->db_driver;
            cur->active = 1;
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

#ifdef AGAM_ENABLE_MYSQL
static char *mysql_build_bound_sql(AgamContext *ctx, const char *sql, AgamValue **params, int param_count, int line) {
    AgamArena *ar = &ctx->arena;
    size_t cap = strlen(sql) + 256;
    size_t len = 0;
    char *out = (char *)malloc(cap);
    const char *p = sql;
    int p_idx = 0;
    int in_sq = 0, in_dq = 0;

    if (!out) {
        set_script_error(ctx, line, "memori habis saat menyusun kueri MySQL");
        return NULL;
    }

    while (*p) {
        char ch = *p;
        if (ch == '\\' && (in_sq || in_dq) && p[1] != '\0') {
            if (len + 4 >= cap) { cap *= 2; out = (char *)realloc(out, cap); if (!out) return NULL; }
            out[len++] = *p++;
            out[len++] = *p++;
            continue;
        }
        if (ch == '\'' && !in_dq) in_sq = !in_sq;
        else if (ch == '"' && !in_sq) in_dq = !in_dq;

        if (ch == '?' && !in_sq && !in_dq) {
            AgamValue *v;
            if (p_idx >= param_count) {
                free(out);
                set_script_error(ctx, line, "jumlah parameter kueri MySQL kurang dari placeholder '?'");
                return NULL;
            }
            v = params[p_idx++];
            if (!v || v->kind == VAL_NIL) {
                const char *lit = "NULL";
                size_t l = 4;
                if (len + l + 4 >= cap) { cap = cap * 2 + l + 64; out = (char *)realloc(out, cap); if (!out) return NULL; }
                memcpy(out + len, lit, l);
                len += l;
            } else if (v->kind == VAL_INT) {
                char num[64];
                size_t l;
                snprintf(num, sizeof(num), "%lld", (long long)v->as.i_val);
                l = strlen(num);
                if (len + l + 4 >= cap) { cap = cap * 2 + l + 64; out = (char *)realloc(out, cap); if (!out) return NULL; }
                memcpy(out + len, num, l);
                len += l;
            } else if (v->kind == VAL_FLOAT) {
                char num[64];
                size_t l;
                format_float_clean(v->as.f_val, num, sizeof(num));
                l = strlen(num);
                if (len + l + 4 >= cap) { cap = cap * 2 + l + 64; out = (char *)realloc(out, cap); if (!out) return NULL; }
                memcpy(out + len, num, l);
                len += l;
            } else {
                const char *s = val_to_cstr_arena(ar, v);
                size_t slen = strlen(s);
                char *esc = (char *)malloc(slen * 2 + 1);
                unsigned long elen;
                if (!esc) {
                    free(out);
                    set_script_error(ctx, line, "memori habis saat escape string MySQL");
                    return NULL;
                }
                elen = mysql_real_escape_string(ctx->mysql_conn, esc, s, (unsigned long)slen);
                if (len + elen + 8 >= cap) {
                    cap = cap * 2 + elen + 128;
                    out = (char *)realloc(out, cap);
                    if (!out) { free(esc); return NULL; }
                }
                out[len++] = '\'';
                memcpy(out + len, esc, elen);
                len += elen;
                out[len++] = '\'';
                free(esc);
            }
            p++;
        } else {
            if (len + 4 >= cap) {
                cap *= 2;
                out = (char *)realloc(out, cap);
                if (!out) return NULL;
            }
            out[len++] = *p++;
        }
    }
    out[len] = '\0';
    {
        char *res = arena_strdup(ar, out);
        free(out);
        return res;
    }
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
#endif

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
        my_bool recon = 1;
        mysql_options(ctx->mysql_conn, MYSQL_OPT_RECONNECT, &recon);
    }
#endif
#ifdef MYSQL_OPT_SSL_MODE
    {
        int ssl_mode = cfg.mysql_ssl_disabled ? 1 : 2;
        mysql_options(ctx->mysql_conn, MYSQL_OPT_SSL_MODE, &ssl_mode);
    }
#endif
#ifdef MYSQL_OPT_SSL_ENFORCE
    {
        my_bool ssl_enforce = 0;
        mysql_options(ctx->mysql_conn, MYSQL_OPT_SSL_ENFORCE, &ssl_enforce);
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
        agam_mutex_lock(&g_sqlite_write_lock);
        sqlite3_exec(ctx->db,
            "PRAGMA journal_mode = WAL;"
            "PRAGMA synchronous = NORMAL;"
            "PRAGMA temp_store = MEMORY;"
            "PRAGMA cache_size = -16384;",
            NULL, NULL, NULL);
        agam_mutex_unlock(&g_sqlite_write_lock);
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
        char *bound_sql = mysql_build_bound_sql(ctx, sql, params, param_count, line);
        if (!bound_sql) return;
        db_jalan_helper(ctx, bound_sql, line);
    }
#endif
}

void db_kueri_helper(AgamContext *ctx, const char *qname, const char *sql, int line) {
    AgamDbCursor *cur = alloc_cursor_slot(ctx, qname, line);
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
    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database belum terbuka");
        return;
    }
    if (ctx->db_driver == AGAM_DB_SQLITE) {
        AgamDbCursor *cur = alloc_cursor_slot(ctx, qname, line);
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
        char *bound_sql = mysql_build_bound_sql(ctx, sql, params, param_count, line);
        if (!bound_sql) return;
        db_kueri_helper(ctx, qname, bound_sql, line);
    }
#endif
}

int db_baris_helper(AgamContext *ctx, const char *qname) {
    AgamDbCursor *cur = find_cursor(ctx, qname);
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
        const char *exec_sql = sql;
        MYSQL_RES *res;
        MYSQL_FIELD *fields;
        MYSQL_ROW row;
        size_t cap = 4096, len = 0;
        char *buf;
        int row_idx = 0, ncols;

        if (param_count > 0) {
            exec_sql = mysql_build_bound_sql(ctx, sql, params, param_count, line);
            if (!exec_sql) return arena_strdup(ar, "[]");
        }
        if (mysql_query(ctx->mysql_conn, exec_sql) != 0) {
            char ebuf[384];
            snprintf(ebuf, sizeof(ebuf), "MySQL error: %s", mysql_error(ctx->mysql_conn));
            set_script_error(ctx, line, ebuf);
            return arena_strdup(ar, "[]");
        }
        res = mysql_store_result(ctx->mysql_conn);
        if (!res) {
            if (mysql_field_count(ctx->mysql_conn) != 0) {
                char ebuf[384];
                snprintf(ebuf, sizeof(ebuf), "MySQL result error: %s", mysql_error(ctx->mysql_conn));
                set_script_error(ctx, line, ebuf);
            }
            return arena_strdup(ar, "[]");
        }

        buf = (char *)malloc(cap);
        if (!buf) { mysql_free_result(res); return arena_strdup(ar, "[]"); }
        buf[len++] = '[';
        ncols = (int)mysql_num_fields(res);
        fields = mysql_fetch_fields(res);

        while ((row = mysql_fetch_row(res)) != NULL) {
            int i;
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
            for (i = 0; i < ncols; i++) {
                const char *cname = (fields && fields[i].name) ? fields[i].name : "col";
                const char *ekey = escape_json_arena(ar, cname);
                const char *val_str = NULL;
                int quote_val = 0;
                size_t vlen = 0, klen = strlen(ekey), need;

                if (row[i] == NULL) { val_str = "null"; vlen = 4; }
                else {
                    int num_kind = fields ? mysql_field_is_numeric(fields[i].type) : 0;
                    if (num_kind == 1 || num_kind == 2) { val_str = row[i]; vlen = strlen(val_str); quote_val = 0; }
                    else { val_str = escape_json_arena(ar, row[i]); vlen = strlen(val_str); quote_val = 1; }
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
        mysql_free_result(res);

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
    AgamDbCursor *cur = find_cursor(ctx, qname);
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
        int ncols, col_idx = -1, i;
        MYSQL_FIELD *fields;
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