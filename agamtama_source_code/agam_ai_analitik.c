#include "agam_data.h"
#include "agam_ai_analitik.h"
#include "agam_db.h"
#include "agam_http_net.h"

#ifndef _WIN32
  #include <dirent.h>
  #include <sys/stat.h>
#endif

/* ============================================================================
 * MESIN ANALITIK DATA LOKAL (PENJUALAN, KONSTRUKSI RAB vs RAP, FAQ) & LLM HYBRID
 * Mendukung SQLite & MySQL via db_semua_json_arena() + RAG File/DB & Dual-Mode
 * ============================================================================ */
static void agam_str_lower_ascii(const char *src, char *dst, size_t cap) {
    size_t i = 0;
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    while (src[i] && i + 1 < cap) {
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static int agam_sql_is_readonly_select(const char *sql) {
    const char *p = sql;
    if (!p) return 0;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (agam_strnicmp(p, "SELECT", 6) == 0 && (p[6] == ' ' || p[6] == '\t' || p[6] == '\r' || p[6] == '\n' || p[6] == '*')) {
        return 1;
    }
    if (agam_strnicmp(p, "WITH", 4) == 0 && (p[4] == ' ' || p[4] == '\t' || p[4] == '\r' || p[4] == '\n')) {
        return 1;
    }
    return 0;
}

static int agam_hitung_skor_token(const char *query_low, const char *target_low) {
    char qcopy[1024];
    char *tok;
    int score = 0;
    if (!query_low || !target_low || !query_low[0] || !target_low[0]) return 0;
    if (strstr(target_low, query_low) != NULL) score += 10;
    snprintf(qcopy, sizeof(qcopy), "%s", query_low);
    tok = strtok(qcopy, " \t\r\n.,?!;:\"'()[]{}-_/");
    while (tok) {
        size_t tlen = strlen(tok);
        if (tlen >= 2 &&
            strcmp(tok, "yang") != 0 && strcmp(tok, "dan") != 0 &&
            strcmp(tok, "apa") != 0 && strcmp(tok, "aja") != 0 &&
            strcmp(tok, "saja") != 0 && strcmp(tok, "untuk") != 0 &&
            strcmp(tok, "dari") != 0 && strcmp(tok, "dengan") != 0) {
            if (strstr(target_low, tok) != NULL) {
                score += (tlen >= 5) ? 4 : 2;
            }
        }
        tok = strtok(NULL, " \t\r\n.,?!;:\"'()[]{}-_/");
    }
    return score;
}

/* --- PARSER RINGAN ARRAY OF OBJECT JSON DARI db_semua_json_arena() --- */
typedef struct {
    char *key;
    char *val;
    int is_num;
} AgamJsonField;

typedef struct {
    AgamJsonField *fields;
    int count;
    int cap;
} AgamJsonRow;

typedef struct {
    AgamJsonRow *rows;
    int count;
    int cap;
} AgamJsonTable;

static const char *agam_skip_ws_local(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *agam_parse_json_str_local(const char *p, char **out_str) {
    size_t cap = 128, len = 0;
    char *buf;
    *out_str = NULL;
    p = agam_skip_ws_local(p);
    if (!p || *p != '"') return NULL;
    p++;
    buf = (char *)malloc(cap);
    if (!buf) return NULL;
    while (*p && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p) {
            char esc = *p++;
            if (esc == 'n') c = '\n';
            else if (esc == 'r') c = '\r';
            else if (esc == 't') c = '\t';
            else if (esc == 'u' && p[0] && p[1] && p[2] && p[3]) {
                unsigned int code = 0;
                char hex[5];
                hex[0] = p[0]; hex[1] = p[1]; hex[2] = p[2]; hex[3] = p[3]; hex[4] = '\0';
                code = (unsigned int)strtoul(hex, NULL, 16);
                p += 4;
                if (code < 0x80) {
                    c = (char)code;
                } else if (code < 0x800) {
                    if (len + 3 >= cap) { cap *= 2; buf = (char *)realloc(buf, cap); }
                    buf[len++] = (char)(0xC0 | (code >> 6));
                    c = (char)(0x80 | (code & 0x3F));
                } else {
                    if (len + 4 >= cap) { cap *= 2; buf = (char *)realloc(buf, cap); }
                    buf[len++] = (char)(0xE0 | (code >> 12));
                    buf[len++] = (char)(0x80 | ((code >> 6) & 0x3F));
                    c = (char)(0x80 | (code & 0x3F));
                }
            } else {
                c = esc;
            }
        }
        if (len + 2 >= cap) {
            cap *= 2;
            buf = (char *)realloc(buf, cap);
            if (!buf) return NULL;
        }
        buf[len++] = c;
    }
    if (*p == '"') p++;
    buf[len] = '\0';
    *out_str = buf;
    return p;
}

static const char *agam_parse_json_prim_local(const char *p, char **out_val, int *out_is_num) {
    const char *start;
    size_t n;
    char *s;
    *out_val = NULL;
    *out_is_num = 0;
    p = agam_skip_ws_local(p);
    if (!p || !*p) return NULL;
    if (*p == '"') {
        return agam_parse_json_str_local(p, out_val);
    }
    start = p;
    while (*p && *p != ',' && *p != '}' && *p != ']') p++;
    n = (size_t)(p - start);
    s = (char *)malloc(n + 1);
    if (!s) return NULL;
    memcpy(s, start, n);
    s[n] = '\0';
    trim_inplace(s);
    if (strcmp(s, "null") == 0) {
        free(s);
        *out_val = agam_strdup("");
        *out_is_num = 0;
    } else if (strcmp(s, "true") == 0) {
        free(s);
        *out_val = agam_strdup("1");
        *out_is_num = 1;
    } else if (strcmp(s, "false") == 0) {
        free(s);
        *out_val = agam_strdup("0");
        *out_is_num = 1;
    } else {
        *out_val = s;
        *out_is_num = 1;
    }
    return p;
}

static void agam_free_json_table(AgamJsonTable *tbl) {
    int r, f;
    if (!tbl) return;
    for (r = 0; r < tbl->count; r++) {
        AgamJsonRow *row = &tbl->rows[r];
        for (f = 0; f < row->count; f++) {
            free(row->fields[f].key);
            free(row->fields[f].val);
        }
        free(row->fields);
    }
    free(tbl->rows);
    tbl->rows = NULL;
    tbl->count = 0;
    tbl->cap = 0;
}

static int agam_parse_json_table(const char *json_str, AgamJsonTable *out_tbl) {
    const char *p;
    memset(out_tbl, 0, sizeof(*out_tbl));
    if (!json_str) return 0;
    p = agam_skip_ws_local(json_str);
    if (!p || *p != '[') return 0;
    p++;
    p = agam_skip_ws_local(p);
    if (*p == ']') return 1;

    while (*p) {
        AgamJsonRow row;
        memset(&row, 0, sizeof(row));
        p = agam_skip_ws_local(p);
        if (*p != '{') {
            agam_free_json_table(out_tbl);
            return 0;
        }
        p++;
        p = agam_skip_ws_local(p);
        while (*p && *p != '}') {
            char *k = NULL, *v = NULL;
            int is_num = 0;
            p = agam_parse_json_str_local(p, &k);
            if (!p) { free(row.fields); agam_free_json_table(out_tbl); return 0; }
            p = agam_skip_ws_local(p);
            if (*p != ':') { free(k); free(row.fields); agam_free_json_table(out_tbl); return 0; }
            p++;
            p = agam_parse_json_prim_local(p, &v, &is_num);
            if (!p) { free(k); free(row.fields); agam_free_json_table(out_tbl); return 0; }

            if (row.count >= row.cap) {
                int ncap = row.cap ? row.cap * 2 : 8;
                AgamJsonField *nf = (AgamJsonField *)realloc(row.fields, (size_t)ncap * sizeof(AgamJsonField));
                if (!nf) { free(k); free(v); free(row.fields); agam_free_json_table(out_tbl); return 0; }
                row.fields = nf;
                row.cap = ncap;
            }
            row.fields[row.count].key = k;
            row.fields[row.count].val = v;
            row.fields[row.count].is_num = is_num;
            row.count++;

            p = agam_skip_ws_local(p);
            if (*p == ',') { p++; p = agam_skip_ws_local(p); }
            else if (*p == '}') break;
            else { free(row.fields); agam_free_json_table(out_tbl); return 0; }
        }
        if (*p == '}') p++;

        if (out_tbl->count >= out_tbl->cap) {
            int ncap = out_tbl->cap ? out_tbl->cap * 2 : 16;
            AgamJsonRow *nr = (AgamJsonRow *)realloc(out_tbl->rows, (size_t)ncap * sizeof(AgamJsonRow));
            if (!nr) {
                int f;
                for (f = 0; f < row.count; f++) { free(row.fields[f].key); free(row.fields[f].val); }
                free(row.fields);
                agam_free_json_table(out_tbl);
                return 0;
            }
            out_tbl->rows = nr;
            out_tbl->cap = ncap;
        }
        out_tbl->rows[out_tbl->count++] = row;

        p = agam_skip_ws_local(p);
        if (*p == ',') { p++; }
        else if (*p == ']') { p++; break; }
        else { agam_free_json_table(out_tbl); return 0; }
    }
    return 1;
}

static const char *agam_row_str(const AgamJsonRow *row, const char *col) {
    int i;
    if (!row || !col) return "";
    for (i = 0; i < row->count; i++) {
        if (row->fields[i].key && agam_stricmp(row->fields[i].key, col) == 0) {
            return row->fields[i].val ? row->fields[i].val : "";
        }
    }
    return "";
}

static double agam_row_double(const AgamJsonRow *row, const char *col) {
    const char *s = agam_row_str(row, col);
    return (s && s[0]) ? atof(s) : 0.0;
}

static int agam_row_int(const AgamJsonRow *row, const char *col) {
    const char *s = agam_row_str(row, col);
    return (s && s[0]) ? atoi(s) : 0;
}

/* Bandingkan RAB vs RAP pada database (SQLite / MySQL) yang sedang terbuka */
AgamValue *analitik_rab_rap_arena(AgamContext *ctx, const char *sql_query, int limit_rows, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res_map = val_new_map(ar);
    AgamValue *items_list = val_new_list(ar);
    char *json_rows = NULL;
    AgamJsonTable tbl;
    int r_idx;
    double total_rab = 0.0, total_rap = 0.0;
    int total_item = 0, count_over = 0, count_hemat = 0, count_sesuai = 0;
    const char *default_sql =
        "SELECT kode_item, nama_item, satuan, "
        "COALESCE(volume_rab, 0) AS volume_rab, COALESCE(harga_rab, 0) AS harga_rab, "
        "COALESCE(volume_rap, 0) AS volume_rap, COALESCE(harga_rap, 0) AS harga_rap "
        "FROM rab_rap_item";
    const char *sql = (sql_query && sql_query[0]) ? sql_query : default_sql;

    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database konstruksi belum terbuka");
        return res_map;
    }
    if (!agam_sql_is_readonly_select(sql)) {
        set_script_error(ctx, line, "kueri analitik_rab_rap harus diawali SELECT atau WITH");
        return res_map;
    }
    if (limit_rows <= 0) limit_rows = 50;

    json_rows = db_semua_json_arena(ctx, sql, NULL, 0, line);
    if (ctx->has_runtime_err) return res_map;

    if (!agam_parse_json_table(json_rows, &tbl)) {
        set_script_error(ctx, line, "gagal memproses hasil kueri analitik_rab_rap");
        return res_map;
    }

    for (r_idx = 0; r_idx < tbl.count; r_idx++) {
        const AgamJsonRow *src = &tbl.rows[r_idx];
        const char *kode = agam_row_str(src, "kode_item");
        const char *nama = agam_row_str(src, "nama_item");
        const char *satuan = agam_row_str(src, "satuan");
        double v_rab = agam_row_double(src, "volume_rab");
        double h_rab = agam_row_double(src, "harga_rab");
        double v_rap = agam_row_double(src, "volume_rap");
        double h_rap = agam_row_double(src, "harga_rap");
        double sub_rab = v_rab * h_rab;
        double sub_rap = v_rap * h_rap;
        double selisih = sub_rap - sub_rab;
        double persen = (sub_rab > 0.000001) ? ((selisih / sub_rab) * 100.0) : (sub_rap > 0.0 ? 100.0 : 0.0);
        const char *status = "SESUAI";
        const char *penyebab = "Stabil";

        if (selisih > 0.01) {
            status = "OVER_BUDGET";
            count_over++;
            if (v_rap > v_rab && h_rap > h_rab) penyebab = "Volume & Harga Naik";
            else if (v_rap > v_rab) penyebab = "Volume Membengkak";
            else if (h_rap > h_rab) penyebab = "Harga Satuan Naik";
            else penyebab = "Selisih Biaya";
        } else if (selisih < -0.01) {
            status = "EFISIEN";
            count_hemat++;
            penyebab = "Di Bawah Pagu RAB";
        } else {
            count_sesuai++;
        }

        total_rab += sub_rab;
        total_rap += sub_rap;
        total_item++;

        if (items_list->as.list.count < limit_rows) {
            AgamValue *row = val_new_map(ar);
            map_set(ar, row, "kode_item", val_new_str(ar, kode));
            map_set(ar, row, "nama_item", val_new_str(ar, nama));
            map_set(ar, row, "satuan", val_new_str(ar, satuan));
            map_set(ar, row, "volume_rab", val_new_float(ar, v_rab));
            map_set(ar, row, "harga_rab", val_new_float(ar, h_rab));
            map_set(ar, row, "total_rab", val_new_float(ar, sub_rab));
            map_set(ar, row, "volume_rap", val_new_float(ar, v_rap));
            map_set(ar, row, "harga_rap", val_new_float(ar, h_rap));
            map_set(ar, row, "total_rap", val_new_float(ar, sub_rap));
            map_set(ar, row, "selisih", val_new_float(ar, selisih));
            map_set(ar, row, "varian_persen", val_new_float(ar, persen));
            map_set(ar, row, "status", val_new_str(ar, status));
            map_set(ar, row, "analisis_penyebab", val_new_str(ar, penyebab));
            list_push(ar, items_list, row);
        }
    }
    agam_free_json_table(&tbl);

    {
        double total_selisih = total_rap - total_rab;
        double total_varian = (total_rab > 0.000001) ? ((total_selisih / total_rab) * 100.0) : 0.0;
        char ringkasan[1024];
        snprintf(ringkasan, sizeof(ringkasan),
                 "Total RAB: %.2f | Total RAP: %.2f | Selisih: %.2f (%.2f%%) | Item Over-Budget: %d dari %d item (Efisien: %d, Sesuai: %d).",
                 total_rab, total_rap, total_selisih, total_varian, count_over, total_item, count_hemat, count_sesuai);

        map_set(ar, res_map, "total_rab", val_new_float(ar, total_rab));
        map_set(ar, res_map, "total_rap", val_new_float(ar, total_rap));
        map_set(ar, res_map, "total_selisih", val_new_float(ar, total_selisih));
        map_set(ar, res_map, "total_varian_persen", val_new_float(ar, total_varian));
        map_set(ar, res_map, "jumlah_item", val_new_int(ar, total_item));
        map_set(ar, res_map, "jumlah_over_budget", val_new_int(ar, count_over));
        map_set(ar, res_map, "jumlah_efisien", val_new_int(ar, count_hemat));
        map_set(ar, res_map, "jumlah_sesuai", val_new_int(ar, count_sesuai));
        map_set(ar, res_map, "ringkasan", val_new_str(ar, ringkasan));
        map_set(ar, res_map, "items", items_list);
    }
    return res_map;
}

/* Analitik Penjualan & Saran Restock / Promosi dari SQLite atau MySQL */
AgamValue *analitik_penjualan_arena(AgamContext *ctx, const char *sql_query, int stok_kritis_batas, int limit_rows, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res_map = val_new_map(ar);
    AgamValue *top_list = val_new_list(ar);
    AgamValue *saran_list = val_new_list(ar);
    char *json_rows = NULL;
    AgamJsonTable tbl;
    int r_idx;
    double total_omzet = 0.0;
    int total_qty = 0, rank = 0;
    const char *default_sql =
        "SELECT kode_produk, nama_produk, COALESCE(SUM(qty), 0) AS total_terjual, "
        "COALESCE(SUM(subtotal), 0) AS omzet, COALESCE(MAX(stok), 0) AS sisa_stok "
        "FROM penjualan_detail GROUP BY kode_produk, nama_produk ORDER BY total_terjual DESC, omzet DESC";
    const char *sql = (sql_query && sql_query[0]) ? sql_query : default_sql;

    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database penjualan belum terbuka");
        return res_map;
    }
    if (!agam_sql_is_readonly_select(sql)) {
        set_script_error(ctx, line, "kueri analitik_penjualan harus diawali SELECT atau WITH");
        return res_map;
    }
    if (stok_kritis_batas <= 0) stok_kritis_batas = 10;
    if (limit_rows <= 0) limit_rows = 10;

    json_rows = db_semua_json_arena(ctx, sql, NULL, 0, line);
    if (ctx->has_runtime_err) return res_map;

    if (!agam_parse_json_table(json_rows, &tbl)) {
        set_script_error(ctx, line, "gagal memproses hasil kueri analitik_penjualan");
        return res_map;
    }

    for (r_idx = 0; r_idx < tbl.count; r_idx++) {
        const AgamJsonRow *src = &tbl.rows[r_idx];
        const char *kode = agam_row_str(src, "kode_produk");
        const char *nama = agam_row_str(src, "nama_produk");
        int terjual = agam_row_int(src, "total_terjual");
        double omzet = agam_row_double(src, "omzet");
        int stok = agam_row_int(src, "sisa_stok");
        const char *rekom = "Pertahankan stok & visibilitas";

        rank++;
        total_qty += terjual;
        total_omzet += omzet;

        if (terjual > 0 && stok <= stok_kritis_batas) {
            char sbuf[320];
            rekom = "PRIORITAS RESTOCK (Laris & Stok Menipis)";
            snprintf(sbuf, sizeof(sbuf), "Segera restock '%s' (terjual %d, sisa stok %d).", nama[0] ? nama : kode, terjual, stok);
            list_push(ar, saran_list, val_new_str(ar, sbuf));
        } else if (rank <= 3 && terjual > 0) {
            char sbuf[320];
            rekom = "TOP SELLER (Cocok untuk Paket Bundling)";
            snprintf(sbuf, sizeof(sbuf), "Jadikan '%s' produk unggulan/bundling (peringkat #%d, terjual %d).", nama[0] ? nama : kode, rank, terjual);
            list_push(ar, saran_list, val_new_str(ar, sbuf));
        } else if (terjual == 0 && stok > stok_kritis_batas * 2) {
            char sbuf[320];
            rekom = "SLOW MOVING (Buat Promo Diskon)";
            snprintf(sbuf, sizeof(sbuf), "Pertimbangkan promo/diskon untuk '%s' (stok menumpuk %d, belum terjual).", nama[0] ? nama : kode, stok);
            list_push(ar, saran_list, val_new_str(ar, sbuf));
        }

        if (top_list->as.list.count < limit_rows) {
            AgamValue *item = val_new_map(ar);
            map_set(ar, item, "peringkat", val_new_int(ar, rank));
            map_set(ar, item, "kode_produk", val_new_str(ar, kode));
            map_set(ar, item, "nama_produk", val_new_str(ar, nama));
            map_set(ar, item, "total_terjual", val_new_int(ar, terjual));
            map_set(ar, item, "omzet", val_new_float(ar, omzet));
            map_set(ar, item, "sisa_stok", val_new_int(ar, stok));
            map_set(ar, item, "rekomendasi", val_new_str(ar, rekom));
            list_push(ar, top_list, item);
        }
    }
    agam_free_json_table(&tbl);

    {
        char ringkasan[512];
        snprintf(ringkasan, sizeof(ringkasan),
                 "Total Unit Terjual: %d | Total Omzet: %.2f | Produk Dianalisis: %d | Rekomendasi Aksi: %d.",
                 total_qty, total_omzet, rank, saran_list->as.list.count);
        map_set(ar, res_map, "total_terjual", val_new_int(ar, total_qty));
        map_set(ar, res_map, "total_omzet", val_new_float(ar, total_omzet));
        map_set(ar, res_map, "jumlah_produk", val_new_int(ar, rank));
        map_set(ar, res_map, "ringkasan", val_new_str(ar, ringkasan));
        map_set(ar, res_map, "produk", top_list);
        map_set(ar, res_map, "saran", saran_list);
    }
    return res_map;
}

/* Chatbot Lokal Berbasis Pencocokan Skor FAQ / Katalog (SQLite atau MySQL) */
AgamValue *chatbot_lokal_arena(AgamContext *ctx, const char *pertanyaan, const char *sql_kb, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res = val_new_map(ar);
    char *json_rows = NULL;
    AgamJsonTable tbl;
    int r_idx;
    char q_low[1024];
    int best_score = 0;
    char best_jawab[2048];
    char best_topik[256];
    const char *default_sql = "SELECT pertanyaan, jawaban FROM faq_pengetahuan";
    const char *sql = (sql_kb && sql_kb[0]) ? sql_kb : default_sql;

    best_jawab[0] = '\0';
    best_topik[0] = '\0';
    agam_str_lower_ascii(pertanyaan ? pertanyaan : "", q_low, sizeof(q_low));

    if (!db_is_open(ctx)) {
        set_script_error(ctx, line, "database pengetahuan belum terbuka");
        return res;
    }
    if (!agam_sql_is_readonly_select(sql)) {
        set_script_error(ctx, line, "kueri chatbot_lokal harus diawali SELECT atau WITH");
        return res;
    }

    json_rows = db_semua_json_arena(ctx, sql, NULL, 0, line);
    if (ctx->has_runtime_err) return res;

    if (!agam_parse_json_table(json_rows, &tbl)) {
        set_script_error(ctx, line, "gagal memproses hasil kueri chatbot_lokal");
        return res;
    }

    for (r_idx = 0; r_idx < tbl.count; r_idx++) {
        const AgamJsonRow *src = &tbl.rows[r_idx];
        const char *tanya = agam_row_str(src, "pertanyaan");
        const char *jawab = agam_row_str(src, "jawaban");
        char t_low[1024];
        int sc;
        if (!tanya[0] || !jawab[0]) continue;
        agam_str_lower_ascii(tanya, t_low, sizeof(t_low));
        sc = agam_hitung_skor_token(q_low, t_low);
        if (sc > best_score) {
            best_score = sc;
            snprintf(best_topik, sizeof(best_topik), "%s", tanya);
            snprintf(best_jawab, sizeof(best_jawab), "%s", jawab);
        }
    }
    agam_free_json_table(&tbl);

    if (best_score >= 2) {
        map_set(ar, res, "cocok", val_new_int(ar, 1));
        map_set(ar, res, "skor", val_new_int(ar, best_score));
        map_set(ar, res, "topik", val_new_str(ar, best_topik));
        map_set(ar, res, "jawaban", val_new_str(ar, best_jawab));
    } else {
        map_set(ar, res, "cocok", val_new_int(ar, 0));
        map_set(ar, res, "skor", val_new_int(ar, best_score));
        map_set(ar, res, "topik", val_new_str(ar, ""));
        map_set(ar, res, "jawaban", val_new_str(ar, "Maaf, informasi tersebut belum tersedia di basis data lokal. Silakan hubungi admin atau gunakan mode kolaborasi AI."));
    }
    return res;
}

/* Ekstraktor teks jawaban struktural dari respons JSON Gemini atau OpenAI-compatible */
static void ekstrak_teks_respons_llm(const char *raw_json, char **out_text_heap) {
    size_t cap;
    char *buf;
    if (!out_text_heap) return;
    *out_text_heap = NULL;
    if (!raw_json || raw_json[0] == '\0') return;

    cap = strlen(raw_json) + 16;
    if (cap < 256) cap = 256;
    buf = (char *)malloc(cap);
    if (!buf) return;
    buf[0] = '\0';

    /* 1. Format Gemini: candidates[0].content.parts[0].text */
    ekstrak_json_path(raw_json, "candidates[0].content.parts[0].text", buf, cap);
    if (buf[0] != '\0') {
        *out_text_heap = buf;
        return;
    }

    /* 2. Format OpenAI / Groq / OpenRouter / Ollama chat: choices[0].message.content */
    ekstrak_json_path(raw_json, "choices[0].message.content", buf, cap);
    if (buf[0] != '\0') {
        *out_text_heap = buf;
        return;
    }

    /* 2b. Format asli Ollama /api/chat: message.content */
    ekstrak_json_path(raw_json, "message.content", buf, cap);
    if (buf[0] != '\0') {
        *out_text_heap = buf;
        return;
    }

    /* 3. Format Ollama /api/generate: response */
    ekstrak_json_path(raw_json, "response", buf, cap);
    if (buf[0] != '\0') {
        *out_text_heap = buf;
        return;
    }

    free(buf);
}

/* Kolaborasi dengan API LLM Eksternal (Gemini / OpenAI-compatible / Ollama) */
AgamValue *tanya_llm_arena(AgamContext *ctx, const char *prompt, const char *konteks_data,
                           const char *provider_opt, const char *endpoint_opt,
                           const char *api_key_opt, const char *model_opt) {
    AgamArena *ar = &ctx->arena;
    AgamIniConfig cfg;
    AgamValue *res = val_new_map(ar);
    const char *provider, *endpoint, *api_key, *model;
    const char *p_str = prompt ? prompt : "";
    const char *k_str = konteks_data ? konteks_data : "";
    size_t max_prompt_bytes = 65536;
    size_t full_cap;
    char *full_prompt;
    const char *esc_prompt;
    size_t payload_cap;
    char *payload;
    char headers[1024];
    char *raw_resp = NULL;
    char *parsed_text = NULL;
    int http_status = 0, http_ok = 0, terpotong = 0;

    agam_get_config_snapshot(&cfg);
    provider = (provider_opt && provider_opt[0]) ? provider_opt : cfg.ai_provider;
    endpoint = (endpoint_opt && endpoint_opt[0]) ? endpoint_opt : cfg.ai_endpoint;
    api_key  = (api_key_opt && api_key_opt[0])   ? api_key_opt  : cfg.ai_api_key;
    model    = (model_opt && model_opt[0])       ? model_opt    : cfg.ai_model;

    full_cap = strlen(p_str) + strlen(k_str) + 256;
    if (full_cap > max_prompt_bytes) {
        full_cap = max_prompt_bytes;
        terpotong = 1;
    }
    full_prompt = (char *)malloc(full_cap);
    if (!full_prompt) {
        map_set(ar, res, "ok", val_new_int(ar, 0));
        map_set(ar, res, "status_http", val_new_int(ar, 0));
        map_set(ar, res, "provider", val_new_str(ar, provider));
        map_set(ar, res, "teks", val_new_str(ar, ""));
        map_set(ar, res, "raw", val_new_str(ar, "Memori tidak cukup untuk menyusun prompt LLM"));
        map_set(ar, res, "terpotong", val_new_int(ar, 0));
        return res;
    }

    if (k_str[0] != '\0') {
        snprintf(full_prompt, full_cap,
                 "Gunakan data fakta berikut sebagai dasar analisis yang akurat dan jangan mengarang angka:\n%s\n\nPertanyaan/Instruksi:\n%s",
                 k_str, p_str);
    } else {
        snprintf(full_prompt, full_cap, "%s", p_str);
    }
    if (terpotong && full_cap > 4) {
        size_t slen = strlen(full_prompt);
        while (slen > 0 && (((unsigned char)full_prompt[slen - 1] & 0xC0) == 0x80)) {
            slen--;
        }
        if (slen > 0 && ((unsigned char)full_prompt[slen - 1] >= 0xC0)) {
            slen--;
        }
        full_prompt[slen] = '\0';
    }

    esc_prompt = escape_json_arena(ar, full_prompt);
    free(full_prompt);

    payload_cap = strlen(esc_prompt) + strlen(model) + 512;
    payload = (char *)malloc(payload_cap);
    if (!payload) {
        map_set(ar, res, "ok", val_new_int(ar, 0));
        map_set(ar, res, "status_http", val_new_int(ar, 0));
        map_set(ar, res, "provider", val_new_str(ar, provider));
        map_set(ar, res, "teks", val_new_str(ar, ""));
        map_set(ar, res, "raw", val_new_str(ar, "Memori tidak cukup untuk menyusun payload JSON LLM"));
        map_set(ar, res, "terpotong", val_new_int(ar, terpotong));
        return res;
    }

    headers[0] = '\0';
    if (agam_stricmp(provider, "openai") == 0 || agam_stricmp(provider, "groq") == 0 ||
        agam_stricmp(provider, "openrouter") == 0 || agam_stricmp(provider, "ollama") == 0) {
        snprintf(payload, payload_cap,
                 "{\"model\":\"%s\",\"messages\":[{\"role\":\"user\",\"content\":\"%s\"}],\"stream\":false}",
                 escape_json_arena(ar, model), esc_prompt);
        if (api_key && api_key[0] != '\0') {
            snprintf(headers, sizeof(headers), "Authorization: Bearer %s\r\n", api_key);
        }
    } else {
        snprintf(payload, payload_cap,
                 "{\"contents\":[{\"parts\":[{\"text\":\"%s\"}]}]}",
                 esc_prompt);
        if (api_key && api_key[0] != '\0') {
            snprintf(headers, sizeof(headers), "x-goog-api-key: %s\r\n", api_key);
        }
    }

    raw_resp = kirim_http_json_winhttp_arena(
        ar, "POST", endpoint, payload, headers,
        (size_t)cfg.max_url_resp_kb * 1024,
        cfg.ai_timeout_ms,
        &http_status, &http_ok
    );
    free(payload);

    ekstrak_teks_respons_llm(raw_resp, &parsed_text);

    map_set(ar, res, "ok", val_new_int(ar, (http_ok && http_status >= 200 && http_status < 300 && parsed_text && parsed_text[0] != '\0') ? 1 : 0));
    map_set(ar, res, "status_http", val_new_int(ar, http_status));
    map_set(ar, res, "provider", val_new_str(ar, provider));
    map_set(ar, res, "teks", val_new_str(ar, parsed_text ? parsed_text : ""));
    map_set(ar, res, "raw", val_new_str(ar, raw_resp ? raw_resp : ""));
    map_set(ar, res, "terpotong", val_new_int(ar, terpotong));
    free(parsed_text);
    return res;
}

/* ============================================================================
 * RAG LINTAS FILE & DATABASE + DUAL-MODE LLM (LOCAL / API / AUTO FALLBACK)
 * ============================================================================ */
typedef struct {
    char *sumber;
    char *potongan;
    int skor;
} AgamRagHit;

static int agam_rag_path_aman(const char *rel_path) {
    if (!rel_path || !rel_path[0]) return 0;
    if (rel_path[0] == '/' || rel_path[0] == '\\') return 0;
    if (strstr(rel_path, "..") != NULL) return 0;
    if (strchr(rel_path, ':') != NULL) return 0;
    return 1;
}

static int agam_rag_ext_didukung(const char *fname) {
    const char *dot = fname ? strrchr(fname, '.') : NULL;
    if (!dot) return 0;
    return (agam_stricmp(dot, ".txt") == 0 ||
            agam_stricmp(dot, ".md") == 0 ||
            agam_stricmp(dot, ".agam") == 0 ||
            agam_stricmp(dot, ".csv") == 0 ||
            agam_stricmp(dot, ".json") == 0 ||
            agam_stricmp(dot, ".log") == 0 ||
            agam_stricmp(dot, ".sql") == 0);
}

static char *agam_baca_file_rag_heap(const char *full_path, size_t max_bytes) {
    FILE *fp = fopen(full_path, "rb");
    long fsize;
    size_t nread;
    char *buf;
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    fsize = ftell(fp);
    if (fsize <= 0) { fclose(fp); return NULL; }
    rewind(fp);
    nread = (size_t)fsize;
    if (nread > max_bytes) nread = max_bytes;
    buf = (char *)malloc(nread + 1);
    if (!buf) { fclose(fp); return NULL; }
    nread = fread(buf, 1, nread, fp);
    buf[nread] = '\0';
    fclose(fp);
    return buf;
}

static void agam_rag_tambah_kandidat(AgamRagHit **hits, int *count, int *cap,
                                     const char *sumber, const char *teks, int skor) {
    AgamRagHit *nh;
    char *s_dup, *t_dup;
    if (!teks || !teks[0] || skor <= 0) return;
    if (*count >= *cap) {
        int ncap = (*cap > 0) ? (*cap * 2) : 64;
        nh = (AgamRagHit *)realloc(*hits, (size_t)ncap * sizeof(AgamRagHit));
        if (!nh) return;
        *hits = nh;
        *cap = ncap;
    }
    s_dup = agam_strdup(sumber ? sumber : "sumber");
    t_dup = agam_strdup(teks);
    if (!s_dup || !t_dup) {
        free(s_dup);
        free(t_dup);
        return;
    }
    (*hits)[*count].sumber = s_dup;
    (*hits)[*count].potongan = t_dup;
    (*hits)[*count].skor = skor;
    (*count)++;
}

static void agam_rag_proses_teks_file(const char *sumber, const char *content,
                                      const char *q_low, int chunk_chars,
                                      AgamRagHit **hits, int *count, int *cap) {
    size_t total = content ? strlen(content) : 0;
    size_t pos = 0;
    int chunk_idx = 0;
    int step;
    if (chunk_chars < 300) chunk_chars = 300;
    if (chunk_chars > 4000) chunk_chars = 4000;
    step = (chunk_chars > 200) ? (chunk_chars - 200) : chunk_chars;

    while (pos < total && chunk_idx < 40) {
        size_t len = total - pos;
        char *chunk;
        char *c_low;
        char label[320];
        int skor;
        if (len > (size_t)chunk_chars) len = (size_t)chunk_chars;
        chunk = (char *)malloc(len + 1);
        c_low = (char *)malloc(len + 1);
        if (!chunk || !c_low) { free(chunk); free(c_low); break; }
        memcpy(chunk, content + pos, len);
        chunk[len] = '\0';
        agam_str_lower_ascii(chunk, c_low, len + 1);
        skor = agam_hitung_skor_token(q_low, c_low) + agam_skor_mirip(q_low, c_low);
        if (skor > 0) {
            snprintf(label, sizeof(label), "file:%s#%d", sumber, chunk_idx + 1);
            agam_rag_tambah_kandidat(hits, count, cap, label, chunk, skor);
        }
        free(c_low);
        free(chunk);
        pos += (size_t)step;
        chunk_idx++;
    }
}

static void agam_rag_scan_dir(const char *base_dir, const char *rel_dir,
                              const char *q_low, int chunk_chars,
                              AgamRagHit **hits, int *count, int *cap, int depth) {
    char dir_path[1024];
    if (depth > 3 || !base_dir || !base_dir[0]) return;
    if (rel_dir && rel_dir[0]) {
        snprintf(dir_path, sizeof(dir_path), "%s/%s", base_dir, rel_dir);
    } else {
        snprintf(dir_path, sizeof(dir_path), "%s", base_dir);
    }
#ifndef _WIN32
    {
        DIR *dir = opendir(dir_path);
        struct dirent *ent;
        if (!dir) return;
        while ((ent = readdir(dir)) != NULL) {
            char child_rel[512];
            char child_full[1024];
            struct stat st;
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
            if (rel_dir && rel_dir[0]) snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, ent->d_name);
            else snprintf(child_rel, sizeof(child_rel), "%s", ent->d_name);
            if (!agam_rag_path_aman(child_rel)) continue;
            snprintf(child_full, sizeof(child_full), "%s/%s", base_dir, child_rel);
            if (stat(child_full, &st) != 0) continue;
            if (S_ISDIR(st.st_mode)) {
                agam_rag_scan_dir(base_dir, child_rel, q_low, chunk_chars, hits, count, cap, depth + 1);
            } else if (S_ISREG(st.st_mode) && agam_rag_ext_didukung(ent->d_name) && st.st_size <= 524288) {
                char *txt = agam_baca_file_rag_heap(child_full, 262144);
                if (txt) {
                    agam_rag_proses_teks_file(child_rel, txt, q_low, chunk_chars, hits, count, cap);
                    free(txt);
                }
            }
        }
        closedir(dir);
    }
#else
    {
        char pattern[1060];
        WIN32_FIND_DATAA ffd;
        HANDLE hFind;
        snprintf(pattern, sizeof(pattern), "%s\\*", dir_path);
        hFind = FindFirstFileA(pattern, &ffd);
        if (hFind == INVALID_HANDLE_VALUE) return;
        do {
            char child_rel[512];
            char child_full[1024];
            if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) continue;
            if (rel_dir && rel_dir[0]) snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, ffd.cFileName);
            else snprintf(child_rel, sizeof(child_rel), "%s", ffd.cFileName);
            if (!agam_rag_path_aman(child_rel)) continue;
            snprintf(child_full, sizeof(child_full), "%s\\%s", base_dir, child_rel);
            if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                agam_rag_scan_dir(base_dir, child_rel, q_low, chunk_chars, hits, count, cap, depth + 1);
            } else if (agam_rag_ext_didukung(ffd.cFileName) && ffd.nFileSizeHigh == 0 && ffd.nFileSizeLow <= 524288) {
                char *txt = agam_baca_file_rag_heap(child_full, 262144);
                if (txt) {
                    agam_rag_proses_teks_file(child_rel, txt, q_low, chunk_chars, hits, count, cap);
                    free(txt);
                }
            }
        } while (FindNextFileA(hFind, &ffd));
        FindClose(hFind);
    }
#endif
}

AgamValue *rag_ambil_konteks_arena(AgamContext *ctx, const char *pertanyaan,
                                   const char *sql_chunks_opt, const char *docs_dir_opt,
                                   int max_chunks, int max_chars, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res = val_new_map(ar);
    AgamValue *sumber_list = val_new_list(ar);
    AgamRagHit *hits = NULL;
    int hit_count = 0, hit_cap = 0;
    char q_low[1024];
    const char *docs_dir = (docs_dir_opt && docs_dir_opt[0]) ? docs_dir_opt : "docs_rag";
    const char *sql_chunks = (sql_chunks_opt && sql_chunks_opt[0])
        ? sql_chunks_opt
        : "SELECT sumber, judul, chunk_idx, isi FROM dokumen_chunks";
    size_t ctx_cap, used = 0;
    char *konteks_buf;
    int i, j, dipakai = 0;

    if (max_chunks <= 0) max_chunks = 5;
    if (max_chars <= 0) max_chars = 12000;
    agam_str_lower_ascii(pertanyaan ? pertanyaan : "", q_low, sizeof(q_low));

    /* 1. Ambil kandidat dari database (jika terbuka) */
    if (db_is_open(ctx) && agam_sql_is_readonly_select(sql_chunks)) {
        char *json_rows = db_semua_json_arena(ctx, sql_chunks, NULL, 0, line);
        AgamJsonTable tbl;
        if (!ctx->has_runtime_err && agam_parse_json_table(json_rows, &tbl)) {
            int r;
            for (r = 0; r < tbl.count; r++) {
                const AgamJsonRow *row = &tbl.rows[r];
                const char *sumber = agam_row_str(row, "sumber");
                const char *judul = agam_row_str(row, "judul");
                const char *cidx = agam_row_str(row, "chunk_idx");
                const char *isi = agam_row_str(row, "isi");
                char gabung[4096];
                char g_low[4096];
                char label[384];
                int skor;
                if (!isi[0]) continue;
                snprintf(gabung, sizeof(gabung), "%s %s", judul, isi);
                agam_str_lower_ascii(gabung, g_low, sizeof(g_low));
                skor = agam_hitung_skor_token(q_low, g_low) + agam_skor_mirip(q_low, g_low) + 2;
                snprintf(label, sizeof(label), "db:%s%s%s",
                         sumber[0] ? sumber : "dokumen_chunks",
                         cidx[0] ? "#" : "",
                         cidx[0] ? cidx : "");
                agam_rag_tambah_kandidat(&hits, &hit_count, &hit_cap, label, isi, skor);
            }
            agam_free_json_table(&tbl);
        }
        ctx->has_runtime_err = 0;
    }

    /* 2. Ambil kandidat dari folder file RAG */
    if (agam_rag_path_aman(docs_dir)) {
        agam_rag_scan_dir(docs_dir, "", q_low, 1200, &hits, &hit_count, &hit_cap, 0);
    }

    /* 3. Urutkan berdasarkan skor tertinggi */
    for (i = 0; i < hit_count; i++) {
        for (j = i + 1; j < hit_count; j++) {
            if (hits[j].skor > hits[i].skor) {
                AgamRagHit tmp = hits[i];
                hits[i] = hits[j];
                hits[j] = tmp;
            }
        }
    }

    ctx_cap = (size_t)max_chars + 1024;
    konteks_buf = (char *)malloc(ctx_cap);
    if (konteks_buf) {
        konteks_buf[0] = '\0';
        for (i = 0; i < hit_count && dipakai < max_chunks; i++) {
            char blok[2400];
            size_t blen;
            snprintf(blok, sizeof(blok), "[SUMBER: %s | skor=%d]\n%.1900s\n\n",
                     hits[i].sumber, hits[i].skor, hits[i].potongan);
            blen = strlen(blok);
            if (used + blen + 1 >= ctx_cap) break;
            memcpy(konteks_buf + used, blok, blen);
            used += blen;
            konteks_buf[used] = '\0';
            list_push(ar, sumber_list, val_new_str(ar, hits[i].sumber));
            dipakai++;
        }
    }

    map_set(ar, res, "jumlah_kandidat", val_new_int(ar, hit_count));
    map_set(ar, res, "jumlah_dipakai", val_new_int(ar, dipakai));
    map_set(ar, res, "sumber", sumber_list);
    map_set(ar, res, "konteks", val_new_str(ar, konteks_buf ? konteks_buf : ""));

    free(konteks_buf);
    for (i = 0; i < hit_count; i++) {
        free(hits[i].sumber);
        free(hits[i].potongan);
    }
    free(hits);
    return res;
}

static int agam_map_get_ok(AgamArena *ar, AgamValue *mp) {
    AgamValue *v = (mp && mp->kind == VAL_MAP) ? map_get(ar, mp, "ok") : NULL;
    return v ? val_to_int(v) : 0;
}

AgamValue *tanya_llm_dual_arena(AgamContext *ctx, const char *mode_opt,
                                 const char *prompt, const char *konteks_data,
                                 const char *provider_opt, const char *endpoint_opt,
                                 const char *api_key_opt, const char *model_opt) {
    AgamArena *ar = &ctx->arena;
    const char *mode = (mode_opt && mode_opt[0]) ? mode_opt : "auto";
    const char *local_ep = getenv("AGAM_AI_LOCAL_ENDPOINT");
    const char *local_model = getenv("AGAM_AI_LOCAL_MODEL");
    const char *prompt_guard =
        "Jawab hanya berdasarkan fakta pada konteks file/database yang diberikan. "
        "Sebutkan nama [SUMBER: ...] saat merujuk isi dokumen. "
        "Jika informasi tidak ada di konteks, katakan secara jujur bahwa data tidak ditemukan.";
    char *prompt_rag = NULL;
    size_t plen;
    AgamValue *res = NULL;

    if (!local_ep || !local_ep[0]) local_ep = "http://127.0.0.1:11434/api/chat";
    if (!local_model || !local_model[0]) local_model = "qwen2.5:7b";

    plen = strlen(prompt ? prompt : "") + strlen(prompt_guard) + 64;
    prompt_rag = (char *)malloc(plen);
    if (prompt_rag) {
        snprintf(prompt_rag, plen, "%s\n\n%s", prompt_guard, prompt ? prompt : "");
    } else {
        prompt_rag = (char *)(prompt ? prompt : "");
    }

    if (agam_stricmp(mode, "local") == 0) {
        res = tanya_llm_arena(ctx, prompt_rag, konteks_data,
                              "ollama",
                              (endpoint_opt && endpoint_opt[0]) ? endpoint_opt : local_ep,
                              "",
                              (model_opt && model_opt[0]) ? model_opt : local_model);
        map_set(ar, res, "mode_terpakai", val_new_str(ar, "local"));
        map_set(ar, res, "fallback_dari", val_new_str(ar, ""));
    } else if (agam_stricmp(mode, "api") == 0) {
        res = tanya_llm_arena(ctx, prompt_rag, konteks_data,
                              provider_opt, endpoint_opt, api_key_opt, model_opt);
        map_set(ar, res, "mode_terpakai", val_new_str(ar, "api"));
        map_set(ar, res, "fallback_dari", val_new_str(ar, ""));
    } else {
        /* Mode auto: coba AI lokal dulu, jika gagal fallback ke API */
        res = tanya_llm_arena(ctx, prompt_rag, konteks_data,
                              "ollama", local_ep, "", local_model);
        if (agam_map_get_ok(ar, res) == 1) {
            map_set(ar, res, "mode_terpakai", val_new_str(ar, "local"));
            map_set(ar, res, "fallback_dari", val_new_str(ar, ""));
        } else {
            res = tanya_llm_arena(ctx, prompt_rag, konteks_data,
                                  provider_opt, endpoint_opt, api_key_opt, model_opt);
            map_set(ar, res, "mode_terpakai", val_new_str(ar, "api"));
            map_set(ar, res, "fallback_dari", val_new_str(ar, "local"));
        }
    }

    if (prompt_rag != (prompt ? prompt : "")) free(prompt_rag);
    return res;
}
