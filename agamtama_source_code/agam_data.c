/* agam_data.c - ekspor_csv() dan impor_csv() untuk SQLite dan MySQL/MariaDB */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "agam_data.h"
#include "agam_db.h"
#ifdef _WIN32
  #include <direct.h>
  #define buat_dir(p) _mkdir(p)
#else
  #include <sys/stat.h>
  #define buat_dir(p) mkdir(p, 0755)
#endif

#define MAKS_FILE (10 * 1024 * 1024)
#define MAKS_KOLOM 100

const char *json_skip_ws(const char *p);
const char *json_skip_value(const char *p);

static AgamValue *hasil(AgamContext *ctx, int ok, long long baris, const char *pesan) {
    AgamArena *ar = &ctx->arena;
    AgamValue *m = val_new_map(ar);
    map_set(ar, m, "ok", val_new_int(ar, ok));
    map_set(ar, m, "baris", val_new_int(ar, (int)baris));
    map_set(ar, m, "pesan", val_new_str(ar, pesan));
    return m;
}

/* Hanya path relatif berakhiran .csv */
static int path_aman(const char *p) {
    size_t n = p ? strlen(p) : 0;
    if (n < 5 || n > 250 || p[0] == '/' || p[0] == '\\' || strchr(p, ':') || strstr(p, "..")) return 0;
    return p[n - 4] == '.' && tolower((unsigned char)p[n - 3]) == 'c' &&
           tolower((unsigned char)p[n - 2]) == 's' && tolower((unsigned char)p[n - 1]) == 'v';
}

static int kueri_baca(const char *s) {
    char a[8] = "";
    int i;
    while (s && isspace((unsigned char)*s)) s++;
    for (i = 0; s && i < 6 && isalpha((unsigned char)s[i]); i++) a[i] = (char)toupper((unsigned char)s[i]);
    return strcmp(a, "SELECT") == 0 || strcmp(a, "WITH") == 0;
}

static int nama_sql_aman(const char *s) {
    int i;
    if (!s || !s[0] || strlen(s) > 64 || isdigit((unsigned char)s[0])) return 0;
    for (i = 0; s[i]; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '_') return 0;
    return 1;
}

/* Salin satu string JSON (p menunjuk tanda kutip) ke out, kembalikan posisi sesudahnya */
static const char *ambil_string(const char *p, char *out) {
    for (p++; *p && *p != '"'; p++) {
        if (*p != '\\') { *out++ = *p; continue; }
        p++;
        if (*p == 'n') *out++ = '\n';
        else if (*p == 'r') *out++ = '\r';
        else if (*p == 't') *out++ = '\t';
        else if (*p == 'u' && strlen(p) > 4) {
            char hex[5] = { p[1], p[2], p[3], p[4], 0 };
            unsigned long u = strtoul(hex, NULL, 16);
            if (u < 0x80) *out++ = (char)u;
            else if (u < 0x800) { *out++ = (char)(0xC0 | (u >> 6)); *out++ = (char)(0x80 | (u & 0x3F)); }
            else { *out++ = (char)(0xE0 | (u >> 12)); *out++ = (char)(0x80 | ((u >> 6) & 0x3F)); *out++ = (char)(0x80 | (u & 0x3F)); }
            p += 4;
        } else if (*p) *out++ = *p;
        else break;
    }
    *out = '\0';
    return *p ? p + 1 : p;
}

static void tulis_sel(FILE *f, const char *s, int teks) {
    fputc('"', f);
    /* cegah teks dibaca Excel sebagai rumus */
    if (teks && *s && strchr("=+-@", *s)) fputc('\'', f);
    for (; *s; s++) {
        if (*s == '"') fputc('"', f);
        fputc(*s, f);
    }
    fputc('"', f);
}

AgamValue *agam_ekspor_csv(AgamContext *ctx, const char *sql, const char *path, const char *pemisah, int line) {
    char sep = (pemisah && pemisah[0] == ',') ? ',' : ';';
    const char *json, *baris, *p;
    char *sel;
    FILE *f;
    long long jumlah = 0;

    if (!path_aman(path)) return hasil(ctx, 0, 0, "path harus relatif dan berakhiran .csv");
    if (!kueri_baca(sql)) return hasil(ctx, 0, 0, "kueri harus SELECT atau WITH");
    json = db_semua_json_arena(ctx, sql, NULL, 0, line);
    if (ctx->has_runtime_err) return hasil(ctx, 0, 0, "kueri gagal");
    sel = malloc(strlen(json) + 1);
    if (!sel) return hasil(ctx, 0, 0, "memori tidak cukup");
    f = fopen(path, "wb");
    if (!f) { free(sel); return hasil(ctx, 0, 0, "file tidak bisa ditulis (folder sudah ada?)"); }
    fputs("\xEF\xBB\xBF", f);                       /* BOM agar Excel membaca UTF-8 */

    baris = json_skip_ws(json);
    if (*baris == '[') baris = json_skip_ws(baris + 1);
    while (*baris == '{') {
        int tahap;
        /* baris pertama: tulis judul kolom dulu */
        for (tahap = (jumlah == 0) ? 0 : 1; tahap < 2; tahap++) {
            int kolom = 0;
            p = json_skip_ws(baris + 1);
            while (*p == '"') {
                const char *kunci = p, *nilai;
                p = ambil_string(p, sel);
                p = json_skip_ws(p);
                if (*p == ':') p++;
                nilai = json_skip_ws(p);
                p = json_skip_value(nilai);
                if (kolom++) fputc(sep, f);
                if (tahap == 0) {
                    ambil_string(kunci, sel);
                    tulis_sel(f, sel, 1);
                } else if (*nilai == '"') {
                    ambil_string(nilai, sel);
                    tulis_sel(f, sel, 1);
                } else {
                    size_t n = (size_t)(p - nilai);
                    memcpy(sel, nilai, n); sel[n] = '\0';
                    tulis_sel(f, strcmp(sel, "null") == 0 ? "" : sel, 0);
                }
                p = json_skip_ws(p);
                if (*p == ',') p = json_skip_ws(p + 1);
            }
            fputs("\r\n", f);
        }
        jumlah++;
        baris = json_skip_ws(json_skip_value(baris));
        if (*baris == ',') baris = json_skip_ws(baris + 1);
    }
    free(sel);
    if (fclose(f) != 0) return hasil(ctx, 0, jumlah, "gagal menyimpan file");
    return hasil(ctx, 1, jumlah, "berhasil");
}

/* Baca satu sel CSV di tempat. *akhir = pemisah, '\n' (akhir baris), atau 0 */
static char *baca_sel(char **pos, char sep, char *akhir) {
    char *p = *pos, *mulai = p, *w = p;
    int kutip = 0;
    if (*p == '"') { kutip = 1; p++; }
    for (; *p; p++) {
        if (kutip) {
            if (*p == '"') {
                if (p[1] == '"') { *w++ = '"'; p++; }
                else kutip = 0;
            } else *w++ = *p;
        } else if (*p == sep || *p == '\n') break;
        else if (*p != '\r') *w++ = *p;
    }
    *akhir = *p;
    *pos = *p ? p + 1 : p;
    *w = '\0';
    return mulai;
}

AgamValue *agam_impor_csv(AgamContext *ctx, const char *path, const char *tabel, int line) {
    AgamArena *ar = &ctx->arena;
    char *data, *p, *kol[MAKS_KOLOM], akhir = 0, sep = ';', sql[9000], pesan[200];
    size_t n, len;
    int jkol = 0, i, koma = 0, titik_koma = 0, mysql;
    long long jumlah = 0;
    FILE *f;

    if (!path_aman(path)) return hasil(ctx, 0, 0, "path harus relatif dan berakhiran .csv");
    if (!nama_sql_aman(tabel)) return hasil(ctx, 0, 0, "nama tabel tidak valid");
    if (!db_is_open(ctx)) return hasil(ctx, 0, 0, "database belum terbuka");
    f = fopen(path, "rb");
    if (!f) return hasil(ctx, 0, 0, "file tidak bisa dibuka");
    data = malloc(MAKS_FILE + 2);
    if (!data) { fclose(f); return hasil(ctx, 0, 0, "memori tidak cukup"); }
    n = fread(data, 1, MAKS_FILE + 1, f);
    fclose(f);
    if (n > MAKS_FILE) { free(data); return hasil(ctx, 0, 0, "file lebih dari 10 MB"); }
    data[n] = '\0';
    p = data;
    if (strncmp(p, "\xEF\xBB\xBF", 3) == 0) p += 3;
    for (i = 0; p[i] && p[i] != '\n'; i++) { koma += p[i] == ','; titik_koma += p[i] == ';'; }
    if (koma > titik_koma) sep = ',';

    /* baris judul = nama kolom */
    do {
        if (jkol >= MAKS_KOLOM) { free(data); return hasil(ctx, 0, 0, "kolom terlalu banyak"); }
        kol[jkol] = baca_sel(&p, sep, &akhir);
        if (!nama_sql_aman(kol[jkol])) { free(data); return hasil(ctx, 0, 0, "judul kolom tidak valid"); }
        jkol++;
    } while (akhir == sep);

    len = (size_t)snprintf(sql, sizeof(sql), "INSERT INTO %s (", tabel);
    for (i = 0; i < jkol; i++) len += (size_t)snprintf(sql + len, sizeof(sql) - len, "%s%s", i ? "," : "", kol[i]);
    len += (size_t)snprintf(sql + len, sizeof(sql) - len, ") VALUES (");
    for (i = 0; i < jkol; i++) len += (size_t)snprintf(sql + len, sizeof(sql) - len, "%s?", i ? "," : "");
    snprintf(sql + len, sizeof(sql) - len, ")");

    mysql = ctx->db_driver == AGAM_DB_MYSQL;
    db_jalan_helper(ctx, mysql ? "START TRANSACTION" : "BEGIN IMMEDIATE", line);
    if (ctx->has_runtime_err) { free(data); return hasil(ctx, 0, 0, "tidak bisa memulai transaksi"); }

    pesan[0] = '\0';
    while (*p && !pesan[0]) {
        AgamValue *param[MAKS_KOLOM];
        int j = 0;
        if (*p == '\r' || *p == '\n') { p++; continue; }
        do {
            char *s = baca_sel(&p, sep, &akhir);
            if (j < jkol) param[j] = val_new_str(ar, s);
            j++;
        } while (akhir == sep);
        if (j != jkol) {
            snprintf(pesan, sizeof(pesan), "baris data ke-%lld: jumlah kolom tidak sama dengan judul", jumlah + 1);
        } else {
            db_jalan_param_helper(ctx, sql, param, jkol, line);
            if (ctx->has_runtime_err)
                snprintf(pesan, sizeof(pesan), "baris data ke-%lld: %.150s", jumlah + 1, ctx->runtime_err);
            else
                jumlah++;
        }
    }
    free(data);
    if (!pesan[0]) {
        db_jalan_helper(ctx, "COMMIT", line);
        if (!ctx->has_runtime_err) return hasil(ctx, 1, jumlah, "berhasil");
        snprintf(pesan, sizeof(pesan), "gagal menyimpan transaksi");
    }
    ctx->has_runtime_err = 0;
    db_jalan_helper(ctx, "ROLLBACK", line);
    return hasil(ctx, 0, 0, pesan);
}

/* backup_db("backup/erp.db"): salin seluruh database SQLite yang sedang terbuka.
 * File yang sudah ada tidak pernah ditimpa. */
AgamValue *agam_backup_db(AgamContext *ctx, const char *path) {
    sqlite3 *tujuan = NULL;
    sqlite3_backup *b;
    char dir[256], *p;
    size_t n = path ? strlen(path) : 0;
    int rc = SQLITE_ERROR, coba = 0;
    FILE *f;

    if (n < 4 || n > 250 || path[0] == '/' || path[0] == '\\' || strchr(path, ':') ||
        strstr(path, "..") || strcmp(path + n - 3, ".db") != 0)
        return hasil(ctx, 0, 0, "path harus relatif dan berakhiran .db");
    if (!db_is_open(ctx)) return hasil(ctx, 0, 0, "database belum terbuka");
    if (ctx->db_driver != AGAM_DB_SQLITE)
        return hasil(ctx, 0, 0, "backup_db hanya untuk SQLite, untuk MySQL pakai mysqldump");
    f = fopen(path, "rb");
    if (f) { fclose(f); return hasil(ctx, 0, 0, "file sudah ada, pakai nama lain"); }

    /* buat folder tujuan bila belum ada */
    snprintf(dir, sizeof(dir), "%s", path);
    for (p = dir; (p = strpbrk(p, "/\\")) != NULL; p++) {
        char c = *p;
        *p = '\0'; buat_dir(dir); *p = c;
    }

    if (sqlite3_open(path, &tujuan) == SQLITE_OK &&
        (b = sqlite3_backup_init(tujuan, "main", ctx->db, "main")) != NULL) {
        do {
            rc = sqlite3_backup_step(b, -1);
            if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) sqlite3_sleep(100);
        } while ((rc == SQLITE_BUSY || rc == SQLITE_LOCKED) && ++coba < 100);
        sqlite3_backup_finish(b);
    }
    sqlite3_close(tujuan);
    if (rc != SQLITE_DONE) {
        remove(path);
        return hasil(ctx, 0, 0, "backup gagal (database sedang terkunci atau folder tidak bisa ditulis)");
    }
    return hasil(ctx, 1, 0, "berhasil");
}

/* ---- cari_mirip(kata, sql): pencarian nama yang toleran urutan, angka dan salah ketik ---- */
#define MAKS_KATA 16
#define PANJANG_KATA 32
#define MAKS_SARAN 5

/* huruf kecil, pisahkan huruf dari angka, ubah "tiga" menjadi "3", tanpa kata ganda */
/* Ambil satu kata dari *ps. 0 = habis */
static int kata_berikut(const char **ps, char *k) {
    static const char *angka[] = { "nol", "satu", "dua", "tiga", "empat", "lima",
                                   "enam", "tujuh", "delapan", "sembilan", "sepuluh" };
    const char *s = *ps;
    int len = 0, digit, i;
    while (*s && !isalnum((unsigned char)*s)) s++;
    if (!*s) { *ps = s; return 0; }
    digit = isdigit((unsigned char)*s) != 0;
    while (isalnum((unsigned char)*s) && (isdigit((unsigned char)*s) != 0) == digit) {
        if (len < PANJANG_KATA - 1) k[len++] = (char)tolower((unsigned char)*s);
        s++;
    }
    k[len] = '\0';
    for (i = 0; i <= 10; i++)
        if (strcmp(k, angka[i]) == 0) { snprintf(k, PANJANG_KATA, "%d", i); break; }
    *ps = s;
    return 1;
}

static int pecah_kata(const char *s, char k[][PANJANG_KATA]) {
    int n = 0;
    while (n < MAKS_KATA && kata_berikut(&s, k[n])) n++;
    return n;
}

/* kemiripan dua kata 0..100 (jarak Levenshtein). Angka harus sama persis. */
static int mirip(const char *a, const char *b) {
    int baris[PANJANG_KATA + 1], la = (int)strlen(a), lb = (int)strlen(b), i, j;
    int skor;
    if (strcmp(a, b) == 0) return 100;
    if (isdigit((unsigned char)a[0]) || isdigit((unsigned char)b[0])) return 0;
    for (j = 0; j <= lb; j++) baris[j] = j;
    for (i = 1; i <= la; i++) {
        int diag = baris[0];
        baris[0] = i;
        for (j = 1; j <= lb; j++) {
            int atas = baris[j];
            int v = diag + (a[i - 1] != b[j - 1]);
            if (atas + 1 < v) v = atas + 1;
            if (baris[j - 1] + 1 < v) v = baris[j - 1] + 1;
            baris[j] = v;
            diag = atas;
        }
    }
    skor = 100 - baris[lb] * 100 / (la > lb ? la : lb);
    return skor >= 50 ? skor : 0;
}

AgamValue *agam_cari_mirip(AgamContext *ctx, const char *kata, const char *sql, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res = val_new_map(ar), *daftar = val_new_list(ar);
    char q[MAKS_KATA][PANJANG_KATA], t[MAKS_KATA][PANJANG_KATA];
    char *teks[MAKS_SARAN], *sel;
    int skor[MAKS_SARAN], urut[MAKS_SARAN], penuh[MAKS_SARAN], jml = 0, nq, i, j, cocok = 0;
    const char *json, *baris, *p;

    map_set(ar, res, "cocok", val_new_int(ar, 0));
    map_set(ar, res, "hasil", daftar);
    nq = pecah_kata(kata ? kata : "", q);
    if (nq == 0 || !kueri_baca(sql)) return res;
    json = db_semua_json_arena(ctx, sql, NULL, 0, line);
    if (ctx->has_runtime_err) return res;
    sel = malloc(strlen(json) + 1);
    if (!sel) return res;

    baris = json_skip_ws(json);
    if (*baris == '[') baris = json_skip_ws(baris + 1);
    while (*baris == '{') {
        p = json_skip_ws(baris + 1);
        if (*p == '"') {                         /* nilai kolom pertama */
            p = json_skip_ws(ambil_string(p, sel));
            if (*p == ':') p = json_skip_ws(p + 1);
            if (*p == '"') {
                int nt, total = 0, semua = 1, s, rank, pos;
                ambil_string(p, sel);
                nt = pecah_kata(sel, t);
                for (i = 0; i < nq; i++) {
                    int terbaik = 0;
                    for (j = 0; j < nt; j++) {
                        int m = mirip(q[i], t[j]);
                        if (m > terbaik) terbaik = m;
                    }
                    total += terbaik;
                    if (terbaik < 100) semua = 0;
                }
                s = total / nq;
                rank = s * 100 - (nt > nq ? nt - nq : 0);   /* nama lebih ringkas didahulukan */
                if (s >= 50) {
                    for (pos = jml; pos > 0 && rank > urut[pos - 1]; pos--) {}
                    if (pos < MAKS_SARAN) {
                        if (jml < MAKS_SARAN) jml++;
                        for (i = jml - 1; i > pos; i--) {
                            teks[i] = teks[i - 1]; skor[i] = skor[i - 1];
                            urut[i] = urut[i - 1]; penuh[i] = penuh[i - 1];
                        }
                        teks[pos] = arena_strdup(ar, sel);
                        skor[pos] = s; urut[pos] = rank; penuh[pos] = semua;
                    }
                }
            }
        }
        baris = json_skip_ws(json_skip_value(baris));
        if (*baris == ',') baris = json_skip_ws(baris + 1);
    }
    free(sel);

    for (i = 0; i < jml; i++) {
        AgamValue *m = val_new_map(ar);
        map_set(ar, m, "teks", val_new_str(ar, teks[i]));
        map_set(ar, m, "skor", val_new_int(ar, skor[i]));
        list_push(ar, daftar, m);
        if (penuh[i]) cocok = 1;
    }
    map_set(ar, res, "cocok", val_new_int(ar, cocok));
    return res;
}

/* Nilai tambah untuk RAG: tiap kata tanya yang ada (atau mirip) di teks memberi 6..10 poin */
int agam_skor_mirip(const char *tanya, const char *teks) {
    static const char *abaikan[] = { "yang", "dan", "apa", "aja", "saja", "untuk", "dari",
                                     "dengan", "di", "ke", "berapa", "adalah", NULL };
    char q[MAKS_KATA][PANJANG_KATA], k[PANJANG_KATA];
    int terbaik[MAKS_KATA] = { 0 }, nq, i, skor = 0;
    if (!tanya || !teks) return 0;
    nq = pecah_kata(tanya, q);
    while (kata_berikut(&teks, k))
        for (i = 0; i < nq; i++) {
            int m = mirip(q[i], k);
            if (m > terbaik[i]) terbaik[i] = m;
        }
    for (i = 0; i < nq; i++) {
        int j, lewati = 0;
        for (j = 0; abaikan[j]; j++) lewati |= strcmp(q[i], abaikan[j]) == 0;
        if (!lewati && terbaik[i] >= 60) skor += terbaik[i] / 10;
    }
    return skor;
}

/* ekspor_json("SELECT ...", "data.json") */
AgamValue *agam_ekspor_json(AgamContext *ctx, const char *sql, const char *path, int line) {
    size_t n = path ? strlen(path) : 0, len;
    const char *json;
    FILE *f;
    int ok;

    if (n < 6 || n > 250 || path[0] == '/' || path[0] == '\\' || strchr(path, ':') ||
        strstr(path, "..") || strcmp(path + n - 5, ".json") != 0)
        return hasil(ctx, 0, 0, "path harus relatif dan berakhiran .json");
    if (!kueri_baca(sql)) return hasil(ctx, 0, 0, "kueri harus SELECT atau WITH");
    json = db_semua_json_arena(ctx, sql, NULL, 0, line);
    if (ctx->has_runtime_err) return hasil(ctx, 0, 0, "kueri gagal");
    f = fopen(path, "wb");
    if (!f) return hasil(ctx, 0, 0, "file tidak bisa ditulis (folder sudah ada?)");
    len = strlen(json);
    ok = fwrite(json, 1, len, f) == len;
    ok = (fclose(f) == 0) && ok;
    return hasil(ctx, ok, 0, ok ? "berhasil" : "gagal menyimpan file");
}
