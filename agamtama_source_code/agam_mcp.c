/* agam_mcp.c - MCP server (stdio) bawaan Agamtama.
 * Pakai: agamtama mcp [folder_proyek]     (default: proyek_agam)
 * Env  : AGAM_IZIN_JALAN=0 mematikan tool jalankan_skrip */
#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
  #include <windows.h>
  #include <direct.h>
  #define buat_dir(p) _mkdir(p)
#else
  #include <sys/wait.h>
  #include <unistd.h>
  #define buat_dir(p) mkdir(p, 0755)
#endif
#include "agam_mcp.h"

/* dari agam_http_net.c */
const char *json_skip_ws(const char *p);
const char *json_skip_value(const char *p);
void ekstrak_json_path(const char *json, const char *path, char *out, size_t cap);

#define MAKS_HASIL 100000
#define MAKS_BARIS (2 * 1024 * 1024)

static char g_exe[1024];
static int g_izin_jalan = 1;

static void kirim_str(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { putchar('\\'); putchar(c); }
        else if (c < 0x20) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

/* Hanya path relatif di dalam folder proyek, tanpa karakter shell */
static int nama_aman(const char *n) {
    static const char *ext[] = { ".agam", ".html", ".css", ".js", ".md", ".json", NULL };
    const char *titik = strrchr(n, '.');
    int i;
    if (!n[0] || n[0] == '/' || n[0] == '-' || strstr(n, "..") || strlen(n) > 200) return 0;
    for (i = 0; n[i]; i++)
        if (!isalnum((unsigned char)n[i]) && !strchr("._-/", n[i])) return 0;
    for (i = 0; titik && ext[i]; i++)
        if (strcmp(titik, ext[i]) == 0) return 1;
    return 0;
}

static void daftar(const char *dir, char *out, size_t cap, int dalam) {
    DIR *d = opendir(dir[0] ? dir : ".");
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char path[512];
        struct stat st;
        if (e->d_name[0] == '.') continue;
        snprintf(path, sizeof(path), "%s%s%s", dir, dir[0] ? "/" : "", e->d_name);
        if (stat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (dalam < 5) daftar(path, out, cap, dalam + 1);
        } else if (nama_aman(path) || strstr(path, ".ino")) {
            size_t n = strlen(out);
            snprintf(out + n, cap - n, "%s\n", path);
        }
    }
    closedir(d);
}

static int baca(const char *nama, char *out, size_t cap) {
    FILE *f = fopen(nama, "rb");
    size_t n;
    if (!f) { snprintf(out, cap, "File tidak bisa dibuka: %s", nama); return 0; }
    n = fread(out, 1, cap - 1, f);
    out[n] = '\0';
    fclose(f);
    return 1;
}

static int tulis(const char *nama, const char *isi, char *out, size_t cap) {
    char dir[256];
    char *p;
    FILE *f;
    int ok;
    snprintf(dir, sizeof(dir), "%s", nama);
    for (p = dir; (p = strchr(p, '/')) != NULL; p++) {
        *p = '\0'; buat_dir(dir); *p = '/';
    }
    f = fopen(nama, "wb");
    if (!f) { snprintf(out, cap, "Gagal menulis: %s", nama); return 0; }
    ok = fputs(isi, f) >= 0;
    ok = (fclose(f) == 0) && ok;
    snprintf(out, cap, ok ? "Tersimpan: %s" : "Gagal menulis: %s", nama);
    return ok;
}

/* Jalankan binary ini sendiri sebagai proses terpisah agar output skrip
 * tidak merusak protokol MCP. Argumen sudah disaring nama_aman(). */
static int jalankan(char *const args[], char *out, size_t cap) {
    size_t n = 0;
    int status = 0;
    char buang[1024];
#ifdef _WIN32
    char cmd[2048];
    FILE *p;
    int i;
    size_t k = (size_t)snprintf(cmd, sizeof(cmd), "\"\"%s\"", g_exe);
    for (i = 1; args[i] && k < sizeof(cmd); i++)
        k += (size_t)snprintf(cmd + k, sizeof(cmd) - k, " \"%s\"", args[i]);
    if (k < sizeof(cmd)) snprintf(cmd + k, sizeof(cmd) - k, " <NUL 2>&1\"");
    p = _popen(cmd, "r");
    if (!p) { snprintf(out, cap, "Gagal membuat proses"); return 0; }
    n = fread(out, 1, cap - 1, p);
    while (fread(buang, 1, sizeof(buang), p) > 0) {}
    status = _pclose(p);
#else
    int fd[2];
    ssize_t r;
    pid_t pid;
    if (pipe(fd) != 0) { snprintf(out, cap, "Gagal membuat pipe"); return 0; }
    pid = fork();
    if (pid == 0) {
        if (!freopen("/dev/null", "r", stdin)) _exit(127);
        dup2(fd[1], 1); dup2(fd[1], 2);
        close(fd[0]); close(fd[1]);
        alarm(30);                      /* batas waktu 30 detik */
        execv(g_exe, args);
        _exit(127);
    }
    close(fd[1]);
    if (pid < 0) { close(fd[0]); snprintf(out, cap, "Gagal fork"); return 0; }
    while ((r = read(fd[0], buang, sizeof(buang))) > 0) {
        size_t muat = cap - 1 - n;
        if ((size_t)r < muat) muat = (size_t)r;
        memcpy(out + n, buang, muat);
        n += muat;
    }
    close(fd[0]);
    waitpid(pid, &status, 0);
#endif
    out[n] = '\0';
    if (n == 0) snprintf(out, cap, status ? "Proses gagal atau melewati batas waktu" : "(tanpa output)");
    return status == 0;
}

static int panggil(const char *req, char *isi, char *out, size_t cap) {
    char tool[64], nama[256], target[16];
    ekstrak_json_path(req, "params.name", tool, sizeof(tool));
    ekstrak_json_path(req, "params.arguments.nama", nama, sizeof(nama));

    if (strcmp(tool, "daftar_file") == 0) {
        out[0] = '\0';
        daftar("", out, cap, 0);
        if (!out[0]) snprintf(out, cap, "(kosong)");
        return 1;
    }
    if (!nama_aman(nama)) {
        snprintf(out, cap, "Nama file tidak diizinkan: %s", nama);
        return 0;
    }
    if (strcmp(tool, "baca_file") == 0) return baca(nama, out, cap);
    if (strcmp(tool, "tulis_file") == 0) {
        ekstrak_json_path(req, "params.arguments.isi", isi, MAKS_BARIS);
        return tulis(nama, isi, out, cap);
    }
    if (strcmp(tool, "jalankan_skrip") == 0 && g_izin_jalan) {
        char *args[] = { g_exe, "run", nama, NULL };
        return jalankan(args, out, cap);
    }
    if (strcmp(tool, "transpile_ino") == 0) {
        char hasil[300];
        char *args[] = { g_exe, "--ke-ino", nama, "--target", target, "-o", hasil, NULL };
        ekstrak_json_path(req, "params.arguments.target", target, sizeof(target));
        if (!target[0]) strcpy(target, "esp32");
        if (strcmp(target, "esp32") != 0 && strcmp(target, "arduino") != 0) {
            snprintf(out, cap, "target harus esp32 atau arduino");
            return 0;
        }
        snprintf(hasil, sizeof(hasil), "%.*s.ino", (int)(strrchr(nama, '.') - nama), nama);
        if (!jalankan(args, out, cap)) return 0;
        return baca(hasil, out, cap);
    }
    snprintf(out, cap, "Tool tidak dikenal atau dimatikan: %s", tool);
    return 0;
}

#define P_NAMA "\"nama\":{\"type\":\"string\"}"
#define TOOL(n, d, p, r) "{\"name\":\"" n "\",\"description\":\"" d "\",\"inputSchema\":" \
    "{\"type\":\"object\",\"properties\":{" p "},\"required\":[" r "]}}"

static void daftar_tool(void) {
    fputs("{\"tools\":["
        TOOL("daftar_file", "Daftar file proyek", "", "") ","
        TOOL("baca_file", "Baca file proyek. Baca panduan.md dulu jika ada", P_NAMA, "\"nama\"") ","
        TOOL("tulis_file", "Buat atau timpa file proyek",
             P_NAMA ",\"isi\":{\"type\":\"string\"}", "\"nama\",\"isi\"") ","
        TOOL("transpile_ino", "Ubah .agam menjadi sketch esp32 atau arduino",
             P_NAMA ",\"target\":{\"type\":\"string\"}", "\"nama\""), stdout);
    if (g_izin_jalan)
        fputs("," TOOL("jalankan_skrip",
            "Jalankan skrip .agam. Bisa mengubah data dan mengakses jaringan", P_NAMA, "\"nama\""), stdout);
    fputs("]}", stdout);
}

int agam_mcp_main(int argc, char **argv) {
    const char *folder = argc >= 3 ? argv[2] : "proyek_agam";
    const char *izin = getenv("AGAM_IZIN_JALAN");
    char *req = malloc(MAKS_BARIS), *isi = malloc(MAKS_BARIS), *out = malloc(MAKS_HASIL);
    if (!req || !isi || !out) return 1;
    g_izin_jalan = !(izin && strcmp(izin, "0") == 0);

#ifdef _WIN32
    if (!GetModuleFileNameA(NULL, g_exe, sizeof(g_exe))) return 1;
#else
    {
        ssize_t n = readlink("/proc/self/exe", g_exe, sizeof(g_exe) - 1);
        if (n > 0) g_exe[n] = '\0';
        else if (!realpath(argv[0], g_exe)) return 1;
    }
#endif
    buat_dir(folder);
    if (chdir(folder) != 0) {
        fprintf(stderr, "Folder proyek tidak bisa dibuka: %s\n", folder);
        return 1;
    }

    while (fgets(req, MAKS_BARIS, stdin)) {
        char method[64], id[128], versi[32];
        const char *p;
        /* buang BOM UTF-8 yang bisa dikirim PowerShell */
        if (strncmp(req, "\xEF\xBB\xBF", 3) == 0) memmove(req, req + 3, strlen(req + 3) + 1);
        ekstrak_json_path(req, "method", method, sizeof(method));
        ekstrak_json_path(req, "id", id, sizeof(id));
        if (!method[0] || !id[0]) continue;          /* notifikasi */

        fputs("{\"jsonrpc\":\"2.0\",\"id\":", stdout);
        /* id berupa angka dikirim apa adanya, selain itu sebagai string */
        for (p = id; isdigit((unsigned char)*p) || (p == id && *p == '-'); p++) {}
        {
            char angka[160];
            snprintf(angka, sizeof(angka), "\"id\":%s", id);
            if (*p == '\0' && (strstr(req, angka) != NULL || (snprintf(angka, sizeof(angka), "\"id\": %s", id), strstr(req, angka) != NULL)))
                fputs(id, stdout);
            else
                kirim_str(id);
        }

        if (strcmp(method, "initialize") == 0) {
            ekstrak_json_path(req, "params.protocolVersion", versi, sizeof(versi));
            fputs(",\"result\":{\"protocolVersion\":", stdout);
            kirim_str(versi[0] ? versi : "2025-06-18");
            fputs(",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"agamtama\",\"version\":\"0.1\"}}", stdout);
        } else if (strcmp(method, "ping") == 0) {
            fputs(",\"result\":{}", stdout);
        } else if (strcmp(method, "tools/list") == 0) {
            fputs(",\"result\":", stdout);
            daftar_tool();
        } else if (strcmp(method, "tools/call") == 0) {
            int ok = panggil(req, isi, out, MAKS_HASIL);
            fputs(",\"result\":{\"content\":[{\"type\":\"text\",\"text\":", stdout);
            kirim_str(out);
            printf("}],\"isError\":%s}", ok ? "false" : "true");
        } else {
            fputs(",\"error\":{\"code\":-32601,\"message\":\"Method tidak dikenal\"}", stdout);
        }
        fputs("}\n", stdout);
        fflush(stdout);
    }
    free(req); free(isi); free(out);
    return 0;
}
