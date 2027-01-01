#ifndef AGAM_CORE_H
#define AGAM_CORE_H

/* printf C99 (%lld) yang konsisten di MinGW & Linux; harus didefinisikan sebelum <stdio.h> */
#if defined(_WIN32) && !defined(__USE_MINGW_ANSI_STDIO)
  #define __USE_MINGW_ANSI_STDIO 1
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifdef _WIN32
  #ifndef _WIN32_WINNT
  #define _WIN32_WINNT 0x0601
  #endif
  #ifndef FD_SETSIZE
  #define FD_SETSIZE 256
  #endif
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <limits.h>
#include <stdint.h>

#ifdef _WIN32
  #include <direct.h>
  #include <winsock2.h>
  #include <windows.h>
  #ifdef AGAM_USE_WINHTTP
    #include <winhttp.h>
  #endif
  #include <bcrypt.h>
#else
  #include <unistd.h>
  #include <fcntl.h>
  #include <sys/types.h>
  #include <sys/stat.h>
  #include <sys/socket.h>
  #include <sys/select.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <dirent.h>
  #include <pthread.h>
  #include <semaphore.h>
  #include <signal.h>
  #include <strings.h>
  #include <sys/random.h>
  #include <openssl/evp.h>
  #include <openssl/sha.h>
  #include <openssl/rand.h>
#endif

#include "sqlite3.h"
#ifdef AGAM_ENABLE_MYSQL
#include <mysql.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef AGAM_MAX_PATH
#ifdef _WIN32
#define AGAM_MAX_PATH MAX_PATH
#else
#define AGAM_MAX_PATH PATH_MAX
#endif
#endif

/* --- CROSS-PLATFORM COMPATIBILITY LAYER --- */
#ifdef _WIN32
  typedef CRITICAL_SECTION AgamMutex;
  typedef HANDLE AgamSem;
  typedef SOCKET AgamSocket;
  typedef DWORD AgamTickMs;
  typedef HANDLE AgamThread;
  typedef DWORD AgamThreadRet;
  typedef LPVOID AgamThreadArg;
  #define AGAM_THREAD_CALL        WINAPI
  #define AGAM_THREAD_RET(v)      ((DWORD)(v))
  #define AGAM_INVALID_SOCKET INVALID_SOCKET
  #define AGAM_SOCKET_ERROR   SOCKET_ERROR
  #define agam_stricmp(a, b)      _stricmp((a), (b))
  #define agam_strnicmp(a, b, n)  _strnicmp((a), (b), (n))
  #define agam_strdup(s)          _strdup((s))
  #define agam_mkdir(p)           _mkdir((p))
  #define agam_sleep_ms(ms)       Sleep((DWORD)(ms))
  #define agam_tick_ms()          ((AgamTickMs)GetTickCount())
  #define agam_atomic_inc32(p)    InterlockedIncrement((p))
  #define agam_atomic_dec32(p)    InterlockedDecrement((p))
  #define agam_close_socket(s)    closesocket((s))
  #define agam_last_sock_err()    WSAGetLastError()
  #define AGAM_EWOULDBLOCK        WSAEWOULDBLOCK
  #define agam_would_block(e)     ((e) == WSAEWOULDBLOCK)
  #define agam_fseek64(f, off, w) _fseeki64((f), (__int64)(off), (w))

  #ifndef BCRYPT_USE_SYSTEM_PREFERRED_ALGORITHM
  #define BCRYPT_USE_SYSTEM_PREFERRED_ALGORITHM 0x00000002UL
  #endif
  #ifndef BCRYPT_SHA256_ALGORITHM
  #define BCRYPT_SHA256_ALGORITHM L"SHA256"
  #endif
  #ifndef BCRYPT_ALG_HANDLE_HMAC_FLAG
  #define BCRYPT_ALG_HANDLE_HMAC_FLAG 0x00000008UL
  #endif
  #ifndef BCRYPT_SUCCESS
  #define BCRYPT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
  #endif
#else
  typedef pthread_mutex_t AgamMutex;
  typedef struct {
      pthread_mutex_t mtx;
      pthread_cond_t cv;
      int count;
      int max_count;
  } AgamSem;
  typedef int AgamSocket;
  typedef uint64_t AgamTickMs;
  typedef pthread_t AgamThread;
  typedef void *AgamThreadRet;
  typedef void *AgamThreadArg;
  #define AGAM_THREAD_CALL
  #define AGAM_THREAD_RET(v)      ((void *)(intptr_t)(v))
  typedef long AgamAtomic32;
  #define AGAM_INVALID_SOCKET (-1)
  #define AGAM_SOCKET_ERROR   (-1)
  #define agam_stricmp(a, b)      strcasecmp((a), (b))
  #define agam_strnicmp(a, b, n)  strncasecmp((a), (b), (n))
  #define agam_strdup(s)          strdup((s))
  #define agam_mkdir(p)           mkdir((p), 0755)
  #define agam_close_socket(s)    close((s))
  #define agam_last_sock_err()    errno
  #define AGAM_EWOULDBLOCK        EAGAIN
  #define agam_would_block(e)     ((e) == EAGAIN || (e) == EWOULDBLOCK || (e) == EINTR)
  #define agam_fseek64(f, off, w) fseeko((f), (off_t)(off), (w))

  static inline void agam_sleep_ms(unsigned int ms) {
      struct timespec ts;
      ts.tv_sec = (time_t)(ms / 1000U);
      ts.tv_nsec = (long)((ms % 1000U) * 1000000L);
      while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
  }

  static inline AgamTickMs agam_tick_ms(void) {
      struct timespec ts;
      if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
          return (AgamTickMs)(time(NULL) * 1000ULL);
      }
      return (AgamTickMs)((uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL));
  }

  static inline long agam_atomic_inc32(volatile long *p) {
      return __atomic_fetch_add(p, 1L, __ATOMIC_SEQ_CST) + 1L;
  }

  static inline long agam_atomic_dec32(volatile long *p) {
      return __atomic_sub_fetch(p, 1L, __ATOMIC_SEQ_CST);
  }
#endif

void agam_mutex_init(AgamMutex *m);
void agam_mutex_destroy(AgamMutex *m);
void agam_mutex_lock(AgamMutex *m);
void agam_mutex_unlock(AgamMutex *m);

int  agam_sem_init(AgamSem *s, int initial_count, int max_count);
void agam_sem_destroy(AgamSem *s);
int  agam_sem_wait_ms(AgamSem *s, unsigned int timeout_ms);
void agam_sem_post(AgamSem *s);

#ifdef AGAM_ENABLE_SSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#define AGAM_SSL_CERT_FILE "cert.pem"
#define AGAM_SSL_KEY_FILE  "key.pem"
#endif

#ifdef list_push
#undef list_push
#endif

#define AGAM_INIT_BUF_CAP          16384
#define AGAM_MAX_HEADER_CAP        32768
#define AGAM_DEFAULT_MAX_REQ_KB    16384
#define AGAM_HARD_MAX_REQ_CAP      134217728
#define AGAM_DEFAULT_MAX_HTML_KB   16384
#define AGAM_HARD_MAX_HTML_CAP     134217728
#define AGAM_DEFAULT_MAX_URL_KB    4096
#define AGAM_HARD_MAX_URL_CAP      67108864
#define AGAM_DEFAULT_MAX_SCRIPT_KB 1024
#define AGAM_DEFAULT_SSE_BUF_KB    1024
#define AGAM_HARD_MAX_SSE_CAP      16777216
#define AGAM_MAX_SSE_CLIENTS       64
#define AGAM_MAX_WORKERS           1024   /* batas keras; nilai aktif dari ini: max_workers */
#define AGAM_MAX_CURSORS           8
#define AGAM_MAX_SYMBOLS           1024
#define AGAM_MAX_INCLUDE_DEPTH     16
#define AGAM_MAX_CACHE_FILES       64
#define AGAM_MAX_HTTP_CALLS        8
#define AGAM_VM_STACK_CAP          256
#define AGAM_SOCKET_TIMEOUT_MS     15000
#define AGAM_PBKDF2_ITER           100000

#define AGAM_INI_FILE              "agam.ini"
#define AGAM_SESSION_DIR           "sessions"
#define AGAM_ERROR_LOG             "error.log"

typedef struct {
    int port;
    int max_req_kb;
    int max_html_kb;
    int max_url_resp_kb;
    int max_script_kb;
    int sse_send_cap_kb;
    int sse_max_msg_kb;
    int db_busy_timeout_ms;
    int session_ttl_sec;
    int upload_max_kb;
    int upload_video_max_kb;
    char upload_allowed_ext[512];
    int debug_error;
    char upload_dir[128];
    int cron_aktif;
    int cron_jam;
    int cron_menit;
    char cron_script[128];
    int sintaks_ketat;    /* 1 = skrip yang salah sintaks tidak dijalankan */
    int backup_aktif, backup_jam, backup_menit, backup_simpan_hari;
    char backup_db[512];   /* daftar file SQLite, dipisah koma */
    char backup_dir[256];
    int sync_aktif, sync_menit;
    char redis_host[128], redis_password[128];
    int redis_port;
    char sync_db[256], sync_tabel[256], sync_url[512], sync_token[128];
    char master_url[512], master_tabel[256];
    int exec_aktif;
    int exec_web;      /* 1 = izinkan exec dari permintaan web lokal */
    int trust_proxy;   /* 1 = percaya X-Forwarded-For dari proxy lokal */
    int ws_wajib_login; /* 1 = /ws hanya untuk sesi yang punya "ws_ok" */
    int kompresi;      /* 0 = mati, 1 = file statis, 2 = statis + halaman .agam */
    int ws_aktif;      /* 1 = aktifkan /ws */
    int ssl_enable;
    char ssl_cert[256];
    char ssl_key[256];
    char mysql_host[128];
    int mysql_port;
    char mysql_user[64];
    char mysql_pass[128];
    char mysql_db[128];
    int mysql_ssl_disabled;
    int analitik_max_baris;
    char ai_provider[64];
    char ai_endpoint[256];
    char ai_model[128];
    char ai_api_key[256];
    int ai_timeout_ms;
    char cors_allowed_origins[512];
    int pbkdf2_iterations;
    int max_new_sessions_per_min;
    int max_workers;
    int max_conn_per_ip;
    int header_timeout_ms;
    int request_timeout_ms;
    int url_allow_private;
    int sse_allow_log_channel;
    char bind_address[64];
    char csp[512];
} AgamIniConfig;

typedef struct {
    void **ptrs;
    int count;
    int cap;
    size_t *sizes;     /* ukuran tiap blok, dipakai pembersihan di tengah skrip */
    size_t bytes;      /* total byte yang sedang dipegang */
} AgamArena;

/* Akar yang menunjuk nilai hidup: blok memori apa pun yang dipindai kata per kata. */
typedef struct { const void *p; size_t n; } AgamGcAkar;
void arena_gc(AgamArena *ar, int lantai, const AgamGcAkar *akar, int jumlah_akar);

typedef enum {
    VAL_NIL = 0,
    VAL_INT,
    VAL_FLOAT,
    VAL_STRING,
    VAL_LIST,
    VAL_MAP
} AgamValKind;

struct AgamValue;
typedef struct AgamValue AgamValue;

typedef struct {
    char *key;
    AgamValue *val;
} AgamMapEntry;

struct AgamValue {
    AgamValKind kind;
    union {
        long long i_val;
        double f_val;
        char *s_val;
        struct {
            AgamValue **items;
            int count;
            int cap;
        } list;
        struct {
            AgamMapEntry *entries;
            int count;
            int cap;
        } map;
    } as;
};

typedef enum {
    AGAM_DB_NONE = 0,
    AGAM_DB_SQLITE = 1,
    AGAM_DB_MYSQL = 2
} AgamDbDriver;

typedef struct {
    int active;
    char name[64];
    AgamDbDriver driver;
    sqlite3_stmt *stmt;
#ifdef AGAM_ENABLE_MYSQL
    MYSQL_RES *my_res;
    MYSQL_ROW my_row;
    unsigned long *my_lengths;
    int my_num_fields;
#endif
    int col_count;
    int row_index;
    int done;
    int has_row;
} AgamDbCursor;

typedef struct {
    AgamArena arena;
    AgamDbDriver db_driver;
    sqlite3 *db;
#ifdef AGAM_ENABLE_MYSQL
    MYSQL *mysql_conn;
#endif
    AgamDbCursor cursors[AGAM_MAX_CURSORS];
    char *req_buf;
    int req_len;
    int req_cap;
    char *body_buf;
    int body_len;
    int body_cap;
    char *html_buf;
    int html_len;
    int html_cap;
    int max_html_cap;
    char client_ip[64];
    int html_truncated;
    int is_json;
    int is_raw_bytes;
    int http_status;
    int is_head_request;
    int is_https_proxy;
    int is_cron_job;
    int check_ketat;        /* 1 = --check: laporkan kesalahan sintaks */
    char check_msg[1024];
    void *gc_frames;        /* rantai stack VM yang sedang aktif */
    int gc_lantai;          /* blok di bawah indeks ini tidak pernah dibebaskan di tengah jalan */
    size_t gc_batas;
    void *chunk_fungsi[32]; /* chunk yang fungsinya bisa dipanggil (file utama + sisipkan) */
    int chunk_fungsi_n;
    int stop_output;
    char custom_content_type[128];
    char custom_headers[1024];
    char http_method[16];
    char path_req[256];
    char session_id[128];
    char csrf_token[128];
    char set_cookie_header[512];
    char redirect_url[512];
    int input_valid;
    char pesan_error[256];
    int has_runtime_err;
    char runtime_err[512];
    char current_file[128];
    int include_depth;
    char uploaded_file[256];
    char uploaded_path[320];
    char upload_status[320];
    int upload_ok;
    int upload_processed;
} AgamContext;

/* --- GLOBAL STATE (SHARED ANTAR MODUL) --- */
extern AgamIniConfig g_ini;
extern AgamMutex g_ini_lock;
extern AgamMutex g_sse_lock;
extern AgamMutex g_cache_lock;
extern AgamMutex g_log_lock;
extern AgamMutex g_session_lock;
extern AgamSem g_worker_sem;
extern AgamSem g_http_client_sem;

/* --- ARENA & NILAI KAYA API --- */
void arena_init(AgamArena *ar);
void *arena_alloc(AgamArena *ar, size_t sz);
char *arena_strdup(AgamArena *ar, const char *s);
void arena_free_all(AgamArena *ar);

AgamValue *val_new_nil(AgamArena *ar);
AgamValue *val_new_int(AgamArena *ar, long long i);
AgamValue *val_new_float(AgamArena *ar, double f);
AgamValue *val_new_str(AgamArena *ar, const char *s);
AgamValue *val_new_list(AgamArena *ar);
AgamValue *val_new_map(AgamArena *ar);
void list_push(AgamArena *ar, AgamValue *list, AgamValue *item);
void map_set(AgamArena *ar, AgamValue *map, const char *key, AgamValue *val);
AgamValue *map_get(AgamArena *ar, const AgamValue *map, const char *key);

long long val_to_i64(const AgamValue *v);   /* integer 64-bit penuh */
int val_to_int(const AgamValue *v);           /* versi 32-bit (disaturasi) untuk indeks/ukuran */
double val_to_float(const AgamValue *v);
int val_is_truthy(const AgamValue *v);
const char *val_to_cstr_arena(AgamArena *ar, const AgamValue *v);
void val_to_string(AgamArena *ar, const AgamValue *v, char *out, size_t cap);
const char *val_to_json_arena(AgamArena *ar, const AgamValue *v);

/* --- CONTEXT, CONFIG & STRING HELPERS --- */
AgamContext *agam_ctx_create(void);
void agam_ctx_destroy(AgamContext *ctx);
void tambah_html(AgamContext *ctx, const char *s);
void append_str(char *dst, size_t cap, const char *src);
void trim_inplace(char *s);
char *escape_html_arena(AgamArena *ar, const char *s);
void escape_html_str(const char *s, char *out, size_t cap);
char *escape_json_arena(AgamArena *ar, const char *s);
void catat_error_input(AgamContext *ctx, const char *msg);
void tulis_log_error(const char *msg);
void format_float_clean(double d, char *out, size_t cap);
void set_script_error_ex(AgamContext *ctx, const char *file, int line, const char *msg, const char *hint);
void set_script_error(AgamContext *ctx, int line, const char *msg);
void muat_konfigurasi_ini(const char *filename, AgamIniConfig *out_cfg);
void agam_get_config_snapshot(AgamIniConfig *out_cfg);
int resolve_cfg_cap_bytes(int cfg_kb, int default_kb, int hard_max_bytes);
int path_aman_di_dalam_root(const char *rel_or_subpath, const char *subdir_opt, char *resolved_out, size_t cap);

/* --- PEMBATAS LAJU (rate limit) --- */
void agam_rate_limit_init(void);
int  agam_rate_limit_hit(const char *key, int max_hits, int window_sec); /* 1 = diizinkan, 0 = ditolak */

/* --- HELPER FILE & DIREKTORI LINTAS-PLATFORM --- */
typedef struct AgamDir AgamDir;
int  agam_file_sig(const char *path, uint64_t *out_size, uint64_t *out_mtime);
/* Jalankan fungsi di thread baru (detached). Return 1 jika sukses. */
int  agam_thread_spawn_detached(AgamThreadRet (AGAM_THREAD_CALL *fn)(AgamThreadArg), AgamThreadArg arg);
int  agam_set_nonblocking(AgamSocket s);
void agam_set_socket_timeouts_ms(AgamSocket s, unsigned int ms);
int  agam_getcwd(char *buf, size_t cap);
int  agam_is_regular_file(const char *path);
AgamDir *agam_dir_open(const char *path);
int  agam_dir_next(AgamDir *d, char *name, size_t cap, int *is_dir, int *is_link);
void agam_dir_close(AgamDir *d);

#endif /* AGAM_CORE_H */
