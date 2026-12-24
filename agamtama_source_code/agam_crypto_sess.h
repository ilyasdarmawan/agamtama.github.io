#ifndef AGAM_CRYPTO_SESS_H
#define AGAM_CRYPTO_SESS_H

#include "agam_core.h"

int constant_time_streq(const char *a, const char *b);
int csprng_bytes(unsigned char *buf, size_t len);
void bytes_to_hex(const unsigned char *raw, size_t len, char *out_hex, size_t cap);
int generate_csprng_hex(size_t nbytes, char *out_hex, size_t cap);
int hash_password_pbkdf2_hex(const char *password, char *out_buf, size_t cap);
int verify_password_pbkdf2(const char *password, const char *stored);

void ambil_header_val(const char *req, const char *hdr_name, char *out, size_t cap);
void ambil_query_str(const char *req, const char *key, char *out, int max_len);
void ambil_form_str_ctx(AgamContext *ctx, const char *key, char *out, int max_len);
void ambil_cookie_val(const char *req, const char *key, char *out, size_t cap);
void bersihkan_session_kedaluwarsa(int ttl_sec);
void pastikan_session_aktif(AgamContext *ctx);
int validasi_csrf_request(AgamContext *ctx);
void session_set_helper(AgamContext *ctx, const char *key, const char *val, int line);
void session_get_helper(AgamContext *ctx, const char *key, char *out, size_t cap);
void session_clear_all_helper(AgamContext *ctx);
void session_hapus_helper(AgamContext *ctx, const char *key);
void session_regenerasi_helper(AgamContext *ctx, int line);

AgamValue *proses_ambil_file_helper(AgamContext *ctx, const char *field_name, int line);

#endif /* AGAM_CRYPTO_SESS_H */