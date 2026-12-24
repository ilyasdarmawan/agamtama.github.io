#include "agam_crypto_sess.h"
#include "agam_http_net.h"

const char *json_skip_ws(const char *p);
void ekstrak_json_key(const char *json, const char *key, char *out, size_t cap);

static void ambil_cookie_val_internal(const char *req, const char *key, char *out, size_t cap);
#define ambil_cookie_val ambil_cookie_val_internal

/* --- UTILITAS KONSTAN-WAKTU --- */
int constant_time_streq(const char *a, const char *b) {
    size_t la, lb, max_len, i;
    unsigned char diff = 0;
    if (!a || !b) return 0;
    la = strlen(a);
    lb = strlen(b);
    diff = (unsigned char)((la ^ lb) != 0 ? 1 : 0);
    max_len = (la > lb) ? la : lb;
    for (i = 0; i < max_len; i++) {
        unsigned char ca = (i < la) ? (unsigned char)a[i] : 0;
        unsigned char cb = (i < lb) ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return (diff == 0) ? 1 : 0;
}

/* --- CSPRNG & PASSWORD HASHING --- */
int csprng_bytes(unsigned char *buf, size_t len) {
    if (!buf || len == 0) return 0;
#ifdef _WIN32
    return BCRYPT_SUCCESS(BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_ALGORITHM)) ? 1 : 0;
#else
    {
        size_t got = 0;
        while (got < len) {
            ssize_t n = getrandom(buf + got, len - got, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                return RAND_bytes(buf, (int)len) == 1 ? 1 : 0;
            }
            got += (size_t)n;
        }
        return 1;
    }
#endif
}

void bytes_to_hex(const unsigned char *raw, size_t len, char *out_hex, size_t cap) {
    size_t i, pos = 0;
    if (!out_hex || cap == 0) return;
    out_hex[0] = '\0';
    for (i = 0; i < len && pos + 2 < cap; i++) {
        snprintf(out_hex + pos, cap - pos, "%02x", raw[i]);
        pos += 2;
    }
}

int generate_csprng_hex(size_t nbytes, char *out_hex, size_t cap) {
    unsigned char raw[64];
    if (!out_hex || cap == 0) return 0;
    out_hex[0] = '\0';
    if (nbytes > sizeof(raw)) nbytes = sizeof(raw);
    if (!csprng_bytes(raw, nbytes)) return 0;
    bytes_to_hex(raw, nbytes, out_hex, cap);
    return (out_hex[0] != '\0') ? 1 : 0;
}

#ifdef _WIN32
typedef NTSTATUS (WINAPI *PFN_BCryptDeriveKeyPBKDF2)(
    BCRYPT_ALG_HANDLE hPrf,
    PUCHAR pbPassword,
    ULONG cbPassword,
    PUCHAR pbSalt,
    ULONG cbSalt,
    ULONGLONG cIterations,
    PUCHAR pbDerivedKey,
    ULONG cbDerivedKey,
    ULONG dwFlags
);
#endif

static int pbkdf2_sha256_derive(const char *password, const unsigned char *salt, size_t salt_len,
                                unsigned long iterations, unsigned char *dk, size_t dk_len) {
#ifdef _WIN32
    BCRYPT_ALG_HANDLE hAlg = NULL;
    HMODULE hBcrypt = GetModuleHandleA("bcrypt.dll");
    PFN_BCryptDeriveKeyPBKDF2 pfnPBKDF2 = NULL;
    NTSTATUS st;
    if (!hBcrypt) hBcrypt = LoadLibraryA("bcrypt.dll");
    if (!hBcrypt) return 0;
    pfnPBKDF2 = (PFN_BCryptDeriveKeyPBKDF2)(void *)GetProcAddress(hBcrypt, "BCryptDeriveKeyPBKDF2");
    if (!pfnPBKDF2) return 0;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG))) return 0;
    st = pfnPBKDF2(hAlg, (PUCHAR)password, (ULONG)strlen(password), (PUCHAR)salt, (ULONG)salt_len,
                   (ULONGLONG)iterations, dk, (ULONG)dk_len, 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return BCRYPT_SUCCESS(st) ? 1 : 0;
#else
    return PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, (int)salt_len,
                             (int)iterations, EVP_sha256(), (int)dk_len, dk) == 1;
#endif
}

/* Format baru: v2$<iterasi>$<salt_hex>$<pbkdf2_hmac_sha256_hex>.
   Format lama (salt_hex$hash, 100.000 iterasi) tetap dikenali oleh verify_password_pbkdf2. */
int hash_password_pbkdf2_hex(const char *password, char *out_buf, size_t cap) {
    unsigned char salt[16];
    unsigned char dk[32];
    char salt_hex[40], dk_hex[80];
    AgamIniConfig cfg;
    unsigned long iter;

    if (!out_buf || cap == 0) return 0;
    out_buf[0] = '\0';
    if (!password) password = "";
    agam_get_config_snapshot(&cfg);
    iter = (cfg.pbkdf2_iterations >= 10000) ? (unsigned long)cfg.pbkdf2_iterations : 600000UL;

    if (!csprng_bytes(salt, sizeof(salt))) return 0;
    if (!pbkdf2_sha256_derive(password, salt, sizeof(salt), iter, dk, sizeof(dk))) return 0;

    bytes_to_hex(salt, sizeof(salt), salt_hex, sizeof(salt_hex));
    bytes_to_hex(dk, sizeof(dk), dk_hex, sizeof(dk_hex));
    snprintf(out_buf, cap, "v2$%lu$%s$%s", iter, salt_hex, dk_hex);
    return 1;
}

static int hex_digit_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_ke_bytes(const char *hex, size_t hex_len, unsigned char *out, size_t out_cap, size_t *out_len) {
    size_t i;
    if (hex_len == 0 || (hex_len % 2) != 0 || hex_len / 2 > out_cap) return 0;
    for (i = 0; i < hex_len / 2; i++) {
        int hi = hex_digit_val(hex[2 * i]), lo = hex_digit_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = hex_len / 2;
    return 1;
}

/* Return 1 jika password cocok dengan hash tersimpan, 0 jika tidak/format salah. Perbandingan constant-time. */
int verify_password_pbkdf2(const char *password, const char *stored) {
    unsigned long iter = AGAM_PBKDF2_ITER;
    const char *salt_hex, *dk_sep, *dk_hex;
    unsigned char salt[64], want[32], got[32];
    size_t salt_len = 0, want_len = 0, i;
    unsigned char diff = 0;

    if (!password) password = "";
    if (!stored || !stored[0]) return 0;

    if (strncmp(stored, "v2$", 3) == 0) {
        char *end = NULL;
        iter = strtoul(stored + 3, &end, 10);
        if (!end || *end != '$' || iter < 1000UL || iter > 5000000UL) return 0;
        salt_hex = end + 1;
    } else {
        salt_hex = stored;
    }
    dk_sep = strchr(salt_hex, '$');
    if (!dk_sep) return 0;
    dk_hex = dk_sep + 1;
    if (!hex_ke_bytes(salt_hex, (size_t)(dk_sep - salt_hex), salt, sizeof(salt), &salt_len) || salt_len < 8) return 0;
    if (!hex_ke_bytes(dk_hex, strlen(dk_hex), want, sizeof(want), &want_len) || want_len != sizeof(want)) return 0;
    if (!pbkdf2_sha256_derive(password, salt, salt_len, iter, got, sizeof(got))) return 0;
    for (i = 0; i < sizeof(got); i++) diff |= (unsigned char)(got[i] ^ want[i]);
    return diff == 0 ? 1 : 0;
}


/* --- MULTIPART / UPLOAD FILE HELPER --- */
static void ekstrak_multipart_boundary(const char *req, char *out_boundary, size_t cap) {
    const char *p = req;
    if (!out_boundary || cap == 0) return;
    out_boundary[0] = '\0';
    if (!req) return;

    while (*p) {
        const char *line_end = strstr(p, "\r\n");
        if (!line_end) line_end = p + strlen(p);
        if (agam_strnicmp(p, "Content-Type:", 13) == 0) {
            const char *bpos = strstr(p, "boundary=");
            if (!bpos) {
                const char *cur = p;
                while (cur + 9 < line_end) {
                    if (agam_strnicmp(cur, "boundary=", 9) == 0) {
                        bpos = cur;
                        break;
                    }
                    cur++;
                }
            }
            if (bpos && bpos < line_end) {
                const char *vs = bpos + 9;
                const char *ve;
                size_t n;
                while (vs < line_end && (*vs == ' ' || *vs == '\t')) vs++;
                if (*vs == '"') {
                    vs++;
                    ve = vs;
                    while (ve < line_end && *ve != '"') ve++;
                } else {
                    ve = vs;
                    while (ve < line_end && *ve != ';' && *ve != ' ' && *ve != '\r' && *ve != '\n') ve++;
                }
                n = (size_t)(ve - vs);
                if (n >= cap) n = cap - 1;
                memcpy(out_boundary, vs, n);
                out_boundary[n] = '\0';
                return;
            }
        }
        if (*line_end == '\0') break;
        p = line_end + 2;
    }
}

static const char *mem_find_sub(const char *hay, size_t hay_len, const char *needle, size_t needle_len) {
    size_t i;
    if (!hay || !needle || needle_len == 0 || hay_len < needle_len) return NULL;
    for (i = 0; i <= hay_len - needle_len; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, needle_len) == 0) {
            return hay + i;
        }
    }
    return NULL;
}


static int validasi_signature_file_upload(const char *filename, const unsigned char *data, size_t len) {
    const char *dot = strrchr(filename ? filename : "", '.');
    char ext_low[32] = "";
    size_t i = 0;

    if (!dot || dot[1] == '\0' || !data || len == 0) return 0;

    {
        const char *p = filename;
        int dot_count = 0;
        while (*p) {
            if (*p == '.') dot_count++;
            p++;
        }
        if (dot_count > 1) {
            const char *d2 = dot - 1;
            while (d2 > filename && *d2 != '.') d2--;
            if (*d2 == '.') {
                char prev_ext[32] = "";
                size_t k = 0;
                while (d2 + k < dot && k < sizeof(prev_ext) - 1) {
                    prev_ext[k] = (char)tolower((unsigned char)d2[k]);
                    k++;
                }
                prev_ext[k] = '\0';
                if (strcmp(prev_ext, ".php") == 0 || strcmp(prev_ext, ".phtml") == 0 ||
                    strcmp(prev_ext, ".asp") == 0 || strcmp(prev_ext, ".aspx") == 0 ||
                    strcmp(prev_ext, ".jsp") == 0 || strcmp(prev_ext, ".exe") == 0 ||
                    strcmp(prev_ext, ".dll") == 0 || strcmp(prev_ext, ".bat") == 0 ||
                    strcmp(prev_ext, ".cmd") == 0 || strcmp(prev_ext, ".sh") == 0 ||
                    strcmp(prev_ext, ".ps1") == 0 || strcmp(prev_ext, ".vbs") == 0 ||
                    strcmp(prev_ext, ".js") == 0 || strcmp(prev_ext, ".html") == 0 ||
                    strcmp(prev_ext, ".htm") == 0 || strcmp(prev_ext, ".svg") == 0 ||
                    strcmp(prev_ext, ".agam") == 0) {
                    return 0;
                }
            }
        }
    }

    while (dot[i] && i < sizeof(ext_low) - 1) {
        ext_low[i] = (char)tolower((unsigned char)dot[i]);
        i++;
    }
    ext_low[i] = '\0';

    if (strcmp(ext_low, ".jpg") == 0 || strcmp(ext_low, ".jpeg") == 0) {
        return (len >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) ? 1 : 0;
    }
    if (strcmp(ext_low, ".png") == 0) {
        return (len >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47 &&
                data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) ? 1 : 0;
    }
    if (strcmp(ext_low, ".gif") == 0) {
        return (len >= 6 && memcmp(data, "GIF87a", 6) != 0 ? (memcmp(data, "GIF89a", 6) == 0 ? 1 : 0) : 1);
    }
    if (strcmp(ext_low, ".webp") == 0) {
        return (len >= 12 && memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WEBP", 4) == 0) ? 1 : 0;
    }
    if (strcmp(ext_low, ".mp4") == 0) {
        return (len >= 12 && memcmp(data + 4, "ftyp", 4) == 0) ? 1 : 0;
    }
    if (strcmp(ext_low, ".webm") == 0) {
        return (len >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3) ? 1 : 0;
    }
    if (strcmp(ext_low, ".ogg") == 0) {
        return (len >= 4 && memcmp(data, "OggS", 4) == 0) ? 1 : 0;
    }
    if (strcmp(ext_low, ".mp3") == 0) {
        return (len >= 3 && (memcmp(data, "ID3", 3) == 0 || (data[0] == 0xFF && (data[1] & 0xE0) == 0xE0))) ? 1 : 0;
    }
    if (strcmp(ext_low, ".wav") == 0) {
        return (len >= 12 && memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WAVE", 4) == 0) ? 1 : 0;
    }
    if (strcmp(ext_low, ".pdf") == 0) {
        return (len >= 5 && memcmp(data, "%PDF-", 5) == 0) ? 1 : 0;
    }
    if (strcmp(ext_low, ".zip") == 0) {
        return (len >= 4 && data[0] == 0x50 && data[1] == 0x4B &&
                ((data[2] == 0x03 && data[3] == 0x04) || (data[2] == 0x05 && data[3] == 0x06) || (data[2] == 0x07 && data[3] == 0x08))) ? 1 : 0;
    }
    if (strcmp(ext_low, ".txt") == 0 || strcmp(ext_low, ".csv") == 0 || strcmp(ext_low, ".json") == 0) {
        for (i = 0; i < len; i++) {
            if (data[i] == 0x00) return 0;
        }
        return 1;
    }
    return 1;
}

/* Ekstensi yang SELALU ditolak walau tercantum di upload_allowed_ext: bisa dieksekusi
   browser/server dari origin yang sama (stored XSS atau eksekusi kode). */
static int ekstensi_upload_berbahaya(const char *ext_low) {
    static const char *deny[] = {
        ".html", ".htm", ".xhtml", ".shtml", ".svg", ".svgz", ".js", ".mjs", ".xml", ".xsl", ".xslt",
        ".php", ".phtml", ".phar", ".sh", ".bash", ".py", ".pl", ".rb", ".cgi", ".jsp", ".asp", ".aspx",
        ".exe", ".dll", ".so", ".bat", ".cmd", ".com", ".msi", ".scr", ".agam", ".swf", ".htaccess", NULL
    };
    int i;
    for (i = 0; deny[i]; i++) {
        if (strcmp(ext_low, deny[i]) == 0) return 1;
    }
    return 0;
}

static int ekstensi_diizinkan_cek(const char *filename, const char *allowed_csv) {
    const char *dot = strrchr(filename ? filename : "", '.');
    char ext_low[32] = "";
    char csv_copy[512];
    char *tok;
    size_t i = 0;

    if (!dot || dot[1] == '\0') return 0;
    while (dot[i] && i < sizeof(ext_low) - 1) {
        ext_low[i] = (char)tolower((unsigned char)dot[i]);
        i++;
    }
    ext_low[i] = '\0';
    if (ekstensi_upload_berbahaya(ext_low)) return 0;

    snprintf(csv_copy, sizeof(csv_copy), "%s", (allowed_csv && allowed_csv[0]) ? allowed_csv : ".jpg,.jpeg,.png,.gif,.webp");
    tok = strtok(csv_copy, ",;");
    while (tok) {
        char item[32];
        size_t j = 0;
        trim_inplace(tok);
        if (tok[0] != '\0') {
            if (tok[0] != '.') snprintf(item, sizeof(item), ".%s", tok);
            else snprintf(item, sizeof(item), "%s", tok);
            while (item[j] && j < sizeof(item) - 1) {
                item[j] = (char)tolower((unsigned char)item[j]);
                j++;
            }
            item[j] = '\0';
            if (strcmp(ext_low, item) == 0) return 1;
        }
        tok = strtok(NULL, ",;");
    }
    return 0;
}

static void sanitasi_nama_file_upload(const char *raw_name, char *out_name, size_t cap) {
    const char *base = raw_name ? raw_name : "file";
    const char *s1 = strrchr(base, '/');
    const char *s2 = strrchr(base, '\\');
    size_t i = 0, o = 0;

    if (s1 && s1 + 1 > base) base = s1 + 1;
    if (s2 && s2 + 1 > base) base = s2 + 1;

    if (!out_name || cap == 0) return;
    while (base[i] && o < cap - 1) {
        unsigned char ch = (unsigned char)base[i++];
        if (isalnum(ch) || ch == '.' || ch == '-' || ch == '_') {
            out_name[o++] = (char)ch;
        } else if (ch == ' ') {
            out_name[o++] = '_';
        }
    }
    out_name[o] = '\0';

    while (out_name[0] == '.') {
        memmove(out_name, out_name + 1, strlen(out_name));
    }
    if (out_name[0] == '\0') {
        snprintf(out_name, cap, "upload_%lu.bin", (unsigned long)agam_tick_ms());
    }
}

static int cari_field_multipart_value(const char *body, int body_len, const char *boundary,
                                      const char *field_name, char *out_val, size_t out_cap) {
    char delim[260];
    size_t delim_len;
    const char *p, *end_buf;

    if (!body || body_len <= 0 || !boundary || boundary[0] == '\0' || !field_name || !out_val || out_cap == 0) {
        return 0;
    }
    out_val[0] = '\0';
    snprintf(delim, sizeof(delim), "--%s", boundary);
    delim_len = strlen(delim);
    end_buf = body + body_len;

    p = mem_find_sub(body, (size_t)body_len, delim, delim_len);
    while (p && p < end_buf) {
        const char *part_start = p + delim_len;
        const char *hdr_end, *val_start, *next_delim;
        size_t part_rem;

        if (part_start + 2 <= end_buf && part_start[0] == '-' && part_start[1] == '-') break;
        if (part_start + 2 <= end_buf && part_start[0] == '\r' && part_start[1] == '\n') part_start += 2;
        else if (part_start + 1 <= end_buf && part_start[0] == '\n') part_start += 1;

        part_rem = (size_t)(end_buf - part_start);
        hdr_end = mem_find_sub(part_start, part_rem, "\r\n\r\n", 4);
        if (hdr_end) {
            val_start = hdr_end + 4;
        } else {
            hdr_end = mem_find_sub(part_start, part_rem, "\n\n", 2);
            if (!hdr_end) break;
            val_start = hdr_end + 2;
        }

        {
            size_t hlen = (size_t)(hdr_end - part_start);
            char *hdr_copy = (char *)malloc(hlen + 1);
            int matched = 0;
            if (hdr_copy) {
                char q_pat[160], u_pat[160];
                memcpy(hdr_copy, part_start, hlen);
                hdr_copy[hlen] = '\0';
                snprintf(q_pat, sizeof(q_pat), "name=\"%s\"", field_name);
                snprintf(u_pat, sizeof(u_pat), "name=%s", field_name);
                if (strstr(hdr_copy, q_pat) != NULL || strstr(hdr_copy, u_pat) != NULL) {
                    matched = 1;
                }
                free(hdr_copy);
            }

            next_delim = mem_find_sub(val_start, (size_t)(end_buf - val_start), delim, delim_len);
            if (!next_delim) next_delim = end_buf;

            if (matched) {
                const char *val_end = next_delim;
                size_t vlen, oi = 0, i;
                if (val_end >= val_start + 2 && val_end[-2] == '\r' && val_end[-1] == '\n') val_end -= 2;
                else if (val_end >= val_start + 1 && val_end[-1] == '\n') val_end -= 1;

                vlen = (size_t)(val_end - val_start);
                for (i = 0; i < vlen && oi < out_cap - 1; i++) {
                    char ch = val_start[i];
                    if (ch != '\r') out_val[oi++] = ch;
                }
                out_val[oi] = '\0';
                return 1;
            }
            p = next_delim;
        }
    }
    return 0;
}

AgamValue *proses_ambil_file_helper(AgamContext *ctx, const char *field_name, int line) {
    AgamArena *ar = &ctx->arena;
    AgamValue *res_map = val_new_map(ar);
    char boundary[256] = "";
    char delim[260];
    size_t delim_len;
    const char *p, *end_buf;
    AgamIniConfig cfg;
    int found_file = 0;

    agam_get_config_snapshot(&cfg);
    ctx->upload_processed = 1;
    ctx->upload_ok = 0;
    ctx->uploaded_file[0] = '\0';
    ctx->uploaded_path[0] = '\0';
    snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Tidak ada file terunggah");

    ekstrak_multipart_boundary(ctx->req_buf, boundary, sizeof(boundary));
    if (boundary[0] == '\0' || !ctx->body_buf || ctx->body_len <= 0) {
        snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Request bukan multipart/form-data atau body kosong");
        map_set(ar, res_map, "ok", val_new_int(ar, 0));
        map_set(ar, res_map, "nama", val_new_str(ar, ""));
        map_set(ar, res_map, "path", val_new_str(ar, ""));
        map_set(ar, res_map, "info", val_new_str(ar, ctx->upload_status));
        return res_map;
    }

    snprintf(delim, sizeof(delim), "--%s", boundary);
    delim_len = strlen(delim);
    end_buf = ctx->body_buf + ctx->body_len;
    p = mem_find_sub(ctx->body_buf, (size_t)ctx->body_len, delim, delim_len);

    while (p && p < end_buf) {
        const char *part_start = p + delim_len;
        const char *hdr_end, *val_start, *next_delim;
        size_t part_rem;

        if (part_start + 2 <= end_buf && part_start[0] == '-' && part_start[1] == '-') break;
        if (part_start + 2 <= end_buf && part_start[0] == '\r' && part_start[1] == '\n') part_start += 2;
        else if (part_start + 1 <= end_buf && part_start[0] == '\n') part_start += 1;

        part_rem = (size_t)(end_buf - part_start);
        hdr_end = mem_find_sub(part_start, part_rem, "\r\n\r\n", 4);
        if (hdr_end) val_start = hdr_end + 4;
        else {
            hdr_end = mem_find_sub(part_start, part_rem, "\n\n", 2);
            if (!hdr_end) break;
            val_start = hdr_end + 2;
        }

        next_delim = mem_find_sub(val_start, (size_t)(end_buf - val_start), delim, delim_len);
        if (!next_delim) next_delim = end_buf;

        {
            size_t hlen = (size_t)(hdr_end - part_start);
            char *hdr_copy = (char *)malloc(hlen + 1);
            char orig_filename[256] = "";
            int is_target = 0;

            if (hdr_copy) {
                char q_pat[160], u_pat[160];
                char *fn_pos;
                memcpy(hdr_copy, part_start, hlen);
                hdr_copy[hlen] = '\0';
                {
                    const char *target_fn = (field_name && field_name[0]) ? field_name : "foto";
                    char *disp = strstr(hdr_copy, "Content-Disposition:");
                    if (!disp) disp = strstr(hdr_copy, "content-disposition:");
                    if (disp) {
                        char *disp_end = strpbrk(disp, "\r\n");
                        char saved_ch = disp_end ? *disp_end : '\0';
                        char *hit;
                        if (disp_end) *disp_end = '\0';
                        snprintf(q_pat, sizeof(q_pat), "name=\"%s\"", target_fn);
                        snprintf(u_pat, sizeof(u_pat), "name=%s", target_fn);
                        hit = strstr(disp, q_pat);
                        if (hit && (hit == disp || *(hit - 1) == ' ' || *(hit - 1) == ';' || *(hit - 1) == '\t')) {
                            is_target = 1;
                        } else {
                            hit = strstr(disp, u_pat);
                            if (hit && (hit == disp || *(hit - 1) == ' ' || *(hit - 1) == ';' || *(hit - 1) == '\t')) {
                                char after = hit[strlen(u_pat)];
                                if (after == '\0' || after == ';' || after == ' ' || after == '\t') {
                                    is_target = 1;
                                }
                            }
                        }
                        if (disp_end) *disp_end = saved_ch;
                    }
                }
                fn_pos = strstr(hdr_copy, "filename=\"");
                if (fn_pos) {
                    const char *fs = fn_pos + 10;
                    const char *fe = strchr(fs, '"');
                    if (fe) {
                        size_t fl = (size_t)(fe - fs);
                        if (fl >= sizeof(orig_filename)) fl = sizeof(orig_filename) - 1;
                        memcpy(orig_filename, fs, fl);
                        orig_filename[fl] = '\0';
                    }
                } else {
                    fn_pos = strstr(hdr_copy, "filename=");
                    if (fn_pos) {
                        const char *fs = fn_pos + 9;
                        const char *fe = fs;
                        size_t fl;
                        while (*fe && *fe != ';' && *fe != '\r' && *fe != '\n') fe++;
                        fl = (size_t)(fe - fs);
                        if (fl >= sizeof(orig_filename)) fl = sizeof(orig_filename) - 1;
                        memcpy(orig_filename, fs, fl);
                        orig_filename[fl] = '\0';
                        trim_inplace(orig_filename);
                    }
                }
                free(hdr_copy);
            }

            if (is_target && orig_filename[0] != '\0') {
                const char *data_end = next_delim;
                size_t data_len;
                char safe_name[256];
                char final_name[300];
                char rel_path[420];
                char resolved_save[AGAM_MAX_PATH];
                FILE *wf;

                found_file = 1;
                if (data_end >= val_start + 2 && data_end[-2] == '\r' && data_end[-1] == '\n') data_end -= 2;
                else if (data_end >= val_start + 1 && data_end[-1] == '\n') data_end -= 1;
                data_len = (size_t)(data_end - val_start);

                size_t max_allowed_kb = (size_t)cfg.upload_max_kb;
                {
                    const char *edot = strrchr(orig_filename, '.');
                    if (edot && (agam_stricmp(edot, ".mp4") == 0 || agam_stricmp(edot, ".webm") == 0 ||
                                 agam_stricmp(edot, ".ogg") == 0 || agam_stricmp(edot, ".mp3") == 0 ||
                                 agam_stricmp(edot, ".wav") == 0)) {
                        max_allowed_kb = (size_t)cfg.upload_video_max_kb;
                    }
                }
                if (data_len == 0) {
                    snprintf(ctx->upload_status, sizeof(ctx->upload_status), "File kosong (0 byte)");
                } else if (data_len > max_allowed_kb * 1024u) {
                    snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Ukuran file melebihi batas %zu KB", max_allowed_kb);
                } else if (!ekstensi_diizinkan_cek(orig_filename, cfg.upload_allowed_ext)) {
                    snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Ekstensi file tidak diizinkan");
                } else if (!validasi_signature_file_upload(orig_filename, (const unsigned char *)val_start, data_len)) {
                    snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Isi atau ekstensi ganda file tidak valid");
                } else {
                    sanitasi_nama_file_upload(orig_filename, safe_name, sizeof(safe_name));
                    agam_mkdir(cfg.upload_dir);
                    snprintf(final_name, sizeof(final_name), "%s", safe_name);
                    snprintf(rel_path, sizeof(rel_path), "%s/%s", cfg.upload_dir, final_name);

                    {
                        char check_path[AGAM_MAX_PATH];
                        if (path_aman_di_dalam_root(final_name, cfg.upload_dir, check_path, sizeof(check_path))) {
                            FILE *exf = fopen(check_path, "rb");
                            if (exf) {
                                fclose(exf);
                                snprintf(final_name, sizeof(final_name), "%lu_%s", (unsigned long)agam_tick_ms(), safe_name);
                                snprintf(rel_path, sizeof(rel_path), "%s/%s", cfg.upload_dir, final_name);
                            }
                        }
                    }

                    if (!path_aman_di_dalam_root(final_name, cfg.upload_dir, resolved_save, sizeof(resolved_save))) {
                        snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Path tujuan upload tidak aman");
                    } else {
                        wf = fopen(resolved_save, "wb");
                        if (!wf) {
                            snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Gagal membuat file di folder %s", cfg.upload_dir);
                        } else {
                            size_t written = fwrite(val_start, 1, data_len, wf);
                            fclose(wf);
                            if (written != data_len) {
                                snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Gagal menulis seluruh isi file");
                            } else {
                                ctx->upload_ok = 1;
                                snprintf(ctx->uploaded_file, sizeof(ctx->uploaded_file), "%s", final_name);
                                snprintf(ctx->uploaded_path, sizeof(ctx->uploaded_path), "%s", rel_path);
                                snprintf(ctx->upload_status, sizeof(ctx->upload_status), "OK");
                            }
                        }
                    }
                }
                break;
            }
        }
        p = next_delim;
    }

    if (!found_file && !ctx->upload_ok) {
        snprintf(ctx->upload_status, sizeof(ctx->upload_status), "Field file '%s' tidak ditemukan", field_name ? field_name : "foto");
    }

    (void)line;
    map_set(ar, res_map, "ok", val_new_int(ar, ctx->upload_ok));
    map_set(ar, res_map, "nama", val_new_str(ar, ctx->uploaded_file));
    map_set(ar, res_map, "path", val_new_str(ar, ctx->uploaded_path));
    map_set(ar, res_map, "info", val_new_str(ar, ctx->upload_status));
    return res_map;
}


/* --- PARSER QUERY, POST, HEADER, COOKIE, SESSION & CSRF --- */
static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void salin_decoded_segmen(const char *start, const char *end, char *out, int max_len) {
    const char *vp = start;
    int oi = 0;
    if (max_len <= 0) return;
    while (vp < end && oi < max_len - 1) {
        if (*vp == '+') {
            out[oi++] = ' ';
            vp++;
        } else if (*vp == '%' && vp + 2 < end) {
            int h1 = hex_val(vp[1]);
            int h2 = hex_val(vp[2]);
            if (h1 >= 0 && h2 >= 0) {
                char ch = (char)((h1 << 4) | h2);
                if (ch != '\r') out[oi++] = ch;
                vp += 3;
            } else {
                out[oi++] = *vp++;
            }
        } else {
            if (*vp != '\r') out[oi++] = *vp;
            vp++;
        }
    }
    out[oi] = '\0';
}

void ambil_header_val(const char *req, const char *hdr_name, char *out, size_t cap) {
    const char *p = req;
    size_t hlen = strlen(hdr_name);
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!req || !hdr_name || hlen == 0) return;

    while (*p) {
        const char *line_end = strstr(p, "\r\n");
        if (!line_end || line_end == p) break;
        if (agam_strnicmp(p, hdr_name, hlen) == 0 && p[hlen] == ':') {
            const char *vs = p + hlen + 1;
            size_t n;
            while (vs < line_end && (*vs == ' ' || *vs == '\t')) vs++;
            n = (size_t)(line_end - vs);
            if (n >= cap) n = cap - 1;
            memcpy(out, vs, n);
            out[n] = '\0';
            trim_inplace(out);
            return;
        }
        p = line_end + 2;
    }
}

void ambil_query_str(const char *req, const char *key, char *out, int max_len) {
    const char *q = strchr(req, '?');
    const char *end_line;
    size_t klen = strlen(key);
    if (!q || max_len <= 0) return;
    q++;
    end_line = strstr(q, " HTTP/");
    while (q < (end_line ? end_line : q + strlen(q))) {
        const char *amp = strchr(q, '&');
        const char *seg_end = (amp && (!end_line || amp < end_line)) ? amp : (end_line ? end_line : q + strlen(q));
        if ((size_t)(seg_end - q) > klen + 1 && strncmp(q, key, klen) == 0 && q[klen] == '=') {
            salin_decoded_segmen(q + klen + 1, seg_end, out, max_len);
            return;
        }
        if (!amp || (end_line && amp >= end_line)) break;
        q = amp + 1;
    }
}

void ambil_form_str_ctx(AgamContext *ctx, const char *key, char *out, int max_len) {
    const char *body = ctx ? ctx->body_buf : NULL;
    int body_len = ctx ? ctx->body_len : 0;
    const char *p = body;
    size_t klen = strlen(key);
    char boundary[256] = "";
    const char *trim_body;

    if (max_len > 0 && out) out[0] = '\0';
    if (!body || !body[0] || max_len <= 0) return;

    ekstrak_multipart_boundary(ctx->req_buf, boundary, sizeof(boundary));
    if (boundary[0] != '\0' && body_len > 0) {
        if (cari_field_multipart_value(body, body_len, boundary, key, out, (size_t)max_len)) {
            return;
        }
    }

    trim_body = json_skip_ws(body);
    if (trim_body && *trim_body == '{') {
        ekstrak_json_key(trim_body, key, out, (size_t)max_len);
        if (out[0] != '\0') return;
    }

    while (*p) {
        const char *amp = strchr(p, '&');
        const char *seg_end = amp ? amp : (p + strlen(p));
        if ((size_t)(seg_end - p) > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            salin_decoded_segmen(p + klen + 1, seg_end, out, max_len);
            return;
        }
        if (!amp) break;
        p = amp + 1;
    }
}

static void sanitasi_session_id(const char *raw, char *out, size_t cap) {
    size_t i = 0, o = 0;
    if (!raw || cap == 0) {
        if (cap > 0) out[0] = '\0';
        return;
    }
    while (raw[i] && o < cap - 1) {
        unsigned char ch = (unsigned char)raw[i++];
        if (isalnum(ch) || ch == '_' || ch == '-') out[o++] = (char)ch;
    }
    out[o] = '\0';
}

static int is_valid_hex_session_id(const char *sid) {
    size_t i, len;
    if (!sid) return 0;
    len = strlen(sid);
    if (len != 32) return 0;
    for (i = 0; i < len; i++) {
        char c = sid[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static void ambil_cookie_val(const char *req, const char *key, char *out, size_t cap) {
    const char *p = req;
    size_t klen = strlen(key);
    if (!req || !key || cap == 0) return;
    out[0] = '\0';
    while (*p) {
        if (agam_strnicmp(p, "Cookie:", 7) == 0) {
            const char *line_end = strstr(p, "\r\n");
            const char *cur = p + 7;
            if (!line_end) line_end = p + strlen(p);
            while (cur < line_end) {
                while (cur < line_end && (*cur == ' ' || *cur == '\t' || *cur == ';')) cur++;
                if ((size_t)(line_end - cur) > klen + 1 && strncmp(cur, key, klen) == 0 && cur[klen] == '=') {
                    const char *vs = cur + klen + 1;
                    const char *ve = vs;
                    size_t n;
                    while (ve < line_end && *ve != ';') ve++;
                    n = (size_t)(ve - vs);
                    if (n >= cap) n = cap - 1;
                    memcpy(out, vs, n);
                    out[n] = '\0';
                    return;
                }
                while (cur < line_end && *cur != ';') cur++;
            }
            p = line_end;
        } else {
            const char *nl = strchr(p, '\n');
            if (!nl) break;
            p = nl + 1;
        }
    }
}

static void sentuh_session_sid_locked(const char *sid) {
    char tfile[256];
    FILE *tf;
    if (!sid || sid[0] == '\0') return;
    snprintf(tfile, sizeof(tfile), "%s/%s_meta.sess", AGAM_SESSION_DIR, sid);
    tf = fopen(tfile, "wb");
    if (tf) {
        fprintf(tf, "%lu", (unsigned long)agam_tick_ms());
        fclose(tf);
    }
}

static int file_session_kedaluwarsa(const char *filepath, int ttl_sec) {
    if (ttl_sec <= 0) return 0;
#ifdef _WIN32
    {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        FILETIME ft_now;
        SYSTEMTIME st_now;
        ULARGE_INTEGER u_file, u_now;
        ULONGLONG age_sec;

        if (!GetFileAttributesExA(filepath, GetFileExInfoStandard, &fad)) return 1;
        GetSystemTime(&st_now);
        SystemTimeToFileTime(&st_now, &ft_now);
        u_file.LowPart = fad.ftLastWriteTime.dwLowDateTime;
        u_file.HighPart = fad.ftLastWriteTime.dwHighDateTime;
        u_now.LowPart = ft_now.dwLowDateTime;
        u_now.HighPart = ft_now.dwHighDateTime;
        if (u_now.QuadPart <= u_file.QuadPart) return 0;
        age_sec = (u_now.QuadPart - u_file.QuadPart) / 10000000ULL;
        return (age_sec > (ULONGLONG)ttl_sec) ? 1 : 0;
    }
#else
    {
        struct stat st;
        time_t now = time(NULL);
        if (stat(filepath, &st) != 0) return 1;
        if (now <= st.st_mtime) return 0;
        return ((long long)(now - st.st_mtime) > (long long)ttl_sec) ? 1 : 0;
    }
#endif
}

/* Cocokkan "<sid>_*.sess" tanpa wildcard OS. */
static int nama_sess_cocok_sid(const char *name, const char *sid) {
    size_t sl = strlen(sid), nl = strlen(name);
    if (nl <= sl + 1 + 5) return 0;
    if (strncmp(name, sid, sl) != 0 || name[sl] != '_') return 0;
    return agam_stricmp(name + nl - 5, ".sess") == 0;
}

static void hapus_semua_file_sid_locked(const char *sid) {
    char name[256];
    int is_dir = 0, is_link = 0;
    AgamDir *dir;
    if (!sid || sid[0] == '\0') return;
    dir = agam_dir_open(AGAM_SESSION_DIR);
    if (!dir) return;
    while (agam_dir_next(dir, name, sizeof(name), &is_dir, &is_link)) {
        if (!is_dir && nama_sess_cocok_sid(name, sid)) {
            char full_item[AGAM_MAX_PATH];
            snprintf(full_item, sizeof(full_item), "%s/%s", AGAM_SESSION_DIR, name);
            remove(full_item);
        }
    }
    agam_dir_close(dir);
}

void bersihkan_session_kedaluwarsa(int ttl_sec) {
    char name[256];
    int is_dir = 0, is_link = 0;
    AgamDir *dir;

    if (ttl_sec <= 0) return;
    agam_mutex_lock(&g_session_lock);
    agam_mkdir(AGAM_SESSION_DIR);
    dir = agam_dir_open(AGAM_SESSION_DIR);
    if (dir) {
        while (agam_dir_next(dir, name, sizeof(name), &is_dir, &is_link)) {
            size_t nl = strlen(name);
            if (!is_dir && nl > 5 && agam_stricmp(name + nl - 5, ".sess") == 0) {
                char full_item[AGAM_MAX_PATH];
                snprintf(full_item, sizeof(full_item), "%s/%s", AGAM_SESSION_DIR, name);
                if (file_session_kedaluwarsa(full_item, ttl_sec)) {
                    remove(full_item);
                }
            }
        }
        agam_dir_close(dir);
    }
    agam_mutex_unlock(&g_session_lock);
}

void pastikan_session_aktif(AgamContext *ctx) {
    char raw_sid[128] = "";
    char clean_sid[128] = "";
    char meta_file[256];
    char csrf_file[256];
    char hdr[300];
    const char *sec_flag = ctx->is_https_proxy ? "; Secure" : "";
    AgamIniConfig cfg;
    int need_new_session = 1;

    if (ctx->is_cron_job || ctx->session_id[0] != '\0') return;
    agam_get_config_snapshot(&cfg);

    ambil_cookie_val(ctx->req_buf, "AGAM_SESSID", raw_sid, sizeof(raw_sid));
    sanitasi_session_id(raw_sid, clean_sid, sizeof(clean_sid));

    agam_mutex_lock(&g_session_lock);
    agam_mkdir(AGAM_SESSION_DIR);

    if (is_valid_hex_session_id(clean_sid)) {
        snprintf(meta_file, sizeof(meta_file), "%s/%s_meta.sess", AGAM_SESSION_DIR, clean_sid);
        if (!file_session_kedaluwarsa(meta_file, cfg.session_ttl_sec)) {
            FILE *cf;
            need_new_session = 0;
            snprintf(ctx->session_id, sizeof(ctx->session_id), "%s", clean_sid);
            snprintf(csrf_file, sizeof(csrf_file), "%s/%s_csrf.sess", AGAM_SESSION_DIR, ctx->session_id);
            cf = fopen(csrf_file, "rb");
            if (cf) {
                size_t n = fread(ctx->csrf_token, 1, sizeof(ctx->csrf_token) - 1, cf);
                ctx->csrf_token[n] = '\0';
                fclose(cf);
            }
        } else {
            hapus_semua_file_sid_locked(clean_sid);
        }
    }

    if (need_new_session) {
        /* batasi pembuatan sesi baru per IP agar tidak bisa dipakai menghabiskan disk/inode.
           IP loopback (proxy tanpa X-Real-IP) dikecualikan agar seluruh situs tidak berbagi satu kuota. */
        if (cfg.max_new_sessions_per_min > 0 && ctx->client_ip[0] != '\0' &&
            strncmp(ctx->client_ip, "127.", 4) != 0 && strcmp(ctx->client_ip, "::1") != 0) {
            char rk[96];
            snprintf(rk, sizeof(rk), "newsess:%s", ctx->client_ip);
            if (!agam_rate_limit_hit(rk, cfg.max_new_sessions_per_min, 60)) {
                agam_mutex_unlock(&g_session_lock);
                set_script_error(ctx, 1, "Terlalu banyak sesi baru dari alamat ini. Coba lagi sebentar lagi.");
                ctx->http_status = 429;
                return;
            }
        }
        if (!generate_csprng_hex(16, ctx->session_id, sizeof(ctx->session_id))) {
            agam_mutex_unlock(&g_session_lock);
            set_script_error(ctx, 1, "gagal membangkitkan ID sesi kriptografis");
            return;
        }
        snprintf(hdr, sizeof(hdr), "Set-Cookie: AGAM_SESSID=%s; Path=/; HttpOnly; SameSite=Lax%s\r\n", ctx->session_id, sec_flag);
        append_str(ctx->set_cookie_header, sizeof(ctx->set_cookie_header), hdr);
    }

    sentuh_session_sid_locked(ctx->session_id);

    if (ctx->csrf_token[0] == '\0') {
        FILE *cf;
        if (!generate_csprng_hex(32, ctx->csrf_token, sizeof(ctx->csrf_token))) {
            agam_mutex_unlock(&g_session_lock);
            set_script_error(ctx, 1, "gagal membangkitkan token CSRF");
            return;
        }
        snprintf(csrf_file, sizeof(csrf_file), "%s/%s_csrf.sess", AGAM_SESSION_DIR, ctx->session_id);
        cf = fopen(csrf_file, "wb");
        if (cf) {
            fwrite(ctx->csrf_token, 1, strlen(ctx->csrf_token), cf);
            fclose(cf);
        }
    }
    agam_mutex_unlock(&g_session_lock);
}

int validasi_csrf_request(AgamContext *ctx) {
    char sent_tok[128] = "";
    pastikan_session_aktif(ctx);
    ambil_header_val(ctx->req_buf, "X-CSRF-Token", sent_tok, sizeof(sent_tok));
    if (sent_tok[0] == '\0') {
        ambil_form_str_ctx(ctx, "_csrf", sent_tok, sizeof(sent_tok));
    }
    if (sent_tok[0] == '\0') {
        ambil_query_str(ctx->req_buf, "_csrf", sent_tok, sizeof(sent_tok));
    }
    if (sent_tok[0] == '\0' || ctx->csrf_token[0] == '\0') return 0;
    return constant_time_streq(sent_tok, ctx->csrf_token);
}

void session_set_helper(AgamContext *ctx, const char *key, const char *val, int line) {
    char safe_key[64], sfile[256];
    FILE *f;
    size_t i = 0, o = 0;
    if (!key || key[0] == '\0') {
        set_script_error(ctx, line, "nama key session kosong");
        return;
    }
    pastikan_session_aktif(ctx);
    if (ctx->session_id[0] == '\0') return;
    while (key[i] && o < sizeof(safe_key) - 1) {
        unsigned char ch = (unsigned char)key[i++];
        if (isalnum(ch) || ch == '_') safe_key[o++] = (char)ch;
    }
    safe_key[o] = '\0';
    if (safe_key[0] == '\0') {
        set_script_error(ctx, line, "nama key session tidak valid");
        return;
    }
    snprintf(sfile, sizeof(sfile), "%s/%s_%s.sess", AGAM_SESSION_DIR, ctx->session_id, safe_key);
    agam_mutex_lock(&g_session_lock);
    f = fopen(sfile, "wb");
    if (f) {
        if (val) fwrite(val, 1, strlen(val), f);
        fclose(f);
    }
    sentuh_session_sid_locked(ctx->session_id);
    agam_mutex_unlock(&g_session_lock);
}

void session_get_helper(AgamContext *ctx, const char *key, char *out, size_t cap) {
    char safe_key[64], sfile[256];
    FILE *f;
    size_t i = 0, o = 0, n;
    if (cap > 0) out[0] = '\0';
    if (!key || key[0] == '\0' || cap == 0) return;
    pastikan_session_aktif(ctx);
    if (ctx->session_id[0] == '\0') return;
    while (key[i] && o < sizeof(safe_key) - 1) {
        unsigned char ch = (unsigned char)key[i++];
        if (isalnum(ch) || ch == '_') safe_key[o++] = (char)ch;
    }
    safe_key[o] = '\0';
    if (safe_key[0] == '\0') return;
    snprintf(sfile, sizeof(sfile), "%s/%s_%s.sess", AGAM_SESSION_DIR, ctx->session_id, safe_key);
    agam_mutex_lock(&g_session_lock);
    f = fopen(sfile, "rb");
    if (f) {
        n = fread(out, 1, cap - 1, f);
        out[n] = '\0';
        fclose(f);
    }
    agam_mutex_unlock(&g_session_lock);
}


void session_clear_all_helper(AgamContext *ctx) {
    const char *sec_flag = (ctx && ctx->is_https_proxy) ? "; Secure" : "";
    char hdr[360];
    if (!ctx) return;

    agam_mutex_lock(&g_session_lock);
    if (ctx->session_id[0] != '\0') {
        hapus_semua_file_sid_locked(ctx->session_id);
    } else {
        char raw_sid[128] = "";
        char clean_sid[128] = "";
        ambil_cookie_val(ctx->req_buf, "AGAM_SESSID", raw_sid, sizeof(raw_sid));
        sanitasi_session_id(raw_sid, clean_sid, sizeof(clean_sid));
        if (clean_sid[0] != '\0') {
            hapus_semua_file_sid_locked(clean_sid);
        }
    }
    agam_mutex_unlock(&g_session_lock);

    ctx->session_id[0] = '\0';
    ctx->csrf_token[0] = '\0';
    snprintf(hdr, sizeof(hdr),
        "Set-Cookie: AGAM_SESSID=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax%s\r\n",
        sec_flag);
    append_str(ctx->set_cookie_header, sizeof(ctx->set_cookie_header), hdr);
}

void session_hapus_helper(AgamContext *ctx, const char *key) {
    char safe_key[64], sfile[256];
    size_t i = 0, o = 0;
    if (!key || key[0] == '\0') return;
    pastikan_session_aktif(ctx);
    if (ctx->session_id[0] == '\0') return;
    while (key[i] && o < sizeof(safe_key) - 1) {
        unsigned char ch = (unsigned char)key[i++];
        if (isalnum(ch) || ch == '_') safe_key[o++] = (char)ch;
    }
    safe_key[o] = '\0';
    if (safe_key[0] == '\0') return;
    snprintf(sfile, sizeof(sfile), "%s/%s_%s.sess", AGAM_SESSION_DIR, ctx->session_id, safe_key);
    agam_mutex_lock(&g_session_lock);
    remove(sfile);
    agam_mutex_unlock(&g_session_lock);
}

void session_regenerasi_helper(AgamContext *ctx, int line) {
    char old_sid[128] = "";
    char new_sid[128] = "";
    char new_csrf[128] = "";
    char hdr[300];
    const char *sec_flag;
    char name[256];
    int is_dir = 0, is_link = 0;
    AgamDir *dir;

    if (!ctx || ctx->is_cron_job) return;
    pastikan_session_aktif(ctx);
    if (ctx->session_id[0] == '\0') return;

    snprintf(old_sid, sizeof(old_sid), "%s", ctx->session_id);
    if (!generate_csprng_hex(16, new_sid, sizeof(new_sid)) ||
        !generate_csprng_hex(32, new_csrf, sizeof(new_csrf))) {
        set_script_error(ctx, line, "gagal meregenerasi sesi kriptografis");
        return;
    }

    agam_mutex_lock(&g_session_lock);
    agam_mkdir(AGAM_SESSION_DIR);

    dir = agam_dir_open(AGAM_SESSION_DIR);
    if (dir) {
        size_t prefix_len = strlen(old_sid) + 1;
        while (agam_dir_next(dir, name, sizeof(name), &is_dir, &is_link)) {
            if (!is_dir && nama_sess_cocok_sid(name, old_sid)) {
                const char *suffix = name + prefix_len;
                char old_path[AGAM_MAX_PATH], new_path[AGAM_MAX_PATH];
                snprintf(old_path, sizeof(old_path), "%s/%s", AGAM_SESSION_DIR, name);
                if (agam_stricmp(suffix, "csrf.sess") == 0) {
                    remove(old_path);
                } else {
                    snprintf(new_path, sizeof(new_path), "%s/%s_%s", AGAM_SESSION_DIR, new_sid, suffix);
#ifdef _WIN32
                    MoveFileExA(old_path, new_path, MOVEFILE_REPLACE_EXISTING);
#else
                    rename(old_path, new_path);
#endif
                }
            }
        }
        agam_dir_close(dir);
    }

    snprintf(ctx->session_id, sizeof(ctx->session_id), "%s", new_sid);
    snprintf(ctx->csrf_token, sizeof(ctx->csrf_token), "%s", new_csrf);

    {
        char csrf_file[256];
        FILE *cf;
        snprintf(csrf_file, sizeof(csrf_file), "%s/%s_csrf.sess", AGAM_SESSION_DIR, new_sid);
        cf = fopen(csrf_file, "wb");
        if (cf) {
            fwrite(new_csrf, 1, strlen(new_csrf), cf);
            fclose(cf);
        }
    }
    sentuh_session_sid_locked(new_sid);
    agam_mutex_unlock(&g_session_lock);

    sec_flag = ctx->is_https_proxy ? "; Secure" : "";
    snprintf(hdr, sizeof(hdr), "Set-Cookie: AGAM_SESSID=%s; Path=/; HttpOnly; SameSite=Lax%s\r\n", new_sid, sec_flag);
    append_str(ctx->set_cookie_header, sizeof(ctx->set_cookie_header), hdr);
}


#undef ambil_cookie_val

void ambil_cookie_val(const char *req, const char *key, char *out, size_t cap) {
    ambil_cookie_val_internal(req, key, out, cap);
}