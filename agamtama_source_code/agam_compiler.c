#include "agam_compiler.h"
#include <errno.h>

static AgamScriptCacheEntry g_script_cache[AGAM_MAX_CACHE_FILES];

void agam_clear_script_cache(void) {
    int i;
    agam_mutex_lock(&g_cache_lock);
    for (i = 0; i < AGAM_MAX_CACHE_FILES; i++) {
        if (g_script_cache[i].active && g_script_cache[i].chunk) {
            agam_chunk_release(g_script_cache[i].chunk);
        }
        memset(&g_script_cache[i], 0, sizeof(g_script_cache[i]));
    }
    agam_mutex_unlock(&g_cache_lock);
}

void free_token(Token *t) {
    if (t && t->text) {
        free(t->text);
        t->text = NULL;
    }
}


/* --- PREPROCESSOR TAG [@agam ... @], [@= ... @], [@raw ... @] --- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} OutStr;

static int os_init(OutStr *o) {
    o->cap = 4096;
    o->len = 0;
    o->oom = 0;
    o->data = (char *)malloc(o->cap);
    if (!o->data) {
        o->oom = 1;
        return 0;
    }
    o->data[0] = '\0';
    return 1;
}

static void os_append_n(OutStr *o, const char *s, size_t n) {
    if (!o || o->oom || !s) return;
    if (o->len + n + 1 >= o->cap) {
        size_t ncap = o->cap;
        char *grown;
        while (o->len + n + 1 >= ncap) ncap *= 2;
        grown = (char *)realloc(o->data, ncap);
        if (!grown) {
            o->oom = 1;
            return;
        }
        o->data = grown;
        o->cap = ncap;
    }
    memcpy(o->data + o->len, s, n);
    o->len += n;
    o->data[o->len] = '\0';
}

static void os_append(OutStr *o, const char *s) {
    if (s) os_append_n(o, s, strlen(s));
}

static void os_append_escaped_lit(OutStr *o, const char *s, size_t n) {
    size_t i = 0;
    os_append(o, "\"");
    while (i < n && !o->oom) {
        char c = s[i++];
        if (c == '\\') os_append(o, "\\\\");
        else if (c == '"') os_append(o, "\\\"");
        else if (c == '\r') os_append(o, "\\r");
        else if (c == '\n') os_append(o, "\\n");
        else if (c == '\t') os_append(o, "\\t");
        else os_append_n(o, &c, 1);
    }
    os_append(o, "\"");
}

static void emit_raw_html_chunk(OutStr *o, const char *s, size_t n) {
    int has_non_space = 0;
    size_t i;
    if (n == 0 || o->oom) return;
    for (i = 0; i < n; i++) {
        if (s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') {
            has_non_space = 1;
            break;
        }
    }
    if (!has_non_space) {
        for (i = 0; i < n; i++) {
            if (s[i] == '\n') os_append(o, "\n");
        }
        return;
    }
    os_append(o, "respon raw ");
    os_append_escaped_lit(o, s, n);
    os_append(o, "\n");
}

static void emit_expr_print(OutStr *o, const char *expr, int is_raw) {
    size_t elen = expr ? strlen(expr) : 0;
    char *trimmed;
    if (o->oom) return;
    trimmed = (char *)malloc(elen + 1);
    if (!trimmed) {
        o->oom = 1;
        return;
    }
    memcpy(trimmed, expr ? expr : "", elen + 1);
    trim_inplace(trimmed);
    if (trimmed[0] != '\0') {
        os_append(o, is_raw ? "respon raw " : "respon html ");
        os_append(o, trimmed);
        os_append(o, "\n");
    }
    free(trimmed);
}

char *preprocess_agam_source(const char *src) {
    OutStr out;
    const char *p = src;
    int has_tag;

    if (!src) return NULL;
    has_tag = (strstr(src, "[@agam") != NULL || strstr(src, "[@=") != NULL || strstr(src, "[@raw") != NULL);

    if (!has_tag) {
        size_t slen = strlen(src);
        char *copy = (char *)malloc(slen + 1);
        if (!copy) return NULL;
        memcpy(copy, src, slen + 1);
        return copy;
    }

    if (!os_init(&out)) return NULL;
    while (*p && !out.oom) {
        const char *tag_agam = strstr(p, "[@agam");
        const char *tag_eq   = strstr(p, "[@=");
        const char *tag_raw  = strstr(p, "[@raw");
        const char *nearest  = NULL;
        int mode = 0;

        if (tag_agam && (!nearest || tag_agam < nearest)) { nearest = tag_agam; mode = 1; }
        if (tag_eq   && (!nearest || tag_eq < nearest))   { nearest = tag_eq;   mode = 2; }
        if (tag_raw  && (!nearest || tag_raw < nearest))  { nearest = tag_raw;  mode = 3; }

        if (!nearest) {
            emit_raw_html_chunk(&out, p, strlen(p));
            break;
        }
        if (nearest > p) {
            emit_raw_html_chunk(&out, p, (size_t)(nearest - p));
        }
        {
            const char *body_start = nearest + ((mode == 1) ? 6 : (mode == 2) ? 3 : 5); /* panjang awalan: [@agam=6, [@==3, [@raw=5 */
            const char *close_tag = strstr(body_start, "@]");
            if (!close_tag) {
                emit_raw_html_chunk(&out, nearest, strlen(nearest));
                break;
            }
            if (mode == 1) {
                os_append_n(&out, body_start, (size_t)(close_tag - body_start));
                os_append(&out, "\n");
            } else {
                size_t elen = (size_t)(close_tag - body_start);
                char *ebuf = (char *)malloc(elen + 1);
                if (!ebuf) {
                    out.oom = 1;
                    break;
                }
                memcpy(ebuf, body_start, elen);
                ebuf[elen] = '\0';
                emit_expr_print(&out, ebuf, mode == 3 ? 1 : 0);
                free(ebuf);
            }
            p = close_tag + 2;
        }
    }
    if (out.oom) {
        free(out.data);
        return NULL;
    }
    return out.data;
}


/* --- LEXER --- */
static char *dup_range(const char *start, int len) {
    char *out;
    if (len < 0) len = 0;
    out = (char *)malloc((size_t)len + 1);
    if (!out) return NULL;
    if (len > 0) memcpy(out, start, (size_t)len);
    out[len] = '\0';
    return out;
}

static Token make_token_safe(Lexer *l, AgamTokenType type, char *txt, int line, int start_p) {
    Token t;
    if (!txt) {
        l->oom = 1;
        t.type = TOK_ERR_OOM;
        t.text = NULL;
        t.line = line;
        t.start_pos = start_p;
        return t;
    }
    t.type = type;
    t.text = txt;
    t.line = line;
    t.start_pos = start_p;
    return t;
}

static AgamTokenType keyword_type(const char *text) {
    char low[128];
    size_t i = 0;
    while (text[i] && i < sizeof(low) - 1) {
        low[i] = (char)tolower((unsigned char)text[i]);
        i++;
    }
    low[i] = '\0';

    if (strcmp(low, "var") == 0 || strcmp(low, "dim") == 0)            return TOK_VAR;
    if (strcmp(low, "let") == 0 || strcmp(low, "const") == 0)          return TOK_LET;
    if (strcmp(low, "as") == 0)                                         return TOK_AS;
    if (strcmp(low, "to") == 0)                                         return TOK_TO;
    if (strcmp(low, "step") == 0)                                       return TOK_STEP;
    if (strcmp(low, "for") == 0)                                        return TOK_FOR;
    if (strcmp(low, "next") == 0)                                       return TOK_NEXT;
    if (strcmp(low, "pinjam") == 0)                                     return TOK_PINJAM;
    if (strcmp(low, "pinjam_ubah") == 0)                                return TOK_PINJAM_UBAH;
    if (strcmp(low, "int") == 0 || strcmp(low, "integer") == 0)        return TOK_TYPE_INT;
    if (strcmp(low, "float") == 0 || strcmp(low, "double") == 0)       return TOK_TYPE_FLOAT;
    if (strcmp(low, "string") == 0)                                     return TOK_TYPE_STRING;
    if (strcmp(low, "maks") == 0)                                       return TOK_MAKS;
    if (strcmp(low, "wajib") == 0)                                      return TOK_WAJIB;
    if (strcmp(low, "rentang") == 0)                                    return TOK_RENTANG;
    if (strcmp(low, "if") == 0 || strcmp(low, "jika") == 0)             return TOK_IF;
    if (strcmp(low, "then") == 0 || strcmp(low, "maka") == 0)           return TOK_THEN;
    if (strcmp(low, "elseif") == 0 || strcmp(low, "elif") == 0 || strcmp(low, "selain_jika") == 0) return TOK_ELSEIF;
    if (strcmp(low, "else") == 0 || strcmp(low, "selainnya") == 0)      return TOK_ELSE;
    if (strcmp(low, "while") == 0 || strcmp(low, "selama") == 0)        return TOK_WHILE;
    if (strcmp(low, "do") == 0 || strcmp(low, "lakukan") == 0)           return TOK_DO;
    if (strcmp(low, "break") == 0 || strcmp(low, "keluar_loop") == 0)   return TOK_BREAK;
    if (strcmp(low, "continue") == 0 || strcmp(low, "lanjutkan") == 0)  return TOK_CONTINUE;
    if (strcmp(low, "fungsi") == 0 || strcmp(low, "function") == 0 || strcmp(low, "sub") == 0) return TOK_FUNGSI;
    if (strcmp(low, "kembali") == 0 || strcmp(low, "return") == 0)     return TOK_KEMBALI;
    if (strcmp(low, "dan") == 0 || strcmp(low, "and") == 0)            return TOK_DAN;
    if (strcmp(low, "atau") == 0 || strcmp(low, "or") == 0)            return TOK_ATAU;
    if (strcmp(low, "bukan") == 0 || strcmp(low, "not") == 0)          return TOK_BUKAN;
    if (strcmp(low, "end") == 0)                                        return TOK_END;
    if (strcmp(low, "respon") == 0 || strcmp(low, "cetak") == 0 || strcmp(low, "tampilkan") == 0) return TOK_RESPON;
    if (strcmp(low, "html") == 0)                                       return TOK_HTML;
    if (strcmp(low, "json") == 0)                                       return TOK_JSON;
    if (strcmp(low, "raw") == 0 || strcmp(low, "teks") == 0)            return TOK_RAW;
    if (strcmp(low, "set_cookie") == 0)                                 return TOK_SET_COOKIE;
    if (strcmp(low, "hash_pass") == 0)                                  return TOK_HASH_PASS;
    if (strcmp(low, "db_buka") == 0)                                    return TOK_DB_BUKA;
    if (strcmp(low, "db_jalan") == 0)                                   return TOK_DB_JALAN;
    if (strcmp(low, "db_kueri") == 0)                                   return TOK_DB_KUERI;
    if (strcmp(low, "db_ambil") == 0)                                   return TOK_DB_AMBIL;
    if (strcmp(low, "db_tutup") == 0)                                   return TOK_DB_TUTUP;
    if (strcmp(low, "ambil_query") == 0)                                return TOK_AMBIL_QUERY;
    if (strcmp(low, "ambil_post") == 0)                                 return TOK_AMBIL_POST;
    if (strcmp(low, "ambil_file") == 0)                                 return TOK_AMBIL_FILE;
    if (strcmp(low, "ambil_url") == 0)                                  return TOK_AMBIL_URL;
    if (strcmp(low, "ambil_json") == 0)                                 return TOK_AMBIL_JSON;
    if (strcmp(low, "sisipkan") == 0)                                   return TOK_SISIPKAN;
    if (strcmp(low, "alih_ke") == 0)                                    return TOK_ALIH_KE;
    if (strcmp(low, "session_set") == 0)                                return TOK_SESSION_SET;
    if (strcmp(low, "session_get") == 0)                                return TOK_SESSION_GET;
    if (strcmp(low, "session_hapus") == 0)                              return TOK_SESSION_HAPUS;
    if (strcmp(low, "session_clear") == 0 || strcmp(low, "hapus_semua_session") == 0 || strcmp(low, "logout_session") == 0) return TOK_SESSION_CLEAR;
    if (strcmp(low, "siarkan") == 0)                                    return TOK_SIARKAN;
    if (strcmp(low, "siarkan_event") == 0)                              return TOK_SIARKAN_EVENT;
    if (strcmp(low, "ke") == 0)                                         return TOK_KE;
    return TOK_IDENT;
}

static void skip_spaces_and_comments(Lexer *l) {
    while (1) {
        char c = l->src[l->pos];
        if (c == ' ' || c == '\t' || c == '\r') {
            l->pos++;
            continue;
        }
        if ((c == '/' && l->src[l->pos + 1] == '/') || c == '\'') {
            if (c == '/') l->pos += 2;
            else l->pos++;
            while (l->src[l->pos] != '\n' && l->src[l->pos] != '\0') l->pos++;
            continue;
        }
        break;
    }
}

Token next_token(Lexer *l) {
    char c;
    int line, start_p;
    skip_spaces_and_comments(l);
    c = l->src[l->pos];
    line = l->line;
    start_p = l->pos;

    if (l->oom) { Token t = {TOK_ERR_OOM, NULL, line, start_p}; return t; }
    if (c == '\0') return make_token_safe(l, TOK_EOF, dup_range("EOF", 3), line, start_p);
    if (c == '\n') { l->pos++; l->line++; return make_token_safe(l, TOK_NEWLINE, dup_range("\\n", 2), line, start_p); }

    if (isalpha((unsigned char)c) || c == '_') {
        int start = l->pos;
        char *txt;
        while (isalnum((unsigned char)l->src[l->pos]) || l->src[l->pos] == '_') l->pos++;
        txt = dup_range(l->src + start, l->pos - start);
        if (!txt) return make_token_safe(l, TOK_ERR_OOM, NULL, line, start_p);
        return make_token_safe(l, keyword_type(txt), txt, line, start_p);
    }

    if (isdigit((unsigned char)c)) {
        int start = l->pos;
        int is_flt = 0;
        while (isdigit((unsigned char)l->src[l->pos])) l->pos++;
        if (l->src[l->pos] == '.' && isdigit((unsigned char)l->src[l->pos + 1])) {
            is_flt = 1;
            l->pos++;
            while (isdigit((unsigned char)l->src[l->pos])) l->pos++;
        }
        return make_token_safe(l, is_flt ? TOK_FLOAT_LIT : TOK_INT_LIT, dup_range(l->src + start, l->pos - start), line, start_p);
    }

    if (c == '"') {
        char *out;
        int cap = 256, len = 0;
        l->pos++;
        out = (char *)malloc((size_t)cap);
        if (!out) return make_token_safe(l, TOK_ERR_OOM, NULL, line, start_p);
        while (l->src[l->pos] != '"' && l->src[l->pos] != '\0') {
            char ch = l->src[l->pos];
            if (ch == '\\' && l->src[l->pos + 1] != '\0') {
                char esc = l->src[l->pos + 1];
                if (esc == '\n') l->line++;
                if (esc == 'n') ch = '\n';
                else if (esc == 'r') ch = '\r';
                else if (esc == 't') ch = '\t';
                else ch = esc;
                l->pos += 2;
            } else {
                if (ch == '\n') l->line++;
                l->pos++;
            }
            if (len + 2 >= cap) {
                char *grown;
                cap *= 2;
                grown = (char *)realloc(out, (size_t)cap);
                if (!grown) {
                    free(out);
                    return make_token_safe(l, TOK_ERR_OOM, NULL, line, start_p);
                }
                out = grown;
            }
            out[len++] = ch;
        }
        out[len] = '\0';
        if (l->src[l->pos] == '"') {
            l->pos++;
            return make_token_safe(l, TOK_STR_LIT, out, line, start_p);
        }
        free(out);
        return make_token_safe(l, TOK_UNKNOWN, dup_range("UNCLOSED_STR", 12), line, start_p);
    }

    if (c == '=' && l->src[l->pos + 1] == '=') { l->pos += 2; return make_token_safe(l, TOK_EQ, dup_range("==", 2), line, start_p); }
    if (c == '<' && l->src[l->pos + 1] == '>') { l->pos += 2; return make_token_safe(l, TOK_NEQ, dup_range("<>", 2), line, start_p); }
    if (c == '!' && l->src[l->pos + 1] == '=') { l->pos += 2; return make_token_safe(l, TOK_NEQ, dup_range("!=", 2), line, start_p); }
    if (c == '>' && l->src[l->pos + 1] == '=') { l->pos += 2; return make_token_safe(l, TOK_GTE, dup_range(">=", 2), line, start_p); }
    if (c == '<' && l->src[l->pos + 1] == '=') { l->pos += 2; return make_token_safe(l, TOK_LTE, dup_range("<=", 2), line, start_p); }

    l->pos++;
    switch (c) {
        case '=': return make_token_safe(l, TOK_ASSIGN, dup_range("=", 1), line, start_p);
        case '>': return make_token_safe(l, TOK_GT, dup_range(">", 1), line, start_p);
        case '<': return make_token_safe(l, TOK_LT, dup_range("<", 1), line, start_p);
        case '+': return make_token_safe(l, TOK_PLUS, dup_range("+", 1), line, start_p);
        case '-': return make_token_safe(l, TOK_MINUS, dup_range("-", 1), line, start_p);
        case '*': return make_token_safe(l, TOK_STAR, dup_range("*", 1), line, start_p);
        case '/': return make_token_safe(l, TOK_SLASH, dup_range("/", 1), line, start_p);
        case '%': return make_token_safe(l, TOK_MOD, dup_range("%", 1), line, start_p);
        case '(': return make_token_safe(l, TOK_LPAREN, dup_range("(", 1), line, start_p);
        case ')': return make_token_safe(l, TOK_RPAREN, dup_range(")", 1), line, start_p);
        case '[': return make_token_safe(l, TOK_LBRACKET, dup_range("[", 1), line, start_p);
        case ']': return make_token_safe(l, TOK_RBRACKET, dup_range("]", 1), line, start_p);
        case '{': return make_token_safe(l, TOK_LBRACE, dup_range("{", 1), line, start_p);
        case '}': return make_token_safe(l, TOK_RBRACE, dup_range("}", 1), line, start_p);
        case '.': return make_token_safe(l, TOK_DOT, dup_range(".", 1), line, start_p);
        case ':': return make_token_safe(l, TOK_COLON, dup_range(":", 1), line, start_p);
        case ',': return make_token_safe(l, TOK_COMMA, dup_range(",", 1), line, start_p);
        default:  return make_token_safe(l, TOK_UNKNOWN, dup_range(&c, 1), line, start_p);
    }
}

/* --- BYTECODE CHUNK & REFERENCE-COUNTED CACHE --- */
static AgamChunk *agam_chunk_new(const char *filename) {
    AgamChunk *ch = (AgamChunk *)calloc(1, sizeof(AgamChunk));
    if (!ch) return NULL;
    ch->ref_count = 1;
    snprintf(ch->filename, sizeof(ch->filename), "%s", filename ? filename : "script.agam");
    return ch;
}

void agam_chunk_free(AgamChunk *ch) {
    int i;
    if (!ch) return;
    for (i = 0; i < ch->str_count; i++) free(ch->str_consts[i]);
    free(ch->str_consts);
    free(ch->num_consts);
    free(ch->i64_consts);
    free(ch->code);
    free(ch);
}

void agam_chunk_retain(AgamChunk *ch) {
    if (ch) agam_atomic_inc32(&ch->ref_count);
}

void agam_chunk_release(AgamChunk *ch) {
    if (!ch) return;
    if (agam_atomic_dec32(&ch->ref_count) == 0) {
        agam_chunk_free(ch);
    }
}

static int chunk_add_str(AgamChunk *ch, const char *s) {
    int i;
    char *copy;
    if (!s) s = "";
    for (i = 0; i < ch->str_count; i++) {
        if (strcmp(ch->str_consts[i], s) == 0) return i;
    }
    if (ch->str_count >= ch->str_cap) {
        int ncap = (ch->str_cap == 0) ? 32 : ch->str_cap * 2;
        char **arr = (char **)realloc(ch->str_consts, sizeof(char *) * (size_t)ncap);
        if (!arr) return -1;
        ch->str_consts = arr;
        ch->str_cap = ncap;
    }
    copy = dup_range(s, (int)strlen(s));
    if (!copy) return -1;
    ch->str_consts[ch->str_count] = copy;
    return ch->str_count++;
}

static int chunk_add_num(AgamChunk *ch, double d) {
    if (ch->num_count >= ch->num_cap) {
        int ncap = (ch->num_cap == 0) ? 32 : ch->num_cap * 2;
        double *arr = (double *)realloc(ch->num_consts, sizeof(double) * (size_t)ncap);
        if (!arr) return -1;
        ch->num_consts = arr;
        ch->num_cap = ncap;
    }
    ch->num_consts[ch->num_count] = d;
    return ch->num_count++;
}

static int chunk_add_i64(AgamChunk *ch, long long v) {
    if (ch->i64_count >= ch->i64_cap) {
        int ncap = (ch->i64_cap == 0) ? 16 : ch->i64_cap * 2;
        long long *arr = (long long *)realloc(ch->i64_consts, sizeof(long long) * (size_t)ncap);
        if (!arr) return -1;
        ch->i64_consts = arr;
        ch->i64_cap = ncap;
    }
    ch->i64_consts[ch->i64_count] = v;
    return ch->i64_count++;
}

static int chunk_emit(AgamChunk *ch, AgamOpcode op, int a, int b, int line) {
    int idx;
    if (ch->code_len >= ch->code_cap) {
        int ncap = (ch->code_cap == 0) ? 128 : ch->code_cap * 2;
        AgamInst *arr = (AgamInst *)realloc(ch->code, sizeof(AgamInst) * (size_t)ncap);
        if (!arr) return -1;
        ch->code = arr;
        ch->code_cap = ncap;
    }
    idx = ch->code_len++;
    ch->code[idx].op = op;
    ch->code[idx].a = a;
    ch->code[idx].b = b;
    ch->code[idx].line = line;
    return idx;
}

static void chunk_patch_jmp(AgamChunk *ch, int inst_idx, int target_ip) {
    if (inst_idx >= 0 && inst_idx < ch->code_len) {
        ch->code[inst_idx].a = target_ip;
    }
}

#define AGAM_MAX_LOOP_DEPTH 32
typedef struct {
    int continue_target;
    int break_patches[64];
    int break_count;
    int continue_patches[64];
    int continue_patch_count;
} LoopContext;

typedef struct {
    AgamContext *ctx;
    AgamChunk *ch;
    Lexer lex;
    Token cur;
    int err;
    LoopContext loops[AGAM_MAX_LOOP_DEPTH];
    int loop_depth;
    int kedalaman;              /* pengaman rekursi parser */
    int dalam_kurung;           /* > 0: baris baru diabaikan */
    AgamTokenType penutup;      /* token yang mengakhiri blok terakhir */
    AgamTokenType penutup_kata; /* kata setelah "end", bila ada */
} Compiler;

/* Hanya aktif saat --check. Saat dijalankan, parser tetap longgar seperti sebelumnya. */
static void salah(Compiler *c, int line, const char *msg) {
    if (!c->ctx || !c->ctx->check_ketat || (line <= 0 && c->ctx->check_msg[0])) return;
    /* parsing diteruskan supaya beberapa kesalahan terlapor sekaligus (satu per baris) */
    {
        char tanda[32];
        size_t n = strlen(c->ctx->check_msg);
        snprintf(tanda, sizeof(tanda), "baris %d:", line);
        if (strstr(c->ctx->check_msg, tanda) || n + 160 >= sizeof(c->ctx->check_msg)) return;
        snprintf(c->ctx->check_msg + n, sizeof(c->ctx->check_msg) - n, "%s%s %s", n ? "\n  " : "", tanda, msg);
    }
}

static void wajib_blok_tutup(Compiler *c, AgamTokenType kata, int boleh_next, int line, const char *msg) {
    if (c->err) return;
    if (boleh_next && c->penutup == TOK_NEXT) return;
    if (c->penutup != TOK_END || (c->penutup_kata != TOK_EOF && c->penutup_kata != kata))
        salah(c, line, msg);
    c->penutup = TOK_EOF; /* "end" ini sudah terpakai oleh bloknya */
}

static void comp_next(Compiler *c) {
    if (c->cur.type == TOK_LPAREN || c->cur.type == TOK_LBRACKET || c->cur.type == TOK_LBRACE) c->dalam_kurung++;
    else if ((c->cur.type == TOK_RPAREN || c->cur.type == TOK_RBRACKET || c->cur.type == TOK_RBRACE) && c->dalam_kurung > 0) c->dalam_kurung--;
    do {
        free_token(&c->cur);
        c->cur = next_token(&c->lex);
    } while (c->dalam_kurung > 0 && c->cur.type == TOK_NEWLINE);
    if (c->cur.type == TOK_ERR_OOM || c->lex.oom) {
        c->err = 1;
    } else if (c->cur.type == TOK_UNKNOWN) {
        salah(c, c->cur.line, strcmp(c->cur.text, "UNCLOSED_STR") == 0
              ? "string tidak ditutup dengan tanda kutip" : "karakter tidak dikenal");
    }
}

static void harus(Compiler *c, AgamTokenType t, const char *msg) {
    if (c->cur.type == t) comp_next(c);
    else salah(c, c->cur.line, msg);
}

static void comp_expr(Compiler *c);
static void comp_stmt_list(Compiler *c, int stop_on_else, int stop_on_next, int *saw_else);

/* Setelah titik, kata apa pun (termasuk kata kunci seperti "teks" atau "json") adalah nama key. */
static int adalah_nama_key(Token t) {
    if (t.type == TOK_STR_LIT) return 1;
    if (t.type == TOK_EOF || !t.text) return 0;
    return isalpha((unsigned char)t.text[0]) || t.text[0] == '_';
}

static void comp_postfix(Compiler *c) {
    while (!c->err) {
        if (c->cur.type == TOK_LBRACKET) {
            int ln = c->cur.line;
            comp_next(c);
            comp_expr(c);
            harus(c, TOK_RBRACKET, "kurang tanda ]");
            if (chunk_emit(c->ch, OP_INDEX_GET, 0, 0, ln) < 0) c->err = 1;
        } else if (c->cur.type == TOK_DOT) {
            int ln = c->cur.line;
            int kidx = 0;
            comp_next(c);
            if (adalah_nama_key(c->cur)) {
                kidx = chunk_add_str(c->ch, c->cur.text);
                if (kidx < 0) c->err = 1;
                comp_next(c);
            }
            if (chunk_emit(c->ch, OP_LOAD_STR, kidx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_INDEX_GET, 0, 0, ln) < 0) c->err = 1;
        } else {
            break;
        }
    }
}

#define AGAM_MAKS_SARANG 200

/* Sarang terlalu dalam akan menghabiskan stack C. Hentikan kompilasi dengan pesan. */
static int terlalu_dalam(Compiler *c) {
    if (c->kedalaman < AGAM_MAKS_SARANG) return 0;
    salah(c, c->cur.line, "kurung atau blok bersarang terlalu dalam");
    c->err = 1;
    free_token(&c->cur);
    memset(&c->cur, 0, sizeof(c->cur));
    c->cur.type = TOK_EOF; /* semua loop parser berhenti */
    return 1;
}

static void comp_primary_isi(Compiler *c);
static void comp_primary(Compiler *c) {
    if (terlalu_dalam(c)) return;
    c->kedalaman++;
    comp_primary_isi(c);
    c->kedalaman--;
}

static void comp_primary_isi(Compiler *c) {
    Token t = c->cur;
    int ln = t.line;

    if (c->err) return;

    if (t.type == TOK_INT_LIT) {
        long long lv;
        int range_err;
        errno = 0;
        lv = strtoll(t.text, NULL, 10);
        range_err = (errno == ERANGE);
        if (range_err) {
            /* di luar rentang 64-bit: jadikan float agar nilainya tidak rusak */
            int nidx = chunk_add_num(c->ch, atof(t.text));
            if (nidx < 0) c->err = 1;
            comp_next(c);
            if (chunk_emit(c->ch, OP_LOAD_FLOAT, nidx, 0, ln) < 0) c->err = 1;
        } else if (lv > 2147483647LL || lv < -2147483647LL - 1) {
            int iidx = chunk_add_i64(c->ch, lv);
            if (iidx < 0) c->err = 1;
            comp_next(c);
            if (chunk_emit(c->ch, OP_LOAD_INT64, iidx, 0, ln) < 0) c->err = 1;
        } else {
            comp_next(c);
            if (chunk_emit(c->ch, OP_LOAD_INT, (int)lv, 0, ln) < 0) c->err = 1;
        }
        comp_postfix(c);
        return;
    }
    if (t.type == TOK_FLOAT_LIT) {
        int nidx = chunk_add_num(c->ch, atof(t.text));
        if (nidx < 0) c->err = 1;
        comp_next(c);
        if (chunk_emit(c->ch, OP_LOAD_FLOAT, nidx, 0, ln) < 0) c->err = 1;
        comp_postfix(c);
        return;
    }
    if (t.type == TOK_STR_LIT) {
        int sidx = chunk_add_str(c->ch, t.text);
        if (sidx < 0) c->err = 1;
        comp_next(c);
        if (chunk_emit(c->ch, OP_LOAD_STR, sidx, 0, ln) < 0) c->err = 1;
        comp_postfix(c);
        return;
    }
    if (t.type == TOK_MINUS) {
        comp_next(c);
        comp_primary(c);
        if (chunk_emit(c->ch, OP_NEG, 0, 0, ln) < 0) c->err = 1;
        return;
    }
    if (t.type == TOK_BUKAN) {
        comp_next(c);
        comp_primary(c);
        if (chunk_emit(c->ch, OP_NOT, 0, 0, ln) < 0) c->err = 1;
        return;
    }
    if (t.type == TOK_LPAREN) {
        comp_next(c);
        comp_expr(c);
        harus(c, TOK_RPAREN, "kurang tanda )");
        comp_postfix(c);
        return;
    }
    if (t.type == TOK_LBRACKET) {
        comp_next(c);
        if (chunk_emit(c->ch, OP_NEW_LIST, 0, 0, ln) < 0) c->err = 1;
        while (!c->err && c->cur.type != TOK_RBRACKET && c->cur.type != TOK_EOF) {
            comp_expr(c);
            if (chunk_emit(c->ch, OP_LIST_PUSH, 0, 0, ln) < 0) c->err = 1;
            if (c->cur.type == TOK_COMMA) comp_next(c);
            else break;
        }
        harus(c, TOK_RBRACKET, "kurang tanda ]");
        comp_postfix(c);
        return;
    }
    if (t.type == TOK_LBRACE) {
        comp_next(c);
        if (chunk_emit(c->ch, OP_NEW_MAP, 0, 0, ln) < 0) c->err = 1;
        while (!c->err && c->cur.type != TOK_RBRACE && c->cur.type != TOK_EOF) {
            char key_tmp[128] = "";
            int kidx;
            if (c->cur.type == TOK_STR_LIT || c->cur.type == TOK_IDENT) {
                snprintf(key_tmp, sizeof(key_tmp), "%s", c->cur.text);
                comp_next(c);
            }
            if (c->cur.type == TOK_COLON) comp_next(c);
            comp_expr(c);
            kidx = chunk_add_str(c->ch, key_tmp);
            if (kidx < 0 || chunk_emit(c->ch, OP_MAP_SET, kidx, 0, ln) < 0) c->err = 1;
            if (c->cur.type == TOK_COMMA) comp_next(c);
            else break;
        }
        harus(c, TOK_RBRACE, "kurang tanda }");
        comp_postfix(c);
        return;
    }
    if (t.type == TOK_IDENT) {
        char name[128];
        int sidx;
        snprintf(name, sizeof(name), "%s", t.text);
        comp_next(c);

        if (agam_stricmp(name, "true") == 0) {
            if (chunk_emit(c->ch, OP_LOAD_INT, 1, 0, ln) < 0) c->err = 1;
            comp_postfix(c);
            return;
        }
        if (agam_stricmp(name, "false") == 0) {
            if (chunk_emit(c->ch, OP_LOAD_INT, 0, 0, ln) < 0) c->err = 1;
            comp_postfix(c);
            return;
        }
        if (agam_stricmp(name, "null") == 0) {
            if (chunk_emit(c->ch, OP_LOAD_NIL, 0, 0, ln) < 0) c->err = 1;
            comp_postfix(c);
            return;
        }

        if (agam_stricmp(name, "db_baris") == 0 && c->cur.type == TOK_LPAREN) {
            char qn[64] = "";
            int qidx;
            comp_next(c);
            if (c->cur.type == TOK_STR_LIT) {
                snprintf(qn, sizeof(qn), "%s", c->cur.text);
                comp_next(c);
            }
            harus(c, TOK_RPAREN, "kurang tanda )");
            qidx = chunk_add_str(c->ch, qn);
            if (qidx < 0 || chunk_emit(c->ch, OP_DB_BARIS, qidx, 0, ln) < 0) c->err = 1;
            return;
        }

        if (c->cur.type == TOK_LPAREN) {
            int argc = 0;
            int fn_name_idx = chunk_add_str(c->ch, name);
            if (fn_name_idx < 0) c->err = 1;
            comp_next(c);
            while (!c->err && c->cur.type != TOK_RPAREN && c->cur.type != TOK_EOF) {
                comp_expr(c);
                argc++;
                if (c->cur.type == TOK_COMMA) comp_next(c);
                else break;
            }
            harus(c, TOK_RPAREN, "kurang tanda )");
            if (chunk_emit(c->ch, OP_CALL_FUNC, fn_name_idx, argc, ln) < 0) c->err = 1;
            comp_postfix(c);
            return;
        }

        sidx = chunk_add_str(c->ch, name);
        if (sidx < 0 || chunk_emit(c->ch, OP_LOAD_VAR, sidx, 0, ln) < 0) c->err = 1;
        comp_postfix(c);
        return;
    }

    salah(c, ln, "ekspresi tidak lengkap");
    if (chunk_emit(c->ch, OP_LOAD_NIL, 0, 0, ln) < 0) c->err = 1;
}

static void comp_mul(Compiler *c) {
    comp_primary(c);
    while (!c->err && (c->cur.type == TOK_STAR || c->cur.type == TOK_SLASH || c->cur.type == TOK_MOD)) {
        AgamTokenType op = c->cur.type;
        int ln = c->cur.line;
        comp_next(c);
        comp_primary(c);
        if (op == TOK_STAR) { if (chunk_emit(c->ch, OP_MUL, 0, 0, ln) < 0) c->err = 1; }
        else if (op == TOK_SLASH) { if (chunk_emit(c->ch, OP_DIV, 0, 0, ln) < 0) c->err = 1; }
        else { if (chunk_emit(c->ch, OP_MOD, 0, 0, ln) < 0) c->err = 1; }
    }
}

static void comp_add(Compiler *c) {
    comp_mul(c);
    while (!c->err && (c->cur.type == TOK_PLUS || c->cur.type == TOK_MINUS)) {
        AgamTokenType op = c->cur.type;
        int ln = c->cur.line;
        comp_next(c);
        comp_mul(c);
        if (chunk_emit(c->ch, (op == TOK_PLUS) ? OP_ADD : OP_SUB, 0, 0, ln) < 0) c->err = 1;
    }
}

static void comp_cmp(Compiler *c) {
    comp_add(c);
    while (!c->err && (c->cur.type == TOK_EQ || c->cur.type == TOK_NEQ ||
           c->cur.type == TOK_GT || c->cur.type == TOK_GTE ||
           c->cur.type == TOK_LT || c->cur.type == TOK_LTE)) {
        AgamTokenType op = c->cur.type;
        int ln = c->cur.line;
        comp_next(c);
        comp_add(c);
        if (op == TOK_EQ) { if (chunk_emit(c->ch, OP_CMP_EQ, 0, 0, ln) < 0) c->err = 1; }
        else if (op == TOK_NEQ) { if (chunk_emit(c->ch, OP_CMP_NEQ, 0, 0, ln) < 0) c->err = 1; }
        else if (op == TOK_GT) { if (chunk_emit(c->ch, OP_CMP_GT, 0, 0, ln) < 0) c->err = 1; }
        else if (op == TOK_GTE) { if (chunk_emit(c->ch, OP_CMP_GTE, 0, 0, ln) < 0) c->err = 1; }
        else if (op == TOK_LT) { if (chunk_emit(c->ch, OP_CMP_LT, 0, 0, ln) < 0) c->err = 1; }
        else { if (chunk_emit(c->ch, OP_CMP_LTE, 0, 0, ln) < 0) c->err = 1; }
    }
}

static void comp_and(Compiler *c) {
    comp_cmp(c);
    while (!c->err && c->cur.type == TOK_DAN) {
        int ln = c->cur.line;
        int jmp_end;
        comp_next(c);
        jmp_end = chunk_emit(c->ch, OP_JMP_IF_FALSE, 0, 1, ln);
        if (jmp_end < 0) c->err = 1;
        comp_cmp(c);
        chunk_patch_jmp(c->ch, jmp_end, c->ch->code_len);
    }
}

static void comp_or(Compiler *c) {
    comp_and(c);
    while (!c->err && c->cur.type == TOK_ATAU) {
        int ln = c->cur.line;
        int jmp_end;
        comp_next(c);
        jmp_end = chunk_emit(c->ch, OP_JMP_IF_TRUE, 0, 1, ln);
        if (jmp_end < 0) c->err = 1;
        comp_and(c);
        chunk_patch_jmp(c->ch, jmp_end, c->ch->code_len);
    }
}

static void comp_expr(Compiler *c) {
    comp_or(c);
}

static void comp_stmt_list_isi(Compiler *c, int stop_on_else, int stop_on_next, int *saw_else);
static void comp_stmt_list(Compiler *c, int stop_on_else, int stop_on_next, int *saw_else) {
    if (saw_else) *saw_else = 0;
    if (terlalu_dalam(c)) return;
    c->kedalaman++;
    comp_stmt_list_isi(c, stop_on_else, stop_on_next, saw_else);
    c->kedalaman--;
}

static void comp_stmt_list_isi(Compiler *c, int stop_on_else, int stop_on_next, int *saw_else) {
    if (saw_else) *saw_else = 0;
    c->penutup = TOK_EOF;
    while (!c->err && c->cur.type != TOK_EOF) {
        Token tok = c->cur;
        int ln = tok.line;

        if (tok.type == TOK_NEWLINE) {
            comp_next(c);
            continue;
        }
        if (stop_on_else && tok.type == TOK_ELSEIF) {
            if (saw_else) *saw_else = 2;
            comp_next(c);
            break;
        }
        if (stop_on_else && tok.type == TOK_ELSE) {
            if (saw_else) *saw_else = 1;
            comp_next(c);
            break;
        }
        if (tok.type == TOK_END) {
            AgamTokenType kata = TOK_EOF;
            comp_next(c);
            if (c->cur.type == TOK_IF || c->cur.type == TOK_WHILE || c->cur.type == TOK_FOR || c->cur.type == TOK_FUNGSI) {
                kata = c->cur.type;
                comp_next(c);
            }
            c->penutup = TOK_END;
            c->penutup_kata = kata;
            break;
        }
        if (stop_on_next && tok.type == TOK_NEXT) {
            comp_next(c);
            if (c->cur.type == TOK_IDENT) comp_next(c);
            c->penutup = TOK_NEXT;
            break;
        }

        if (tok.type == TOK_FUNGSI) {
            AgamBcFunc fn;
            int jmp_over;
            memset(&fn, 0, sizeof(fn));
            fn.line = ln;
            comp_next(c);
            if (c->cur.type == TOK_IDENT) {
                snprintf(fn.name, sizeof(fn.name), "%s", c->cur.text);
                comp_next(c);
            }
            if (c->cur.type == TOK_LPAREN) {
                comp_next(c);
                while (!c->err && c->cur.type != TOK_RPAREN && c->cur.type != TOK_EOF && fn.param_count < 12) {
                    if (c->cur.type == TOK_IDENT) {
                        snprintf(fn.params[fn.param_count++], 64, "%s", c->cur.text);
                        comp_next(c);
                    }
                    if (c->cur.type == TOK_COMMA) comp_next(c);
                    else break;
                }
                harus(c, TOK_RPAREN, "kurang tanda )");
            }
            jmp_over = chunk_emit(c->ch, OP_JMP, 0, 0, ln);
            fn.entry_ip = c->ch->code_len;
            comp_stmt_list(c, 0, 0, NULL);
            wajib_blok_tutup(c, TOK_FUNGSI, 0, ln, "blok fungsi tidak ditutup dengan 'end'");
            if (chunk_emit(c->ch, OP_RET, 0, 0, ln) < 0) c->err = 1;
            chunk_patch_jmp(c->ch, jmp_over, c->ch->code_len);
            if (c->ch->func_count < 64 && fn.name[0] != '\0') {
                c->ch->funcs[c->ch->func_count++] = fn;
            }
            continue;
        }

        if (tok.type == TOK_KEMBALI) {
            comp_next(c);
            if (c->cur.type != TOK_NEWLINE && c->cur.type != TOK_EOF) {
                comp_expr(c);
            } else {
                if (chunk_emit(c->ch, OP_LOAD_INT, 0, 0, ln) < 0) c->err = 1;
            }
            if (chunk_emit(c->ch, OP_RET, 0, 0, ln) < 0) c->err = 1;
            continue;
        }

        /* "int n = 4" tanpa var: kata tipe dilewati, sisanya penugasan biasa (seperti saat dijalankan) */
        if (tok.type == TOK_TYPE_INT || tok.type == TOK_TYPE_FLOAT || tok.type == TOK_TYPE_STRING) {
            comp_next(c);
            if (c->cur.type != TOK_IDENT) salah(c, ln, "nama variabel tidak ada");
            continue;
        }

        if (tok.type == TOK_VAR || tok.type == TOK_LET) {
            int is_mut = (tok.type == TOK_VAR) ? 1 : 0;
            char vname[128] = "";
            int max_len = 65535;
            int vidx;
            comp_next(c);

            if (c->cur.type == TOK_TYPE_INT || c->cur.type == TOK_TYPE_FLOAT || c->cur.type == TOK_TYPE_STRING) {
                comp_next(c);
                if (c->cur.type == TOK_IDENT) {
                    snprintf(vname, sizeof(vname), "%s", c->cur.text);
                    comp_next(c);
                }
            } else if (c->cur.type == TOK_IDENT) {
                snprintf(vname, sizeof(vname), "%s", c->cur.text);
                comp_next(c);
                if (c->cur.type == TOK_AS) {
                    comp_next(c);
                    if (c->cur.type == TOK_TYPE_INT || c->cur.type == TOK_TYPE_FLOAT || c->cur.type == TOK_TYPE_STRING) {
                        comp_next(c);
                    }
                }
            }

            if (!vname[0]) salah(c, ln, "nama variabel tidak sah (kata kunci seperti 'teks' tidak bisa dipakai)");
            if (c->cur.type == TOK_MAKS) {
                comp_next(c);
                if (c->cur.type == TOK_INT_LIT) {
                    max_len = atoi(c->cur.text);
                    if (max_len > 65535) max_len = 65535;
                    comp_next(c);
                }
            }

            if (c->cur.type == TOK_ASSIGN) {
                comp_next(c);
                comp_expr(c);
            } else {
                if (chunk_emit(c->ch, OP_LOAD_NIL, 0, 0, ln) < 0) c->err = 1;
            }
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_STORE_VAR, vidx, (is_mut ? 1 : 0) | 2 | ((max_len & 0xFFFF) << 8), ln) < 0) c->err = 1;
            continue;
        }

        if (tok.type == TOK_BREAK) {
            comp_next(c);
            if (c->loop_depth > 0) {
                LoopContext *lc = &c->loops[c->loop_depth - 1];
                int bp = chunk_emit(c->ch, OP_JMP, 0, 0, ln);
                if (bp < 0) c->err = 1;
                else if (lc->break_count < 64) lc->break_patches[lc->break_count++] = bp;
            }
            continue;
        }

        if (tok.type == TOK_CONTINUE) {
            comp_next(c);
            if (c->loop_depth > 0) {
                LoopContext *lc = &c->loops[c->loop_depth - 1];
                int cp = chunk_emit(c->ch, OP_JMP, 0, 0, ln);
                if (cp < 0) c->err = 1;
                else if (lc->continue_patch_count < 64) lc->continue_patches[lc->continue_patch_count++] = cp;
            }
            continue;
        }

        if (tok.type == TOK_IF) {
            int end_patches[64];
            int end_count = 0;
            int jmp_false, branch_mode = 0;
            comp_next(c);
            comp_expr(c);
            if (c->cur.type == TOK_THEN) comp_next(c);
            jmp_false = chunk_emit(c->ch, OP_JMP_IF_FALSE, 0, 0, ln);
            comp_stmt_list(c, 1, stop_on_next, &branch_mode);

            while (!c->err && branch_mode == 2) {
                int eln = c->cur.line;
                if (end_count < 64) {
                    end_patches[end_count++] = chunk_emit(c->ch, OP_JMP, 0, 0, eln);
                }
                chunk_patch_jmp(c->ch, jmp_false, c->ch->code_len);
                comp_expr(c);
                if (c->cur.type == TOK_THEN) comp_next(c);
                jmp_false = chunk_emit(c->ch, OP_JMP_IF_FALSE, 0, 0, eln);
                comp_stmt_list(c, 1, stop_on_next, &branch_mode);
            }

            if (branch_mode == 1) {
                if (end_count < 64) {
                    end_patches[end_count++] = chunk_emit(c->ch, OP_JMP, 0, 0, ln);
                }
                chunk_patch_jmp(c->ch, jmp_false, c->ch->code_len);
                comp_stmt_list(c, 0, stop_on_next, NULL);
                wajib_blok_tutup(c, TOK_IF, 0, ln, "blok if/jika tidak ditutup dengan 'end'");
            } else {
                wajib_blok_tutup(c, TOK_IF, 0, ln, "blok if/jika tidak ditutup dengan 'end'");
                chunk_patch_jmp(c->ch, jmp_false, c->ch->code_len);
            }

            {
                int k;
                for (k = 0; k < end_count; k++) {
                    chunk_patch_jmp(c->ch, end_patches[k], c->ch->code_len);
                }
            }
            continue;
        }

        if (tok.type == TOK_WHILE) {
            int loop_start = c->ch->code_len;
            int jmp_exit, k;
            LoopContext *lc = NULL;
            if (c->loop_depth < AGAM_MAX_LOOP_DEPTH) {
                lc = &c->loops[c->loop_depth++];
                memset(lc, 0, sizeof(*lc));
                lc->continue_target = loop_start;
            }
            comp_next(c);
            comp_expr(c);
            if (c->cur.type == TOK_DO || c->cur.type == TOK_THEN) comp_next(c);
            jmp_exit = chunk_emit(c->ch, OP_JMP_IF_FALSE, 0, 0, ln);
            comp_stmt_list(c, 0, 1, NULL);
            wajib_blok_tutup(c, TOK_WHILE, 1, ln, "blok selama/while tidak ditutup dengan 'end'");
            if (chunk_emit(c->ch, OP_JMP, loop_start, 0, ln) < 0) c->err = 1;
            chunk_patch_jmp(c->ch, jmp_exit, c->ch->code_len);
            if (lc) {
                for (k = 0; k < lc->break_count; k++) chunk_patch_jmp(c->ch, lc->break_patches[k], c->ch->code_len);
                for (k = 0; k < lc->continue_patch_count; k++) chunk_patch_jmp(c->ch, lc->continue_patches[k], loop_start);
                c->loop_depth--;
            }
            continue;
        }

        if (tok.type == TOK_FOR) {
            char ivar[128] = "";
            char lim_var[160], step_var[160];
            int vidx, lim_idx, step_idx;
            int init_ip, step_ip, jmp_neg_cond, jmp_body, jmp_exit, k;
            LoopContext *lc = NULL;

            comp_next(c);
            if (c->cur.type == TOK_IDENT) {
                snprintf(ivar, sizeof(ivar), "%s", c->cur.text);
                comp_next(c);
            }
            if (c->cur.type == TOK_ASSIGN) comp_next(c);
            vidx = chunk_add_str(c->ch, ivar);
            snprintf(lim_var, sizeof(lim_var), "__for_lim_%d", c->ch->code_len);
            snprintf(step_var, sizeof(step_var), "__for_step_%d", c->ch->code_len);
            lim_idx = chunk_add_str(c->ch, lim_var);
            step_idx = chunk_add_str(c->ch, step_var);
            if (vidx < 0 || lim_idx < 0 || step_idx < 0) c->err = 1;

            /* Evaluasi nilai awal */
            comp_expr(c);
            if (chunk_emit(c->ch, OP_STORE_VAR, vidx, 1 | 2 | (128 << 8), ln) < 0) c->err = 1;

            /* Evaluasi batas akhir (to) */
            if (c->cur.type == TOK_TO) comp_next(c);
            comp_expr(c);
            if (chunk_emit(c->ch, OP_STORE_VAR, lim_idx, 1 | 2 | (128 << 8), ln) < 0) c->err = 1;

            /* Evaluasi step opsional (default 1, mendukung step negatif misal step -1) */
            if (c->cur.type == TOK_STEP) {
                comp_next(c);
                comp_expr(c);
            } else {
                if (chunk_emit(c->ch, OP_LOAD_INT, 1, 0, ln) < 0) c->err = 1;
            }
            if (chunk_emit(c->ch, OP_STORE_VAR, step_idx, 1 | 2 | (128 << 8), ln) < 0) c->err = 1;

            if (c->loop_depth < AGAM_MAX_LOOP_DEPTH) {
                lc = &c->loops[c->loop_depth++];
                memset(lc, 0, sizeof(*lc));
            }

            /* Cek arah loop: step >= 0 -> i <= lim, step < 0 -> i >= lim */
            init_ip = c->ch->code_len;
            if (chunk_emit(c->ch, OP_LOAD_VAR, step_idx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_LOAD_INT, 0, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_CMP_GTE, 0, 0, ln) < 0) c->err = 1;
            jmp_neg_cond = chunk_emit(c->ch, OP_JMP_IF_FALSE, 0, 0, ln);

            if (chunk_emit(c->ch, OP_LOAD_VAR, vidx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_LOAD_VAR, lim_idx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_CMP_LTE, 0, 0, ln) < 0) c->err = 1;
            jmp_body = chunk_emit(c->ch, OP_JMP, 0, 0, ln);

            chunk_patch_jmp(c->ch, jmp_neg_cond, c->ch->code_len);
            if (chunk_emit(c->ch, OP_LOAD_VAR, vidx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_LOAD_VAR, lim_idx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_CMP_GTE, 0, 0, ln) < 0) c->err = 1;

            chunk_patch_jmp(c->ch, jmp_body, c->ch->code_len);
            jmp_exit = chunk_emit(c->ch, OP_JMP_IF_FALSE, 0, 0, ln);

            comp_stmt_list(c, 0, 1, NULL);
            wajib_blok_tutup(c, TOK_FOR, 1, ln, "blok for tidak ditutup dengan 'next'");

            step_ip = c->ch->code_len;
            if (chunk_emit(c->ch, OP_LOAD_VAR, vidx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_LOAD_VAR, step_idx, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_ADD, 0, 0, ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_STORE_VAR, vidx, 1 | (128 << 8), ln) < 0) c->err = 1;
            if (chunk_emit(c->ch, OP_JMP, init_ip, 0, ln) < 0) c->err = 1;
            chunk_patch_jmp(c->ch, jmp_exit, c->ch->code_len);

            if (lc) {
                for (k = 0; k < lc->break_count; k++) chunk_patch_jmp(c->ch, lc->break_patches[k], c->ch->code_len);
                for (k = 0; k < lc->continue_patch_count; k++) chunk_patch_jmp(c->ch, lc->continue_patches[k], step_ip);
                c->loop_depth--;
            }
            continue;
        }

        if (tok.type == TOK_RESPON) {
            int mode = 1;
            comp_next(c);
            if (c->cur.type == TOK_HTML) { mode = 1; comp_next(c); }
            else if (c->cur.type == TOK_JSON) { mode = 2; comp_next(c); }
            else if (c->cur.type == TOK_RAW) { mode = 3; comp_next(c); }
            comp_expr(c);
            if (chunk_emit(c->ch, OP_EMIT_RESPON, mode, 0, ln) < 0) c->err = 1;
            continue;
        }

        if (tok.type == TOK_DB_BUKA) {
            comp_next(c); comp_expr(c); if (chunk_emit(c->ch, OP_DB_BUKA, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_DB_JALAN) {
            comp_next(c); comp_expr(c); if (chunk_emit(c->ch, OP_DB_JALAN, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_DB_KUERI) {
            comp_next(c); comp_expr(c); comp_expr(c); if (chunk_emit(c->ch, OP_DB_KUERI, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_DB_AMBIL) {
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT || c->cur.type == TOK_STR_LIT) {
                snprintf(vname, sizeof(vname), "%s", c->cur.text);
                comp_next(c);
            }
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_DB_AMBIL, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_DB_TUTUP) {
            comp_next(c); if (chunk_emit(c->ch, OP_DB_TUTUP, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_AMBIL_QUERY || tok.type == TOK_AMBIL_POST) {
            int is_post = (tok.type == TOK_AMBIL_POST) ? 1 : 0;
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, is_post ? OP_AMBIL_POST : OP_AMBIL_QUERY, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_AMBIL_FILE) {
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_AMBIL_FILE, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_AMBIL_URL) {
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_AMBIL_URL, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_AMBIL_JSON) {
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_AMBIL_JSON, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_SIARKAN) {
            comp_next(c); comp_expr(c); comp_expr(c); if (chunk_emit(c->ch, OP_SIARKAN, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_SIARKAN_EVENT) {
            comp_next(c); comp_expr(c); comp_expr(c); comp_expr(c); if (chunk_emit(c->ch, OP_SIARKAN_EVENT, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_SISIPKAN) {
            comp_next(c); comp_expr(c); if (chunk_emit(c->ch, OP_SISIPKAN, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_ALIH_KE) {
            comp_next(c); comp_expr(c); if (chunk_emit(c->ch, OP_ALIH_KE, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_SET_COOKIE) {
            comp_next(c); comp_expr(c); comp_expr(c); if (chunk_emit(c->ch, OP_SET_COOKIE, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_HASH_PASS) {
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_HASH_PASS, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_SESSION_SET) {
            comp_next(c); comp_expr(c); comp_expr(c); if (chunk_emit(c->ch, OP_SESSION_SET, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_SESSION_GET) {
            char vname[128] = "";
            int vidx;
            comp_next(c); comp_expr(c);
            if (c->cur.type == TOK_KE) comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_SESSION_GET, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_SESSION_HAPUS) {
            comp_next(c); comp_expr(c); if (chunk_emit(c->ch, OP_SESSION_HAPUS, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_SESSION_CLEAR) {
            comp_next(c); if (chunk_emit(c->ch, OP_SESSION_CLEAR, 0, 0, ln) < 0) c->err = 1; continue;
        }
        if (tok.type == TOK_WAJIB) {
            char vname[128] = "";
            int vidx;
            comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            if (vidx < 0 || chunk_emit(c->ch, OP_WAJIB, vidx, 0, ln) < 0) c->err = 1;
            continue;
        }
        if (tok.type == TOK_RENTANG) {
            char vname[128] = "";
            int vidx, pidx;
            long long mn = 0, mx = 0;
            int neg;
            comp_next(c);
            if (c->cur.type == TOK_IDENT) { snprintf(vname, sizeof(vname), "%s", c->cur.text); comp_next(c); }
            neg = 0;
            if (c->cur.type == TOK_MINUS) { neg = 1; comp_next(c); }
            if (c->cur.type == TOK_INT_LIT) { mn = strtoll(c->cur.text, NULL, 10); if (neg) mn = -mn; comp_next(c); }
            neg = 0;
            if (c->cur.type == TOK_MINUS) { neg = 1; comp_next(c); }
            if (c->cur.type == TOK_INT_LIT) { mx = strtoll(c->cur.text, NULL, 10); if (neg) mx = -mx; comp_next(c); }
            else salah(c, ln, "nama variabel tujuan tidak ada");
            vidx = chunk_add_str(c->ch, vname);
            pidx = chunk_add_i64(c->ch, mn);
            if (pidx >= 0 && chunk_add_i64(c->ch, mx) < 0) pidx = -1;
            if (vidx < 0 || pidx < 0 || chunk_emit(c->ch, OP_RENTANG, vidx, pidx, ln) < 0) c->err = 1;
            continue;
        }

        if (tok.type == TOK_IDENT) {
            char name[128];
            snprintf(name, sizeof(name), "%s", tok.text);
            comp_next(c);

            if (c->cur.type == TOK_ASSIGN) {
                int vidx = chunk_add_str(c->ch, name);
                if (vidx < 0) c->err = 1;
                comp_next(c);
                comp_expr(c);
                if (chunk_emit(c->ch, OP_STORE_VAR, vidx, 1 | (65535 << 8), ln) < 0) c->err = 1;
                continue;
            }
            if (c->cur.type == TOK_LBRACKET) {
                int vidx = chunk_add_str(c->ch, name);
                if (vidx < 0 || chunk_emit(c->ch, OP_LOAD_VAR, vidx, 0, ln) < 0) c->err = 1;
                comp_next(c);
                comp_expr(c);
                harus(c, TOK_RBRACKET, "kurang tanda ]");
                if (c->cur.type == TOK_ASSIGN) {
                    comp_next(c);
                    comp_expr(c);
                    if (chunk_emit(c->ch, OP_INDEX_SET, 0, 0, ln) < 0) c->err = 1;
                }
                continue;
            }
            if (c->cur.type == TOK_DOT) {
                int vidx = chunk_add_str(c->ch, name);
                int kidx = 0;
                if (vidx < 0 || chunk_emit(c->ch, OP_LOAD_VAR, vidx, 0, ln) < 0) c->err = 1;
                comp_next(c);
                if (adalah_nama_key(c->cur)) {
                    kidx = chunk_add_str(c->ch, c->cur.text);
                    if (kidx < 0) c->err = 1;
                    comp_next(c);
                }
                if (chunk_emit(c->ch, OP_LOAD_STR, kidx, 0, ln) < 0) c->err = 1;
                if (c->cur.type == TOK_ASSIGN) {
                    comp_next(c);
                    comp_expr(c);
                    if (chunk_emit(c->ch, OP_INDEX_SET, 0, 0, ln) < 0) c->err = 1;
                }
                continue;
            }
            if (c->cur.type == TOK_LPAREN) {
                int argc = 0;
                int fn_idx = chunk_add_str(c->ch, name);
                if (fn_idx < 0) c->err = 1;
                comp_next(c);
                while (!c->err && c->cur.type != TOK_RPAREN && c->cur.type != TOK_EOF) {
                    comp_expr(c);
                    argc++;
                    if (c->cur.type == TOK_COMMA) comp_next(c);
                    else break;
                }
                harus(c, TOK_RPAREN, "kurang tanda )");
                if (chunk_emit(c->ch, OP_CALL_FUNC, fn_idx, argc, ln) < 0) c->err = 1;
                if (chunk_emit(c->ch, OP_STORE_VAR, chunk_add_str(c->ch, "_"), 1 | (64 << 8), ln) < 0) c->err = 1;
                continue;
            }
            salah(c, ln, c->cur.type == TOK_MAKS ? "deklarasi dengan 'maks' harus diawali var" : "perintah tidak dikenal");
            continue;
        }

        if (tok.type != TOK_DOT) salah(c, ln, "token tidak pada tempatnya"); /* "..." di contoh dibiarkan */
        comp_next(c);
    }
}

static const char *const g_fungsi_bawaan[] = {
    "acak",
    "ada_kunci",
    "akar",
    "ambil_file",
    "ambil_header",
    "ambil_konteks_rag",
    "analitik_penjualan",
    "cache_ambil",
    "cache_hapus",
    "cache_simpan",
    "analitik_rab_rap",
    "baca_ekor_log",
    "balik",
    "banding_aman",
    "batas_laju",
    "berhenti",
    "bersih_sql",
    "body_mentah",
    "buka_program",
    "bulatkan",
    "cari_db",
    "cari_indeks",
    "chatbot_lokal",
    "csrf_token",
    "daftar_db",
    "daftar_log",
    "db_jalan_param",
    "db_kueri_param",
    "db_semua_json",
    "db_transaksi_batal",
    "db_transaksi_mulai",
    "db_transaksi_simpan",
    "escape_json",
    "fp_kali_bagi",
    "fp_persen",
    "gabung",
    "ganti",
    "hapus_file_tgl",
    "hapus_indeks",
    "hapus_tugas",
    "header_http",
    "huruf_besar",
    "huruf_kecil",
    "ip_klien",
    "jalankan_program",
    "ke_float",
    "ke_int",
    "ke_json",
    "ke_string",
    "kirim_email_smtp",
    "kirim_json",
    "kunci_map",
    "metode_http",
    "mulai_tugas",
    "mutlak",
    "mysql_buka",
    "mysql_tutup",
    "pangkat",
    "panjang",
    "pecah",
    "potong",
    "rotasi_sesi",
    "selisih_hari_wib",
    "session_regenerasi",
    "siarkan_event",
    "sisip_indeks",
    "status_http",
    "status_tugas",
    "tambah",
    "tambah_bulan_wib",
    "tambah_hari_wib",
    "tambah_log",
    "tanya_llm",
    "tanya_llm_dual",
    "tgl_tz",
    "tgl_wib",
    "trim",
    "tulis_log",
    "tunggu_tugas",
    "urutkan",
    "uuid_acak",
    "validasi_csrf",
    "verifikasi_pass",
    "waktu_unix",
    "ws_kirim_event",
    "ws_siarkan",
    NULL
};

/* Khusus --check: variabel yang dibaca tetapi tidak pernah diisi di file ini (biasanya salah ketik). */
static void periksa_variabel(Compiler *c) {
    static const char *const bawaan[] = { "input_valid", "pesan_error", "csrf_token", "metode_http",
        "upload_ok", "uploaded_file", "uploaded_path", "upload_status", NULL };
    AgamChunk *ch = c->ch;
    int i, j;
    for (i = 0; i < ch->code_len; i++) {
        const char *nama;
        char msg[200];
        int ada = 0;
        if (ch->code[i].op != OP_LOAD_VAR) continue;
        nama = ch->str_consts[ch->code[i].a];
        for (j = 0; !ada && bawaan[j]; j++) ada = agam_stricmp(nama, bawaan[j]) == 0;
        for (j = 0; !ada && j < ch->func_count; j++) {
            int k;
            for (k = 0; !ada && k < ch->funcs[j].param_count; k++) ada = agam_stricmp(nama, ch->funcs[j].params[k]) == 0;
        }
        /* nama muncul di instruksi lain (penugasan, "ke nama", dst.) dianggap diisi */
        for (j = 0; !ada && j < ch->code_len; j++) {
            int a = ch->code[j].a, b = ch->code[j].b;
            int op = ch->code[j].op; /* hanya instruksi yang operandnya bisa berupa nama variabel tujuan */
            if (op != OP_STORE_VAR && op != OP_DB_AMBIL && op != OP_AMBIL_QUERY && op != OP_AMBIL_POST &&
                op != OP_AMBIL_FILE && op != OP_AMBIL_URL && op != OP_AMBIL_JSON && op != OP_HASH_PASS &&
                op != OP_SESSION_GET) continue;
            if (a >= 0 && a < ch->str_count && agam_stricmp(nama, ch->str_consts[a]) == 0) ada = 1;
            if (b >= 0 && b < ch->str_count && agam_stricmp(nama, ch->str_consts[b]) == 0) ada = 1;
        }
        if (ada) continue;
        snprintf(msg, sizeof(msg), "variabel '%.100s' tidak pernah diisi (salah ketik?)", nama);
        salah(c, ch->code[i].line, msg);
    }
}

static void periksa_akhir(Compiler *c) {
    int i, j, pakai_sisipan = 0;
    for (i = 0; i < c->ch->code_len; i++)
        if (c->ch->code[i].op == OP_SISIPKAN) pakai_sisipan = 1;
    if (c->penutup == TOK_END) salah(c, c->cur.line, "'end' berlebih");
    for (i = 0; !c->err && i < c->ch->code_len; i++) {
        const char *nama;
        char msg[200];
        /* fungsi/variabel bisa berasal dari file sisipan, jadi tidak bisa dipastikan di sini */
        if (pakai_sisipan || c->ctx->include_depth > 0) break;
        if (c->ch->code[i].op != OP_CALL_FUNC) continue;
        nama = c->ch->str_consts[c->ch->code[i].a];
        for (j = 0; g_fungsi_bawaan[j] && agam_stricmp(nama, g_fungsi_bawaan[j]) != 0; j++) {}
        if (g_fungsi_bawaan[j]) continue;
        for (j = 0; j < c->ch->func_count && agam_stricmp(nama, c->ch->funcs[j].name) != 0; j++) {}
        if (j < c->ch->func_count) continue;
        snprintf(msg, sizeof(msg), "fungsi tidak dikenal: %.120s", nama);
        salah(c, c->ch->code[i].line, msg);
    }
    if (c->ctx && c->ctx->check_ketat == 2 && !pakai_sisipan) periksa_variabel(c);
}

AgamChunk *compile_source_to_chunk(AgamContext *ctx, const char *filename, const char *src) {
    Compiler comp;
    AgamChunk *ch = agam_chunk_new(filename);
    if (!ch) return NULL;
    memset(&comp, 0, sizeof(comp));
    comp.ctx = ctx;
    comp.ch = ch;
    comp.err = 0;
    comp.lex.src = src;
    comp.lex.filename = filename;
    comp.lex.pos = 0;
    comp.lex.line = 1;
    comp.lex.oom = 0;
    comp.cur = next_token(&comp.lex);
    if (comp.cur.type == TOK_ERR_OOM || comp.lex.oom) {
        free_token(&comp.cur);
        agam_chunk_free(ch);
        return NULL;
    }
    comp_stmt_list(&comp, 0, 0, NULL);
    if (!comp.err) periksa_akhir(&comp);
    if (ctx && ctx->check_ketat && ctx->check_msg[0]) comp.err = 1;
    free_token(&comp.cur);
    if (comp.err || chunk_emit(ch, OP_HALT, 0, 0, 1) < 0) {
        agam_chunk_free(ch);
        return NULL;
    }
    return ch;
}

AgamChunk *get_cached_chunk(AgamContext *ctx, const char *full_path, const char *display_name, const char *proc_src) {
    uint64_t fsz = 0, fwt = 0;
    int have_attr = agam_file_sig(full_path, &fsz, &fwt);
    int i, free_slot = 0;
    AgamChunk *compiled = NULL;
    AgamChunk *evicted = NULL;

    agam_mutex_lock(&g_cache_lock);
    for (i = 0; i < AGAM_MAX_CACHE_FILES; i++) {
        if (g_script_cache[i].active && strcmp(g_script_cache[i].filename, full_path) == 0) {
            if (have_attr &&
                g_script_cache[i].file_size == fsz &&
                g_script_cache[i].last_write == fwt &&
                g_script_cache[i].ketat == ctx->check_ketat) {
                AgamChunk *hit = g_script_cache[i].chunk;
                agam_chunk_retain(hit);
                agam_mutex_unlock(&g_cache_lock);
                return hit;
            }
            evicted = g_script_cache[i].chunk;
            g_script_cache[i].chunk = NULL;
            g_script_cache[i].active = 0;
            free_slot = i;
            break;
        }
        if (!g_script_cache[i].active && !g_script_cache[free_slot].active) {
            free_slot = i;
        }
    }
    agam_mutex_unlock(&g_cache_lock);

    if (evicted) {
        agam_chunk_release(evicted);
        evicted = NULL;
    }

    compiled = compile_source_to_chunk(ctx, display_name, proc_src);
    if (!compiled) return NULL;

    agam_mutex_lock(&g_cache_lock);
    if (g_script_cache[free_slot].active && g_script_cache[free_slot].chunk) {
        evicted = g_script_cache[free_slot].chunk;
    }
    g_script_cache[free_slot].active = 1;
    snprintf(g_script_cache[free_slot].filename, sizeof(g_script_cache[free_slot].filename), "%s", full_path);
    g_script_cache[free_slot].file_size = fsz;
    g_script_cache[free_slot].last_write = fwt;
    g_script_cache[free_slot].ketat = ctx->check_ketat;
    g_script_cache[free_slot].chunk = compiled;
    agam_chunk_retain(compiled);
    agam_mutex_unlock(&g_cache_lock);

    if (evicted) {
        agam_chunk_release(evicted);
    }

    return compiled;
}

