#include "agam_iot_transpile.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef AGAM_IOT_MAX_LINES
#define AGAM_IOT_MAX_LINES 4096
#endif

#ifndef AGAM_IOT_MAX_ARGS
#define AGAM_IOT_MAX_ARGS 16
#endif

#ifndef AGAM_IOT_MAX_VARS
#define AGAM_IOT_MAX_VARS 512
#endif

typedef enum {
    IOT_NODE_EMPTY = 0,
    IOT_NODE_ASSIGN,
    IOT_NODE_CALL,
    IOT_NODE_IF,
    IOT_NODE_WHILE,
    IOT_NODE_RAW
} IotNodeKind;

typedef enum {
    IOT_VAL_UNKNOWN = 0,
    IOT_VAL_INT,
    IOT_VAL_FLOAT,
    IOT_VAL_STRING,
    IOT_VAL_BOOL
} IotValKind;

typedef struct IotStmt IotStmt;

struct IotStmt {
    IotNodeKind kind;
    int line_no;

    /* IOT_NODE_ASSIGN */
    char name[128];
    char expr[512];
    IotValKind val_kind;
    int is_pin_const;

    /* IOT_NODE_CALL */
    char callee[128];
    char args[AGAM_IOT_MAX_ARGS][256];
    IotValKind arg_kinds[AGAM_IOT_MAX_ARGS];
    int arg_count;

    /* IOT_NODE_IF / IOT_NODE_WHILE */
    char cond[512];
    IotStmt **then_stmts;
    int then_count;
    int then_cap;
    IotStmt **else_stmts;
    int else_count;
    int else_cap;
};

typedef struct {
    IotStmt **items;
    int count;
    int cap;
} IotStmtList;

typedef struct {
    char name[128];
    IotValKind kind;
    int is_pin_const;
    int has_init_expr;
    char init_expr[512];

    int defined_in_top;
    int defined_in_setup;
    int defined_in_loop;

    int used_in_top;
    int used_in_setup;
    int used_in_loop;

    int assigned_in_loop;
    int lifted_global;
    int emitted_in_func;
} IotVarSym;

typedef struct {
    IotVarSym syms[AGAM_IOT_MAX_VARS];
    int count;
    int uses_serial;
    int uses_string;
    int uses_http_post;
} IotSymTable;

typedef struct {
    char **lines;
    int *line_nos;
    int count;
    int pos;
} IotLineStream;

static void set_err(char *buf, size_t cap, const char *msg) {
    if (buf && cap > 0) {
        snprintf(buf, cap, "%s", msg ? msg : "error tidak diketahui");
    }
}

int agam_iot_is_cli_flag(const char *arg) {
    if (!arg) return 0;
    return strcmp(arg, "--ke-ino") == 0 ||
           strcmp(arg, "--iot-ino") == 0 ||
           strcmp(arg, "--transpile-ino") == 0;
}

int agam_iot_parse_target(const char *s, AgamIotTarget *out_target) {
    if (!s || !out_target) return 0;
    if (strcmp(s, "esp32") == 0 || strcmp(s, "ESP32") == 0) {
        *out_target = AGAM_IOT_TARGET_ESP32;
        return 1;
    }
    if (strcmp(s, "arduino") == 0 || strcmp(s, "uno") == 0 || strcmp(s, "ARDUINO") == 0) {
        *out_target = AGAM_IOT_TARGET_ARDUINO;
        return 1;
    }
    return 0;
}

static char *trim_copy(const char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) len--;
    char *out = (char *)malloc(len + 1);
    if (!out) return NULL;
    memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static int str_eq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int starts_with_ci(const char *s, const char *prefix) {
    size_t n = strlen(prefix);
    for (size_t i = 0; i < n; i++) {
        if (!s[i] || tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return 0;
    }
    return 1;
}

static void stmt_list_init(IotStmtList *list) {
    memset(list, 0, sizeof(*list));
}

static int stmt_list_push(IotStmtList *list, IotStmt *st) {
    if (list->count >= list->cap) {
        int ncap = list->cap ? list->cap * 2 : 32;
        IotStmt **grown = (IotStmt **)realloc(list->items, (size_t)ncap * sizeof(IotStmt *));
        if (!grown) return 0;
        list->items = grown;
        list->cap = ncap;
    }
    list->items[list->count++] = st;
    return 1;
}

static void stmt_free(IotStmt *st) {
    if (!st) return;
    for (int i = 0; i < st->then_count; i++) stmt_free(st->then_stmts[i]);
    free(st->then_stmts);
    for (int i = 0; i < st->else_count; i++) stmt_free(st->else_stmts[i]);
    free(st->else_stmts);
    free(st);
}

static void stmt_list_free(IotStmtList *list) {
    for (int i = 0; i < list->count; i++) stmt_free(list->items[i]);
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

static IotStmt *stmt_new(IotNodeKind kind, int line_no) {
    IotStmt *st = (IotStmt *)calloc(1, sizeof(IotStmt));
    if (st) {
        st->kind = kind;
        st->line_no = line_no;
    }
    return st;
}

static int stmt_add_then(IotStmt *parent, IotStmt *child) {
    if (parent->then_count >= parent->then_cap) {
        int ncap = parent->then_cap ? parent->then_cap * 2 : 16;
        IotStmt **grown = (IotStmt **)realloc(parent->then_stmts, (size_t)ncap * sizeof(IotStmt *));
        if (!grown) return 0;
        parent->then_stmts = grown;
        parent->then_cap = ncap;
    }
    parent->then_stmts[parent->then_count++] = child;
    return 1;
}

static int stmt_add_else(IotStmt *parent, IotStmt *child) {
    if (parent->else_count >= parent->else_cap) {
        int ncap = parent->else_cap ? parent->else_cap * 2 : 16;
        IotStmt **grown = (IotStmt **)realloc(parent->else_stmts, (size_t)ncap * sizeof(IotStmt *));
        if (!grown) return 0;
        parent->else_stmts = grown;
        parent->else_cap = ncap;
    }
    parent->else_stmts[parent->else_count++] = child;
    return 1;
}

static int is_arduino_const_ident(const char *tok) {
    return str_eq_ci(tok, "true") || str_eq_ci(tok, "false") ||
           str_eq_ci(tok, "HIGH") || str_eq_ci(tok, "LOW") ||
           str_eq_ci(tok, "INPUT") || str_eq_ci(tok, "OUTPUT") ||
           str_eq_ci(tok, "INPUT_PULLUP") || str_eq_ci(tok, "INPUT_PULLDOWN") ||
           str_eq_ci(tok, "analogRead");
}

static IotValKind infer_expr_kind(const char *expr) {
    char *t = trim_copy(expr);
    IotValKind k = IOT_VAL_UNKNOWN;
    if (!t || !t[0]) { free(t); return IOT_VAL_UNKNOWN; }

    if (t[0] == '"') {
        k = IOT_VAL_STRING;
    } else if (str_eq_ci(t, "benar") || str_eq_ci(t, "true") || str_eq_ci(t, "salah") || str_eq_ci(t, "false")) {
        k = IOT_VAL_BOOL;
    } else if (strchr(t, '"') != NULL) {
        k = IOT_VAL_STRING;
    } else if (starts_with_ci(t, "baca_analog") || starts_with_ci(t, "analogRead")) {
        k = IOT_VAL_INT;
    } else {
        int has_dot = 0, all_num = 1;
        size_t i = (t[0] == '-' || t[0] == '+') ? 1 : 0;
        if (i == strlen(t)) all_num = 0;
        for (; i < strlen(t); i++) {
            if (t[i] == '.') has_dot = 1;
            else if (!isdigit((unsigned char)t[i])) { all_num = 0; break; }
        }
        if (all_num) k = has_dot ? IOT_VAL_FLOAT : IOT_VAL_INT;
    }
    free(t);
    return k;
}

static void emit_kw_or_copy(const char *src, char *out, size_t cap, size_t *o_ptr, const char *kw, const char *repl) {
    size_t klen = strlen(kw);
    size_t o = *o_ptr;
    if (starts_with_ci(src, kw) && !isalnum((unsigned char)src[klen]) && src[klen] != '_') {
        o += (size_t)snprintf(out + o, cap - o, "%s", repl);
        *o_ptr = o;
    }
}

static void translate_expr_to_cpp(const char *src, char *out, size_t cap) {
    char *t = trim_copy(src);
    size_t o = 0;
    if (!out || cap == 0) { free(t); return; }
    out[0] = '\0';
    if (!t) return;

    for (size_t i = 0; t[i] && o + 24 < cap; ) {
        size_t prev = o;
        emit_kw_or_copy(t + i, out, cap, &o, "benar", "true");
        if (o != prev) { i += 5; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "salah", "false");
        if (o != prev) { i += 5; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "dan", "&&");
        if (o != prev) { i += 3; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "atau", "||");
        if (o != prev) { i += 4; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "nyala", "HIGH");
        if (o != prev) { i += 5; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "mati", "LOW");
        if (o != prev) { i += 4; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "keluaran", "OUTPUT");
        if (o != prev) { i += 8; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "masukan", "INPUT");
        if (o != prev) { i += 7; continue; }
        emit_kw_or_copy(t + i, out, cap, &o, "baca_analog", "analogRead");
        if (o != prev) { i += 11; continue; }

        if (t[i] == '"') {
            out[o++] = t[i++];
            while (t[i] && o + 4 < cap) {
                if (t[i] == '\\' && t[i + 1]) {
                    out[o++] = t[i++];
                    out[o++] = t[i++];
                    continue;
                }
                out[o++] = t[i];
                if (t[i] == '"') { i++; break; }
                i++;
            }
        } else {
            out[o++] = t[i++];
        }
    }
    out[o] = '\0';
    free(t);
}

static int is_block_end_line(const char *s) {
    return str_eq_ci(s, "akhir") || str_eq_ci(s, "end") || strcmp(s, "}") == 0;
}

static int is_else_line(const char *s) {
    return str_eq_ci(s, "lain") || str_eq_ci(s, "else");
}

static int parse_func_header(const char *line, char *name_out, size_t cap) {
    const char *p = line;
    if (starts_with_ci(p, "fungsi ")) p += 7;
    else if (starts_with_ci(p, "function ")) p += 9;
    else return 0;

    while (*p && isspace((unsigned char)*p)) p++;
    size_t i = 0;
    while (*p && (isalnum((unsigned char)*p) || *p == '_') && i + 1 < cap) {
        name_out[i++] = *p++;
    }
    name_out[i] = '\0';
    while (*p && isspace((unsigned char)*p)) p++;
    if (p[0] == '(' && p[1] == ')') return i > 0;
    return 0;
}

static void push_arg_trimmed(IotStmt *st, const char *raw) {
    char *arg_t = trim_copy(raw);
    if (!arg_t) return;
    if (arg_t[0] && st->arg_count < AGAM_IOT_MAX_ARGS) {
        translate_expr_to_cpp(arg_t, st->args[st->arg_count], sizeof(st->args[0]));
        st->arg_kinds[st->arg_count] = infer_expr_kind(arg_t);
        st->arg_count++;
    }
    free(arg_t);
}

static void parse_call_args_into(IotStmt *st, const char *p) {
    st->arg_count = 0;
    while (*p && isspace((unsigned char)*p)) p++;
    size_t len = strlen(p);
    char *inner = (char *)malloc(len + 1);
    if (!inner) return;
    memcpy(inner, p, len + 1);

    if (*inner == '(') {
        memmove(inner, inner + 1, strlen(inner));
        len = strlen(inner);
        while (len > 0 && isspace((unsigned char)inner[len - 1])) inner[--len] = '\0';
        if (len > 0 && inner[len - 1] == ')') inner[len - 1] = '\0';
    }

    int has_comma = 0;
    int in_q = 0, depth = 0;
    for (size_t i = 0; inner[i]; i++) {
        char ch = inner[i];
        if (ch == '"' && (i == 0 || inner[i - 1] != '\\')) in_q = !in_q;
        else if (!in_q) {
            if (ch == '(') depth++;
            else if (ch == ')') depth--;
            else if (ch == ',' && depth == 0) { has_comma = 1; break; }
        }
    }

    if (has_comma) {
        in_q = 0;
        depth = 0;
        size_t start = 0;
        for (size_t i = 0; i <= strlen(inner); i++) {
            char ch = inner[i];
            if (ch == '"' && (i == 0 || inner[i - 1] != '\\')) in_q = !in_q;
            else if (!in_q) {
                if (ch == '(') depth++;
                else if (ch == ')') depth--;
            }
            if ((ch == ',' && !in_q && depth == 0) || ch == '\0') {
                inner[i] = '\0';
                push_arg_trimmed(st, inner + start);
                start = i + 1;
            }
        }
    } else if (str_eq_ci(st->callee, "pinMode") ||
               str_eq_ci(st->callee, "digitalWrite") ||
               str_eq_ci(st->callee, "kirim_sensor")) {
        int max_args = str_eq_ci(st->callee, "kirim_sensor") ? 4 : 2;
        const char *s = inner;
        while (*s && st->arg_count < max_args) {
            while (*s && isspace((unsigned char)*s)) s++;
            if (!*s) break;
            const char *e = s;
            int d = 0, q = 0;
            while (*e) {
                if (*e == '"' && (e == s || e[-1] != '\\')) q = !q;
                else if (!q) {
                    if (*e == '(') d++;
                    else if (*e == ')' && d > 0) d--;
                    else if (isspace((unsigned char)*e) && d == 0) break;
                }
                e++;
            }
            size_t tok_len = (size_t)(e - s);
            char *tok = (char *)malloc(tok_len + 1);
            if (tok) {
                memcpy(tok, s, tok_len);
                tok[tok_len] = '\0';
                push_arg_trimmed(st, tok);
                free(tok);
            }
            s = e;
        }
    } else {
        push_arg_trimmed(st, inner);
    }

    free(inner);
}

static int match_call_prefix(const char *t, const char *kw, size_t *out_len) {
    size_t n = strlen(kw);
    if (starts_with_ci(t, kw) && (t[n] == '\0' || isspace((unsigned char)t[n]) || t[n] == '(')) {
        *out_len = n;
        return 1;
    }
    return 0;
}

static IotStmt *parse_statement_line(const char *line, int line_no) {
    char *t = trim_copy(line);
    if (!t || !t[0]) { free(t); return NULL; }

    {
        size_t n = 0;
        const char *canon = NULL;
        if (match_call_prefix(t, "cetak", &n)) canon = "cetak";
        else if (match_call_prefix(t, "pinMode", &n) || match_call_prefix(t, "mode_pin", &n)) canon = "pinMode";
        else if (match_call_prefix(t, "digitalWrite", &n) || match_call_prefix(t, "tulis_digital", &n)) canon = "digitalWrite";
        else if (match_call_prefix(t, "delay", &n) || match_call_prefix(t, "tunda", &n)) canon = "delay";
        else if (match_call_prefix(t, "analogRead", &n) || match_call_prefix(t, "baca_analog", &n)) canon = "analogRead";
        else if (match_call_prefix(t, "kirim_sensor", &n) || match_call_prefix(t, "post_sensor", &n)) canon = "kirim_sensor";

        if (canon) {
            IotStmt *st = stmt_new(IOT_NODE_CALL, line_no);
            if (!st) { free(t); return NULL; }
            snprintf(st->callee, sizeof(st->callee), "%s", canon);
            parse_call_args_into(st, t + n);
            free(t);
            return st;
        }
    }

    {
        int in_q = 0;
        const char *eq = NULL;
        for (const char *p = t; *p; p++) {
            if (*p == '"' && (p == t || p[-1] != '\\')) in_q = !in_q;
            if (!in_q && *p == '=' && p[1] != '=' && (p == t || (p[-1] != '!' && p[-1] != '<' && p[-1] != '>'))) {
                eq = p;
                break;
            }
        }
        if (eq && eq > t) {
            char *lhs = (char *)malloc((size_t)(eq - t) + 1);
            if (lhs) {
                memcpy(lhs, t, (size_t)(eq - t));
                lhs[eq - t] = '\0';
                char *lhs_t = trim_copy(lhs);
                free(lhs);
                if (lhs_t && (isalpha((unsigned char)lhs_t[0]) || lhs_t[0] == '_')) {
                    IotStmt *st = stmt_new(IOT_NODE_ASSIGN, line_no);
                    if (st) {
                        snprintf(st->name, sizeof(st->name), "%s", lhs_t);
                        translate_expr_to_cpp(eq + 1, st->expr, sizeof(st->expr));
                        st->val_kind = infer_expr_kind(eq + 1);
                        st->is_pin_const = (strncmp(lhs_t, "pin_", 4) == 0 && st->val_kind == IOT_VAL_INT) ? 1 : 0;
                    }
                    free(lhs_t);
                    free(t);
                    return st;
                }
                free(lhs_t);
            }
        }
    }

    {
        IotStmt *st = stmt_new(IOT_NODE_RAW, line_no);
        if (st) translate_expr_to_cpp(t, st->expr, sizeof(st->expr));
        free(t);
        return st;
    }
}

static int parse_block(IotLineStream *ls, IotStmtList *out, int stop_on_else, int *hit_else) {
    if (hit_else) *hit_else = 0;

    while (ls->pos < ls->count) {
        char *t = trim_copy(ls->lines[ls->pos]);
        int ln = ls->line_nos[ls->pos];
        if (!t) return -1;

        if (is_block_end_line(t)) {
            free(t);
            ls->pos++;
            return 0;
        }
        if (stop_on_else && is_else_line(t)) {
            free(t);
            ls->pos++;
            if (hit_else) *hit_else = 1;
            return 0;
        }
        if (starts_with_ci(t, "fungsi ") || starts_with_ci(t, "function ")) {
            free(t);
            return 0;
        }

        if (starts_with_ci(t, "jika ") || starts_with_ci(t, "if ")) {
            const char *cond_src = starts_with_ci(t, "jika ") ? (t + 5) : (t + 3);
            IotStmt *ifs = stmt_new(IOT_NODE_IF, ln);
            int has_else = 0;
            if (!ifs) { free(t); return -1; }
            translate_expr_to_cpp(cond_src, ifs->cond, sizeof(ifs->cond));
            free(t);
            ls->pos++;

            IotStmtList then_list;
            stmt_list_init(&then_list);
            if (parse_block(ls, &then_list, 1, &has_else) != 0) {
                stmt_list_free(&then_list);
                stmt_free(ifs);
                return -1;
            }
            for (int i = 0; i < then_list.count; i++) stmt_add_then(ifs, then_list.items[i]);
            free(then_list.items);

            if (has_else) {
                IotStmtList else_list;
                stmt_list_init(&else_list);
                if (parse_block(ls, &else_list, 0, NULL) != 0) {
                    stmt_list_free(&else_list);
                    stmt_free(ifs);
                    return -1;
                }
                for (int i = 0; i < else_list.count; i++) stmt_add_else(ifs, else_list.items[i]);
                free(else_list.items);
            }

            if (!stmt_list_push(out, ifs)) { stmt_free(ifs); return -1; }
            continue;
        }

        {
            IotStmt *st = parse_statement_line(t, ln);
            free(t);
            ls->pos++;
            if (st && !stmt_list_push(out, st)) { stmt_free(st); return -1; }
        }
    }
    return 0;
}

static IotVarSym *find_var(IotSymTable *tbl, const char *name) {
    for (int i = 0; i < tbl->count; i++) {
        if (strcmp(tbl->syms[i].name, name) == 0) return &tbl->syms[i];
    }
    return NULL;
}

static IotVarSym *ensure_var(IotSymTable *tbl, const char *name) {
    IotVarSym *v = find_var(tbl, name);
    if (v) return v;
    if (tbl->count >= AGAM_IOT_MAX_VARS) return NULL;
    v = &tbl->syms[tbl->count++];
    memset(v, 0, sizeof(*v));
    snprintf(v->name, sizeof(v->name), "%s", name);
    v->kind = IOT_VAL_UNKNOWN;
    return v;
}

static void mark_idents_in_expr(const char *expr, IotSymTable *tbl, int scope_id) {
    if (!expr || !expr[0]) return;
    const char *p = expr;
    int in_q = 0;
    while (*p) {
        if (*p == '"' && (p == expr || p[-1] != '\\')) {
            in_q = !in_q;
            p++;
            continue;
        }
        if (!in_q && (isalpha((unsigned char)*p) || *p == '_')) {
            char tok[128];
            size_t k = 0;
            while (*p && (isalnum((unsigned char)*p) || *p == '_') && k + 1 < sizeof(tok)) {
                tok[k++] = *p++;
            }
            tok[k] = '\0';
            if (!is_arduino_const_ident(tok)) {
                IotVarSym *v = ensure_var(tbl, tok);
                if (v) {
                    if (scope_id == 0) v->used_in_top = 1;
                    else if (scope_id == 1) v->used_in_setup = 1;
                    else v->used_in_loop = 1;
                }
            }
            continue;
        }
        p++;
    }
}

static void scan_stmt(const IotStmt *st, IotSymTable *tbl, int scope_id) {
    if (!st) return;
    if (st->kind == IOT_NODE_ASSIGN) {
        IotVarSym *v = ensure_var(tbl, st->name);
        if (v) {
            if (v->kind == IOT_VAL_UNKNOWN && st->val_kind != IOT_VAL_UNKNOWN) {
                v->kind = st->val_kind;
            }
            if (st->is_pin_const) v->is_pin_const = 1;
            if (!v->has_init_expr && st->expr[0]) {
                snprintf(v->init_expr, sizeof(v->init_expr), "%s", st->expr);
                v->has_init_expr = 1;
            }
            if (scope_id == 0) v->defined_in_top = 1;
            else if (scope_id == 1) v->defined_in_setup = 1;
            else {
                v->defined_in_loop = 1;
                v->assigned_in_loop = 1;
            }
        }
        if (st->val_kind == IOT_VAL_STRING) tbl->uses_string = 1;
        mark_idents_in_expr(st->expr, tbl, scope_id);
    } else if (st->kind == IOT_NODE_CALL) {
        if (str_eq_ci(st->callee, "cetak")) {
            tbl->uses_serial = 1;
            for (int i = 0; i < st->arg_count; i++) {
                if (st->arg_kinds[i] == IOT_VAL_STRING) tbl->uses_string = 1;
                mark_idents_in_expr(st->args[i], tbl, scope_id);
            }
        } else if (str_eq_ci(st->callee, "kirim_sensor")) {
            tbl->uses_http_post = 1;
            tbl->uses_serial = 1;
            for (int i = 0; i < st->arg_count; i++) {
                mark_idents_in_expr(st->args[i], tbl, scope_id);
            }
        } else {
            for (int i = 0; i < st->arg_count; i++) {
                mark_idents_in_expr(st->args[i], tbl, scope_id);
            }
        }
    } else if (st->kind == IOT_NODE_IF || st->kind == IOT_NODE_WHILE) {
        mark_idents_in_expr(st->cond, tbl, scope_id);
        for (int i = 0; i < st->then_count; i++) scan_stmt(st->then_stmts[i], tbl, scope_id);
        for (int i = 0; i < st->else_count; i++) scan_stmt(st->else_stmts[i], tbl, scope_id);
    } else if (st->kind == IOT_NODE_RAW) {
        mark_idents_in_expr(st->expr, tbl, scope_id);
    }
}

static void compute_lifts(IotSymTable *tbl) {
    for (int i = 0; i < tbl->count; i++) {
        IotVarSym *v = &tbl->syms[i];
        int scopes_def = (v->defined_in_top ? 1 : 0) +
                         (v->defined_in_setup ? 1 : 0) +
                         (v->defined_in_loop ? 1 : 0);
        int cross_used = (v->defined_in_setup && v->used_in_loop) ||
                         (v->defined_in_loop && v->used_in_setup) ||
                         (v->defined_in_top && (v->used_in_setup || v->used_in_loop));
        if (scopes_def > 1 || cross_used) {
            v->lifted_global = 1;
        }
    }
}

static const char *c_type_name(IotValKind k) {
    switch (k) {
        case IOT_VAL_FLOAT:  return "float";
        case IOT_VAL_STRING: return "String";
        case IOT_VAL_BOOL:   return "bool";
        case IOT_VAL_INT:
        case IOT_VAL_UNKNOWN:
        default:             return "int";
    }
}

static void emit_indent(FILE *out, int indent) {
    for (int i = 0; i < indent; i++) fputs("  ", out);
}

static void emit_esp32_http_helper(FILE *out) {
    fputs(
        "#if defined(ESP32)\n"
        "#include <WiFi.h>\n"
        "#include <HTTPClient.h>\n\n"
        "#ifndef AGAM_WIFI_SSID\n"
        "#define AGAM_WIFI_SSID \"SSID_WIFI_KAMU\"\n"
        "#endif\n"
        "#ifndef AGAM_WIFI_PASS\n"
        "#define AGAM_WIFI_PASS \"PASSWORD_WIFI_KAMU\"\n"
        "#endif\n"
        "#ifndef AGAM_SENSOR_URL\n"
        "#define AGAM_SENSOR_URL \"http://192.168.1.10:8080/api/sensor\"\n"
        "#endif\n"
        "#ifndef AGAM_DEVICE_ID\n"
        "#define AGAM_DEVICE_ID \"esp32-ruang-1\"\n"
        "#endif\n\n"
        "static void agam_wifi_ensure() {\n"
        "  if (WiFi.status() == WL_CONNECTED) return;\n"
        "  WiFi.mode(WIFI_STA);\n"
        "  WiFi.begin(AGAM_WIFI_SSID, AGAM_WIFI_PASS);\n"
        "  unsigned long start_ms = millis();\n"
        "  while (WiFi.status() != WL_CONNECTED && (millis() - start_ms) < 10000) {\n"
        "    delay(250);\n"
        "  }\n"
        "}\n\n"
        "static int agam_post_sensor(int pin_sensor, int nilai, int batas_suhu, const char *status_str) {\n"
        "  agam_wifi_ensure();\n"
        "  if (WiFi.status() != WL_CONNECTED) return -1;\n"
        "  HTTPClient http;\n"
        "  http.setTimeout(4000);\n"
        "  if (!http.begin(AGAM_SENSOR_URL)) return -2;\n"
        "  http.addHeader(\"Content-Type\", \"application/json\");\n"
        "  http.addHeader(\"X-Device-Id\", AGAM_DEVICE_ID);\n"
        "  char payload[256];\n"
        "  snprintf(\n"
        "    payload,\n"
        "    sizeof(payload),\n"
        "    \"{\\\"device\\\":\\\"%s\\\",\\\"pin\\\":%d,\\\"nilai\\\":%d,\\\"batas\\\":%d,\\\"status\\\":\\\"%s\\\"}\",\n"
        "    AGAM_DEVICE_ID,\n"
        "    pin_sensor,\n"
        "    nilai,\n"
        "    batas_suhu,\n"
        "    status_str ? status_str : \"NORMAL\"\n"
        "  );\n"
        "  int code = http.POST((uint8_t *)payload, strlen(payload));\n"
        "  if (code > 0) {\n"
        "    Serial.print(\"POST /api/sensor -> HTTP \");\n"
        "    Serial.println(code);\n"
        "  } else {\n"
        "    Serial.print(\"POST gagal: \");\n"
        "    Serial.println(http.errorToString(code));\n"
        "  }\n"
        "  http.end();\n"
        "  return code;\n"
        "}\n"
        "#endif\n\n",
        out
    );
}

static void emit_lifted_globals(FILE *out, IotSymTable *tbl) {
    int any = 0;
    for (int i = 0; i < tbl->count; i++) {
        IotVarSym *v = &tbl->syms[i];
        if (!v->lifted_global) continue;
        any = 1;
        const char *tname = c_type_name(v->kind);
        if (v->is_pin_const && !v->assigned_in_loop && v->has_init_expr) {
            fprintf(out, "const %s %s = %s;\n", tname, v->name, v->init_expr);
        } else {
            fprintf(out, "%s %s;\n", tname, v->name);
        }
    }
    if (any) fputc('\n', out);
}

static void emit_stmt_cpp(FILE *out, const IotStmt *st, IotSymTable *tbl, const AgamIotOptions *eff, int indent, int scope_id, int in_else) {
    if (!st) return;
    switch (st->kind) {
        case IOT_NODE_ASSIGN: {
            IotVarSym *v = find_var(tbl, st->name);
            if (v && v->lifted_global) {
                if (v->is_pin_const && !v->assigned_in_loop && scope_id == 1) {
                    return;
                }
                emit_indent(out, indent);
                fprintf(out, "%s = %s;\n", st->name, st->expr);
                return;
            }

            emit_indent(out, indent);
            if (v && !v->emitted_in_func) {
                v->emitted_in_func = 1;
                if (v->is_pin_const && scope_id == 1) {
                    fprintf(out, "const %s %s = %s;\n", c_type_name(v->kind), st->name, st->expr);
                } else {
                    fprintf(out, "%s %s = %s;\n", c_type_name(v->kind), st->name, st->expr);
                }
            } else {
                fprintf(out, "%s = %s;\n", st->name, st->expr);
            }
            break;
        }
        case IOT_NODE_CALL: {
            if (str_eq_ci(st->callee, "kirim_sensor")) {
                if (eff->target == AGAM_IOT_TARGET_ESP32) {
                    const char *a0 = (st->arg_count > 0 && st->args[0][0]) ? st->args[0] : "pin_sensor";
                    const char *a1 = (st->arg_count > 1 && st->args[1][0]) ? st->args[1] : "nilai";
                    const char *a2 = (st->arg_count > 2 && st->args[2][0]) ? st->args[2] : "batas_suhu";
                    const char *a3 = (st->arg_count > 3 && st->args[3][0]) ? st->args[3] : (in_else ? "\"NORMAL\"" : "\"ALARM\"");
                    emit_indent(out, indent);
                    fputs("#if defined(ESP32)\n", out);
                    emit_indent(out, indent);
                    fprintf(out, "agam_post_sensor(%s, %s, %s, %s);\n", a0, a1, a2, a3);
                    emit_indent(out, indent);
                    fputs("#endif\n", out);
                } else {
                    emit_indent(out, indent);
                    fputs("/* kirim_sensor diabaikan untuk target non-ESP32 */\n", out);
                }
                break;
            }

            emit_indent(out, indent);
            if (str_eq_ci(st->callee, "cetak")) {
                if (st->arg_count <= 0) {
                    fputs("Serial.println();\n", out);
                } else if (st->arg_count == 1) {
                    fprintf(out, "Serial.println(%s);\n", st->args[0]);
                } else {
                    fputs("Serial.print(", out);
                    for (int i = 0; i < st->arg_count - 1; i++) {
                        if (i > 0) fputs(" + ", out);
                        fputs(st->args[i], out);
                    }
                    fprintf(out, "); Serial.println(%s);\n", st->args[st->arg_count - 1]);
                }
            } else if (str_eq_ci(st->callee, "pinMode")) {
                if (st->arg_count >= 2) {
                    fprintf(out, "pinMode(%s, %s);\n", st->args[0], st->args[1]);
                } else if (st->arg_count == 1) {
                    fprintf(out, "pinMode(%s, OUTPUT);\n", st->args[0]);
                }
            } else if (str_eq_ci(st->callee, "digitalWrite")) {
                if (st->arg_count >= 2) {
                    fprintf(out, "digitalWrite(%s, %s);\n", st->args[0], st->args[1]);
                } else if (st->arg_count == 1) {
                    fprintf(out, "digitalWrite(%s, %s);\n", st->args[0], in_else ? "LOW" : "HIGH");
                }
            } else if (str_eq_ci(st->callee, "analogRead")) {
                fprintf(out, "analogRead(%s);\n", st->arg_count > 0 ? st->args[0] : "0");
            } else if (str_eq_ci(st->callee, "delay")) {
                fprintf(out, "delay(%s);\n", st->arg_count > 0 ? st->args[0] : "0");
            } else {
                fprintf(out, "%s(", st->callee);
                for (int i = 0; i < st->arg_count; i++) {
                    if (i > 0) fputs(", ", out);
                    fputs(st->args[i], out);
                }
                fputs(");\n", out);
            }
            break;
        }
        case IOT_NODE_IF: {
            emit_indent(out, indent);
            fprintf(out, "if (%s) {\n", st->cond[0] ? st->cond : "false");
            for (int i = 0; i < st->then_count; i++) {
                emit_stmt_cpp(out, st->then_stmts[i], tbl, eff, indent + 1, scope_id, 0);
            }
            if (st->else_count > 0) {
                emit_indent(out, indent);
                fputs("} else {\n", out);
                for (int i = 0; i < st->else_count; i++) {
                    emit_stmt_cpp(out, st->else_stmts[i], tbl, eff, indent + 1, scope_id, 1);
                }
            }
            emit_indent(out, indent);
            fputs("}\n", out);
            break;
        }
        case IOT_NODE_WHILE: {
            emit_indent(out, indent);
            fprintf(out, "while (%s) {\n", st->cond[0] ? st->cond : "false");
            for (int i = 0; i < st->then_count; i++) {
                emit_stmt_cpp(out, st->then_stmts[i], tbl, eff, indent + 1, scope_id, in_else);
            }
            emit_indent(out, indent);
            fputs("}\n", out);
            break;
        }
        case IOT_NODE_RAW:
        case IOT_NODE_EMPTY:
        default:
            if (st->expr[0]) {
                emit_indent(out, indent);
                fprintf(out, "%s;\n", st->expr);
            }
            break;
    }
}

int agam_iot_transpile_file(
    const char *input_path,
    const char *output_path,
    const AgamIotOptions *opts,
    char *err_buf,
    size_t err_cap
) {
    AgamIotOptions eff;
    memset(&eff, 0, sizeof(eff));
    eff.target = AGAM_IOT_TARGET_ESP32;
    eff.emit_comments = 1;
    eff.strict_mode = 1;
    if (opts) eff = *opts;

    FILE *in = fopen(input_path, "rb");
    if (!in) {
        set_err(err_buf, err_cap, "gagal membuka file input .agam");
        return -1;
    }

    IotLineStream ls;
    memset(&ls, 0, sizeof(ls));
    ls.lines = (char **)calloc(AGAM_IOT_MAX_LINES, sizeof(char *));
    ls.line_nos = (int *)calloc(AGAM_IOT_MAX_LINES, sizeof(int));
    if (!ls.lines || !ls.line_nos) {
        fclose(in);
        free(ls.lines);
        free(ls.line_nos);
        set_err(err_buf, err_cap, "memori tidak cukup untuk membaca file");
        return -1;
    }

    char buf[2048];
    int ln = 0;
    while (fgets(buf, sizeof(buf), in) && ls.count < AGAM_IOT_MAX_LINES) {
        ln++;
        char *hash = strchr(buf, '#');
        if (hash) *hash = '\0';
        char *t = trim_copy(buf);
        if (!t) continue;
        if (!t[0]) { free(t); continue; }
        ls.lines[ls.count] = t;
        ls.line_nos[ls.count] = ln;
        ls.count++;
    }
    fclose(in);

    IotStmtList setup_stmts, loop_stmts, top_stmts;
    stmt_list_init(&setup_stmts);
    stmt_list_init(&loop_stmts);
    stmt_list_init(&top_stmts);

    int has_setup = 0, has_loop = 0;

    while (ls.pos < ls.count) {
        char fname[128];
        if (parse_func_header(ls.lines[ls.pos], fname, sizeof(fname))) {
            ls.pos++;
            if (str_eq_ci(fname, "setup")) {
                has_setup = 1;
                if (parse_block(&ls, &setup_stmts, 0, NULL) != 0) {
                    set_err(err_buf, err_cap, "gagal mem-parsing blok setup()");
                    goto fail_parse;
                }
            } else if (str_eq_ci(fname, "loop")) {
                has_loop = 1;
                if (parse_block(&ls, &loop_stmts, 0, NULL) != 0) {
                    set_err(err_buf, err_cap, "gagal mem-parsing blok loop()");
                    goto fail_parse;
                }
            } else {
                IotStmtList dummy;
                stmt_list_init(&dummy);
                parse_block(&ls, &dummy, 0, NULL);
                stmt_list_free(&dummy);
            }
        } else {
            IotStmt *st = parse_statement_line(ls.lines[ls.pos], ls.line_nos[ls.pos]);
            ls.pos++;
            if (st) stmt_list_push(&top_stmts, st);
        }
    }

    if (eff.strict_mode && (!has_setup || !has_loop)) {
        set_err(err_buf, err_cap, "Mode ketat (Pilihan A) mewajibkan fungsi setup() dan loop()");
        goto fail_strict;
    }

    IotSymTable tbl;
    memset(&tbl, 0, sizeof(tbl));
    for (int i = 0; i < top_stmts.count; i++)   scan_stmt(top_stmts.items[i], &tbl, 0);
    for (int i = 0; i < setup_stmts.count; i++) scan_stmt(setup_stmts.items[i], &tbl, 1);
    for (int i = 0; i < loop_stmts.count; i++)  scan_stmt(loop_stmts.items[i], &tbl, 2);
    compute_lifts(&tbl);

    FILE *out = fopen(output_path, "wb");
    if (!out) {
        set_err(err_buf, err_cap, "gagal menulis file output .ino");
        goto fail_parse;
    }

    if (eff.emit_comments) {
        fprintf(out, "/* AST-transpiled oleh Agamtama Engine (target: %s) */\n",
                eff.target == AGAM_IOT_TARGET_ESP32 ? "esp32" : "arduino");
    }
    fputs("#include <Arduino.h>\n\n", out);

    if (eff.target == AGAM_IOT_TARGET_ESP32 && tbl.uses_http_post) {
        emit_esp32_http_helper(out);
    }

    emit_lifted_globals(out, &tbl);

    for (int i = 0; i < top_stmts.count; i++) {
        emit_stmt_cpp(out, top_stmts.items[i], &tbl, &eff, 0, 0, 0);
    }

    fputs("void setup() {\n", out);
    if (tbl.uses_serial) {
        fprintf(out, "  Serial.begin(%d);\n", eff.target == AGAM_IOT_TARGET_ESP32 ? 115200 : 9600);
    }
    for (int i = 0; i < setup_stmts.count; i++) {
        emit_stmt_cpp(out, setup_stmts.items[i], &tbl, &eff, 1, 1, 0);
    }
    fputs("}\n\n", out);

    fputs("void loop() {\n", out);
    for (int i = 0; i < loop_stmts.count; i++) {
        emit_stmt_cpp(out, loop_stmts.items[i], &tbl, &eff, 1, 2, 0);
    }
    fputs("}\n", out);

    fclose(out);

    for (int i = 0; i < ls.count; i++) free(ls.lines[i]);
    free(ls.lines);
    free(ls.line_nos);
    stmt_list_free(&setup_stmts);
    stmt_list_free(&loop_stmts);
    stmt_list_free(&top_stmts);
    return 0;

fail_strict:
    for (int i = 0; i < ls.count; i++) free(ls.lines[i]);
    free(ls.lines);
    free(ls.line_nos);
    stmt_list_free(&setup_stmts);
    stmt_list_free(&loop_stmts);
    stmt_list_free(&top_stmts);
    return -2;

fail_parse:
    for (int i = 0; i < ls.count; i++) free(ls.lines[i]);
    free(ls.lines);
    free(ls.line_nos);
    stmt_list_free(&setup_stmts);
    stmt_list_free(&loop_stmts);
    stmt_list_free(&top_stmts);
    return -1;
}