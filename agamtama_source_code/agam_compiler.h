#ifndef AGAM_COMPILER_H
#define AGAM_COMPILER_H

#include "agam_core.h"

/* --- TOKENS & LEXER --- */
typedef enum {
    TOK_EOF,
    TOK_NEWLINE,
    TOK_IDENT,
    TOK_INT_LIT,
    TOK_FLOAT_LIT,
    TOK_STR_LIT,
    TOK_ASSIGN,
    TOK_GT,
    TOK_LT,
    TOK_GTE,
    TOK_LTE,
    TOK_EQ,
    TOK_NEQ,
    TOK_PLUS,
    TOK_MINUS,
    TOK_STAR,
    TOK_SLASH,
    TOK_MOD,
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_LBRACKET,
    TOK_RBRACKET,
    TOK_LBRACE,
    TOK_RBRACE,
    TOK_DOT,
    TOK_COLON,
    TOK_COMMA,
    TOK_VAR,
    TOK_LET,
    TOK_AS,
    TOK_TO,
    TOK_STEP,
    TOK_FOR,
    TOK_NEXT,
    TOK_PINJAM,
    TOK_PINJAM_UBAH,
    TOK_TYPE_INT,
    TOK_TYPE_FLOAT,
    TOK_TYPE_STRING,
    TOK_MAKS,
    TOK_WAJIB,
    TOK_RENTANG,
    TOK_IF,
    TOK_THEN,
    TOK_ELSEIF,
    TOK_ELSE,
    TOK_WHILE,
    TOK_DO,
    TOK_BREAK,
    TOK_CONTINUE,
    TOK_FUNGSI,
    TOK_KEMBALI,
    TOK_DAN,
    TOK_ATAU,
    TOK_BUKAN,
    TOK_END,
    TOK_RESPON,
    TOK_HTML,
    TOK_JSON,
    TOK_RAW,
    TOK_SET_COOKIE,
    TOK_HASH_PASS,
    TOK_DB_BUKA,
    TOK_DB_JALAN,
    TOK_DB_KUERI,
    TOK_DB_AMBIL,
    TOK_DB_TUTUP,
    TOK_AMBIL_QUERY,
    TOK_AMBIL_POST,
    TOK_AMBIL_FILE,
    TOK_AMBIL_URL,
    TOK_AMBIL_JSON,
    TOK_SISIPKAN,
    TOK_ALIH_KE,
    TOK_SESSION_SET,
    TOK_SESSION_GET,
    TOK_SESSION_HAPUS,
    TOK_SESSION_CLEAR,
    TOK_SIARKAN,
    TOK_SIARKAN_EVENT,
    TOK_KE,
    TOK_UNKNOWN,
    TOK_ERR_OOM
} AgamTokenType;

typedef struct {
    AgamTokenType type;
    char *text;
    int line;
    int start_pos;
} Token;

typedef struct {
    const char *src;
    const char *filename;
    int pos;
    int line;
    int oom;
} Lexer;

/* --- BYTECODE VM --- */
typedef enum {
    OP_NOP = 0,
    OP_LOAD_NIL,
    OP_LOAD_INT,
    OP_LOAD_INT64,
    OP_LOAD_FLOAT,
    OP_LOAD_STR,
    OP_LOAD_VAR,
    OP_STORE_VAR,
    OP_NEW_LIST,
    OP_LIST_PUSH,
    OP_NEW_MAP,
    OP_MAP_SET,
    OP_INDEX_GET,
    OP_INDEX_SET,
    OP_ADD,
    OP_SUB,
    OP_MUL,
    OP_DIV,
    OP_MOD,
    OP_NEG,
    OP_NOT,
    OP_CMP_EQ,
    OP_CMP_NEQ,
    OP_CMP_GT,
    OP_CMP_GTE,
    OP_CMP_LT,
    OP_CMP_LTE,
    OP_JMP,
    OP_JMP_IF_FALSE,
    OP_JMP_IF_TRUE,
    OP_CALL_BUILTIN,
    OP_CALL_FUNC,
    OP_RET,
    OP_EMIT_RESPON,
    OP_DB_BUKA,
    OP_DB_JALAN,
    OP_DB_KUERI,
    OP_DB_BARIS,
    OP_DB_AMBIL,
    OP_DB_TUTUP,
    OP_AMBIL_QUERY,
    OP_AMBIL_POST,
    OP_AMBIL_FILE,
    OP_AMBIL_URL,
    OP_AMBIL_JSON,
    OP_SIARKAN,
    OP_SIARKAN_EVENT,
    OP_SISIPKAN,
    OP_ALIH_KE,
    OP_SET_COOKIE,
    OP_HASH_PASS,
    OP_SESSION_SET,
    OP_SESSION_GET,
    OP_SESSION_HAPUS,
    OP_SESSION_CLEAR,
    OP_WAJIB,
    OP_RENTANG,
    OP_HALT
} AgamOpcode;

typedef struct {
    AgamOpcode op;
    int a;
    int b;
    int line;
} AgamInst;

typedef struct {
    char name[128];
    char params[12][64];
    int param_count;
    int entry_ip;
    int line;
} AgamBcFunc;

typedef struct {
    char filename[256];
    volatile long ref_count;
    char **str_consts;
    int str_count;
    int str_cap;
    double *num_consts;
    long long *i64_consts;
    int i64_count;
    int i64_cap;
    int num_count;
    int num_cap;
    AgamInst *code;
    int code_len;
    int code_cap;
    AgamBcFunc funcs[64];
    int func_count;
} AgamChunk;

typedef struct {
    int active;
    char filename[256];
    uint64_t file_size;
    uint64_t last_write;
    int ketat;          /* tingkat sintaks_ketat saat dikompilasi */
    AgamChunk *chunk;
} AgamScriptCacheEntry;

typedef struct {
    char name[128];
    int is_mutable;
    int max_len;
    int scope_depth;
    int call_depth;
    int is_moved;
    int imm_borrows;
    int mut_borrows;
    int has_borrow;
    int borrows_mutably;
    char borrowed_from[128];
    int active;
    AgamValue *val;
} Symbol;

typedef struct {
    Symbol items[AGAM_MAX_SYMBOLS];
    int count;
    int current_call_depth;
} SymbolTable;


/* --- PREPROCESSOR, LEXER & BYTECODE COMPILER API --- */
char *preprocess_agam_source(const char *src);
void free_token(Token *t);
Token next_token(Lexer *l);
void agam_chunk_free(AgamChunk *ch);
void agam_chunk_retain(AgamChunk *ch);
void agam_chunk_release(AgamChunk *ch);
AgamChunk *compile_source_to_chunk(AgamContext *ctx, const char *filename, const char *src);
AgamChunk *get_cached_chunk(AgamContext *ctx, const char *full_path, const char *display_name, const char *proc_src);
void agam_clear_script_cache(void);

#endif /* AGAM_COMPILER_H */
