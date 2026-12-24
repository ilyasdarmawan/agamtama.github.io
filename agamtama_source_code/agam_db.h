#ifndef AGAM_DB_H
#define AGAM_DB_H

#include "agam_core.h"

AgamValue *agam_cari_db_list_helper(AgamContext *ctx, const char *folder_opt, int line);
int db_is_open(const AgamContext *ctx);
void db_buka_helper(AgamContext *ctx, const char *path, int line);
void mysql_buka_helper(AgamContext *ctx, const char *host, int port, const char *user, const char *pass, const char *dbname, int line);
void db_tutup_helper(AgamContext *ctx);
void db_jalan_helper(AgamContext *ctx, const char *sql, int line);
void db_jalan_param_helper(AgamContext *ctx, const char *sql, AgamValue **params, int param_count, int line);
void db_kueri_helper(AgamContext *ctx, const char *qname, const char *sql, int line);
void db_kueri_param_helper(AgamContext *ctx, const char *qname, const char *sql, AgamValue **params, int param_count, int line);
int db_baris_helper(AgamContext *ctx, const char *qname);
char *db_semua_json_arena(AgamContext *ctx, const char *sql, AgamValue **params, int param_count, int line);
AgamValue *db_ambil_value_helper(AgamContext *ctx, const char *qname, const char *col_spec, int line);

#endif /* AGAM_DB_H */
