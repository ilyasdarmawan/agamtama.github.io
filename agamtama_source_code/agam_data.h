#ifndef AGAM_DATA_H
#define AGAM_DATA_H
#include "agam_core.h"
AgamValue *agam_ekspor_csv(AgamContext *ctx, const char *sql, const char *path, const char *pemisah, int line);
AgamValue *agam_impor_csv(AgamContext *ctx, const char *path, const char *tabel, int line);
AgamValue *agam_backup_db(AgamContext *ctx, const char *path);
AgamValue *agam_ekspor_json(AgamContext *ctx, const char *sql, const char *path, int line);
AgamValue *agam_cari_mirip(AgamContext *ctx, const char *kata, const char *sql, int line);
int agam_skor_mirip(const char *tanya, const char *teks);
#endif
