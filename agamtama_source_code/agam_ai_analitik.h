#ifndef AGAM_AI_ANALITIK_H
#define AGAM_AI_ANALITIK_H

#include "agam_core.h"

AgamValue *analitik_rab_rap_arena(AgamContext *ctx, const char *sql_query, int limit_rows, int line);
AgamValue *analitik_penjualan_arena(AgamContext *ctx, const char *sql_query, int stok_kritis_batas, int limit_rows, int line);
AgamValue *chatbot_lokal_arena(AgamContext *ctx, const char *pertanyaan, const char *sql_kb, int line);
AgamValue *tanya_llm_arena(
    AgamContext *ctx,
    const char *prompt,
    const char *konteks_data,
    const char *provider_opt,
    const char *endpoint_opt,
    const char *api_key_opt,
    const char *model_opt
);
AgamValue *rag_ambil_konteks_arena(
    AgamContext *ctx,
    const char *pertanyaan,
    const char *sql_chunks_opt,
    const char *docs_dir_opt,
    int max_chunks,
    int max_chars,
    int line
);
AgamValue *tanya_llm_dual_arena(
    AgamContext *ctx,
    const char *mode_opt,
    const char *prompt,
    const char *konteks_data,
    const char *provider_opt,
    const char *endpoint_opt,
    const char *api_key_opt,
    const char *model_opt
);

#endif /* AGAM_AI_ANALITIK_H */
