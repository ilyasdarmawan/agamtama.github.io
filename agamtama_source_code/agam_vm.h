#ifndef AGAM_VM_H
#define AGAM_VM_H

#include "agam_core.h"
#include "agam_compiler.h"

void jalankan_file_agam_internal(AgamContext *ctx, const char *nama_file, SymbolTable *shared_symtab, int is_include);
void jalankan_file_agam(AgamContext *ctx, const char *nama_file);
AgamThreadRet AGAM_THREAD_CALL log_watcher_thread(AgamThreadArg lpParam);

#endif /* AGAM_VM_H */
