#ifndef AGAM_VM_H
#define AGAM_VM_H

#include <stdint.h>
#include <stddef.h>
#include "agam_core.h"
#include "agam_compiler.h"

#ifndef AGAM_DEFAULT_MAX_INSTRUCTIONS
    #define AGAM_DEFAULT_MAX_INSTRUCTIONS 50000000ULL
#endif

#ifndef AGAM_DEFAULT_SCRIPT_TIMEOUT_MS
    #define AGAM_DEFAULT_SCRIPT_TIMEOUT_MS 10000ULL
#endif

#ifndef AGAM_DEFAULT_REQ_MEM_BYTES
    #define AGAM_DEFAULT_REQ_MEM_BYTES (64ULL * 1024ULL * 1024ULL)
#endif

typedef struct {
    uint64_t max_instructions;
    uint64_t instruction_count;
    uint64_t deadline_ms;
    uint64_t check_mask;
    uint64_t max_mem_bytes;
    uint64_t mem_used_bytes;
    volatile int abort_flag;
    int timed_out;
    int exceeded_steps;
    int exceeded_mem;
    int active;
} AgamExecGuard;

void jalankan_file_agam_internal(AgamContext *ctx, const char *nama_file, SymbolTable *shared_symtab, int is_include);
void jalankan_file_agam(AgamContext *ctx, const char *nama_file);
AgamThreadRet AGAM_THREAD_CALL log_watcher_thread(AgamThreadArg lpParam);

#endif /* AGAM_VM_H */