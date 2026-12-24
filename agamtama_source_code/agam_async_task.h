#ifndef AGAM_ASYNC_TASK_H
#define AGAM_ASYNC_TASK_H

#include "agam_core.h"

#ifdef __cplusplus
extern "C" {
#endif

void agam_async_init(void);
void agam_async_shutdown(void);

/* Mengembalikan 1 jika fname ditangani modul async, 0 jika bukan. */
int agam_async_eval_builtin(AgamContext *ctx,
                            const char *fname,
                            AgamValue **args,
                            int argc,
                            int line,
                            AgamValue **out_val);

#ifdef __cplusplus
}
#endif

#endif /* AGAM_ASYNC_TASK_H */