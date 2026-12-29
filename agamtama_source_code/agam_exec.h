#ifndef AGAM_EXEC_H
#define AGAM_EXEC_H
#include <stddef.h>
void agam_jalankan_program(const char *cmd, char *out, size_t cap);
int agam_buka_program(const char *cmd);
#endif
