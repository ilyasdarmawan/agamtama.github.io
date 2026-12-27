#ifndef AGAM_IOT_TRANSPILE_H
#define AGAM_IOT_TRANSPILE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    AGAM_IOT_TARGET_ESP32 = 0,
    AGAM_IOT_TARGET_ARDUINO = 1
} AgamIotTarget;

typedef struct {
    AgamIotTarget target;
    int emit_comments;
    int strict_mode; /* Pilihan A: wajib ada setup() dan loop() */
} AgamIotOptions;

int agam_iot_is_cli_flag(const char *arg);
int agam_iot_parse_target(const char *s, AgamIotTarget *out_target);
int agam_iot_transpile_file(
    const char *input_path,
    const char *output_path,
    const AgamIotOptions *opts,
    char *err_buf,
    size_t err_cap
);

#ifdef __cplusplus
}
#endif

#endif /* AGAM_IOT_TRANSPILE_H */