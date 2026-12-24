#ifndef AGAM_SMTP_H
#define AGAM_SMTP_H

#include "agam_vm.h"

/* tls_mode:
 *   0 = tanpa TLS (plaintext)
 *   1 = STARTTLS (umumnya port 587)
 *   2 = SMTPS / SSL langsung (umumnya port 465)
 */
AgamValue *agam_kirim_email_smtp_arena(
    AgamContext *ctx,
    const char *host,
    int port,
    const char *user,
    const char *pass,
    const char *dari,
    const char *ke,
    const char *subjek,
    const char *tubuh,
    int tls_mode,
    int timeout_ms
);

#endif