/* agam_exec.c - jalankan_program() dan buka_program(), mirip shell_exec PHP.
 * Aktif hanya jika exec_aktif = 1 di agam.ini. Izin diperiksa di agam_vm.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
  #include <windows.h>
#else
  #include <poll.h>
  #include <signal.h>
  #include <sys/types.h>
  #include <sys/wait.h>
  #include <time.h>
  #include <unistd.h>
#endif
#include "agam_exec.h"

#define BATAS_DETIK 30

/* Jalankan perintah, tunggu selesai, simpan outputnya (stdout + stderr). */
void agam_jalankan_program(const char *cmd, char *out, size_t cap) {
    size_t n = 0;
    char buf[1024];
#ifdef _WIN32
    char full[4096];
    FILE *p;
    size_t r;
    if (snprintf(full, sizeof(full), "(%s) <NUL 2>&1", cmd) >= (int)sizeof(full)) {
        snprintf(out, cap, "[perintah terlalu panjang]"); return;
    }
    p = _popen(full, "r");
    if (!p) { snprintf(out, cap, "[gagal menjalankan program]"); return; }
    while ((r = fread(buf, 1, sizeof(buf), p)) > 0) {
        if (r > cap - 1 - n) r = cap - 1 - n;
        memcpy(out + n, buf, r); n += r;
    }
    _pclose(p);
    out[n] = '\0';
#else
    int fd[2];
    pid_t pid;
    time_t mulai = time(NULL);
    if (pipe(fd) != 0) { snprintf(out, cap, "[gagal membuat pipe]"); return; }
    pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        if (!freopen("/dev/null", "r", stdin)) _exit(127);
        dup2(fd[1], 1); dup2(fd[1], 2);
        close(fd[0]); close(fd[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    if (pid < 0) { close(fd[0]); snprintf(out, cap, "[gagal fork]"); return; }
    setpgid(pid, pid);
    for (;;) {
        struct pollfd pf = { fd[0], POLLIN, 0 };
        ssize_t r;
        if (time(NULL) - mulai >= BATAS_DETIK) {
            kill(-pid, SIGKILL);
            if (n + 40 < cap) n += (size_t)snprintf(out + n, cap - n, "\n[dihentikan: lewat %d detik]", BATAS_DETIK);
            break;
        }
        if (poll(&pf, 1, 500) <= 0) continue;
        r = read(fd[0], buf, sizeof(buf));
        if (r <= 0) break;
        if ((size_t)r > cap - 1 - n) r = (ssize_t)(cap - 1 - n);
        memcpy(out + n, buf, (size_t)r); n += (size_t)r;
    }
    close(fd[0]);
    waitpid(pid, NULL, 0);
    out[n] = '\0';
#endif
}

/* Buka program tanpa menunggu (notepad, exe berjendela). 1 = berhasil diluncurkan. */
int agam_buka_program(const char *cmd) {
#ifdef _WIN32
    char full[4096];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    if (snprintf(full, sizeof(full), "cmd.exe /c start \"\" %s", cmd) >= (int)sizeof(full)) return 0;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, full, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
#else
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        if (fork() == 0) {
            int fd;
            if (!freopen("/dev/null", "r", stdin) || !freopen("/dev/null", "w", stdout) ||
                !freopen("/dev/null", "w", stderr)) _exit(127);
            for (fd = 3; fd < 1024; fd++) close(fd);   /* jangan wariskan socket server */
            execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
            _exit(127);
        }
        _exit(0);
    }
    if (pid < 0) return 0;
    waitpid(pid, NULL, 0);
    return 1;
#endif
}
