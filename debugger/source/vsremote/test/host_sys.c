// SPDX-License-Identifier: GPL-3.0-only
//
// vr_sys.h for host builds (tests and live runs from WSL/Linux).

#define _POSIX_C_SOURCE 200809L

#include "../vr_sys.h"
#include "host_sys.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

FILE *vr_log_file;                        // NULL: stdout
void (*vr_log_hook)(const char *line);    // tests: inspect log lines
int   vr_log_quiet;                       // don't print (the hook still runs)

uint64_t vr_time_100ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100;
}

void vr_random_bytes(void *out, size_t n) {
    static FILE *f;
    if (!f) f = fopen("/dev/urandom", "rb");
    if (f && fread(out, 1, n, f) == n) return;
    for (size_t i = 0; i < n; i++) ((unsigned char *)out)[i] = (unsigned char)rand();
}

void vr_log(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    char *line = (char *)malloc((size_t)n + 1);
    if (!line) return;
    va_start(ap, fmt);
    vsnprintf(line, (size_t)n + 1, fmt, ap);
    va_end(ap);
    if (vr_log_hook) vr_log_hook(line);
    if (vr_log_file) fprintf(vr_log_file, "%s\n", line);
    else if (!vr_log_quiet) printf("%s\n", line);
    if (vr_log_file) fflush(vr_log_file);
    free(line);
}
