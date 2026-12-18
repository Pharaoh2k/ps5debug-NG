// SPDX-License-Identifier: GPL-3.0-only

#ifndef VSREMOTE_HOST_SYS_H
#define VSREMOTE_HOST_SYS_H

#include <stdio.h>

extern FILE *vr_log_file;
extern void (*vr_log_hook)(const char *line);
extern int   vr_log_quiet;

#endif
