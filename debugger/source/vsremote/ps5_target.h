// SPDX-License-Identifier: GPL-3.0-only
//
// The PS5 debug target of the VS session, on dbgcore (../../include/dbgcore.h).
// All calls come from the session's thread, the thread that attaches, so
// ptrace and wait4 always run on the tracer thread.

#ifndef VSREMOTE_PS5_TARGET_H
#define VSREMOTE_PS5_TARGET_H

#include "target.h"

vr_target *ps5_target_new(void);
void       ps5_target_free(vr_target *t);
int        ps5_target_busy(vr_target *t);      // attached and running: poll often

#endif
