// SPDX-License-Identifier: GPL-3.0-only
//
// See dbreg.h.

#include <stdint.h>
#include <string.h>

#include "sdk_shim.h"
#include "proc.h"
#include "dbreg.h"

long ptrace_setdbregs_full(int lwpid, const void *dbregs, bool elevated) {
    uint64_t full[KERN_DBREG_SIZE / 8];
    memset(full, 0, sizeof(full));
    memcpy(full, dbregs, DBREG_SIZE);
    return elevated ? ptrace_elev(PT_SETDBREGS, lwpid, full, 0)
                    : ptrace_raw(PT_SETDBREGS, lwpid, full, 0);
}

long ptrace_getdbregs_full(int lwpid, void *dbregs, bool elevated) {
    uint64_t full[KERN_DBREG_SIZE / 8];
    memset(full, 0, sizeof(full));
    long rc = elevated ? ptrace_elev(PT_GETDBREGS, lwpid, full, 0)
                       : ptrace_raw(PT_GETDBREGS, lwpid, full, 0);
    if (rc == 0) memcpy(dbregs, full, DBREG_SIZE);   // on failure dbregs is left as is
    return rc;
}
