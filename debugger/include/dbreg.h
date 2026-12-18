// SPDX-License-Identifier: GPL-3.0-only
//
// The debug registers as the native debugger and the debug core keep them:
// FreeBSD's 0x80-byte struct dbreg layout, dr[0..15] (DR0-DR3 at 0x00-0x18,
// DR6 at 0x30, DR7 at 0x38).
//
// The PS5 kernel's struct dbreg is 0xB8 bytes, not FreeBSD's 0x80: sys_ptrace
// copies 0xB8 bytes for PT_GETDBREGS/PT_SETDBREGS (FW 13.20 kernel).  After
// dr[0..15] come seven AMD MSRs - the DR0-DR3 breakpoint address masks
// (C001_1027, C001_1019-101B) and C001_1025, C001_1026, C001_1024 - which
// set_dbregs stores in the pcb and cpu_switch loads together with DR0-DR7.
//
// Handing the kernel a 0x80-byte block therefore loads whatever follows it
// into those MSRs: an address mask makes an execution breakpoint match a
// whole block of addresses (hits reported away from the breakpoint) and data
// watchpoints stop triggering; PT_GETDBREGS overruns the buffer by 0x38.
// These wrappers keep the 0x80-byte layout everywhere else (shadow state,
// interrupt packet, wire protocol, debug core) and give the kernel a full
// structure whose extra fields are zero, as in a thread that never had debug
// registers set.
#pragma once

#include <stdbool.h>

#define DBREG_SIZE       0x80
#define KERN_DBREG_SIZE  0xB8

// PT_SETDBREGS / PT_GETDBREGS on one thread, with a 0x80-byte dbregs.
// elevated: through ptrace_elev, else ptrace_raw (the caller is elevated).
// On a failed get, dbregs is left as is.
long ptrace_setdbregs_full(int lwpid, const void *dbregs, bool elevated);
long ptrace_getdbregs_full(int lwpid, void *dbregs, bool elevated);
