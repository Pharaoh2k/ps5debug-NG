// SPDX-License-Identifier: GPL-3.0-only
//
// Call stacks and function names for the VS session, target-independent:
// memory comes through a read callback, exports through another.
//
// Stacks: DWARF CFI from each module's .eh_frame where there is one,
// frame-pointer heuristics otherwise.
//
// Names, for the code at an address:
//   "<export>+0x.."      an exported function; NIDs are mapped to names
//                        through a nids.csv when one is loaded
//   "syscall:<name>+0x.." a system call wrapper (mov eax, N; mov r10, rcx;
//                        syscall), named from libkernel's exported wrappers
//                        or FreeBSD's table
//   "sub_<offset>+0x.."  any other function, from the unwind tables

#ifndef VSREMOTE_STACKWALK_H
#define VSREMOTE_STACKWALK_H

#include "dwarf_unwind.h"
#include "target.h"

typedef struct {
    uint64_t    base, size;
    uint64_t    eh_frame_hdr;       // 0: no unwind tables
    uint64_t    handle;             // kernel dynlib handle (for exports)
    const char *name;               // file name, e.g. "libkernel.sprx"
} sw_module;

typedef struct {
    char     nid[12];               // 11 characters + NUL
    uint64_t value, size;           // value: offset from the module's base
} sw_export;

// A module's defined exports, malloc'd: count, or -1.
typedef int (*sw_exports_fn)(void *ctx, uint64_t handle, sw_export **out);

typedef struct sw_names sw_names;

typedef struct {
    dw_read_fn       read;          // target memory, software breakpoints hidden
    void            *read_ctx;
    const sw_module *mods;          // current module list (owned by the caller)
    int              nmods;
    sw_exports_fn    exports;       // NULL: no export names
    void            *exports_ctx;
    int              nerrors;       // CFI problems logged so far (capped)
    sw_names        *names;         // export and NID caches (sw_free)
} sw_ctx;

void sw_init(sw_ctx *c);
void sw_free(sw_ctx *c);

const sw_module *sw_module_at(const sw_ctx *c, uint64_t addr);

// The thread's frames, top first; gp in VR order (target.h).  Each frame
// carries its own registers: callee-saved ones as unwound, the rest as the
// callee left them.  Returns the count.
int sw_walk(sw_ctx *c, const uint64_t gp[VR_NGP], uint64_t rip, vr_frame *out, int max);

// Start of the function containing ip, from its module's unwind table.
int sw_function_start(sw_ctx *c, uint64_t ip, uint64_t *start);

// NID -> name database (csv with a header line and 'nid' and 'name'
// columns; the last non-empty name of a NID wins).  Only NIDs the current
// modules export are kept: call sw_names_needed first (reads exports), then
// sw_names_load (reads the file; may run without the target lock).
// sw_names_load returns the number of names found, or -1.
int  sw_names_needed(sw_ctx *c);
int  sw_names_load(sw_ctx *c, const char *csv_path);

// A name for the code at ip into out (1), or 0 if none.
int  sw_describe(sw_ctx *c, uint64_t ip, char *out, size_t max);

#endif
