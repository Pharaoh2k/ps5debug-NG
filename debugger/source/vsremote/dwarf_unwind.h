// SPDX-License-Identifier: GPL-3.0-only
//
// DWARF call-frame (CFI) unwinding for x86-64 from a module's .eh_frame.
//
// Target-independent: memory is read through a callback.  Every PS5 module
// has an .eh_frame_hdr (dbgcore reports its address per module), whose
// sorted table maps a function's start to its FDE; the FDE and its CIE hold
// the rules that recover the caller's registers at any pc in the function.
//
// Register numbers are DWARF's for x86-64:
//   0 rax 1 rdx 2 rcx 3 rbx 4 rsi 5 rdi 6 rbp 7 rsp 8-15 r8-r15 16 return address

#ifndef VSREMOTE_DWARF_UNWIND_H
#define VSREMOTE_DWARF_UNWIND_H

#include <stddef.h>
#include <stdint.h>

#define DW_NREGS 17
#define DW_RBP   6
#define DW_RSP   7
#define DW_RA    16

// Read n bytes at addr; 0 = ok.
typedef int (*dw_read_fn)(void *ctx, uint64_t addr, void *buf, size_t n);

typedef struct {
    uint64_t r[DW_NREGS];
    uint32_t valid;                  // bit i: r[i] is known
} dw_regs;

// A module's .eh_frame_hdr search table.
typedef struct {
    dw_read_fn read;
    void      *ctx;
    uint64_t   hdr, table, count;
} dw_index;

typedef struct {
    uint64_t pc_begin, pc_end;
    uint64_t code_align;
    int64_t  data_align;
    unsigned ra_reg;
    uint8_t  fde_enc;
    uint8_t *cie_body, *fde_body;    // malloc'd entry bodies
    size_t   cie_len, fde_len;
    size_t   cie_insn, fde_insn;     // offsets of the CFA programs in them
} dw_fde;

int  dw_index_init(dw_index *ix, dw_read_fn read, void *ctx, uint64_t hdr, const char **err);

// The FDE covering pc: 1 found (free with dw_fde_free), 0 none, -1 error.
int  dw_find(const dw_index *ix, uint64_t pc, dw_fde *out, const char **err);
void dw_fde_free(dw_fde *f);

// Caller's registers from the callee's.  lookup_pc is the pc whose rules
// apply: the frame's pc for the top frame, pc - 1 for callers (their pc is a
// return address, possibly past the function's end).  1 = *out holds the
// caller, 0 = outermost frame (return address undefined), -1 = error.
int  dw_step(const dw_fde *f, const dw_regs *in, uint64_t lookup_pc,
             dw_read_fn read, void *ctx, dw_regs *out, const char **err);

#endif
