// SPDX-License-Identifier: GPL-3.0-only
//
// The debug target as the VS session sees it.  Implemented by test/fake_target.c
// (host tests) and, on the PS5, by the dbgcore backend.

#ifndef VSREMOTE_TARGET_H
#define VSREMOTE_TARGET_H

#include <stddef.h>
#include <stdint.h>

#define VR_NAME_MAX 256

typedef struct {
    int  pid;
    char name[VR_NAME_MAX];
    char path[VR_NAME_MAX];
    char title[VR_NAME_MAX];
} vr_process;

typedef struct {
    char     name[VR_NAME_MAX];
    char     path[VR_NAME_MAX];
    uint64_t base, size;
} vr_module;

typedef struct {
    int      tid;
    uint64_t start, teb;
    int      is_main;
    char     name[64];          // "" when unnamed
} vr_thread;

// General registers, FreeBSD/amd64 naming, GP order rax rbx rcx rdx rsi rdi
// rbp rsp r8..r15 (the order of CodeView ids 328..343).
enum { VR_RAX, VR_RBX, VR_RCX, VR_RDX, VR_RSI, VR_RDI, VR_RBP, VR_RSP,
       VR_R8, VR_R9, VR_R10, VR_R11, VR_R12, VR_R13, VR_R14, VR_R15, VR_NGP,
       VR_RIP = VR_NGP, VR_RFLAGS };       // set_register only

typedef struct {
    uint64_t gp[VR_NGP];
    uint64_t rip, rflags;
    uint16_t cs, ss, ds, es, fs, gs;
    int      has_fpu;                   // the x87/SSE/AVX block below is valid
    uint8_t  st[8][10];
    uint32_t fctrl, fstat, ftag, fiseg, fioff, foseg, fooff, fop;
    uint8_t  xmm[16][16];
    uint32_t mxcsr;
    uint64_t fs_base, gs_base;
    uint8_t  ymmh[16][16];
} vr_regs;

// One unwound frame: rsp + size is the caller's rsp; the return address sits
// at rsp + size - 8.  has_gp: gp[] holds this frame's (unwound) registers.
typedef struct {
    uint64_t ip, rsp, size;
    int      has_gp;
    uint64_t gp[VR_NGP];
} vr_frame;

// Stop reasons, as the target classifies them.
typedef enum {
    VR_STOP_INTERRUPT, VR_STOP_SIGNAL, VR_STOP_STEP, VR_STOP_BREAKPOINT,
    VR_STOP_WATCHPOINT, VR_STOP_TRAP,
} vr_stop_reason;

typedef struct {
    enum { VR_EV_STOPPED, VR_EV_EXITED, VR_EV_KILLED } kind;
    int            tid, sig, requested;
    vr_stop_reason reason;
    uint64_t       addr;                // breakpoint / watchpoint address, 0 if none
    int            code;                // exit code or signal for EXITED / KILLED
    // VR_STOP_SIGNAL: a fault (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT,
    // SIGSYS) at ip; resuming delivers it to the target unless ip changed.
    int            sig_code;            // siginfo si_code
    uint64_t       fault_addr, ip;      // siginfo si_addr; rip at the stop
} vr_event;

typedef struct { uint8_t b[16]; } vr_uuid;

// Owner of a breakpoint: a VS object id, or VR_STEP_OWNER for the step engine.
extern const vr_uuid VR_STEP_OWNER;

typedef enum { VR_ACCESS_WRITE, VR_ACCESS_READ, VR_ACCESS_ANY } vr_access;

typedef struct vr_target vr_target;

typedef struct {
    // Process list (detached).  Return the count written, or -1.
    int  (*processes)(vr_target *t, vr_process *out, int max);
    int  (*process)(vr_target *t, int pid, vr_process *out);        // 0 = found
    int  (*attach)(vr_target *t, int pid);                           // 0 = ok
    void (*detach)(vr_target *t, int pid);
    void (*terminate)(vr_target *t, int pid, int exit_code);
    void (*close)(vr_target *t);

    // Attached-process state; valid while stopped.
    int  (*modules)(vr_target *t, int pid, vr_module *out, int max);
    int  (*threads)(vr_target *t, int pid, vr_thread *out, int max);
    int  (*registers)(vr_target *t, int pid, int tid, vr_regs *out);    // 0 = ok
    int  (*stack)(vr_target *t, int pid, int tid, vr_frame *out, int max);
    int  (*stack_range)(vr_target *t, int pid, int tid, uint64_t *base, uint64_t *limit);
    // Opaque bytes identifying the stack's state (changes on every stop).
    size_t (*stack_token)(vr_target *t, int pid, int tid, uint8_t *out, size_t max);
    int  (*read_memory)(vr_target *t, int pid, uint64_t addr, void *buf, size_t n);  // 0 = all read
    // Optional: as many bytes as can be read from addr on (a prefix).
    size_t (*read_memory_prefix)(vr_target *t, int pid, uint64_t addr, void *buf, size_t n);

    // Changes (stopped target).  0 = ok.
    int  (*write_memory)(vr_target *t, int pid, uint64_t addr, const void *buf, size_t n);
    int  (*set_register)(vr_target *t, int pid, int tid, int reg, uint64_t value);  // VR_RAX..VR_RFLAGS
    // Freeze / thaw: delta +1 / -1 changes the thread's suspension count, 0
    // reads it.  Returns the count before the call, or -1.
    int  (*suspend)(vr_target *t, int pid, int tid, int delta);

    // Optional (may be NULL): names and function starts.
    int  (*describe)(vr_target *t, int pid, uint64_t ip, char *out, size_t max);   // 1 = named
    int  (*function_start)(vr_target *t, int pid, uint64_t ip, uint64_t *start);   // 1 = known

    // Run control.  Stops arrive as events (poll_event).
    void (*resume)(vr_target *t, int pid);
    void (*stop)(vr_target *t, int pid);
    void (*step)(vr_target *t, int pid, int tid);
    int  (*poll_event)(vr_target *t, vr_event *ev);                   // 1 = got one

    // Breakpoints.  kind_out: "hw" / "sw".  Return 0 = ok.
    int  (*add_breakpoint)(vr_target *t, uint64_t addr, const vr_uuid *owner, const char **kind_out);
    void (*remove_breakpoint)(vr_target *t, uint64_t addr, const vr_uuid *owner);
    int  (*breakpoint_owners)(vr_target *t, uint64_t addr, vr_uuid *out, int max);
    const char *(*watchpoint_problem)(vr_target *t, uint64_t addr, int size, vr_access a);  // NULL = ok
    int  (*add_watchpoint)(vr_target *t, uint64_t addr, int size, vr_access a, const vr_uuid *owner);
    void (*remove_watchpoint)(vr_target *t, uint64_t addr, int size, vr_access a, const vr_uuid *owner);
    int  (*watchpoint_owners)(vr_target *t, uint64_t addr, vr_uuid *out, int max);
} vr_target_ops;

struct vr_target {
    const vr_target_ops *ops;
    // Called (from any thread) after an event is queued; the session uses it
    // to wake its loop.  Set by the session.
    void (*on_event)(void *ctx);
    void  *on_event_ctx;
};

#endif
