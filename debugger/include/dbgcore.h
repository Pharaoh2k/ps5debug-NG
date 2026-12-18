// SPDX-License-Identifier: GPL-3.0-only
//
// dbgcore: the debug session shared by the remote debugger front ends (the
// GDB stub on port 9256, the VS remote debugger).  It owns the one traced
// process and everything done to it: attach and the hardened detach,
// software and hardware breakpoints, debug-register state, registers,
// memory, and the kernel walks for processes, modules, exports and thread
// names.  Front ends only translate their protocol to these calls.
//
// One session exists at a time, payload-wide: g_gdbstub_pid (debug_state.h)
// is its claim, so the native debugger (port 744) refuses to attach while it
// is set, and dbgcore refuses while a native session exists.  The front end
// that attached owns the session; the others must leave it alone (check
// dbg_owner() before detaching or resetting).
//
// Run control is non-blocking: dbg_resume() lets the target run, dbg_poll()
// reports its next stop or exit, dbg_interrupt() stops it.  The front end
// decides how to wait (and releases the lock between polls).
//
// Locking: every function below must be called with g_proc_rw_mutex held
// (dbg_lock), the mutex that serializes the payload's process-wide
// credential changes.  Release it while the target runs.  dbg_attach and
// dbg_detach release it themselves between polls while they wait for the
// target (not inside their elevated sections): other callers are kept off
// the session meanwhile by its claim (g_gdbstub_pid) and owner.

#pragma once

#include <stddef.h>
#include <stdint.h>

// FreeBSD amd64 struct reg (PT_GETREGS / PT_SETREGS).
#define DBG_REG_SIZE    0xB0
#define DBG_REG_R15     0x00
#define DBG_REG_R14     0x08
#define DBG_REG_R13     0x10
#define DBG_REG_R12     0x18
#define DBG_REG_R11     0x20
#define DBG_REG_R10     0x28
#define DBG_REG_R9      0x30
#define DBG_REG_R8      0x38
#define DBG_REG_RDI     0x40
#define DBG_REG_RSI     0x48
#define DBG_REG_RBP     0x50
#define DBG_REG_RBX     0x58
#define DBG_REG_RDX     0x60
#define DBG_REG_RCX     0x68
#define DBG_REG_RAX     0x70
#define DBG_REG_TRAPNO  0x78
#define DBG_REG_FS      0x7C
#define DBG_REG_GS      0x7E
#define DBG_REG_ERR     0x80
#define DBG_REG_ES      0x84
#define DBG_REG_DS      0x86
#define DBG_REG_RIP     0x88
#define DBG_REG_CS      0x90
#define DBG_REG_RFLAGS  0x98
#define DBG_REG_RSP     0xA0
#define DBG_REG_SS      0xA8

// FXSAVE image (dbg_fpu.fx): 0x00 fcw  0x02 fsw  0x04 abridged ftw  0x06 fop
// 0x08 fip  0x10 fdp  0x18 mxcsr  0x20 st0-7 (16 each)  0xA0 xmm0-15 (16 each)
#define DBG_XFEATURE_X87  0x1
#define DBG_XFEATURE_SSE  0x2
#define DBG_XFEATURE_AVX  0x4

struct dbg_fpu {
    uint8_t  fx[512];        // components the CPU left in init state are reset
    uint8_t  ymmh[256];      // ymm0h-15h, zero unless DBG_XFEATURE_AVX
    uint64_t present;        // DBG_XFEATURE_* that were saved
    uint64_t fs_base, gs_base;
};

#define DBG_MAX_SWBP  30
#define DBG_MAX_HW    4

// Hardware slot types: the DR7 R/W encoding (x86 has no read-only).
enum { DBG_HW_EXEC = 0, DBG_HW_WRITE = 1, DBG_HW_RDWR = 3 };

// One debug register.  Identified by (addr, length, type).  Its holders are
// the kinds of request that set it (a bit each, chosen by the front end:
// GDB's Z packet type, VS's access kind), so different requests for the
// same watch share it, while setting it twice for one holder is one set,
// as GDB's Z/z packets require.
struct dbg_hw_slot {
    uint64_t addr;
    uint32_t length;         // 1, 2, 4 or 8; always 1 for execution
    uint32_t type;
    int      active;
    uint32_t holders;        // DBG_HOLDER bits that have it set
};

#define DBG_HOLDER(n)  (1u << (n))

// Kernel walks.
struct dbg_proc {
    int  pid;
    char name[32];
};

struct dbg_module {
    char     path[256];
    uint64_t base, size, handle;
    uint64_t eh_frame_hdr, eh_frame_hdr_size;
};

struct dbg_export {
    char     nid[12];        // 11 characters + NUL
    uint64_t value, size;    // value: offset from the module's base
};

struct dbg_thread_info {
    int  tid;
    char name[33];
};

// Front ends (session owners).
enum { DBG_OWNER_NONE = 0, DBG_OWNER_GDB = 1, DBG_OWNER_VS = 2,
       DBG_OWNER_CLEANUP = 3 };    // dbg_release_disowned at work

// A stop or exit reported by dbg_poll.
struct dbg_stop {
    enum { DBG_STOPPED, DBG_EXITED, DBG_SIGNALED, DBG_LOST } kind;
    enum {
        DBG_R_INTERRUPT,     // dbg_interrupt (sig is SIGINT)
        DBG_R_SIGNAL,        // any signal but SIGTRAP
        DBG_R_STEP,          // the single step completed
        DBG_R_SWBP,          // int3 of a software breakpoint; rip already
                             // rewound to it (addr)
        DBG_R_HWBP,          // hardware execution breakpoint at addr
        DBG_R_WATCH,         // data watchpoint at addr (rip is past the access)
        DBG_R_TRAP,          // a SIGTRAP none of the above explains
    } reason;                // STOPPED only
    int      sig;            // STOPPED: signal (SIGINT after dbg_interrupt);
                             // EXITED: exit code; SIGNALED: killing signal
    int      lwp;            // STOPPED: the thread that stopped, or 0
    uint64_t addr;           // breakpoint / watchpoint address, else rip
    uint64_t dr6;            // STOPPED by SIGTRAP: DR6 (B0-B3, BS), else 0
    int      interrupted;    // STOPPED: by dbg_interrupt
    int      si_code;        // DBG_R_SIGNAL: siginfo si_code (e.g. SEGV_MAPERR), else 0
    uint64_t si_addr;        // DBG_R_SIGNAL: siginfo si_addr (faulting address), else 0
};

void dbg_lock(void);
void dbg_unlock(void);

// ---- session ----
int  dbg_attached(void);
int  dbg_owner(void);              // DBG_OWNER_* holding the session
int  dbg_pid(void);
// Attach: 0 when attached and the target is stopped.  A target that does
// not stop within the wait is detached again (attach fails).
int  dbg_attach(int owner, int pid);
// Detach: leaves nothing behind that would trap, stops a running target
// first.  0: no longer traced (detached, or the process is gone).  -1: the
// process could not be let go safely (still running, an int3 or debug
// register that could not be undone, no elevation, PT_DETACH refused); the
// session then stays attached, with its owner, and claimed, so native
// debugging stays away from it.  The owner may retry, or give it up with
// dbg_disown: the next dbg_attach, by any front end, then retries the detach
// first.  A failed attach leaves the session disowned in the same way.
int  dbg_detach(void);
void dbg_disown(void);
// Retry the detach of a disowned session, if there is one: 0 when there is
// none (left), -1 when it still cannot be let go.  dbg_janitor_thread calls
// it every 10 s, so a game is not left frozen, and native debugging locked
// out, until some front end attaches again.
int  dbg_release_disowned(void);
void *dbg_janitor_thread(void *arg);      // started once, with the front ends
void dbg_kill(void);               // SIGKILL, then detach
void dbg_reset(void);              // forget the session (target already gone)

// Last stop of the attached process.
int      dbg_stop_signal(void);
uint64_t dbg_stop_dr6(void);       // DR6 at the last SIGTRAP (B0-B3, BS), else 0

// ---- threads ----
int  dbg_threads(int **out);       // malloc'd lwp ids; count, or <0
int  dbg_first_thread(void);       // 0 if none
int  dbg_stopped_thread(void);     // thread of the last stop (PT_LWPINFO), or 0
int  dbg_thread_alive(int lwp);
// Freeze a thread (stopped target): it stays suspended through every resume
// and step until thawed.  Detach thaws all.  0 = ok.
int  dbg_freeze(int lwp, int frozen);

// ---- registers ----
int  dbg_get_regs(int lwp, uint8_t reg[DBG_REG_SIZE]);
int  dbg_set_regs(int lwp, const uint8_t reg[DBG_REG_SIZE]);
void dbg_get_fpu(int lwp, struct dbg_fpu *out);   // zero-filled where unreadable

// ---- memory ----
// Software breakpoints are invisible: reads show the original bytes, and a
// write over one updates the byte it restores (the int3 stays).
uint64_t dbg_read_mem(uint64_t addr, void *buf, uint64_t len);  // bytes read (a prefix)
int      dbg_write_mem(uint64_t addr, const void *buf, uint64_t len);

// ---- breakpoints ----
int  dbg_set_swbp(uint64_t addr);
int  dbg_clear_swbp(uint64_t addr);   // -1 if the int3 could not be removed
                                      // (still there): the breakpoint stays set
// Hardware breakpoints and watchpoints.  Data lengths 1, 2, 4 or 8, the
// address aligned to it (what the CPU can watch); others are refused (an
// unaligned or longer watch is not split).  Execution breakpoints ignore
// length.  holder: a DBG_HOLDER bit; setting is idempotent per holder, and
// the register is freed when its last holder clears it.
int  dbg_set_hw(uint64_t addr, uint32_t length, uint32_t type, uint32_t holder);
int  dbg_clear_hw(uint64_t addr, uint32_t length, uint32_t type, uint32_t holder);
const struct dbg_hw_slot *dbg_hw_slots(void);     // DBG_MAX_HW entries

// ---- run control ----
// Continue the process (step_lwp 0) or single-step one thread; only_this:
// the other threads stay stopped during the step.
//
// Traps already queued when a breakpoint is removed (several threads hit it
// at once) are not reported: for a few seconds after removal, a SIGTRAP at
// a removed breakpoint is rewound past the int3 if needed and the target
// resumed.  Detach rewinds threads for removed software breakpoints too.
int  dbg_resume(int step_lwp, int only_this);
// The same, delivering signal sig (0: none) to thread sig_lwp: a continue
// passes it to the process as if no debugger were attached.
int  dbg_resume_signal(int step_lwp, int only_this, int sig, int sig_lwp);
int  dbg_running(void);
void dbg_interrupt(void);          // SIGSTOP; its stop is reported as SIGINT
int  dbg_poll(struct dbg_stop *out);   // 1: *out filled (session reset unless
                                       // STOPPED), 0: still running
// Stopped target that may have died meanwhile (e.g. a resume failed):
// 1 = it exited or is no longer ours (*out filled, session reset), else 0.
int  dbg_reap(struct dbg_stop *out);

// ---- kernel walks (no ptrace) ----
int  dbg_processes(struct dbg_proc **out);                       // malloc'd
int  dbg_modules(int pid, struct dbg_module **out);              // malloc'd
int  dbg_exports(int pid, uint64_t handle, struct dbg_export **out);
int  dbg_thread_infos(int pid, struct dbg_thread_info **out);    // malloc'd
