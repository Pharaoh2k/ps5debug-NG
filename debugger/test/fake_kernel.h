// SPDX-License-Identifier: GPL-3.0-only
//
// A scripted stand-in for the PS5 kernel calls dbgcore.c and gdbstub.c make
// (ptrace, wait4, kill, process memory, kernel reads, elevation, time), so
// the real debug core runs on the host.  What it assumes about the kernel,
// and what a console run must therefore confirm, is listed in README.md.
#pragma once
#include <stdint.h>
#include <stddef.h>

#define FK_PID      77
#define FK_MAX_LWP  8
#define FK_MAX_EV   16
#define FK_MEM_BASE 0x400000ull
#define FK_MEM_SIZE 0x2000

#define FK_SIGTRAP  5
#define FK_SIGSTOP  17
#define FK_TRAP_BRKPT 1
#define FK_TRAP_TRACE 2

struct fk_lwp {
    int      id;
    uint8_t  regs[0xB0];        // FreeBSD struct reg; rip at 0x88
    uint8_t  dbregs[0xB8];      // struct dbreg as PT_GET/SETDBREGS copy it
    uint8_t  kern_dbregs[0xB8]; // what kern_get_dbregs returns (normally = dbregs)
    int      kern_differs;      // kern_get_dbregs returns kern_dbregs, not dbregs
    int      suspended;
    int      stepping;
    // siginfo of the thread's last stop (PT_LWPINFO)
    int      si_valid, si_signo, si_code;
};

// A status wait4 will report once the process runs and `at` has passed:
// a stop (on lwp, with siginfo), an exit, or death by a signal.
struct fk_event {
    enum { FK_EV_STOP, FK_EV_EXIT, FK_EV_SIGNALED } kind;
    int      sig;               // stop: signal; exit: code; signaled: signal
    int      lwp;
    int      si_valid, si_code;
    uint64_t rip;               // stop: the thread's rip (0: unchanged)
    uint64_t dr6;               // stop: DR6 the thread's pcb holds
    uint64_t at;                // fake time (usec) from which it is reported
};

struct fk_state {
    // the process
    int traced;                 // we are its tracer
    int running;                // not stopped (a stop must be collected by wait4)
    int alive;
    int last_lwp;               // thread of the last reported stop
    int nlwp;
    struct fk_lwp lwp[FK_MAX_LWP];
    struct fk_event ev[FK_MAX_EV];
    int nev;

    // its memory: [FK_MEM_BASE, FK_MEM_BASE + FK_MEM_SIZE)
    uint8_t mem[FK_MEM_SIZE];

    // knobs
    int attach_fail;            // PT_ATTACH fails
    int attach_stop_sig;        // the attach stop's signal (0: none queued;
                                // with ignore_sigstop: its SIGSTOP stays pending)
    uint64_t attach_stop_at;    // ... reported from this time on
    int continue_fail;          // PT_CONTINUE fails (EBUSY), process alive
    int detach_fail;            // PT_DETACH fails
    int elev_fail;              // the next n elev_save_and_set calls fail
    int ignore_sigstop;         // the process cannot stop: a SIGSTOP stays pending
    int pending_sigstop;        // one is pending (reported once it can stop)
    int mem_write_fail;         // proc_write_mem fails (the page stays readable)
    int mem_unmapped;           // reads and writes fail: the page is gone
    int kern_path;              // fw_uses_kernel_dbreg_path()
    int lwpinfo_no_si;          // PT_LWPINFO never sets PL_FLAG_SI
    int eintr_recv;             // the next n sceNetRecv calls fail with EINTR
    int eintr_send;             // the next n sceNetSend calls fail with EINTR

    uint64_t on_sleep_at;       // from this time on, ignore_sigstop is cleared
    void (*on_sleep)(void);     // called from a sleep with the mutex released

    uint64_t now;               // fake clock, usec; sceKernelUsleep advances it
    uintptr_t kproc;            // what kernel_get_proc_fast returns

    // the payload mutex dbg_lock and elevation take, error-checking like the
    // PS5 default: held or not (a relock by the holder fails with EDEADLK),
    // and what happened while it was held
    int lock_depth;
    int sleeps_locked, sleeps_unlocked;   // sceKernelUsleep calls
    int sends_locked;                     // sceNetSend calls

    // what happened
    int n_attach, n_detach, n_continue, n_step, n_suspend, n_setdbregs;
    int n_getdbregs_ptrace, n_getdbregs_kern;
    char log[4096];             // space-separated ptrace/kill calls
};

extern struct fk_state fk;

void fk_reset(int nlwp);
void fk_queue_stop(int lwp, int sig, int si_code, uint64_t rip, uint64_t dr6);
void fk_queue_exit(int code);
uint64_t fk_rip(int lwp);
void fk_set_rip(int lwp, uint64_t rip);
struct fk_lwp *fk_find(int lwp);
