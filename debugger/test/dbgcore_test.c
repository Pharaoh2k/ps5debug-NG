// SPDX-License-Identifier: GPL-3.0-only
//
// The real dbgcore.c against the fake kernel (fake_kernel.c): attach and
// detach outcomes, breakpoint and watchpoint bookkeeping, trap
// classification, and the kernel walks' bounds.  Each check prints PASS or
// FAIL; the exit status is the number of failures.
//
// The invariant behind the attach/detach checks: dbgcore gives up its claim
// on a process (g_gdbstub_pid, which keeps native debugging away) only once
// it no longer traces it.  A traced process nobody claims is stopped, or
// will stop, with nobody to resume it; a released one with an int3 left in
// it crashes at the next hit.

#include "../source/dbgcore.c"
#include "fake_kernel.h"


static int failures;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) failures++;
}

// Claim and tracing agree: claimed while traced, released once not.
static int claim_consistent(void) {
    if (fk.traced) return g_gdbstub_pid == FK_PID && dbg_attached();
    return g_gdbstub_pid == 0 && !dbg_attached();
}

static void fresh(void) {
    dbg_reset();
    fk_reset(3);
}

static int attach(void) {
    fresh();
    return dbg_attach(DBG_OWNER_GDB, FK_PID);
}

// Run until a stop is reported (or `usec` of fake time pass).
static int poll_until(struct dbg_stop *st, uint64_t usec) {
    uint64_t end = fk.now + usec;
    while (fk.now < end) {
        if (dbg_poll(st)) return 1;
        sceKernelUsleep(1000);
    }
    return 0;
}

#define A (FK_MEM_BASE + 0x200)
#define B (FK_MEM_BASE + 0x300)

// ---- attach ----

static void t_attach_normal(void) {
    int rc = attach();
    check(rc == 0 && dbg_attached() && !fk.running && claim_consistent(),
          "attach: stops, claimed");
}

static void t_attach_wait_unlocked(void) {
    fresh();
    fk.attach_stop_at = fk.now + 3000000;   // stops 3 s in
    dbg_lock();                        // as every front end calls it
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    dbg_unlock();
    check(rc == 0 && fk.sleeps_unlocked > 0 && fk.sleeps_locked == 0,
          "attach: the wait for the stop does not hold dbg_lock");
    dbg_detach();
}

// Waiting for a running target to stop releases the lock; only the drain,
// elevated, keeps it (one 150 ms quiet window here).
static void t_detach_wait_unlocked(void) {
    fresh();
    dbg_lock();
    dbg_attach(DBG_OWNER_GDB, FK_PID);
    dbg_resume(0, 0);
    fk.ignore_sigstop = 1;             // the interrupt's SIGSTOP is held back...
    fk.on_sleep_at = fk.now + 2000000; // ...for 2 s
    int locked = fk.sleeps_locked, unlocked = fk.sleeps_unlocked;
    int rc = dbg_detach();
    dbg_unlock();
    int l = fk.sleeps_locked - locked, u = fk.sleeps_unlocked - unlocked;
    check(rc == 0 && !fk.traced && u >= 7000 && l <= 700,
          "detach: the 2 s wait for a running target releases dbg_lock; the drain keeps it ~150 ms");
    if (rc != 0 || u < 7000 || l > 700) printf("    (unlocked %d, locked %d sleeps of 250 us)\n", u, l);
}

static void t_attach_never_stops(void) {
    fresh();
    fk.attach_stop_sig = 0;            // the attach stop never comes
    fk.ignore_sigstop = 1;
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    check(rc != 0, "attach: a process that never stops is not reported attached");
    check(claim_consistent(), "attach: ... and the claim matches the tracing");
    check(dbg_owner() == DBG_OWNER_NONE, "attach: ... and no front end owns it");
    fk.ignore_sigstop = 0;             // it can stop now
    fk.attach_stop_sig = FK_SIGSTOP;
    rc = dbg_attach(DBG_OWNER_VS, FK_PID);
    check(rc == 0 && fk.n_detach == 1 && dbg_owner() == DBG_OWNER_VS,
          "attach: ... and the next attach finishes the detach first");
    dbg_detach();
}

static void t_attach_late_stop(void) {
    fresh();
    fk.attach_stop_at = fk.now + 6000000;   // after the 5 s attach wait
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    check(rc != 0, "attach: stop after the timeout fails the attach");
    check(!fk.traced && fk.n_detach == 1 && claim_consistent(),
          "attach: ... and backs out with PT_DETACH, claim released");
}

static void t_attach_exits(void) {
    fresh();
    fk.attach_stop_sig = 0;
    fk_queue_exit(0);                  // it exits instead of stopping
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    check(rc != 0 && claim_consistent(), "attach: a process that exits is not attached");
}

static void t_attach_other_signal_first(void) {
    fresh();
    fk.attach_stop_sig = FK_SIGTRAP;   // another signal reported before the SIGSTOP
    int rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
    fk_queue_stop(100, FK_SIGSTOP, 0, 0, 0);    // the attach's SIGSTOP, still pending
    struct dbg_stop st;
    int got = rc == 0 && dbg_resume(0, 0) == 0 ? poll_until(&st, 500000) : -1;
    check(rc == 0 && got == 0 && fk.running,
          "attach: the attach SIGSTOP behind another stop is swallowed, not reported");
    dbg_detach();
}

// ---- software breakpoints ----

static void t_clear_swbp_write_fails(void) {
    attach();
    int set = dbg_set_swbp(A);
    fk.mem_write_fail = 1;
    int rc = dbg_clear_swbp(A);
    uint8_t b = 0;
    dbg_read_mem(A, &b, 1);
    check(set == 0 && rc != 0, "swbp: a failed restore is reported");
    check(fk.mem[A - FK_MEM_BASE] == 0xCC && b == 0x90,
          "swbp: ... and the breakpoint stays known (reads show the original byte)");
    fk.mem_write_fail = 0;
    check(dbg_clear_swbp(A) == 0 && fk.mem[A - FK_MEM_BASE] == 0x90,
          "swbp: ... and can be removed once writing works");
    dbg_detach();
}

static void t_clear_swbp_unmapped(void) {
    attach();
    dbg_set_swbp(A);
    fk.mem_unmapped = 1;               // the module was unloaded
    int rc = dbg_clear_swbp(A);
    fk.mem_unmapped = 0;
    fk.mem[A - FK_MEM_BASE] = 0x55;    // something else mapped there later
    uint8_t b = 0;
    dbg_read_mem(A, &b, 1);
    uint8_t w = 0x66;
    dbg_write_mem(A, &w, 1);
    check(rc == 0 && b == 0x55 && fk.mem[A - FK_MEM_BASE] == 0x66,
          "swbp: one on a page that is gone is dropped (no stale byte, no int3 planted later)");
    dbg_detach();
}

// ---- detach ----

static void t_detach_normal(void) {
    attach();
    dbg_set_swbp(A);
    dbg_detach();
    check(!fk.traced && fk.mem[A - FK_MEM_BASE] == 0x90 && claim_consistent(),
          "detach: int3 restored, PT_DETACH, claim released");
}

static void t_detach_elevation_fails(void) {
    attach();
    fk.elev_fail = 1000;
    dbg_detach();
    check(claim_consistent(), "detach: no elevation: the claim stays with the traced process");
    fk.elev_fail = 0;
    check(dbg_attach(DBG_OWNER_VS, FK_PID) != 0 && dbg_owner() == DBG_OWNER_GDB,
          "detach: ... its owner keeps it: another front end cannot take it over");
    dbg_disown();                      // the owner gives up (e.g. its connection ended)
    int rc = dbg_attach(DBG_OWNER_VS, FK_PID);
    check(rc == 0 && fk.n_detach == 1 && fk.n_attach == 2 && dbg_owner() == DBG_OWNER_VS,
          "detach: ... and the next attach finishes the detach first");
    dbg_detach();
}

// While a retried detach waits (lock released), another front end's attach
// must not start a second detach of the same session.
static int reentry_rc = 99, reentry_owner = -1;
static void attach_from_elsewhere(void) {
    fk.on_sleep = NULL;
    reentry_owner = dbg_owner();
    reentry_rc = dbg_attach(DBG_OWNER_GDB, FK_PID);
}

static void t_retry_not_reentered(void) {
    fresh();
    fk.attach_stop_sig = 0;
    fk.ignore_sigstop = 1;
    dbg_attach(DBG_OWNER_GDB, FK_PID);      // fails, disowned, SIGSTOP pending
    fk.attach_stop_sig = FK_SIGSTOP;
    fk.on_sleep_at = fk.now + 500000;       // it can stop half a second into the retry
    fk.on_sleep = attach_from_elsewhere;
    dbg_lock();
    int rc = dbg_attach(DBG_OWNER_VS, FK_PID);
    dbg_unlock();
    check(reentry_rc == -1 && reentry_owner == DBG_OWNER_VS,
          "retry: owned by the retrying front end; another's attach meanwhile is refused");
    check(rc == 0 && fk.n_detach == 1 && dbg_owner() == DBG_OWNER_VS,
          "retry: ... and the retry still completes");
    dbg_detach();
}

// A disowned session is released without waiting for the next attach.
static void t_release_disowned(void) {
    attach();
    fk.detach_fail = 1;
    dbg_detach();
    dbg_disown();                      // e.g. the GDB connection ended
    check(dbg_release_disowned() != 0 && fk.traced && claim_consistent(),
          "janitor: while PT_DETACH still fails, the claim stays");
    fk.detach_fail = 0;
    check(dbg_release_disowned() == 0 && !fk.traced && claim_consistent(),
          "janitor: then it releases the disowned session");
    attach();
    check(dbg_release_disowned() == 0 && dbg_attached() && dbg_owner() == DBG_OWNER_GDB,
          "janitor: an owned session is left alone");
    dbg_detach();
}

static void t_detach_ptdetach_fails(void) {
    attach();
    fk.detach_fail = 1;
    dbg_detach();
    check(fk.traced && claim_consistent(), "detach: PT_DETACH fails: the claim stays");
    fk.detach_fail = 0;
    dbg_detach();
    check(!fk.traced && claim_consistent(), "detach: ... and a second detach releases it");
}

static void t_detach_process_exits(void) {
    attach();
    fk_queue_exit(0);                  // exits as soon as it runs
    dbg_detach();
    check(!fk.traced && claim_consistent(), "detach: the process exits meanwhile: released");
}

static void t_kill(void) {
    attach();
    dbg_kill();
    check(!fk.alive && claim_consistent(), "kill: released");
}

static void t_detach_running_never_stops(void) {
    attach();
    dbg_resume(0, 0);
    fk.ignore_sigstop = 1;
    dbg_detach();
    check(claim_consistent(), "detach: a target that never stops keeps the claim");
    fk.ignore_sigstop = 0;
    dbg_detach();
    check(!fk.traced && claim_consistent(), "detach: ... and a later detach completes");
}

static void t_detach_rewinds_recent_removals(void) {
    attach();
    // Three breakpoints removed just before the detach; a thread hit the
    // first one, its trap still queued (one past the int3).
    uint64_t r0 = FK_MEM_BASE + 0x800;
    for (int i = 0; i < 3; i++) {
        dbg_set_swbp(r0 + (uint64_t)i);
        dbg_clear_swbp(r0 + (uint64_t)i);
    }
    struct fk_lwp *l = fk_find(101);
    fk_set_rip(101, r0 + 1);
    l->si_valid = 1;
    l->si_signo = FK_SIGTRAP;
    l->si_code = FK_TRAP_BRKPT;
    // Every software breakpoint slot in use when detaching.
    for (int i = 0; i < DBG_MAX_SWBP; i++) dbg_set_swbp(FK_MEM_BASE + 0x1000 + (uint64_t)i);
    dbg_detach();
    check(fk_rip(101) == r0 && !fk.traced,
          "detach: a thread one past a just-removed int3 is rewound, also with every slot in use");
}

static void t_detach_int3_restore_fails(void) {
    attach();
    dbg_set_swbp(A);
    fk.mem_write_fail = 1;
    dbg_detach();
    int left = fk.mem[A - FK_MEM_BASE] == 0xCC;
    check(!(left && !fk.traced), "detach: never lets go of a process with our int3 in it");
    check(claim_consistent(), "detach: ... claim matches the tracing");
    fk.mem_write_fail = 0;
    dbg_detach();
    check(!fk.traced && fk.mem[A - FK_MEM_BASE] == 0x90 && claim_consistent(),
          "detach: ... and completes once writing works");
}

// ---- watchpoints ----

static int hw_active(void) {
    int n = 0;
    for (int i = 0; i < DBG_MAX_HW; i++) n += s_hw[i].active;
    return n;
}

static int hw_on(uint64_t addr) {
    for (int i = 0; i < DBG_MAX_HW; i++)
        if (s_hw[i].active && s_hw[i].addr == addr) return 1;
    return 0;
}

#define Z2 DBG_HOLDER(2)
#define Z3 DBG_HOLDER(3)
#define Z4 DBG_HOLDER(4)

static void t_watch_identity(void) {
    attach();
    int r1 = dbg_set_hw(A, 4, DBG_HW_WRITE, Z2);
    int r2 = dbg_set_hw(A, 8, DBG_HW_WRITE, Z2);
    check(r1 == 0 && r2 == 0 && hw_active() == 2,
          "watch: same address, different length: two debug registers");
    dbg_clear_hw(A, 8, DBG_HW_WRITE, Z2);
    int still = 0;
    for (int i = 0; i < DBG_MAX_HW; i++)
        if (s_hw[i].active && s_hw[i].addr == A && s_hw[i].length == 4) still = 1;
    check(still && hw_active() == 1, "watch: ... removing one leaves the other");
    dbg_clear_hw(A, 4, DBG_HW_WRITE, Z2);

    dbg_set_hw(B, 4, DBG_HW_RDWR, Z3);   // GDB rwatch and awatch on one variable
    dbg_set_hw(B, 4, DBG_HW_RDWR, Z4);
    check(hw_active() == 1, "watch: rwatch and awatch on one variable share a register");
    dbg_clear_hw(B, 4, DBG_HW_RDWR, Z3);
    check(hw_on(B), "watch: ... removing the rwatch keeps the awatch");
    dbg_clear_hw(B, 4, DBG_HW_RDWR, Z4);
    check(!hw_on(B), "watch: ... and removing the awatch frees it");

    dbg_set_hw(B, 4, DBG_HW_RDWR, Z4);   // Z/z are idempotent (RSP)
    dbg_set_hw(B, 4, DBG_HW_RDWR, Z4);
    dbg_clear_hw(B, 4, DBG_HW_RDWR, Z4);
    check(!hw_on(B) && hw_active() == 0, "watch: set twice by one holder, one clear frees it");
    check(dbg_clear_hw(B, 4, DBG_HW_RDWR, Z4) != 0, "watch: clearing what is not set fails");
    check(dbg_set_hw(A, 4, DBG_HW_WRITE, Z2) == 0 && dbg_set_hw(A + 2, 4, DBG_HW_WRITE, Z2) != 0,
          "watch: an unaligned watch is refused (not split)");
    dbg_clear_hw(A, 4, DBG_HW_WRITE, Z2);
    check(dbg_set_hw(A, 3, DBG_HW_WRITE, Z2) != 0, "watch: a length the CPU cannot watch is refused");
    dbg_detach();
}

// ---- trap classification ----

static void t_step_lands_past_breakpoint(void) {
    attach();
    uint64_t x = fk_rip(100);
    dbg_set_swbp(x);
    // The thread steps over the original 1-byte instruction at x (as after
    // a step-off) and stops at x + 1; DR6.BS was lost (setting the debug
    // registers clears DR6 in every thread).  Not a hit of the int3 at x.
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_TRACE, x + 1, 0);
    struct dbg_stop st;
    dbg_resume(100, 1);
    int got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_STEP && fk_rip(100) == x + 1,
          "trap: a step stop one past a breakpoint is a step (rip not rewound)");

    // A real int3 hit (TRAP_BRKPT) by the stepping thread is the breakpoint.
    fk_set_rip(100, x);
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    dbg_resume(100, 1);
    got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_SWBP && fk_rip(100) == x,
          "trap: an int3 hit while stepping is the breakpoint (rip rewound)");

    // No siginfo: the old heuristic decides (int3 at rip-1 is a hit).
    fk.lwpinfo_no_si = 1;
    fk_set_rip(100, x);
    fk_queue_stop(100, FK_SIGTRAP, FK_TRAP_BRKPT, x + 1, 0);
    dbg_resume(0, 0);
    got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_SWBP && fk_rip(100) == x,
          "trap: without siginfo an int3 hit is still found");
    fk.lwpinfo_no_si = 0;
    dbg_detach();
}

static void t_dr6_firmware_gate(void) {
    attach();
    fk.kern_path = 0;                  // firmware outside the kernel dbreg path
    dbg_set_hw(A, 1, DBG_HW_EXEC, DBG_HOLDER(1));
    struct fk_lwp *l = fk_find(100);
    l->kern_differs = 1;               // kernel reads give unrelated bytes there
    memset(l->kern_dbregs, 0, sizeof(l->kern_dbregs));
    uint64_t b0 = 1;
    memcpy(l->kern_dbregs + 0x30, &b0, 8);
    int kern_before = fk.n_getdbregs_kern;
    struct dbg_stop st;
    dbg_resume(100, 1);                // completes as a TRAP_TRACE stop with DR6.BS
    int got = poll_until(&st, 500000);
    check(got && st.reason == DBG_R_STEP && fk.n_getdbregs_kern == kern_before,
          "dr6: outside the kernel dbreg path DR6 is read with PT_GETDBREGS");
    l->kern_differs = 0;
    fk.kern_path = 1;
    dbg_detach();
}

// ---- kernel walks ----

static void t_exports_bounds(void) {
    fresh();
    // kproc+0x3E8 -> list head -> dynlib object -> dynsec -> tables
    static uint8_t kproc[0x400], obj[0x200], dynsec[0x48];
    static intptr_t head;
    struct elf64_sym syms[3];
    memset(syms, 0, sizeof(syms));
    static const char tab[] = "\0AAAAAAAAAAA#B#C\0xyz";   // ends 3 bytes after "xyz"
    char *strtab = (char *)malloc(sizeof(tab) - 1);       // exact size: ASan sees over-reads
    memcpy(strtab, tab, sizeof(tab) - 1);
    syms[0] = (struct elf64_sym){1, 0, 0, 1, 0x1000, 8};                     // a NID
    syms[1] = (struct elf64_sym){(uint32_t)(sizeof(tab) - 1 - 3), 0, 0, 1, 0x2000, 8};  // 3 bytes from the end
    syms[2] = (struct elf64_sym){0, 0, 0, 0, 0x3000, 8};                     // undefined
    head = (intptr_t)obj;
    intptr_t headp = (intptr_t)&head;
    memcpy(kproc + 0x3E8, &headp, 8);
    uint64_t handle = 7, zero = 0;
    memcpy(obj + 0x00, &zero, 8);
    memcpy(obj + 0x28, &handle, 8);
    intptr_t dp = (intptr_t)dynsec, sp = (intptr_t)syms, tp = (intptr_t)strtab;
    uint64_t ssz = sizeof(syms), tsz = sizeof(tab) - 1;
    memcpy(obj + 0x148, &dp, 8);
    memcpy(dynsec + 0x28, &sp, 8);
    memcpy(dynsec + 0x30, &ssz, 8);
    memcpy(dynsec + 0x38, &tp, 8);
    memcpy(dynsec + 0x40, &tsz, 8);
    fk.kproc = (uintptr_t)kproc;
    struct dbg_export *e = NULL;
    int n = dbg_exports(FK_PID, 7, &e);
    check(n == 1 && e && !strcmp(e->nid, "AAAAAAAAAAA"),
          "exports: a name near the end of the string table is not read past it");
    free(e);
    free(strtab);

    // A string table shorter than a NID.
    static const char tiny[] = "\0ab";
    char *t2 = (char *)malloc(3);
    memcpy(t2, tiny, 3);
    tp = (intptr_t)t2;
    tsz = 3;
    syms[1].st_name = 1;
    memcpy(dynsec + 0x38, &tp, 8);
    memcpy(dynsec + 0x40, &tsz, 8);
    e = NULL;
    n = dbg_exports(FK_PID, 7, &e);
    check(n == 0, "exports: a string table shorter than a NID yields nothing");
    free(e);
    free(t2);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    t_attach_normal();
    t_attach_wait_unlocked();
    t_detach_wait_unlocked();
    t_attach_never_stops();
    t_attach_late_stop();
    t_attach_exits();
    t_attach_other_signal_first();
    t_clear_swbp_write_fails();
    t_clear_swbp_unmapped();
    t_detach_normal();
    t_detach_elevation_fails();
    t_retry_not_reentered();
    t_release_disowned();
    t_detach_ptdetach_fails();
    t_detach_process_exits();
    t_kill();
    t_detach_running_never_stops();
    t_detach_rewinds_recent_removals();
    t_detach_int3_restore_fails();
    t_watch_identity();
    t_step_lands_past_breakpoint();
    t_dr6_firmware_gate();
    t_exports_bounds();
    printf("%s (%d failed)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
