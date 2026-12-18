// SPDX-License-Identifier: GPL-3.0-only
//
// The PS5 debug target of the VS session, on dbgcore.
//
// Breakpoint policy: hardware (debug registers) by default.  A software int3
// is written through DMAP to the shared physical page, so in a system
// library it would land in every process; software breakpoints are used only
// in the game's own /app0 code, once the four hardware slots are taken.
//
// A thread stopped on a breakpoint executes that instruction first when the
// target resumes (the breakpoint is lifted for one single step), or it would
// hit it again at once.  Breakpoints changed while the target runs are
// applied during a short pause VS never sees.
//
// dbgcore already rewinds int3 hits and drops queued hits of removed
// breakpoints; what is left as an unexplained SIGTRAP is resumed quietly a
// few times per place before it is reported.

#include "ps5_target.h"
#include "vr_sys.h"
#include "dbgcore.h"
#include "stackwalk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int sceKernelUsleep(unsigned int usec);

#define MAX_EVENTS      32
#define MAX_BPS         64
#define MAX_OWNERS      8
#define MAX_AT_BP       64
#define MAX_SPURIOUS    32
#define SPURIOUS_RESUMES 3
#define REG_CACHE       16
#define MAX_SUSP        64
#define PAGE            4096
#define CACHE_PAGES     256          // per cache: module code/tables, and stack memory
#define NIDS_PATH       "/data/ps5debug-ng/nids.csv"

// dbgcore holder bits: one per kind of VS request (VS keeps its own records,
// one per (address, size, access)), clear of GDB's Z types (1-4).
#define VS_HOLDER_EXEC       DBG_HOLDER(8)
#define VS_HOLDER_WATCH(a)   DBG_HOLDER(9 + (int)(a))

typedef struct {
    uint64_t addr;
    int      hw;
    vr_uuid  owners[MAX_OWNERS];
    int      nowners;
} bp_t;

typedef struct {
    uint64_t  addr;
    int       size;
    vr_access access;
    vr_uuid   owners[MAX_OWNERS];
    int       nowners;
} wp_t;

typedef struct {
    vr_target base;                  // first: a ps5_target * is a vr_target *
    int       attached, pid, main_tid;
    uint32_t  gen;                   // increments on every stop
    int       stop_requested;
    int       step_tid;              // thread being single-stepped (VS step)

    vr_event  events[MAX_EVENTS];
    int       nevents;

    vr_module *mods;                 // as of the last stop
    struct dbg_module *dmods;
    int        nmods;
    vr_thread *threads;
    int        nthreads;
    struct { uint32_t gen; int tid; vr_regs r; } regs[REG_CACHE];
    int        regs_next;

    bp_t       bps[MAX_BPS];
    int        nbps;
    wp_t       wps[DBG_MAX_HW];
    int        nwps;
    struct { int tid; uint64_t addr; } at_bp[MAX_AT_BP];
    int        nat_bp;
    struct { int tid; uint64_t addr; int count; } spurious[MAX_SPURIOUS];
    int        nspurious;
    struct { int tid, count; } susp[MAX_SUSP];      // Freeze/Thaw counts
    int        nsusp;
    // A signal stop to pass on at the next resume (0: none): the target gets
    // it as if no debugger were attached, unless the thread was moved on.
    struct { int tid, sig; uint64_t rip; } pend;
    int        event_tid;            // thread of the last breakpoint/step/fault stop

    // Stacks and names.  Memory is read through two page caches: module
    // memory (code, unwind tables) is constant while attached; everything
    // else (stacks) is valid until the next stop.
    sw_ctx     sw;
    sw_module *swmods;
    struct cpage { uint64_t addr; uint32_t gen; uint8_t state; } cmod[CACHE_PAGES], cstk[CACHE_PAGES];
    uint8_t   *cache_mem;            // 2 * CACHE_PAGES pages
    int        names_tried;
} ps5_target;

#define P(t) ((ps5_target *)(t))

static int same_owner(const vr_uuid *a, const vr_uuid *b) { return !memcmp(a, b, sizeof(*a)); }

static void push_event(ps5_target *p, const vr_event *ev) {
    if (p->nevents == MAX_EVENTS) {
        vr_log("  [ERR] target event queue full; event dropped");
        return;
    }
    p->events[p->nevents++] = *ev;
}

// ---- caches -------------------------------------------------------------------

static const char *basename_of(const char *path) {
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static void refresh_modules(ps5_target *p) {
    struct dbg_module *dm;
    int n = dbg_modules(p->pid, &dm);
    if (n < 0) return;                       // keep the previous list
    vr_module *m = (vr_module *)calloc((size_t)(n ? n : 1), sizeof(vr_module));
    if (!m) { free(dm); return; }
    for (int i = 0; i < n; i++) {
        snprintf(m[i].path, sizeof(m[i].path), "%s", dm[i].path);
        snprintf(m[i].name, sizeof(m[i].name), "%s", basename_of(dm[i].path));
        m[i].base = dm[i].base;
        m[i].size = dm[i].size;
    }
    sw_module *sm = (sw_module *)calloc((size_t)(n ? n : 1), sizeof(sw_module));
    if (!sm) { free(m); free(dm); return; }
    for (int i = 0; i < n; i++) {
        sm[i].base = dm[i].base;
        sm[i].size = dm[i].size;
        sm[i].eh_frame_hdr = dm[i].eh_frame_hdr;
        sm[i].handle = dm[i].handle;
        sm[i].name = m[i].name;
    }
    free(p->mods);
    free(p->dmods);
    free(p->swmods);
    p->mods = m;
    p->dmods = dm;
    p->swmods = sm;
    p->nmods = n;
    p->sw.mods = sm;
    p->sw.nmods = n;
}

static void refresh_threads(ps5_target *p) {
    int *lwps;
    int n = dbg_threads(&lwps);
    if (n < 0) return;
    struct dbg_thread_info *ti;
    int nti = dbg_thread_infos(p->pid, &ti);
    vr_thread *th = (vr_thread *)calloc((size_t)(n ? n : 1), sizeof(vr_thread));
    if (!th) { free(lwps); free(ti); return; }
    if (!p->main_tid && n) p->main_tid = lwps[0];
    for (int i = 0; i < n; i++) {
        th[i].tid = lwps[i];
        th[i].is_main = lwps[i] == p->main_tid;
        for (int j = 0; j < nti; j++)
            if (ti[j].tid == lwps[i]) {
                snprintf(th[i].name, sizeof(th[i].name), "%s", ti[j].name);
                break;
            }
    }
    free(lwps);
    free(ti);
    free(p->threads);
    p->threads = th;
    p->nthreads = n;
}

static const vr_module *module_at(ps5_target *p, uint64_t addr) {
    for (int i = 0; i < p->nmods; i++)
        if (addr - p->mods[i].base < p->mods[i].size) return &p->mods[i];
    return NULL;
}

static int cached_read(void *ctx, uint64_t addr, void *buf, size_t n);
static int exports_of(void *ctx, uint64_t handle, sw_export **out);

static void reset(ps5_target *p) {
    sw_free(&p->sw);
    sw_init(&p->sw);
    p->sw.read = cached_read;
    p->sw.read_ctx = p;
    p->sw.exports = exports_of;
    p->sw.exports_ctx = p;
    free(p->swmods);
    p->swmods = NULL;
    free(p->cache_mem);
    p->cache_mem = NULL;
    memset(p->cmod, 0, sizeof(p->cmod));
    memset(p->cstk, 0, sizeof(p->cstk));
    p->names_tried = 0;
    p->attached = 0;
    p->pid = 0;
    p->main_tid = 0;
    p->stop_requested = 0;
    p->step_tid = 0;
    p->nevents = 0;
    free(p->mods);
    free(p->dmods);
    free(p->threads);
    p->mods = NULL;
    p->dmods = NULL;
    p->threads = NULL;
    p->nmods = p->nthreads = 0;
    memset(p->regs, 0, sizeof(p->regs));
    p->nbps = p->nwps = p->nat_bp = p->nspurious = p->nsusp = 0;
    memset(&p->pend, 0, sizeof(p->pend));
}

// ---- registers ----------------------------------------------------------------

static uint64_t u64_at(const uint8_t *b, int off) { uint64_t v; memcpy(&v, b + off, 8); return v; }
static uint32_t u32_at(const uint8_t *b, int off) { uint32_t v; memcpy(&v, b + off, 4); return v; }
static uint16_t u16_at(const uint8_t *b, int off) { uint16_t v; memcpy(&v, b + off, 2); return v; }

static const int k_gp_offsets[VR_NGP] = {
    DBG_REG_RAX, DBG_REG_RBX, DBG_REG_RCX, DBG_REG_RDX, DBG_REG_RSI, DBG_REG_RDI,
    DBG_REG_RBP, DBG_REG_RSP, DBG_REG_R8, DBG_REG_R9, DBG_REG_R10, DBG_REG_R11,
    DBG_REG_R12, DBG_REG_R13, DBG_REG_R14, DBG_REG_R15,
};

// (Lock held, stopped.)
static int read_regs(ps5_target *p, int tid, vr_regs *out) {
    for (int i = 0; i < REG_CACHE; i++)
        if (p->regs[i].gen == p->gen && p->regs[i].tid == tid && tid) {
            *out = p->regs[i].r;
            return 0;
        }
    uint8_t reg[DBG_REG_SIZE];
    if (dbg_get_regs(tid, reg) != 0) return -1;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < VR_NGP; i++) out->gp[i] = u64_at(reg, k_gp_offsets[i]);
    out->rip = u64_at(reg, DBG_REG_RIP);
    out->rflags = u64_at(reg, DBG_REG_RFLAGS);
    out->cs = (uint16_t)u64_at(reg, DBG_REG_CS);
    out->ss = (uint16_t)u64_at(reg, DBG_REG_SS);
    out->ds = u16_at(reg, DBG_REG_DS);
    out->es = u16_at(reg, DBG_REG_ES);
    out->fs = u16_at(reg, DBG_REG_FS);
    out->gs = u16_at(reg, DBG_REG_GS);

    struct dbg_fpu f;
    dbg_get_fpu(tid, &f);
    const uint8_t *fx = f.fx;
    out->has_fpu = 1;
    for (int i = 0; i < 8; i++) memcpy(out->st[i], fx + 0x20 + 16 * i, 10);
    out->fctrl = u16_at(fx, 0x00);
    out->fstat = u16_at(fx, 0x02);
    uint8_t abridged = fx[0x04];                 // bit set = register not empty
    out->ftag = 0;
    for (int i = 0; i < 8; i++)
        if (!(abridged & (1u << i))) out->ftag |= 3u << (2 * i);
    out->fiseg = u16_at(fx, 0x0C);
    out->fioff = u32_at(fx, 0x08);
    out->foseg = u16_at(fx, 0x14);
    out->fooff = u32_at(fx, 0x10);
    out->fop = u16_at(fx, 0x06) & 0x7FFu;
    memcpy(out->xmm, fx + 0xA0, sizeof(out->xmm));
    out->mxcsr = u32_at(fx, 0x18);
    out->fs_base = f.fs_base;
    out->gs_base = f.gs_base;
    memcpy(out->ymmh, f.ymmh, sizeof(out->ymmh));

    p->regs[p->regs_next].gen = p->gen;
    p->regs[p->regs_next].tid = tid;
    p->regs[p->regs_next].r = *out;
    p->regs_next = (p->regs_next + 1) % REG_CACHE;
    return 0;
}

static uint64_t rip_of(ps5_target *p, int tid) {
    vr_regs r;
    return read_regs(p, tid, &r) == 0 ? r.rip : 0;
}

// ---- breakpoints: bookkeeping ---------------------------------------------------

static bp_t *bp_find(ps5_target *p, uint64_t addr) {
    for (int i = 0; i < p->nbps; i++)
        if (p->bps[i].addr == addr) return &p->bps[i];
    return NULL;
}

static int hw_used(ps5_target *p) {
    int n = p->nwps;
    for (int i = 0; i < p->nbps; i++) n += p->bps[i].hw;
    return n;
}

static int own_code(ps5_target *p, uint64_t addr) {
    const vr_module *m = module_at(p, addr);
    return m && !strncmp(m->path, "/app0/", 6);
}

static int plant(const bp_t *b) {
    return b->hw ? dbg_set_hw(b->addr, 1, DBG_HW_EXEC, VS_HOLDER_EXEC) : dbg_set_swbp(b->addr);
}

static int unplant(const bp_t *b) {
    int rc = b->hw ? dbg_clear_hw(b->addr, 1, DBG_HW_EXEC, VS_HOLDER_EXEC) : dbg_clear_swbp(b->addr);
    if (rc != 0)
        vr_log("  [ps5] removing %s breakpoint at %#llx failed", b->hw ? "hw" : "sw",
               (unsigned long long)b->addr);
    return rc;
}

// Forget a breakpoint that is no longer planted.
static void bp_drop(ps5_target *p, bp_t *b) {
    uint64_t addr = b->addr;
    *b = p->bps[--p->nbps];
    for (int i = 0; i < p->nat_bp; i++)
        if (p->at_bp[i].addr == addr) p->at_bp[i--] = p->at_bp[--p->nat_bp];
}

static uint64_t at_bp_take(ps5_target *p, int tid) {
    for (int i = 0; i < p->nat_bp; i++)
        if (p->at_bp[i].tid == tid) {
            uint64_t a = p->at_bp[i].addr;
            p->at_bp[i] = p->at_bp[--p->nat_bp];
            return a;
        }
    return 0;
}

static void at_bp_set(ps5_target *p, int tid, uint64_t addr) {
    at_bp_take(p, tid);
    if (p->nat_bp < MAX_AT_BP) {
        p->at_bp[p->nat_bp].tid = tid;
        p->at_bp[p->nat_bp].addr = addr;
        p->nat_bp++;
    }
}

// ---- stops ----------------------------------------------------------------------

static void refresh_after_stop(ps5_target *p) {
    refresh_threads(p);
    refresh_modules(p);
}

// Turn a dbgcore stop into a VS event (lock held).  report = 0: record the
// stop (caches, breakpoint positions) without telling VS.  Returns 1 if an
// event was queued, 0 if the stop was absorbed (target may be running again).
static void resume_locked(ps5_target *p);
static int fault_signal(int sig);
static int stop_signal(int sig);

static int handle_stop(ps5_target *p, const struct dbg_stop *st, int report) {
    vr_event ev;
    memset(&ev, 0, sizeof(ev));
    if (st->kind != DBG_STOPPED) {
        ev.kind = st->kind == DBG_EXITED ? VR_EV_EXITED : VR_EV_KILLED;
        ev.code = st->kind == DBG_LOST ? 0 : st->sig;
        vr_log("  [ps5] process gone (%s %d)",
               st->kind == DBG_EXITED ? "exit" : st->kind == DBG_SIGNALED ? "signal" : "lost", st->sig);
        reset(p);
        push_event(p, &ev);
        return 1;
    }
    p->gen++;
    int tid = st->lwp > 0 ? st->lwp : p->main_tid;
    int stepping = p->step_tid == tid;
    p->step_tid = 0;

    ev.kind = VR_EV_STOPPED;
    ev.tid = tid;
    ev.sig = st->sig;
    switch (st->reason) {
        case DBG_R_INTERRUPT: ev.reason = VR_STOP_INTERRUPT; break;
        case DBG_R_SIGNAL:    ev.reason = VR_STOP_SIGNAL; break;
        case DBG_R_STEP:      ev.reason = VR_STOP_STEP; ev.addr = st->addr; break;
        case DBG_R_SWBP:
        case DBG_R_HWBP:      ev.reason = VR_STOP_BREAKPOINT; ev.addr = st->addr; break;
        case DBG_R_WATCH:     ev.reason = VR_STOP_WATCHPOINT; ev.addr = st->addr; break;
        default:              ev.reason = VR_STOP_TRAP; ev.addr = st->addr; break;
    }
    // Stopped on (or stepped onto) one of our breakpoints: step off it first
    // when resuming.
    if ((ev.reason == VR_STOP_BREAKPOINT || ev.reason == VR_STOP_STEP) && bp_find(p, ev.addr))
        at_bp_set(p, tid, ev.addr);
    if (!report) return 0;

    // A hit of a breakpoint VS removed that could not be lifted then: not
    // VS's.  Lift it now if possible, step off it otherwise, and go on.
    bp_t *orphan = ev.reason == VR_STOP_BREAKPOINT ? bp_find(p, ev.addr) : NULL;
    if (orphan && orphan->nowners == 0 && !p->stop_requested) {
        if (unplant(orphan) == 0) bp_drop(p, orphan);
        resume_locked(p);
        return 0;
    }

    if (ev.reason == VR_STOP_SIGNAL && !st->interrupted) {
        p->pend.tid = tid;
        p->pend.sig = st->sig;
        p->pend.rip = rip_of(p, tid);
        if (!fault_signal(st->sig)) {
            // Not a crash (SIGUSR1, SIGALRM, SIGPIPE...): the game's business.
            // Passed on at once, unless a Break All is waiting for this stop.
            // A stop signal is not: the stopped game would hang the session
            // (a crash handler may stop itself for the crash reporter).
            if (stop_signal(st->sig)) {
                vr_log("  [ps5] stop signal %d on thread %#x not delivered", st->sig, tid);
                memset(&p->pend, 0, sizeof(p->pend));
            }
            if (!p->stop_requested) {
                if (p->pend.sig) vr_log("  [ps5] signal %d on thread %#x passed to the process", st->sig, tid);
                resume_locked(p);
                return 0;
            }
            ev.reason = VR_STOP_INTERRUPT;
        }
        if (ev.reason == VR_STOP_SIGNAL) {
            ev.sig_code = st->si_code;
            ev.fault_addr = st->si_addr;
            ev.ip = p->pend.rip;
        }
    }

    // One instruction does not load modules or start threads: skip the
    // kernel walks on single steps (they add up on every F10/F11).
    if (!(stepping && ev.reason == VR_STOP_STEP))
        refresh_after_stop(p);
    ev.requested = p->stop_requested;
    p->stop_requested = 0;
    p->event_tid = ev.reason == VR_STOP_INTERRUPT ? 0 : tid;

    if (ev.reason == VR_STOP_TRAP && !ev.requested) {
        int k = 0;
        while (k < p->nspurious && !(p->spurious[k].tid == tid && p->spurious[k].addr == ev.addr)) k++;
        if (k == p->nspurious && k < MAX_SPURIOUS) {
            p->spurious[k].tid = tid;
            p->spurious[k].addr = ev.addr;
            p->spurious[k].count = 0;
            p->nspurious++;
        }
        if (k < p->nspurious && ++p->spurious[k].count <= SPURIOUS_RESUMES) {
            vr_log("  [ps5] unexplained SIGTRAP on thread %#x at %#llx (dr6 %#llx); resuming",
                   tid, (unsigned long long)ev.addr, (unsigned long long)st->dr6);
            if (dbg_resume(0, 0) == 0) return 0;
        }
    }
    push_event(p, &ev);
    return 1;
}

// Signals reported to VS as exceptions; the others are passed on silently.
static int fault_signal(int sig) {
    return sig == 4 || sig == 6 || sig == 8 || sig == 10 || sig == 11 || sig == 12;  // ILL ABRT FPE BUS SEGV SYS
}

static int stop_signal(int sig) {
    return sig == 17 || sig == 18 || sig == 21 || sig == 22;          // STOP TSTP TTIN TTOU
}

// A pause in a wait for the target, with the lock released (as the GDB stub
// does while a target runs): other debuggers and process memory access are
// not held up for seconds.  The session is ours meanwhile: the claim and the
// owner check keep every other entry point off it.
static void lock_pause(unsigned usec) {
    dbg_unlock();
    sceKernelUsleep(usec);
    dbg_lock();
}

// Wait (lock held, released between polls) up to ms for the running target
// to stop.  1 = *st filled.  Measured, not counted: short sleeps last a
// scheduler tick on the PS5.
static int wait_stop(struct dbg_stop *st, int ms) {
    uint64_t end = vr_time_100ns() + (uint64_t)ms * 10000;
    for (;;) {
        if (dbg_poll(st)) return 1;
        if (vr_time_100ns() >= end) return 0;
        lock_pause(250);
    }
}

// Lift the breakpoint at addr, single-step tid alone, put the breakpoint
// back (lock held, stopped).  *st: the resulting stop.  1 = got a stop.
static int sync_step(ps5_target *p, int tid, uint64_t addr, struct dbg_stop *st) {
    bp_t *b = bp_find(p, addr);
    if (b) unplant(b);
    at_bp_take(p, tid);
    int got = 0;
    if (dbg_resume(tid, 1) == 0) {
        p->step_tid = tid;
        got = wait_stop(st, 3000);
        if (!got) {                          // e.g. a blocking syscall instruction
            dbg_interrupt();
            got = wait_stop(st, 10000);
        }
    }
    if (b && dbg_attached() && plant(b) != 0)
        vr_log("  [ps5] could not re-plant the breakpoint at %#llx", (unsigned long long)addr);
    return got;
}

// Threads stopped on a breakpoint execute that instruction first, or they
// would hit it again at once.  Returns 1 when the caller must not resume: a
// real stop happened meanwhile (queued for VS), or the target already runs.
//
// Bounded: a step that ends on a breakpoint again queues another step-off
// (a jmp to itself, or a rep-prefixed instruction, which steps one iteration
// at a time, does so every time).  After the limit, four per thread that can
// be on a breakpoint, the target resumes, and such a thread just hits its
// breakpoint again, which VS sees.
#define STEP_OFF_MAX (4 * MAX_AT_BP)

static int step_off_breakpoints(ps5_target *p) {
    for (int rounds = 0; p->nat_bp && dbg_attached(); rounds++) {
        if (rounds == STEP_OFF_MAX) {
            vr_log("  [ps5] %d step-offs and threads still on breakpoints: resuming anyway", rounds);
            p->nat_bp = 0;
            break;
        }
        int tid = p->at_bp[p->nat_bp - 1].tid;
        uint64_t addr = p->at_bp[p->nat_bp - 1].addr;
        p->nat_bp--;
        if (!bp_find(p, addr) || rip_of(p, tid) != addr) continue;
        struct dbg_stop st;
        if (!sync_step(p, tid, addr, &st)) continue;
        if (st.kind == DBG_STOPPED && st.lwp == tid && st.reason == DBG_R_STEP) {
            handle_stop(p, &st, 0);              // the step off itself: not for VS
            continue;
        }
        handle_stop(p, &st, 1);
        return 1;                                // reported, or absorbed and resumed
    }
    return !p->attached || dbg_running();
}

static void resume_locked(ps5_target *p) {
    if (!p->attached || dbg_running()) return;
    int sig = 0, sig_tid = p->pend.tid;
    if (p->pend.sig) {
        if (rip_of(p, sig_tid) == p->pend.rip) sig = p->pend.sig;
        else vr_log("  [ps5] thread %#x was moved off the fault; signal %d not delivered",
                    sig_tid, p->pend.sig);
        memset(&p->pend, 0, sizeof(p->pend));
    }
    if (step_off_breakpoints(p)) return;
    if (sig) vr_log("  [ps5] delivering signal %d to thread %#x", sig, sig_tid);
    if (!dbg_attached() || dbg_resume_signal(0, 0, sig, sig_tid) == 0) return;
    if (sig && dbg_resume(0, 0) == 0) {
        vr_log("  [ps5] delivering signal %d failed; resumed without it", sig);
        return;
    }
    struct dbg_stop st;
    for (int i = 0; i < 20; i++) {                  // e.g. the crash handler ended the game
        if (dbg_reap(&st)) {
            handle_stop(p, &st, 1);
            return;
        }
        lock_pause(50000);
    }
    vr_log("  [ps5] resume failed; reporting the target as stopped");
    vr_event ev = {.kind = VR_EV_STOPPED, .tid = p->main_tid, .sig = 2, .reason = VR_STOP_INTERRUPT};
    push_event(p, &ev);
}

// Breakpoint changes while the target runs: stop it without telling VS,
// change, resume.  If a real stop arrives instead of the interrupt it is
// reported, and the target stays stopped.
static int pause_begin(ps5_target *p) {
    for (int tries = 0; dbg_running() && tries < 4; tries++) {
        dbg_interrupt();
        struct dbg_stop st;
        if (!wait_stop(&st, 10000)) {
            vr_log("  [ps5] target did not stop for a breakpoint change");
            return 0;
        }
        if (st.kind == DBG_STOPPED && st.interrupted) {
            handle_stop(p, &st, 0);
            return 1;
        }
        handle_stop(p, &st, 1);          // reported (stays stopped), or a signal passed on
    }
    return 0;
}

static void pause_end(ps5_target *p, int paused) {
    if (paused && p->attached) resume_locked(p);
}

// ---- process list / attach ------------------------------------------------------

static int t_processes(vr_target *t, vr_process *out, int max) {
    (void)t;
    struct dbg_proc *procs;
    int n = dbg_processes(&procs);
    if (n < 0) return -1;
    int k = 0, self = getpid();
    for (int i = 0; i < n && k < max; i++) {
        if (procs[i].pid == self) continue;      // the payload's host: never attachable
        out[k].pid = procs[i].pid;
        snprintf(out[k].name, sizeof(out[k].name), "%s", procs[i].name);
        snprintf(out[k].path, sizeof(out[k].path), "%s", procs[i].name);
        snprintf(out[k].title, sizeof(out[k].title), "%s", procs[i].name);
        k++;
    }
    free(procs);
    return k;
}

static int t_process(vr_target *t, int pid, vr_process *out) {
    ps5_target *p = P(t);
    struct dbg_proc *procs;
    int n = dbg_processes(&procs);
    int found = -1;
    for (int i = 0; i < n; i++)
        if (procs[i].pid == pid) {
            out->pid = pid;
            snprintf(out->name, sizeof(out->name), "%s", procs[i].name);
            snprintf(out->path, sizeof(out->path), "%s", procs[i].name);
            snprintf(out->title, sizeof(out->title), "%s", procs[i].name);
            found = 0;
            break;
        }
    free(procs);
    if (found == 0 && p->attached && p->pid == pid && p->nmods)
        snprintf(out->path, sizeof(out->path), "%s", p->mods[0].path);
    return found;
}

static int t_attach(vr_target *t, int pid) {
    ps5_target *p = P(t);
    if (p->attached) return -1;
    dbg_lock();
    int rc = dbg_attach(DBG_OWNER_VS, pid);
    if (rc == 0) {
        reset(p);
        p->attached = 1;
        p->pid = pid;
        p->gen++;
        refresh_after_stop(p);
        vr_log("  [ps5] attached to pid %d: %d threads, %d modules", pid, p->nthreads, p->nmods);
    } else {
        vr_log("  [ps5] attach to pid %d refused (busy, the payload's host, or not attachable)", pid);
    }
    dbg_unlock();
    return rc;
}

// A detach dbgcore cannot complete keeps the process claimed and stopped
// (see dbgcore.h); VS gives it up, and the next attach, from VS or GDB,
// retries the detach.
static void detach_locked(ps5_target *p) {
    if (p->attached && dbg_owner() == DBG_OWNER_VS) {
        if (dbg_detach() == 0) {
            vr_log("  [ps5] detached from pid %d", p->pid);
        } else {
            dbg_disown();
            vr_log("  [ps5] detaching from pid %d failed: it stays attached until the next attach retries",
                   p->pid);
        }
    }
    reset(p);
}

static void t_detach(vr_target *t, int pid) {
    (void)pid;
    dbg_lock();
    detach_locked(P(t));
    dbg_unlock();
}

// Terminate detaches: a stray click must not end a game.
static void t_terminate(vr_target *t, int pid, int code) {
    (void)code;
    vr_log("  [ps5] terminate of pid %d: detaching instead", pid);
    t_detach(t, pid);
}

static void t_close(vr_target *t) { t_detach(t, 0); }

// ---- inspection ----------------------------------------------------------------

static int t_modules(vr_target *t, int pid, vr_module *out, int max) {
    ps5_target *p = P(t);
    (void)pid;
    int n = p->nmods < max ? p->nmods : max;
    memcpy(out, p->mods, (size_t)n * sizeof(vr_module));
    return n;
}

static int t_threads(vr_target *t, int pid, vr_thread *out, int max) {
    ps5_target *p = P(t);
    (void)pid;
    int n = p->nthreads < max ? p->nthreads : max;
    memcpy(out, p->threads, (size_t)n * sizeof(vr_thread));
    return n;
}

static int t_registers(vr_target *t, int pid, int tid, vr_regs *out) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || dbg_running()) return -1;
    dbg_lock();
    int rc = read_regs(p, tid, out);
    dbg_unlock();
    return rc;
}

static int t_read_memory(vr_target *t, int pid, uint64_t addr, void *buf, size_t n) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || n == 0) return -1;
    dbg_lock();
    uint64_t got = dbg_read_mem(addr, buf, n);
    dbg_unlock();
    return got == n ? 0 : -1;
}

// ---- changes --------------------------------------------------------------------

// After a write: registers, stacks and the stack token are stale; module
// pages are cached for the whole session, so drop the ones written.
static void invalidate(ps5_target *p, uint64_t addr, size_t n) {
    p->gen++;
    for (int i = 0; i < CACHE_PAGES; i++)
        if (p->cmod[i].state && p->cmod[i].addr < addr + n && addr < p->cmod[i].addr + PAGE)
            p->cmod[i].state = 0;
}

static int t_write_memory(vr_target *t, int pid, uint64_t addr, const void *buf, size_t n) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || dbg_running() || n == 0) return -1;
    dbg_lock();
    int rc = dbg_write_mem(addr, buf, n);
    invalidate(p, addr, n);
    dbg_unlock();
    vr_log("  [ps5] wrote %zu byte(s) at %#llx%s", n, (unsigned long long)addr, rc ? ": FAILED" : "");
    return rc;
}

static int t_set_register(vr_target *t, int pid, int tid, int reg, uint64_t value) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || dbg_running() || reg < 0 || reg > VR_RFLAGS) return -1;
    int off = reg == VR_RIP ? DBG_REG_RIP : reg == VR_RFLAGS ? DBG_REG_RFLAGS : k_gp_offsets[reg];
    dbg_lock();
    // A thread stopped inside a system call (right after its syscall
    // instruction, and not the thread that hit a breakpoint or finished a
    // step there) restarts the call on resume: the kernel moves RIP back to
    // the syscall instruction and RAX still holds the call number, so
    // changing either would make a different call, or land elsewhere.
    uint8_t code[2];
    uint64_t rip = rip_of(p, tid);
    if ((reg == VR_RAX || reg == VR_RIP) && tid != p->event_tid && rip > 2
        && dbg_read_mem(rip - 2, code, 2) == 2 && code[0] == 0x0F && code[1] == 0x05) {
        dbg_unlock();
        vr_log("  [ps5] thread %#x is inside a system call; %s not changed", tid, reg == VR_RAX ? "RAX" : "RIP");
        return -1;
    }
    uint8_t raw[DBG_REG_SIZE];
    int rc = dbg_get_regs(tid, raw);
    if (rc == 0) {
        memcpy(raw + off, &value, 8);
        rc = dbg_set_regs(tid, raw);
    }
    invalidate(p, 0, 0);
    dbg_unlock();
    vr_log("  [ps5] thread %#x register %d = %#llx%s", tid, reg, (unsigned long long)value, rc ? ": FAILED" : "");
    return rc;
}

static int t_suspend(vr_target *t, int pid, int tid, int delta) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached) return -1;
    int i = 0;
    while (i < p->nsusp && p->susp[i].tid != tid) i++;
    int prev = i < p->nsusp ? p->susp[i].count : 0;
    if (delta == 0 || (delta < 0 && prev == 0)) return prev;
    if (dbg_running()) return -1;
    dbg_lock();
    int rc = 0;
    if (delta > 0 && prev == 0) rc = i < MAX_SUSP ? dbg_freeze(tid, 1) : -1;
    if (delta < 0 && prev == 1) rc = dbg_freeze(tid, 0);
    dbg_unlock();
    if (rc) {
        vr_log("  [ps5] %s thread %#x failed", delta > 0 ? "freezing" : "thawing", tid);
        return -1;
    }
    if (i == p->nsusp) p->susp[p->nsusp++].tid = tid;
    p->susp[i].count = prev + (delta > 0 ? 1 : -1);
    if (!p->susp[i].count) p->susp[i] = p->susp[--p->nsusp];
    vr_log("  [ps5] thread %#x suspension count %d -> %d", tid, prev, prev + (delta > 0 ? 1 : -1));
    return prev;
}

static size_t t_read_memory_prefix(vr_target *t, int pid, uint64_t addr, void *buf, size_t n) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || n == 0) return 0;
    dbg_lock();
    uint64_t got = dbg_read_mem(addr, buf, n);
    dbg_unlock();
    return (size_t)got;
}

// ---- stacks and names --------------------------------------------------------------

// Target memory for the unwinder and the names, through the page caches
// (lock held).  Software breakpoints are hidden by dbgcore.
static int cached_read(void *ctx, uint64_t addr, void *buf, size_t n) {
    ps5_target *p = (ps5_target *)ctx;
    if (!p->cache_mem) p->cache_mem = (uint8_t *)malloc(2u * CACHE_PAGES * PAGE);
    if (!p->cache_mem) return dbg_read_mem(addr, buf, n) == n ? 0 : -1;
    uint8_t *out = (uint8_t *)buf;
    while (n) {
        uint64_t page = addr & ~(uint64_t)(PAGE - 1);
        size_t off = (size_t)(addr - page), k = PAGE - off < n ? PAGE - off : n;
        int in_module = module_at(p, page) != NULL;
        unsigned slot = (unsigned)((page / PAGE) % CACHE_PAGES);
        struct cpage *cp = in_module ? &p->cmod[slot] : &p->cstk[slot];
        uint8_t *data = p->cache_mem + ((size_t)(in_module ? 0 : CACHE_PAGES) + slot) * PAGE;
        uint32_t gen = in_module ? 0 : p->gen;
        if (!cp->state || cp->addr != page || cp->gen != gen) {
            cp->addr = page;
            cp->gen = gen;
            cp->state = dbg_read_mem(page, data, PAGE) == PAGE ? 1 : 2;
        }
        if (cp->state != 1) {
            if (dbg_read_mem(addr, out, k) != k) return -1;   // part of the page may be readable
        } else {
            memcpy(out, data + off, k);
        }
        out += k;
        addr += k;
        n -= k;
    }
    return 0;
}

static int exports_of(void *ctx, uint64_t handle, sw_export **out) {
    ps5_target *p = (ps5_target *)ctx;
    struct dbg_export *e;
    *out = NULL;
    int n = dbg_exports(p->pid, handle, &e);
    if (n < 0) return -1;
    sw_export *x = (sw_export *)malloc((size_t)(n ? n : 1) * sizeof(sw_export));
    if (!x) { free(e); return -1; }
    for (int i = 0; i < n; i++) {
        memcpy(x[i].nid, e[i].nid, sizeof(x[i].nid));
        x[i].value = e[i].value;
        x[i].size = e[i].size;
    }
    free(e);
    *out = x;
    return n;
}

static int t_stack(vr_target *t, int pid, int tid, vr_frame *out, int max) {
    ps5_target *p = P(t);
    vr_regs r;
    if (t_registers(t, pid, tid, &r) != 0) return -1;
    dbg_lock();
    int n = sw_walk(&p->sw, r.gp, r.rip, out, max);
    dbg_unlock();
    return n;
}

static int t_function_start(vr_target *t, int pid, uint64_t ip, uint64_t *start) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || dbg_running()) return 0;
    dbg_lock();
    int rc = sw_function_start(&p->sw, ip, start);
    dbg_unlock();
    return rc;
}

// The NID database is read once per attach, on the first name asked for,
// keeping only the NIDs this process's modules export; the file is read
// without the debug lock.
static void load_names(ps5_target *p) {
    p->names_tried = 1;
    dbg_lock();
    int need = sw_names_needed(&p->sw);
    dbg_unlock();
    if (need <= 0) return;
    uint64_t t0 = vr_time_100ns();
    int got = sw_names_load(&p->sw, NIDS_PATH);
    if (got < 0)
        vr_log("  [ps5] no NID database at %s: exports are shown by NID", NIDS_PATH);
    else
        vr_log("  [ps5] NID database: %d of %d exported NIDs named (%llu ms)", got, need,
               (unsigned long long)((vr_time_100ns() - t0) / 10000));
}

static int t_describe(vr_target *t, int pid, uint64_t ip, char *out, size_t max) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || dbg_running()) return 0;
    if (!p->names_tried) load_names(p);
    dbg_lock();
    int rc = sw_describe(&p->sw, ip, out, max);
    dbg_unlock();
    return rc;
}

// Plausible page-aligned bounds around rsp (no stack bounds from the kernel).
static int t_stack_range(vr_target *t, int pid, int tid, uint64_t *base, uint64_t *limit) {
    vr_regs r;
    if (t_registers(t, pid, tid, &r) != 0) return -1;
    *base = (r.gp[VR_RSP] + 0x10000) & ~(uint64_t)0xFFFF;
    *limit = *base - 0x100000;
    return 0;
}

static size_t t_stack_token(vr_target *t, int pid, int tid, uint8_t *out, size_t max) {
    (void)pid;
    int n = snprintf((char *)out, max, "ps5:%u:%d", P(t)->gen, tid);
    return n < 0 ? 0 : (size_t)n < max ? (size_t)n : max;
}

// ---- run control ----------------------------------------------------------------

static void t_resume(vr_target *t, int pid) {
    (void)pid;
    dbg_lock();
    resume_locked(P(t));
    dbg_unlock();
}

static void t_step(vr_target *t, int pid, int tid) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached || dbg_running()) return;
    dbg_lock();
    uint64_t addr = 0;
    for (int i = 0; i < p->nat_bp; i++)
        if (p->at_bp[i].tid == tid) addr = p->at_bp[i].addr;
    memset(&p->pend, 0, sizeof(p->pend));
    struct dbg_stop st;
    if (addr && bp_find(p, addr) && rip_of(p, tid) == addr) {
        if (sync_step(p, tid, addr, &st))    // stepping off the breakpoint is the step
            handle_stop(p, &st, 1);
    } else if (dbg_resume(tid, 1) == 0) {
        p->step_tid = tid;
    } else {
        vr_log("  [ps5] step of thread %#x failed", tid);
    }
    dbg_unlock();
}

static void t_stop(vr_target *t, int pid) {
    ps5_target *p = P(t);
    (void)pid;
    if (!p->attached) return;
    dbg_lock();
    p->stop_requested = 1;
    if (dbg_running()) {
        dbg_interrupt();
    } else {
        p->stop_requested = 0;
        vr_event ev = {.kind = VR_EV_STOPPED, .tid = p->main_tid, .sig = 2, .requested = 1, .reason = VR_STOP_INTERRUPT};
        push_event(p, &ev);
    }
    dbg_unlock();
}

static int t_poll_event(vr_target *t, vr_event *ev) {
    ps5_target *p = P(t);
    if (!p->nevents && p->attached && dbg_running()) {
        dbg_lock();
        struct dbg_stop st;
        if (dbg_running() && dbg_poll(&st)) handle_stop(p, &st, 1);
        dbg_unlock();
    }
    if (!p->nevents) return 0;
    *ev = p->events[0];
    memmove(p->events, p->events + 1, sizeof(vr_event) * (size_t)--p->nevents);
    return 1;
}

int ps5_target_busy(vr_target *t) {
    return P(t)->attached && dbg_running();
}

// ---- breakpoints ----------------------------------------------------------------

static int t_add_breakpoint(vr_target *t, uint64_t addr, const vr_uuid *owner, const char **kind) {
    ps5_target *p = P(t);
    if (!p->attached) return -1;
    dbg_lock();
    int rc = -1;
    bp_t *b = bp_find(p, addr);
    if (b) {
        if (b->nowners < MAX_OWNERS) b->owners[b->nowners++] = *owner;
        *kind = b->hw ? "hw" : "sw";
        rc = 0;
    } else if (p->nbps < MAX_BPS) {
        int hw = hw_used(p) < DBG_MAX_HW;
        if (!hw && !own_code(p, addr)) {
            vr_log("  [ps5] no free hardware breakpoint slot for %#llx (software breakpoints "
                   "are only allowed in the game's own /app0 code)", (unsigned long long)addr);
        } else {
            bp_t nb;
            memset(&nb, 0, sizeof(nb));
            nb.addr = addr;
            nb.hw = hw;
            nb.owners[0] = *owner;
            nb.nowners = 1;
            int paused = pause_begin(p);
            if (p->attached && plant(&nb) == 0) {
                p->bps[p->nbps++] = nb;
                *kind = hw ? "hw" : "sw";
                rc = 0;
            } else {
                vr_log("  [ps5] cannot plant a %s breakpoint at %#llx", hw ? "hw" : "sw",
                       (unsigned long long)addr);
            }
            pause_end(p, paused);
        }
    }
    dbg_unlock();
    return rc;
}

static void t_remove_breakpoint(vr_target *t, uint64_t addr, const vr_uuid *owner) {
    ps5_target *p = P(t);
    dbg_lock();
    bp_t *b = bp_find(p, addr);
    if (b) {
        for (int i = 0; i < b->nowners; i++)
            if (same_owner(&b->owners[i], owner)) {
                b->owners[i] = b->owners[--b->nowners];
                break;
            }
        if (!b->nowners) {
            int paused = pause_begin(p);
            // pause_begin may handle a stop: if the target exited, reset()
            // emptied the table and b no longer points at this breakpoint.
            b = bp_find(p, addr);
            // One that cannot be lifted (dbgcore keeps it planted) stays
            // known without owners: its hits are stepped off and absorbed
            // (handle_stop), not left for a thread to stop on forever.
            if (b && !(p->attached && unplant(b) != 0))
                bp_drop(p, b);
            pause_end(p, paused);
        }
    }
    dbg_unlock();
}

static int t_breakpoint_owners(vr_target *t, uint64_t addr, vr_uuid *out, int max) {
    bp_t *b = bp_find(P(t), addr);
    int n = 0;
    for (int i = 0; b && i < b->nowners && n < max; i++) out[n++] = b->owners[i];
    return n;
}

// ---- data watchpoints (debug registers, shared with hardware breakpoints) -----------

static wp_t *wp_find(ps5_target *p, uint64_t addr, int size, vr_access a) {
    for (int i = 0; i < p->nwps; i++)
        if (p->wps[i].addr == addr && p->wps[i].size == size && p->wps[i].access == a)
            return &p->wps[i];
    return NULL;
}

static uint32_t wp_type(vr_access a) { return a == VR_ACCESS_WRITE ? DBG_HW_WRITE : DBG_HW_RDWR; }

// Why a watchpoint cannot be set (NULL if it can): x86 debug registers watch
// 1, 2, 4 or 8 naturally aligned bytes, four registers in all.
static const char *t_watchpoint_problem(vr_target *t, uint64_t addr, int size, vr_access a) {
    ps5_target *p = P(t);
    if (size != 1 && size != 2 && size != 4 && size != 8) return "needs 1, 2, 4 or 8 bytes";
    if (addr % (uint64_t)size) return "the address must be aligned to the size";
    if (!wp_find(p, addr, size, a) && hw_used(p) >= DBG_MAX_HW) return "all 4 debug registers in use";
    return NULL;
}

static int t_add_watchpoint(vr_target *t, uint64_t addr, int size, vr_access a, const vr_uuid *owner) {
    ps5_target *p = P(t);
    if (!p->attached || t_watchpoint_problem(t, addr, size, a)) return -1;
    dbg_lock();
    int rc = -1;
    wp_t *w = wp_find(p, addr, size, a);
    if (w) {
        if (w->nowners < MAX_OWNERS) w->owners[w->nowners++] = *owner;
        rc = 0;
    } else if (p->nwps < DBG_MAX_HW) {
        int paused = pause_begin(p);
        if (p->attached && dbg_set_hw(addr, (uint32_t)size, wp_type(a), VS_HOLDER_WATCH(a)) == 0) {
            w = &p->wps[p->nwps++];
            memset(w, 0, sizeof(*w));
            w->addr = addr;
            w->size = size;
            w->access = a;
            w->owners[0] = *owner;
            w->nowners = 1;
            rc = 0;
        }
        pause_end(p, paused);
    }
    dbg_unlock();
    return rc;
}

static void t_remove_watchpoint(vr_target *t, uint64_t addr, int size, vr_access a, const vr_uuid *owner) {
    ps5_target *p = P(t);
    dbg_lock();
    wp_t *w = wp_find(p, addr, size, a);
    if (w) {
        for (int i = 0; i < w->nowners; i++)
            if (same_owner(&w->owners[i], owner)) {
                w->owners[i] = w->owners[--w->nowners];
                break;
            }
        if (!w->nowners) {
            int paused = pause_begin(p);
            w = wp_find(p, addr, size, a);          // as for breakpoints: gone if the target exited
            if (w) {
                if (p->attached && dbg_clear_hw(addr, (uint32_t)size, wp_type(a), VS_HOLDER_WATCH(a)) != 0)
                    vr_log("  [ps5] removing the watchpoint at %#llx failed", (unsigned long long)addr);
                *w = p->wps[--p->nwps];
            }
            pause_end(p, paused);
        }
    }
    dbg_unlock();
}

static int t_watchpoint_owners(vr_target *t, uint64_t addr, vr_uuid *out, int max) {
    ps5_target *p = P(t);
    int n = 0;
    for (int i = 0; i < p->nwps; i++)
        for (int j = 0; p->wps[i].addr == addr && j < p->wps[i].nowners && n < max; j++)
            out[n++] = p->wps[i].owners[j];
    return n;
}

// ---- construction -----------------------------------------------------------------

static const vr_target_ops k_ps5_ops = {
    .processes = t_processes, .process = t_process, .attach = t_attach, .detach = t_detach,
    .terminate = t_terminate, .close = t_close, .modules = t_modules, .threads = t_threads,
    .registers = t_registers, .stack = t_stack, .stack_range = t_stack_range,
    .stack_token = t_stack_token, .read_memory = t_read_memory, .describe = t_describe,
    .read_memory_prefix = t_read_memory_prefix, .write_memory = t_write_memory, .set_register = t_set_register, .suspend = t_suspend,
    .function_start = t_function_start, .resume = t_resume, .stop = t_stop, .step = t_step,
    .poll_event = t_poll_event, .add_breakpoint = t_add_breakpoint,
    .remove_breakpoint = t_remove_breakpoint, .breakpoint_owners = t_breakpoint_owners,
    .watchpoint_problem = t_watchpoint_problem, .add_watchpoint = t_add_watchpoint,
    .remove_watchpoint = t_remove_watchpoint, .watchpoint_owners = t_watchpoint_owners,
};

vr_target *ps5_target_new(void) {
    ps5_target *p = (ps5_target *)calloc(1, sizeof(ps5_target));
    if (!p) return NULL;
    p->base.ops = &k_ps5_ops;
    reset(p);
    return &p->base;
}

void ps5_target_free(vr_target *t) {
    if (!t) return;
    t_close(t);
    sw_free(&P(t)->sw);
    free(t);
}
