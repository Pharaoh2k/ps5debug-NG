// SPDX-License-Identifier: GPL-3.0-only
//
// dbgcore: the debug session shared by the GDB stub and the VS remote
// debugger.  See dbgcore.h for the contract.

#include "protocol.h"
#include "sdk_shim.h"
#include "proc.h"
#include "kern_rw_fast.h"
#include "debug_state.h"
#include "proc_field_offsets.h"
#include "dbgcore.h"
#include "dbreg.h"

extern uint32_t g_debug_attached;
extern void    *g_proc_rw_mutex;

extern bool fw_uses_kernel_dbreg_path(void);
extern int  kern_get_fpregs(int pid, int lwpid, void *fpu_buf);
extern int  kern_get_dbregs(int pid, int lwpid, void *dbreg_buf);
extern int  kern_set_dbregs(int pid, int lwpid, void *dbreg_buf);
extern int  kern_get_fsgsbase(int pid, int lwpid, void *out16);

extern int  gettimeofday(struct timeval *tp, void *tzp);
extern int  sceApplicationContinue(int app_id);
extern int  _sceApplicationGetAppId(int pid, int *app_id_out);

#define FPREG_BLOB_SIZE  0x340
// Debug registers in the 0x80-byte layout; ptrace_{get,set}dbregs_full give
// the kernel its 0xB8-byte structure (dbreg.h).
#define DBREG_BLOB_SIZE  DBREG_SIZE

#define SIGSTOP_NUM 17

// ---- session state ----


struct swbp_slot {
    uint64_t addr;
    uint8_t  orig_byte;
    int      active;
};

static int      s_pid;
static int      s_attached;
static int      s_owner;
static int      s_running;
static int      s_interrupted;
static int      s_stale_sigstop;   // our SIGSTOP lost the race to another stop
static int      s_step_lwp;        // the running resume: 0 continue, else step
static int      s_stop_signal;
static uint64_t s_stop_dr6;
static struct swbp_slot   s_bps[DBG_MAX_SWBP];
static struct dbg_hw_slot s_hw[DBG_MAX_HW];
#define DBG_MAX_FROZEN 64
static int      s_frozen[DBG_MAX_FROZEN];   // threads frozen by the client
static int      s_nfrozen;
static int      s_step_thawed;     // a frozen thread let run for one step
static int      s_hw_dirty;        // debug registers may not match s_hw[]

// Breakpoints removed in the last few seconds of running: their
// already-queued traps are stale (see dbgcore.h).  The seconds count from the
// first resume after the removal: time spent stopped does not drain queues.
#define RETIRED_MAX   32
#define RETIRED_USEC  5000000ull

struct retired_bp {
    uint64_t addr;
    uint64_t when;           // 0: free
    int      sw;             // int3 (rip lands one past it) or hw execution
    int      stopped;        // removed while stopped: `when` restarts at the next resume
};
static struct retired_bp s_retired[RETIRED_MAX];
static int s_retired_next;

static uint64_t now_usec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ull + (uint64_t)tv.tv_usec;
}

void dbg_lock(void)   { scePthreadMutexLock(&g_proc_rw_mutex); }
void dbg_unlock(void) { scePthreadMutexUnlock(&g_proc_rw_mutex); }

// One pause of a wait for the target, with the lock released: other
// debuggers and process memory access are not held up for seconds.  Every
// other entry point is kept off this session meanwhile by the claim
// (g_gdbstub_pid) and the owner checks.  Never inside an elevated section:
// the elevation is only exclusive while the lock is held.
static void wait_tick(void) {
    dbg_unlock();
    sceKernelUsleep(250);
    dbg_lock();
}

// wait4 (WNOHANG) until a status arrives or usec have passed: >0 pid,
// 0 timeout, <0 gone.  Deadlines are measured, never counted in polls: a
// short sceKernelUsleep sleeps a whole scheduler tick (~10 ms) on the PS5.
// release: let go of the lock between polls (not while elevated).
static int wait_status(int pid, int *status, uint64_t usec, int release) {
    uint64_t end = now_usec() + usec;
    for (;;) {
        int rc = wait4(pid, status, 1 /* WNOHANG */, NULL);
        if (rc != 0 || now_usec() >= end) return rc;
        if (release) wait_tick();
        else sceKernelUsleep(250);
    }
}

static void retire(uint64_t addr, int sw) {
    s_retired[s_retired_next] = (struct retired_bp){addr, now_usec(), sw, !s_running};
    s_retired_next = (s_retired_next + 1) % RETIRED_MAX;
}

static void unretire(uint64_t addr) {
    for (int i = 0; i < RETIRED_MAX; i++)
        if (s_retired[i].addr == addr) s_retired[i].when = 0;
}

static int is_retired(uint64_t addr, int sw) {
    uint64_t now = now_usec();
    for (int i = 0; i < RETIRED_MAX; i++)
        if (s_retired[i].when && s_retired[i].addr == addr && s_retired[i].sw == sw
            && now - s_retired[i].when < RETIRED_USEC)
            return 1;
    return 0;
}

int dbg_attached(void) { return s_attached && s_pid != 0; }
int dbg_owner(void)    { return dbg_attached() ? s_owner : DBG_OWNER_NONE; }
int dbg_pid(void)      { return s_pid; }
int dbg_running(void)  { return s_running; }

int      dbg_stop_signal(void)          { return s_stop_signal; }
uint64_t dbg_stop_dr6(void)             { return s_stop_dr6; }
const struct dbg_hw_slot *dbg_hw_slots(void) { return s_hw; }

void dbg_reset(void) {
    g_gdbstub_pid = 0;
    s_pid = 0;
    s_attached = 0;
    s_owner = DBG_OWNER_NONE;
    s_running = 0;
    s_interrupted = 0;
    s_stale_sigstop = 0;
    s_step_lwp = 0;
    s_stop_signal = 0;
    s_stop_dr6 = 0;
    s_nfrozen = 0;
    s_step_thawed = 0;
    s_hw_dirty = 0;
    memset(s_bps, 0, sizeof(s_bps));
    memset(s_hw, 0, sizeof(s_hw));
    memset(s_retired, 0, sizeof(s_retired));
}

// ---- threads ----

// Thread ids of a process (elevation held by the caller), malloc'd.
static int list_lwps_raw(int pid, int **out) {
    *out = NULL;
    int num = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
    if (num <= 0) return num;
    int *lwps = (int *)malloc((size_t)num * sizeof(int));
    if (!lwps) return -1;
    num = (int)ptrace_raw(PT_GETLWPLIST, pid, lwps, num);
    if (num < 0) { free(lwps); return -1; }
    *out = lwps;
    return num;
}

int dbg_threads(int **out) {
    *out = NULL;
    if (!dbg_attached()) return -1;
    int num = (int)ptrace_elev(PT_GETNUMLWPS, s_pid, NULL, 0);
    if (num <= 0) return num;
    int *lwps = (int *)malloc((size_t)num * sizeof(int));
    if (!lwps) return -1;
    num = (int)ptrace_elev(PT_GETLWPLIST, s_pid, lwps, num);
    if (num < 0) { free(lwps); return -1; }
    *out = lwps;
    return num;
}

int dbg_first_thread(void) {
    int lwps[1];
    if (!dbg_attached() || ptrace_elev(PT_GETLWPLIST, s_pid, lwps, 1) <= 0) return 0;
    return lwps[0];
}

int dbg_stopped_thread(void) {
    uint8_t lwpi[160];
    if (!dbg_attached() || ptrace_elev(PT_LWPINFO, s_pid, lwpi, (int)sizeof(lwpi)) != 0)
        return 0;
    return (int)*(uint32_t *)lwpi;
}

int dbg_thread_alive(int lwp) {
    int *lwps;
    int n = dbg_threads(&lwps);
    int found = 0;
    for (int i = 0; i < n; i++)
        if (lwps[i] == lwp) { found = 1; break; }
    free(lwps);
    return found;
}

// ---- registers ----

int dbg_get_regs(int lwp, uint8_t reg[DBG_REG_SIZE]) {
    memset(reg, 0, DBG_REG_SIZE);
    if (ptrace_elev(PT_GETREGS, lwp, reg, 0) == -1 && errno != 0) return -1;
    return 0;
}

int dbg_set_regs(int lwp, const uint8_t reg[DBG_REG_SIZE]) {
    return ptrace_elev(PT_SETREGS, lwp, (void *)reg, 0) == -1 ? -1 : 0;
}

// FP/vector state from the thread's XSAVE area, honouring XSTATE_BV: a
// component the CPU left in its init state is not written to memory by
// XSAVEOPT, so its bytes there may be stale.  PT_GETFPREGS (FXSAVE, no AVX)
// is the fallback.
#define XSAVE_HDR_BV   0x200
#define XSAVE_YMMH     0x240

void dbg_get_fpu(int lwp, struct dbg_fpu *out) {
    memset(out, 0, sizeof(*out));
    uint8_t fx[FPREG_BLOB_SIZE] __attribute__((aligned(64)));
    memset(fx, 0, sizeof(fx));
    uint64_t present = DBG_XFEATURE_X87 | DBG_XFEATURE_SSE;   // FXSAVE: no AVX
    if (kern_get_fpregs(s_pid, lwp, fx) == 0) {
        uint64_t bv = *(const uint64_t *)(fx + XSAVE_HDR_BV);
        if ((bv & ~(uint64_t)0xFF) == 0)                      // a plausible XSAVE header
            present = bv;
    } else if (ptrace_elev(PT_GETFPREGS, lwp, fx, 0) == -1 && errno != 0) {
        memset(fx, 0, sizeof(fx));
        present = 0;
    }
    if (!(present & DBG_XFEATURE_X87)) {                      // x87 init state
        memset(fx, 0, 0x18);
        memset(fx + 0x20, 0, 0x80);
        *(uint16_t *)fx = 0x037F;
    }
    if (!(present & DBG_XFEATURE_SSE))
        memset(fx + 0xA0, 0, 0x100);

    memcpy(out->fx, fx, sizeof(out->fx));
    if (present & DBG_XFEATURE_AVX)
        memcpy(out->ymmh, fx + XSAVE_YMMH, sizeof(out->ymmh));
    out->present = present;

    uint64_t fsgs[2] = {0, 0};
    if (kern_get_fsgsbase(s_pid, lwp, fsgs) != 0) fsgs[0] = fsgs[1] = 0;
    out->fs_base = fsgs[0];
    out->gs_base = fsgs[1];
}

// ---- memory ----

// Read the whole range; if that fails, the readable prefix page by page.
// Software breakpoints show their original byte.
uint64_t dbg_read_mem(uint64_t addr, void *buf, uint64_t len) {
    uint8_t *p = (uint8_t *)buf;
    uint64_t got = 0;
    if (proc_read_mem_status((uint32_t)s_pid, addr, len, p) == 0) {
        got = len;
    } else {
        while (got < len) {
            uint64_t chunk = 0x1000 - ((addr + got) & 0xFFF);
            if (chunk > len - got) chunk = len - got;
            if (proc_read_mem_status((uint32_t)s_pid, addr + got, chunk, p + got) != 0)
                break;
            got += chunk;
        }
    }
    for (int i = 0; i < DBG_MAX_SWBP; i++)
        if (s_bps[i].active && s_bps[i].addr - addr < got)
            p[s_bps[i].addr - addr] = s_bps[i].orig_byte;
    return got;
}

// A write over a software breakpoint changes the byte it will restore; the
// int3 itself stays in place.
int dbg_write_mem(uint64_t addr, const void *buf, uint64_t len) {
    if (proc_write_mem((uint32_t)s_pid, addr, len, (void *)buf) != 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    uint8_t int3 = 0xCC;
    for (int i = 0; i < DBG_MAX_SWBP; i++) {
        if (s_bps[i].active && s_bps[i].addr - addr < len) {
            s_bps[i].orig_byte = p[s_bps[i].addr - addr];
            proc_write_mem((uint32_t)s_pid, s_bps[i].addr, 1, &int3);
        }
    }
    return 0;
}

// ---- software breakpoints ----

int dbg_set_swbp(uint64_t addr) {
    int slot = -1;
    for (int i = 0; i < DBG_MAX_SWBP; i++) {
        if (s_bps[i].active && s_bps[i].addr == addr) return 0;     // already set
        if (!s_bps[i].active && slot < 0) slot = i;
    }
    if (slot < 0) return -1;

    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return -1;
    int rc = -1;
    // The saved byte is written back on removal, so it must be real.
    uint8_t orig = 0, int3 = 0xCC;
    if (proc_read_mem_status((uint32_t)s_pid, addr, 1, &orig) == 0
        && proc_write_mem((uint32_t)s_pid, addr, 1, &int3) == 0) {
        s_bps[slot].addr = addr;
        s_bps[slot].orig_byte = orig;
        s_bps[slot].active = 1;
        unretire(addr);
        rc = 0;
    }
    elev_restore(&es);
    return rc;
}

int dbg_clear_swbp(uint64_t addr) {
    for (int i = 0; i < DBG_MAX_SWBP; i++) {
        if (s_bps[i].active && s_bps[i].addr == addr) {
            struct elev_state es;
            if (elev_save_and_set(&es) != 0) return -1;
            int ok = proc_write_mem((uint32_t)s_pid, addr, 1, &s_bps[i].orig_byte) == 0;
            uint8_t b = 0;
            if (!ok && proc_read_mem_status((uint32_t)s_pid, addr, 1, &b) == 0 && b == 0xCC) {
                elev_restore(&es);
                return -1;             // the int3 is still there: keep it known
            }
            elev_restore(&es);         // restored, or the page is gone (nothing left to hit)
            s_bps[i].active = 0;
            retire(addr, 1);
            return 0;
        }
    }
    return -1;
}

// ---- hardware breakpoints / watchpoints ----
//
// The debug registers (struct dbreg: DR0-3 at 0x00-0x18, DR6 at 0x30, DR7 at
// 0x38), set on every thread, rebuilt from s_hw[] on each change.  Enabling
// must use PT_SETDBREGS, as debug.c does: the kernel then loads them on
// context switches.  Writing the PCB directly (kern_set_dbregs) only stores
// them, so it is used for clearing only, again as in debug.c.

static void build_dbregs(uint8_t *dbregs) {
    memset(dbregs, 0, DBREG_BLOB_SIZE);
    uint64_t *dr = (uint64_t *)dbregs;
    for (int i = 0; i < DBG_MAX_HW; i++) {
        if (!s_hw[i].active) continue;
        uint64_t len_enc;                       // DR7 LEN: 1->0, 2->1, 8->2, 4->3
        switch (s_hw[i].length) {
            case 2:  len_enc = 1; break;
            case 8:  len_enc = 2; break;
            case 4:  len_enc = 3; break;
            default: len_enc = 0; break;        // 1 byte, and always for execution
        }
        if (s_hw[i].type == DBG_HW_EXEC) len_enc = 0;
        dr[i] = s_hw[i].addr;
        dr[7] |= (3ull << (i * 2))
               | (((len_enc << 2) | s_hw[i].type) << (16 + i * 4));
    }
}

static int sync_dbregs(void) {
    uint8_t dbregs[DBREG_BLOB_SIZE];
    build_dbregs(dbregs);
    int enable = (((uint64_t *)dbregs)[7] & 0xFF) != 0;

    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return -1;
    int *lwps;
    int num = list_lwps_raw(s_pid, &lwps);

    int applied = 0;
    for (int i = 0; i < num; i++) {
        if (!enable && fw_uses_kernel_dbreg_path()
            && kern_set_dbregs(s_pid, lwps[i], dbregs) == 0) {
            applied++;
            continue;
        }
        errno = 0;
        if (ptrace_setdbregs_full(lwps[i], dbregs, false) != -1 || errno == 0)
            applied++;
    }
    free(lwps);
    elev_restore(&es);
    return applied > 0 ? 0 : -1;
}

// The slot (addr, length, type) occupies, or -1.  Execution breakpoints
// have length 1 (DR7 LEN must be 0 for them).
static int hw_find(uint64_t addr, uint32_t length, uint32_t type) {
    for (int i = 0; i < DBG_MAX_HW; i++)
        if (s_hw[i].active && s_hw[i].addr == addr && s_hw[i].length == length
            && s_hw[i].type == type)
            return i;
    return -1;
}

static int hw_valid(uint64_t addr, uint32_t *length, uint32_t type) {
    if (type == DBG_HW_EXEC) { *length = 1; return 1; }
    if (type != DBG_HW_WRITE && type != DBG_HW_RDWR) return 0;
    if (*length != 1 && *length != 2 && *length != 4 && *length != 8) return 0;
    return addr % *length == 0;     // the CPU ignores the low address bits
}

int dbg_set_hw(uint64_t addr, uint32_t length, uint32_t type, uint32_t holder) {
    if (!holder || !hw_valid(addr, &length, type)) return -1;
    int slot = hw_find(addr, length, type);
    if (slot >= 0) {                            // already set: share it
        s_hw[slot].holders |= holder;
        return 0;
    }
    for (int i = 0; i < DBG_MAX_HW && slot < 0; i++)
        if (!s_hw[i].active) slot = i;
    if (slot < 0) return -1;

    s_hw[slot] = (struct dbg_hw_slot){addr, length, type, 1, holder};
    if (type == DBG_HW_EXEC) unretire(addr);
    if (sync_dbregs() != 0) {
        s_hw[slot].active = 0;
        s_hw[slot].holders = 0;
        s_hw_dirty = sync_dbregs() != 0;
        return -1;
    }
    return 0;
}

int dbg_clear_hw(uint64_t addr, uint32_t length, uint32_t type, uint32_t holder) {
    if (!hw_valid(addr, &length, type)) return -1;
    int i = hw_find(addr, length, type);
    if (i < 0 || !(s_hw[i].holders & holder)) return -1;
    s_hw[i].holders &= ~holder;
    if (s_hw[i].holders) return 0;              // still wanted by another holder
    s_hw[i].active = 0;
    if (type == DBG_HW_EXEC) retire(addr, 0);
    int rc = sync_dbregs();
    s_hw_dirty = rc != 0;
    return rc;
}

// DR6 of the stopped thread (B0-B3: which debug register fired, BS: single
// step), as the kernel saved it in the thread's pcb; then cleared there: the
// CPU never clears DR6's status bits, so a stale B-bit would be misread at
// the next stop.
static void capture_dr6(int lwp) {
    s_stop_dr6 = 0;
    if (lwp <= 0) return;
    uint8_t db[DBREG_BLOB_SIZE];
    memset(db, 0, sizeof(db));
    // As debug.c reads them: from the pcb on firmware where that is the
    // kernel's dbreg path, else with PT_GETDBREGS.
    if (fw_uses_kernel_dbreg_path()) {
        if (kern_get_dbregs(s_pid, lwp, db) != 0) return;
    } else {
        errno = 0;
        if (ptrace_getdbregs_full(lwp, db, true) == -1 && errno != 0) return;
    }
    s_stop_dr6 = ((uint64_t *)db)[6];
    if (s_stop_dr6 & 0x400F) {
        build_dbregs(db);                       // our DR0-3/DR7, DR6 = 0
        ptrace_setdbregs_full(lwp, db, true);
    }
}

// ---- run control ----

// Threads suspended while one thread single-steps (PT_STEP on its own would
// resume the whole process).  Called with elevation held.
static int *s_suspended;
static int  s_suspended_n;

static int is_frozen(int lwp) {
    for (int i = 0; i < s_nfrozen; i++)
        if (s_frozen[i] == lwp) return 1;
    return 0;
}

// Frozen threads are left out: they are suspended already, and must not be
// resumed with the others afterwards.
static void suspend_others(int keep_lwp) {
    int *lwps;
    int num = list_lwps_raw(s_pid, &lwps);
    int n = 0;
    for (int i = 0; i < num; i++) {
        if (lwps[i] != keep_lwp && !is_frozen(lwps[i])
            && ptrace_raw(PT_SUSPEND, lwps[i], NULL, 0) != -1)
            lwps[n++] = lwps[i];
    }
    s_suspended = lwps;
    s_suspended_n = n;
}

static void resume_others(int process_alive) {
    if (!s_suspended) return;
    struct elev_state es;
    if (process_alive && elev_save_and_set(&es) == 0) {
        for (int i = 0; i < s_suspended_n; i++)
            ptrace_raw(PT_RESUME, s_suspended[i], NULL, 0);
        elev_restore(&es);
    }
    free(s_suspended);
    s_suspended = NULL;
    s_suspended_n = 0;
}

// sig: delivered to sig_lwp (PT_CONTINUE/PT_STEP name the thread then; the
// whole process still resumes).
static long ptrace_resume_sig(int step_lwp, int sig, int sig_lwp) {
    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return -1;
    int id = step_lwp ? step_lwp : sig && sig_lwp ? sig_lwp : s_pid;
    long rc = ptrace_raw(step_lwp ? PT_STEP : PT_CONTINUE, id, (void *)1, sig);
    elev_restore(&es);
    return rc;
}

static long ptrace_resume(int step_lwp) { return ptrace_resume_sig(step_lwp, 0, 0); }

// A frozen thread stepped on its own: suspended again once the step stops.
static void refreeze_step_thread(void) {
    if (!s_step_thawed) return;
    struct elev_state es;
    if (elev_save_and_set(&es) == 0) {
        ptrace_raw(PT_SUSPEND, s_step_thawed, NULL, 0);
        elev_restore(&es);
    }
    s_step_thawed = 0;
}

int dbg_freeze(int lwp, int frozen) {
    if (!dbg_attached() || s_running || lwp <= 0) return -1;
    int i = 0;
    while (i < s_nfrozen && s_frozen[i] != lwp) i++;
    if (frozen == (i < s_nfrozen)) return 0;
    if (frozen && s_nfrozen == DBG_MAX_FROZEN) return -1;
    if (ptrace_elev(frozen ? PT_SUSPEND : PT_RESUME, lwp, NULL, 0) == -1) return -1;
    if (frozen) s_frozen[s_nfrozen++] = lwp;
    else s_frozen[i] = s_frozen[--s_nfrozen];
    return 0;
}

static void thaw_all(void) {
    for (int i = 0; i < s_nfrozen; i++)
        ptrace_raw(PT_RESUME, s_frozen[i], NULL, 0);
    s_nfrozen = 0;
}

int dbg_resume(int step_lwp, int only_this) { return dbg_resume_signal(step_lwp, only_this, 0, 0); }

int dbg_resume_signal(int step_lwp, int only_this, int sig, int sig_lwp) {
    if (!dbg_attached() || s_running) return -1;
    for (int i = 0; i < RETIRED_MAX; i++)
        if (s_retired[i].when && s_retired[i].stopped) {
            s_retired[i].when = now_usec();
            s_retired[i].stopped = 0;
        }
    if (step_lwp && (only_this || is_frozen(step_lwp))) {
        struct elev_state es;
        if (elev_save_and_set(&es) != 0) return -1;
        if (only_this) suspend_others(step_lwp);
        if (is_frozen(step_lwp) && ptrace_raw(PT_RESUME, step_lwp, NULL, 0) != -1)
            s_step_thawed = step_lwp;
        elev_restore(&es);
    }
    if (ptrace_resume_sig(step_lwp, sig, sig_lwp) == -1) {
        refreeze_step_thread();
        resume_others(1);
        return -1;
    }
    s_running = 1;
    s_interrupted = 0;
    s_step_lwp = step_lwp;
    return 0;
}

void dbg_interrupt(void) {
    if (!s_running || s_interrupted) return;
    s_stale_sigstop = 0;                      // a pending one now serves this interrupt
    struct elev_state es;
    if (elev_save_and_set(&es) == 0) {
        kill(s_pid, SIGSTOP_NUM);
        elev_restore(&es);
    }
    s_interrupted = 1;
}

static int active_swbp(uint64_t addr) {
    for (int i = 0; i < DBG_MAX_SWBP; i++)
        if (s_bps[i].active && s_bps[i].addr == addr) return 1;
    return 0;
}

static int set_rip(int lwp, uint8_t regs[DBG_REG_SIZE], uint64_t rip) {
    memcpy(regs + DBG_REG_RIP, &rip, 8);
    return dbg_set_regs(lwp, regs);
}

#define TRAP_BRKPT 1     // si_code: int3
#define TRAP_TRACE 2     // si_code: a debug exception (single step, debug register)

// si_code of the thread's pending SIGTRAP, or 0 if the kernel gave none.
static int trap_code(int lwp) {
    uint8_t li[160];
    if (lwp <= 0 || ptrace_elev(PT_LWPINFO, lwp, li, (int)sizeof(li)) != 0) return 0;
    if (!(*(uint32_t *)(li + 0x08) & 0x20)) return 0;   // pl_flags & PL_FLAG_SI
    if (*(int32_t *)(li + 0x30) != 5) return 0;         // si_signo != SIGTRAP
    int code = *(int32_t *)(li + 0x38);
    return code == TRAP_BRKPT || code == TRAP_TRACE ? code : 0;
}

// Why the thread took a SIGTRAP.  Returns 1 for a stale trap (a queued hit
// of a removed breakpoint, rewound if it was an int3), to be resumed.
//
// si_code tells an int3 (TRAP_BRKPT) from a debug exception (TRAP_TRACE:
// single step or debug register).  DR6 alone cannot: setting the debug
// registers clears DR6 in every thread, so a step that ends one past an int3
// (stepping the original instruction under a breakpoint) would look like a
// hit of it and be moved back to run that instruction twice.  Without
// siginfo, DR6 decides as before.
static int classify_trap(struct dbg_stop *out) {
    uint8_t regs[DBG_REG_SIZE];
    uint64_t rip = 0;
    if (out->lwp > 0 && dbg_get_regs(out->lwp, regs) == 0)
        memcpy(&rip, regs + DBG_REG_RIP, 8);
    out->addr = rip;
    uint64_t dr6 = out->dr6;
    int code = trap_code(out->lwp);
    int single_step = (dr6 & 0x4000) != 0;
    int int3 = code ? code == TRAP_BRKPT : !single_step;   // can be an int3 hit
    int debug_exc = code != TRAP_BRKPT;                     // can be a #DB

    for (int i = 0; debug_exc && i < DBG_MAX_HW; i++) {
        if ((dr6 & (1ull << i)) && s_hw[i].active) {
            out->reason = s_hw[i].type == DBG_HW_EXEC ? DBG_R_HWBP : DBG_R_WATCH;
            out->addr = s_hw[i].addr;
            return 0;
        }
    }
    if (int3 && rip && active_swbp(rip - 1)) {
        set_rip(out->lwp, regs, rip - 1);
        out->reason = DBG_R_SWBP;
        out->addr = rip - 1;
        return 0;
    }
    if (debug_exc && s_step_lwp && out->lwp == s_step_lwp) {
        out->reason = DBG_R_STEP;
        return 0;
    }
    // A thread stopped exactly on an active execution breakpoint is its hit,
    // even without DR6's B bit: setting the debug registers (a step-off, a
    // breakpoint change) clears DR6 in every thread, including threads whose
    // hit is still queued.  Execution breakpoints trap before the instruction.
    for (int i = 0; debug_exc && !single_step && rip && i < DBG_MAX_HW; i++) {
        if (s_hw[i].active && s_hw[i].type == DBG_HW_EXEC && s_hw[i].addr == rip) {
            out->reason = DBG_R_HWBP;
            out->addr = rip;
            return 0;
        }
    }
    if (!single_step && !(dr6 & 0xF) && rip) {
        if (debug_exc && is_retired(rip, 0))
            return 1;
        if (int3 && is_retired(rip - 1, 1)) {
            set_rip(out->lwp, regs, rip - 1);
            return 1;
        }
    }
    out->reason = DBG_R_TRAP;
    return 0;
}

// siginfo of the stopped thread's signal (PT_LWPINFO, PL_FLAG_SI).
static void stop_siginfo(struct dbg_stop *out) {
    uint8_t li[160];
    if (out->lwp <= 0 || ptrace_elev(PT_LWPINFO, out->lwp, li, (int)sizeof(li)) != 0) return;
    if (!(*(uint32_t *)(li + 0x08) & 0x20)) return;     // pl_flags & PL_FLAG_SI
    out->si_code = *(int32_t *)(li + 0x38);             // pl_siginfo.si_code
    memcpy(&out->si_addr, li + 0x48, 8);                // pl_siginfo.si_addr
}

int dbg_poll(struct dbg_stop *out) {
    memset(out, 0, sizeof(*out));
    if (!dbg_attached()) {
        out->kind = DBG_LOST;
        return 1;
    }
    if (!s_running) return 0;
    int status = 0;
    int rc = wait4(s_pid, &status, 1 /* WNOHANG */, NULL);
    if (rc == 0) return 0;
    if (rc < 0) {                             // no longer our tracee
        s_running = 0;
        resume_others(0);
        out->kind = DBG_LOST;
        dbg_reset();
        return 1;
    }
    if ((status & 0xFF) == 0x7F) {            // WIFSTOPPED
        int sig = (status >> 8) & 0xFF;
        if (sig == SIGSTOP_NUM && s_stale_sigstop && !s_interrupted) {
            // The SIGSTOP of an interrupt that lost the race to another stop,
            // delivered now: swallow it and redo the resume.
            s_stale_sigstop = 0;
            if (ptrace_resume(s_step_lwp) != -1) return 0;
        }
        out->kind = DBG_STOPPED;
        out->lwp = dbg_stopped_thread();
        if (s_interrupted && sig == SIGSTOP_NUM) {
            sig = 2;                          // report the interrupt as SIGINT
            out->interrupted = 1;
            out->reason = DBG_R_INTERRUPT;
        } else if (sig == 5) {
            capture_dr6(out->lwp);
            out->dr6 = s_stop_dr6;
            if (classify_trap(out) && ptrace_resume(s_step_lwp) != -1)
                return 0;                     // stale: still running
        } else {
            out->reason = DBG_R_SIGNAL;
            stop_siginfo(out);
        }
        if (sig != 5) s_stop_dr6 = 0;
        if (s_interrupted && !out->interrupted)
            s_stale_sigstop = 1;              // our SIGSTOP is still pending
        s_interrupted = 0;
        s_running = 0;
        s_step_lwp = 0;
        refreeze_step_thread();
        resume_others(1);
        s_stop_signal = sig;
        out->sig = sig;
        return 1;
    }
    s_running = 0;
    resume_others(1);
    if ((status & 0x7F) == 0) {               // WIFEXITED
        out->kind = DBG_EXITED;
        out->sig = (status >> 8) & 0xFF;
    } else {                                  // WIFSIGNALED
        out->kind = DBG_SIGNALED;
        out->sig = status & 0x7F;
    }
    dbg_reset();
    return 1;
}

int dbg_reap(struct dbg_stop *out) {
    memset(out, 0, sizeof(*out));
    if (!dbg_attached() || s_running) return 0;
    int status = 0;
    int rc = wait4(s_pid, &status, 1 /* WNOHANG */, NULL);
    if (rc == 0 || (rc > 0 && (status & 0xFF) == 0x7F)) return 0;   // alive (or a new stop)
    resume_others(0);
    if (rc < 0) {
        out->kind = DBG_LOST;
    } else if ((status & 0x7F) == 0) {
        out->kind = DBG_EXITED;
        out->sig = (status >> 8) & 0xFF;
    } else {
        out->kind = DBG_SIGNALED;
        out->sig = status & 0x7F;
    }
    dbg_reset();
    return 1;
}

// ---- attach / detach ----

// Detach a disowned session (one whose detach failed and whose front end
// gave it up), owned by `owner` while retrying: the detach's waits release
// the lock, and nobody may start a second retry meanwhile.  0: none left.
static int retry_disowned(int owner) {
    if (!dbg_attached() || s_owner != DBG_OWNER_NONE) return 0;
    s_owner = owner;
    if (dbg_detach() != 0) {
        dbg_disown();
        return -1;
    }
    return 0;
}

int dbg_release_disowned(void) { return retry_disowned(DBG_OWNER_CLEANUP); }

void *dbg_janitor_thread(void *arg) {
    (void)arg;
    for (;;) {
        sceKernelUsleep(10 * 1000000);
        dbg_lock();
        dbg_release_disowned();
        dbg_unlock();
    }
    return NULL;
}

int dbg_attach(int owner, int pid) {
    // The payload runs inside a host process (SceShellCore after injection);
    // stopping it would stop the payload with it.
    if (pid == getpid())
        return -1;
    // A session its front end gave up after a failed detach blocks every
    // debugger: finish that detach first.
    if (retry_disowned(owner) != 0)
        return -1;
    if (g_debug_attached || g_debug_phase != DEBUG_PHASE_DETACHED || g_gdbstub_pid != 0)
        return -1;                            // a debug session already exists
    g_gdbstub_pid = pid;

    struct elev_state es;
    if (elev_save_and_set(&es) != 0) {
        g_gdbstub_pid = 0;
        return -1;
    }
    if (ptrace_raw(PT_ATTACH, pid, NULL, 0) == -1) {
        elev_restore(&es);
        g_gdbstub_pid = 0;
        return -1;
    }
    elev_restore(&es);

    // Wait for the initial stop.
    int status = 0;
    int rc = wait_status(pid, &status, 5000000, 1);
    if (rc < 0 || (rc > 0 && (status & 0xFF) != 0x7F)) {
        g_gdbstub_pid = 0;                    // gone (an exit status was reaped)
        return -1;
    }

    // Resume the app so it doesn't stay frozen at the system level.
    int app_id;
    if (_sceApplicationGetAppId(pid, &app_id) == 0)
        sceApplicationContinue(app_id);

    s_pid = pid;
    s_attached = 1;
    s_owner = owner;
    s_stop_signal = 5;                        // SIGTRAP
    s_stop_dr6 = 0;
    if (rc == 0) {
        // Traced but not stopped, the attach's SIGSTOP still pending: undo
        // the attach the way a running target is detached.
        s_running = 1;
        s_interrupted = 1;
        if (dbg_detach() != 0) dbg_disown();
        return -1;
    }
    s_running = 0;
    s_interrupted = 0;
    // Another signal was reported first: the attach's SIGSTOP follows at the
    // next resume, and must not be reported as a stop of its own.
    if (((status >> 8) & 0xFF) != SIGSTOP_NUM) s_stale_sigstop = 1;
    return 0;
}

// Resume the app so the system does not keep it suspended (no-op for
// processes that are not apps).
static void resume_app(int pid) {
    int app_id;
    if (_sceApplicationGetAppId(pid, &app_id) == 0)
        sceApplicationContinue(app_id);
}

// Detach must leave nothing behind that would hit the process once no
// debugger handles it: an untraced SIGTRAP kills it (this crashed a game).
//  1. restore int3 bytes and rewind threads stopped one past one of them
//     (their SIGTRAP may still be queued; they would resume mid-instruction),
//  2. clear debug registers and single-step on every thread,
//  3. drain stops already queued on other threads (several threads hitting
//     a breakpoint at once): continue with signal 0, which discards each,
//     until a quiet window passes, then SIGSTOP and detach from that stop,
//  4. PT_DETACH, then make sure the PS5 does not leave the app suspended.
// The target must be stopped.

// A thread whose pending stop is an int3 trap (PT_LWPINFO: a signal event,
// SIGTRAP, si_code TRAP_BRKPT), as debug.c's int3_scan_stuck checks before
// rewinding: a thread merely stopped after a 1-byte instruction must not be
// moved back and run it twice.
static int lwp_int3_pending(int lwp) {
    uint8_t li[160];
    if (ptrace_raw(PT_LWPINFO, lwp, li, (int)sizeof(li)) != 0) return 0;
    return *(int32_t *)(li + 0x04) == 1          // pl_event == PL_EVENT_SIGNAL
        && *(int32_t *)(li + 0x30) == 5          // pl_siginfo.si_signo == SIGTRAP
        && *(int32_t *)(li + 0x38) == 1;         // pl_siginfo.si_code == TRAP_BRKPT
}

static void rewind_int3_threads(const uint64_t *addrs, int n) {
    if (n == 0) return;
    int *lwps;
    int num = list_lwps_raw(s_pid, &lwps);
    for (int i = 0; i < num; i++) {
        uint8_t regs[DBG_REG_SIZE];
        if (ptrace_raw(PT_GETREGS, lwps[i], regs, 0) == -1) continue;
        uint64_t rip;
        memcpy(&rip, regs + DBG_REG_RIP, 8);
        for (int j = 0; j < n; j++) {
            if (rip == addrs[j] + 1 && lwp_int3_pending(lwps[i])) {
                rip = addrs[j];
                memcpy(regs + DBG_REG_RIP, &rip, 8);
                ptrace_raw(PT_SETREGS, lwps[i], regs, 0);
                break;
            }
        }
        ptrace_raw(PT_CLEARSTEP, lwps[i], NULL, 0);
    }
    free(lwps);
}

static void clear_all_single_step(void) {
    int *lwps;
    int num = list_lwps_raw(s_pid, &lwps);
    for (int i = 0; i < num; i++)
        ptrace_raw(PT_CLEARSTEP, lwps[i], NULL, 0);
    free(lwps);
}

// Whether the process is gone, after a call on it failed.  Collects what
// wait4 has: an exit (reaped: gone) or a stop (alive, and now stopped).
static int reap_if_gone(int pid) {
    int status = 0;
    int rc = wait4(pid, &status, 1 /* WNOHANG */, NULL);
    if (rc < 0) return 1;                     // no longer our tracee
    if (rc == 0) return 0;
    if ((status & 0xFF) == 0x7F) {            // a stop: alive
        s_running = 0;
        return 0;
    }
    return 1;                                 // an exit status
}

enum { DRAIN_GONE, DRAIN_READY, DRAIN_STOPPED, DRAIN_RUNNING };

// Let queued stops be discarded, then stop the process with our SIGSTOP:
// READY to detach (stopped), GONE, or it could not be brought there:
// STOPPED (a continue failed; it is stopped) or RUNNING (it never stopped
// again; our SIGSTOP is pending).  Elevation held by the caller, so the lock
// stays held through the waits: usually one 150 ms quiet window, at most 32
// of them and a 5 s wait for the SIGSTOP.
static int drain_pending_stops(void) {
    for (int round = 0; round < 32; round++) {
        if (ptrace_raw(PT_CONTINUE, s_pid, (void *)1, 0) == -1)
            return reap_if_gone(s_pid) ? DRAIN_GONE : DRAIN_STOPPED;
        int status = 0;
        int rc = wait_status(s_pid, &status, 150000, 0);   // 150 ms quiet window
        if (rc < 0) return DRAIN_GONE;
        if (rc > 0) {
            if ((status & 0xFF) != 0x7F) return DRAIN_GONE;   // exited
            continue;                            // a queued stop: discarded by the next continue
        }
        kill(s_pid, SIGSTOP_NUM);                // quiet: stop it to detach
        rc = wait_status(s_pid, &status, 5000000, 0);
        if (rc < 0) return DRAIN_GONE;
        if (rc == 0) return DRAIN_RUNNING;
        if ((status & 0xFF) != 0x7F) return DRAIN_GONE;
        if (((status >> 8) & 0xFF) == SIGSTOP_NUM)
            return DRAIN_READY;                  // our SIGSTOP (discarded by PT_DETACH)
        // something else arrived first: discard it and try again
    }
    return DRAIN_READY;                          // stopped, if not by our SIGSTOP
}

// Detach could not let go: the session stays claimed (see dbgcore.h).
static int detach_failed(void) {
    return -1;
}

void dbg_disown(void) {
    if (dbg_attached()) s_owner = DBG_OWNER_NONE;
}

// The process is gone: forget it.
static int detach_gone(void) {
    s_running = 0;
    resume_others(0);
    dbg_reset();
    return 0;
}

int dbg_detach(void) {
    if (!dbg_attached()) return 0;

    // Stop a running target first (the client went away mid-run).
    if (s_running) {
        dbg_interrupt();
        struct dbg_stop st;
        uint64_t end = now_usec() + 5000000;
        while (!dbg_poll(&st) && now_usec() < end)
            wait_tick();
        if (!dbg_attached()) return 0;        // it exited meanwhile
        // If it never stopped, the breakpoints are still undone below, but
        // it is not let go: it would stop for the pending SIGSTOP with no
        // debugger to resume it.
    }

    // Restore the int3 bytes.  One that cannot be restored and is still
    // there would crash the process at its next hit once untraced.  Threads
    // one past the int3 of any software breakpoint, set or removed, are
    // rewound below: their trap may still be queued.  Each restored one is
    // also retired, so a retry of a failed detach still rewinds past it.
    int pid = s_pid;
    int int3_left = 0;
    uint64_t sw_addrs[DBG_MAX_SWBP + RETIRED_MAX];
    int n_sw = 0;
    for (int i = 0; i < RETIRED_MAX; i++)
        if (s_retired[i].when && s_retired[i].sw)
            sw_addrs[n_sw++] = s_retired[i].addr;
    for (int i = 0; i < DBG_MAX_SWBP; i++) {
        if (!s_bps[i].active) continue;
        sw_addrs[n_sw++] = s_bps[i].addr;
        if (proc_write_mem((uint32_t)pid, s_bps[i].addr, 1, &s_bps[i].orig_byte) == 0) {
            s_bps[i].active = 0;
            retire(s_bps[i].addr, 1);
        } else {
            uint8_t b = 0;
            if (proc_read_mem_status((uint32_t)pid, s_bps[i].addr, 1, &b) == 0 && b == 0xCC)
                int3_left = 1;
            else
                s_bps[i].active = 0;              // unmapped: nothing left to hit
        }
    }
    for (int i = 0; i < DBG_MAX_HW; i++) {
        if (s_hw[i].active) s_hw_dirty = 1;
        s_hw[i].active = 0;
        s_hw[i].holders = 0;
    }
    if (s_hw_dirty && sync_dbregs() == 0) s_hw_dirty = 0;

    if (s_running)                              // never stopped
        return reap_if_gone(pid) ? detach_gone() : detach_failed();
    if (int3_left || s_hw_dirty)
        return reap_if_gone(pid) ? detach_gone() : detach_failed();

    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return detach_failed();
    thaw_all();                                 // frozen threads must run, and drain, too
    rewind_int3_threads(sw_addrs, n_sw);
    clear_all_single_step();
    switch (drain_pending_stops()) {
    case DRAIN_GONE:
        elev_restore(&es);
        return detach_gone();
    case DRAIN_STOPPED:
        elev_restore(&es);
        return detach_failed();
    case DRAIN_RUNNING:
        elev_restore(&es);
        s_running = 1;                          // our SIGSTOP is pending
        s_interrupted = 1;
        return detach_failed();
    }
    rewind_int3_threads(sw_addrs, n_sw);        // a drained stop may have been an int3
    // Make sure the system does not leave the app suspended: while it is
    // still traced and stopped, without our elevated credentials, as
    // debug.c's teardown does.  After PT_DETACH the same calls take over
    // five seconds.
    elev_restore(&es);
    resume_app(pid);
    int elevated = elev_save_and_set(&es) == 0;
    long rc = ptrace_raw(PT_DETACH, pid, (void *)1, 0);
    if (elevated) elev_restore(&es);
    if (rc == -1 && !reap_if_gone(pid)) return detach_failed();
    dbg_reset();
    return 0;
}

void dbg_kill(void) {
    if (dbg_attached()) {
        struct elev_state es;
        if (elev_save_and_set(&es) == 0) {
            kill(s_pid, 9);
            elev_restore(&es);
        }
    }
    dbg_detach();
}

// ---- kernel walks ----

#define MAX_PROCS               512
#define PROC_LIST_NEXT_OFFSET   0x00   // p_list.le_next (same walk as proc_list_handle)

// The kernel allproc list, using the FW-aware name offset.
int dbg_processes(struct dbg_proc **out) {
    *out = NULL;
    struct dbg_proc *procs = (struct dbg_proc *)calloc(MAX_PROCS, sizeof(*procs));
    if (!procs) return -1;

    struct proc_field_offsets off;
    proc_get_field_offsets(&off);

    int count = 0;
    intptr_t cur = 0;
    if (kernel_copyout_fast((intptr_t)KERNEL_ADDRESS_ALLPROC, &cur, sizeof(cur)) != 0) {
        free(procs);
        return -1;
    }
    for (int guard = 0; cur != 0 && guard < 0x1000 && count < MAX_PROCS; guard++) {
        struct dbg_proc *e = &procs[count];
        if (kernel_copyout_fast(cur + KERNEL_OFFSET_PROC_P_PID, &e->pid, sizeof(e->pid)) == 0
            && e->pid > 0) {
            if (off.known)
                kernel_copyout_fast(cur + off.name, e->name, sizeof(e->name));
            e->name[sizeof(e->name) - 1] = '\0';
            count++;
        } else {
            memset(e, 0, sizeof(*e));
        }
        intptr_t next = 0;
        if (kernel_copyout_fast(cur + PROC_LIST_NEXT_OFFSET, &next, sizeof(next)) != 0)
            break;
        cur = next;
    }
    *out = procs;
    return count;
}

// A process's loaded modules, from its kernel dynlib list: proc+0x3E8 points
// at the first dynlib_obj (layout: dynlib_obj_t in the SDK's crt/kernel.h;
// the handle/mapbase offsets match kern_rw_fast.c).  The SDK's "textsize"
// field at 0x40 holds a kernel pointer on current firmware, so it is unused.

#define DYNLIB_LIST_OFFSET      0x3E8
#define DYNLIB_NEXT             0x00
#define DYNLIB_PATH             0x08
#define DYNLIB_HANDLE           0x28
#define DYNLIB_MAPBASE          0x30
#define DYNLIB_EH_FRAME_HDR     0xF8
#define DYNLIB_DYNSEC           0x148
#define DYNLIB_MAX_MODULES      1024

static intptr_t first_dynlib(int pid) {
    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    intptr_t obj = 0;
    if (!kproc || kernel_copyout_fast(kproc + DYNLIB_LIST_OFFSET, &obj, 8) != 0
        || kernel_copyout_fast(obj, &obj, 8) != 0)
        return 0;
    return obj;
}

int dbg_modules(int pid, struct dbg_module **out) {
    *out = NULL;
    intptr_t obj = first_dynlib(pid);
    if (!obj) return -1;

    int cap = 64, count = 0;
    struct dbg_module *mods = (struct dbg_module *)malloc((size_t)cap * sizeof(*mods));
    if (!mods) return -1;
    for (int n = 0; obj != 0 && n < DYNLIB_MAX_MODULES; n++) {
        if (count == cap) {
            struct dbg_module *nm = (struct dbg_module *)realloc(mods, (size_t)cap * 2 * sizeof(*mods));
            if (!nm) break;
            mods = nm;
            cap *= 2;
        }
        struct dbg_module *m = &mods[count];
        memset(m, 0, sizeof(*m));
        uint64_t f[2] = {0};    // mapbase, mapsize
        uint64_t eh[2] = {0};   // eh_frame_hdr, eh_frame_hdr_size
        intptr_t kpath = 0;
        if (kernel_copyout_fast(obj + DYNLIB_MAPBASE, f, 16) != 0
            || kernel_copyout_fast(obj + DYNLIB_HANDLE, &m->handle, 8) != 0
            || kernel_copyout_fast(obj + DYNLIB_EH_FRAME_HDR, eh, 16) != 0
            || kernel_copyout_fast(obj + DYNLIB_PATH, &kpath, 8) != 0)
            break;
        m->base = f[0];
        m->size = f[1];
        m->eh_frame_hdr = eh[0];
        m->eh_frame_hdr_size = eh[1];
        if (kpath && kernel_copyout_fast(kpath, m->path, sizeof(m->path)) == 0)
            m->path[sizeof(m->path) - 1] = '\0';
        else
            snprintf(m->path, sizeof(m->path), "module_%llx", (unsigned long long)m->handle);
        count++;
        if (kernel_copyout_fast(obj + DYNLIB_NEXT, &obj, 8) != 0)
            break;
    }
    *out = mods;
    return count;
}

// The defined symbols of one module, from its kernel dynlib object: obj+0x148
// points at the dynsec (dynlib_dynsec_t in the SDK's crt/kernel.h) with the
// symbol table at +0x28/+0x30 and string table at +0x38/+0x40.  PS5 symbol
// names are NIDs (11 characters of a salted SHA-1 of the real name, then
// "#lib#module").

#define DYNSEC_SYMTAB           0x28
#define DYNSEC_STRTAB           0x38
#define DYNSEC_MAX_TABLE        (16u << 20)

struct elf64_sym {
    uint32_t st_name;
    uint8_t  st_info, st_other;
    uint16_t st_shndx;
    uint64_t st_value, st_size;
};

int dbg_exports(int pid, uint64_t handle, struct dbg_export **out) {
    *out = NULL;
    intptr_t obj = first_dynlib(pid);
    for (int n = 0; obj && n < DYNLIB_MAX_MODULES; n++) {
        uint64_t h = 0;
        if (kernel_copyout_fast(obj + DYNLIB_HANDLE, &h, 8) != 0) return -1;
        if (h == handle) break;
        if (kernel_copyout_fast(obj + DYNLIB_NEXT, &obj, 8) != 0) return -1;
    }
    if (!obj) return -1;

    intptr_t dynsec = 0;
    uint64_t tab[4] = {0};          // symtab, symtabsize, strtab, strtabsize
    if (kernel_copyout_fast(obj + DYNLIB_DYNSEC, &dynsec, 8) != 0 || !dynsec
        || kernel_copyout_fast(dynsec + DYNSEC_SYMTAB, tab, 16) != 0
        || kernel_copyout_fast(dynsec + DYNSEC_STRTAB, tab + 2, 16) != 0)
        return -1;
    if (!tab[0] || !tab[2] || tab[1] > DYNSEC_MAX_TABLE || tab[3] > DYNSEC_MAX_TABLE)
        return -1;

    size_t nsyms = (size_t)tab[1] / sizeof(struct elf64_sym);
    struct elf64_sym *syms = (struct elf64_sym *)malloc((size_t)tab[1]);
    char *strs = (char *)malloc((size_t)tab[3] + 1);
    struct dbg_export *exps = (struct dbg_export *)malloc((nsyms ? nsyms : 1) * sizeof(*exps));
    int count = -1;
    if (syms && strs && exps
        && kernel_copyout_fast(tab[0], syms, (size_t)tab[1]) == 0
        && kernel_copyout_fast(tab[2], strs, (size_t)tab[3]) == 0) {
        strs[tab[3]] = '\0';
        count = 0;
        for (size_t i = 0; i < nsyms; i++) {
            const struct elf64_sym *sym = &syms[i];
            if (sym->st_shndx == 0 || sym->st_value == 0)
                continue;                       // undefined (imported) or empty
            if (tab[3] < 11 || sym->st_name > tab[3] - 11)
                continue;                       // no room for a NID before the end
            struct dbg_export *e = &exps[count];
            memcpy(e->nid, strs + sym->st_name, 11);
            e->nid[11] = '\0';
            if (strlen(e->nid) != 11) continue;
            e->value = sym->st_value;
            e->size = sym->st_size;
            count++;
        }
    }
    free(syms);
    free(strs);
    if (count < 0) { free(exps); return -1; }
    *out = exps;
    return count;
}

// One walk of the process's kernel thread list (proc+0x10 p_threads; per
// thread: +0x10 next, +0x9C tid, +0x294 td_name[32], as debug.c reads them).
// Only consistent while the target is stopped.

#define KTHREAD_LIST       0x10
#define KTHREAD_NEXT       0x10
#define KTHREAD_TID        0x9C
#define KTHREAD_NAME       0x294
#define KTHREAD_NAME_LEN   32
#define KTHREAD_MAX        4096

int dbg_thread_infos(int pid, struct dbg_thread_info **out) {
    *out = NULL;
    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    intptr_t td = 0;
    if (!kproc || kernel_copyout_fast(kproc + KTHREAD_LIST, &td, 8) != 0)
        return -1;

    int cap = 64, count = 0;
    struct dbg_thread_info *ts = (struct dbg_thread_info *)malloc((size_t)cap * sizeof(*ts));
    if (!ts) return -1;
    uint8_t tbuf[KTHREAD_NAME + KTHREAD_NAME_LEN];
    for (int n = 0; td != 0 && n < KTHREAD_MAX; n++) {
        if (kernel_copyout_fast(td, tbuf, sizeof(tbuf)) != 0) break;
        if (count == cap) {
            struct dbg_thread_info *nt =
                (struct dbg_thread_info *)realloc(ts, (size_t)cap * 2 * sizeof(*ts));
            if (!nt) break;
            ts = nt;
            cap *= 2;
        }
        ts[count].tid = (int)*(uint32_t *)(tbuf + KTHREAD_TID);
        memcpy(ts[count].name, tbuf + KTHREAD_NAME, KTHREAD_NAME_LEN);
        ts[count].name[KTHREAD_NAME_LEN] = '\0';
        count++;
        td = *(intptr_t *)(tbuf + KTHREAD_NEXT);
    }
    *out = ts;
    return count;
}
