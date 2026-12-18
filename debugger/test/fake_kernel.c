// SPDX-License-Identifier: GPL-3.0-only
//
// See fake_kernel.h.  The model, kept to what dbgcore relies on:
//  - a traced process is either running or stopped; a stop or exit is
//    reported once by wait4 (WNOHANG) while running, then it is stopped;
//  - PT_CONTINUE/PT_STEP need it stopped (else EBUSY); PT_STEP of a thread
//    with nothing else queued completes as a TRAP_TRACE stop with DR6.BS;
//  - signals sent with kill() are queued and reported once it runs (a
//    SIGSTOP sent while it is stopped is reported after the next continue;
//    one sent while it cannot stop stays pending until it can);
//    SIGKILL ends it even while stopped;
//  - PT_DETACH ends tracing and lets it run.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

#include "shim/sdk_shim.h"
#include "shim/proc.h"
#include "shim/kern_rw_fast.h"
#include "shim/proc_field_offsets.h"
#include "fake_kernel.h"

struct fk_state fk;

// globals the payload defines elsewhere
volatile uint32_t g_debug_phase;
volatile int32_t  g_gdbstub_pid;
uint32_t g_debug_attached;
void    *g_proc_rw_mutex;

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
static void logf_(const char *fmt, ...) {
    size_t n = strlen(fk.log);
    if (n + 64 >= sizeof(fk.log)) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(fk.log + n, sizeof(fk.log) - n, fmt, ap);
    va_end(ap);
    strcat(fk.log, " ");
}

void fk_reset(int nlwp) {
    memset(&fk, 0, sizeof(fk));
    fk.alive = 1;
    fk.running = 1;
    fk.kern_path = 1;
    fk.attach_stop_sig = FK_SIGSTOP;
    fk.now = 1000000;
    fk.nlwp = nlwp;
    for (int i = 0; i < nlwp; i++) {
        fk.lwp[i].id = 100 + i;
        fk_set_rip(100 + i, FK_MEM_BASE + 0x100 + 0x10 * (uint64_t)i);
    }
    for (int i = 0; i < FK_MEM_SIZE; i++) fk.mem[i] = 0x90;      // nop
    g_debug_phase = 0;
    g_gdbstub_pid = 0;
    g_debug_attached = 0;
}

struct fk_lwp *fk_find(int lwp) {
    for (int i = 0; i < fk.nlwp; i++)
        if (fk.lwp[i].id == lwp) return &fk.lwp[i];
    return NULL;
}

uint64_t fk_rip(int lwp) {
    uint64_t rip = 0;
    struct fk_lwp *l = fk_find(lwp);
    if (l) memcpy(&rip, l->regs + 0x88, 8);
    return rip;
}

void fk_set_rip(int lwp, uint64_t rip) {
    struct fk_lwp *l = fk_find(lwp);
    if (l) memcpy(l->regs + 0x88, &rip, 8);
}

static void push(struct fk_event e) {
    if (fk.nev < FK_MAX_EV) fk.ev[fk.nev++] = e;
}

void fk_queue_stop(int lwp, int sig, int si_code, uint64_t rip, uint64_t dr6) {
    push((struct fk_event){FK_EV_STOP, sig, lwp, 1, si_code, rip, dr6, 0});
}

void fk_queue_exit(int code) {
    push((struct fk_event){FK_EV_EXIT, code, 0, 0, 0, 0, 0, 0});
}

// ---- process calls ----

int fake_getpid(void) { return 1; }

int fake_gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    tv->tv_sec = (time_t)(fk.now / 1000000);
    tv->tv_usec = (suseconds_t)(fk.now % 1000000);
    return 0;
}

int sceKernelUsleep(unsigned int usec) {
    fk.now += usec ? usec : 1;
    if (fk.lock_depth) fk.sleeps_locked++;
    else fk.sleeps_unlocked++;
    if (fk.on_sleep_at && fk.now >= fk.on_sleep_at) {
        fk.ignore_sigstop = 0;
        fk.on_sleep_at = 0;
    }
    if (!fk.lock_depth && fk.on_sleep) fk.on_sleep();
    return 0;
}

// One thread: a lock while held is the holder relocking.
unsigned int sceKernelSleep(unsigned int sec) {
    sceKernelUsleep(sec * 1000000u);
    return 0;
}

void net_set_debug_conn_options(int fd, int send_timeout_s) { (void)fd; (void)send_timeout_s; }

int scePthreadMutexLock(void **m) {
    (void)m;
    if (fk.lock_depth) return EDEADLK;
    fk.lock_depth = 1;
    return 0;
}
int scePthreadMutexUnlock(void **m) {
    (void)m;
    if (!fk.lock_depth) return EPERM;
    fk.lock_depth = 0;
    return 0;
}

int fake_wait4(int pid, int *status, int options, void *ru) {
    (void)options; (void)ru;
    if (pid != FK_PID || (!fk.traced && !(fk.nev && !fk.alive))) {
        errno = ECHILD;
        return -1;
    }
    if (fk.running && fk.pending_sigstop && !fk.ignore_sigstop) {
        fk.pending_sigstop = 0;
        fk_queue_stop(fk.lwp[0].id, FK_SIGSTOP, 0, 0, 0);
    }
    if (!fk.running || fk.nev == 0 || fk.ev[0].at > fk.now) return 0;
    struct fk_event e = fk.ev[0];
    memmove(fk.ev, fk.ev + 1, (size_t)(--fk.nev) * sizeof(e));
    switch (e.kind) {
    case FK_EV_STOP: {
        fk.running = 0;
        fk.last_lwp = e.lwp;
        struct fk_lwp *l = fk_find(e.lwp);
        if (l) {
            l->si_valid = e.si_valid;
            l->si_signo = e.sig;
            l->si_code = e.si_code;
            l->stepping = 0;
            if (e.rip) fk_set_rip(e.lwp, e.rip);
            memcpy(l->dbregs + 0x30, &e.dr6, 8);
            if (!l->kern_differs) memcpy(l->kern_dbregs, l->dbregs, sizeof(l->dbregs));
        }
        *status = (e.sig << 8) | 0x7F;
        return pid;
    }
    case FK_EV_EXIT:
        fk.alive = 0; fk.traced = 0; fk.running = 0;
        *status = (e.sig & 0xFF) << 8;
        return pid;
    case FK_EV_SIGNALED:
        fk.alive = 0; fk.traced = 0; fk.running = 0;
        *status = e.sig & 0x7F;
        return pid;
    }
    return 0;
}

int fake_kill(int pid, int sig) {
    logf_("kill(%d)", sig);
    if (pid != FK_PID || !fk.alive) { errno = ESRCH; return -1; }
    if (sig == 9) {
        // ends it even while stopped: the exit is the next thing reported
        memmove(fk.ev + 1, fk.ev, (size_t)fk.nev * sizeof(fk.ev[0]));
        fk.ev[0] = (struct fk_event){FK_EV_SIGNALED, 9, 0, 0, 0, 0, 0, 0};
        fk.nev++;
        fk.running = 1;
        return 0;
    }
    if (sig == FK_SIGSTOP && fk.ignore_sigstop) { fk.pending_sigstop = 1; return 0; }
    push((struct fk_event){FK_EV_STOP, sig, fk.lwp[0].id, 1, 0 /* SI_USER */, 0, 0, fk.now});
    return 0;
}

// As proc_remote.c's: an elevated section holds the mutex unless its caller
// already does.
int elev_save_and_set(struct elev_state *st) {
    st->valid = 0;
    int lrc = scePthreadMutexLock(NULL);
    st->locked = lrc == 0;
    if (lrc != 0 && lrc != EDEADLK) return -1;
    if (fk.elev_fail > 0) {
        fk.elev_fail--;
        if (st->locked) scePthreadMutexUnlock(NULL);
        st->locked = 0;
        return -1;
    }
    st->valid = 1;
    return 0;
}
void elev_restore(struct elev_state *st) {
    if (!st->valid) return;
    st->valid = 0;
    if (st->locked) scePthreadMutexUnlock(NULL);
    st->locked = 0;
}

long ptrace_raw(int op, int id, void *addr, int data) {
    errno = 0;
    struct fk_lwp *l = fk_find(id);
    int is_pid = id == FK_PID;
    if (op == PT_ATTACH) {
        logf_("ATTACH");
        if (!is_pid || fk.attach_fail || fk.traced || !fk.alive) { errno = EBUSY; return -1; }
        fk.traced = 1;
        fk.running = 1;
        fk.n_attach++;
        if (fk.attach_stop_sig)
            push((struct fk_event){FK_EV_STOP, fk.attach_stop_sig, fk.lwp[0].id, 1, 0, 0, 0,
                                   fk.attach_stop_at});
        else if (fk.ignore_sigstop)
            fk.pending_sigstop = 1;          // its SIGSTOP waits until it can stop
        return 0;
    }
    if (!fk.traced || (!is_pid && !l)) { errno = ESRCH; return -1; }
    switch (op) {
    case PT_CONTINUE:
    case PT_STEP:
        logf_("%s(%d,sig %d)", op == PT_STEP ? "STEP" : "CONT", id, data);
        if (fk.running || (op == PT_CONTINUE && fk.continue_fail)) { errno = EBUSY; return -1; }
        if (op == PT_STEP) {
            fk.n_step++;
            if (!l) { errno = EINVAL; return -1; }
            l->stepping = 1;
            int queued = 0;
            for (int i = 0; i < fk.nev; i++) if (fk.ev[i].at <= fk.now) queued = 1;
            if (!queued)
                fk_queue_stop(id, FK_SIGTRAP, FK_TRAP_TRACE, fk_rip(id) + 1, 0x4000);
        } else {
            fk.n_continue++;
        }
        fk.running = 1;
        return 0;
    case PT_DETACH:
        logf_("DETACH");
        if (fk.running) { errno = EBUSY; return -1; }
        if (fk.detach_fail) { errno = EPERM; return -1; }
        fk.traced = 0;
        fk.running = 1;
        fk.n_detach++;
        return 0;
    case PT_GETNUMLWPS:
        return fk.nlwp;
    case PT_GETLWPLIST: {
        int n = data < fk.nlwp ? data : fk.nlwp;
        for (int i = 0; i < n; i++) ((int *)addr)[i] = fk.lwp[i].id;
        return n;
    }
    case PT_LWPINFO: {
        struct fk_lwp *t = is_pid ? fk_find(fk.last_lwp) : l;
        uint8_t *li = (uint8_t *)addr;
        memset(li, 0, (size_t)data);
        if (!t) { errno = EINVAL; return -1; }
        *(int32_t *)li = t->id;
        if (t->si_valid && !fk.lwpinfo_no_si) {
            *(int32_t *)(li + 0x04) = 1;            // PL_EVENT_SIGNAL
            *(uint32_t *)(li + 0x08) = 0x20;        // PL_FLAG_SI
            *(int32_t *)(li + 0x30) = t->si_signo;
            *(int32_t *)(li + 0x38) = t->si_code;
        }
        return 0;
    }
    }
    if (!l) { errno = EINVAL; return -1; }
    switch (op) {
    case PT_GETREGS:  memcpy(addr, l->regs, sizeof(l->regs)); return 0;
    case PT_SETREGS:  memcpy(l->regs, addr, sizeof(l->regs)); return 0;
    case PT_GETFPREGS: memset(addr, 0, 0x340); return 0;
    case PT_GETDBREGS:
        fk.n_getdbregs_ptrace++;
        memcpy(addr, l->dbregs, sizeof(l->dbregs));
        return 0;
    case PT_SETDBREGS:
        fk.n_setdbregs++;
        memcpy(l->dbregs, addr, sizeof(l->dbregs));
        if (!l->kern_differs) memcpy(l->kern_dbregs, l->dbregs, sizeof(l->dbregs));
        return 0;
    case PT_SUSPEND:  fk.n_suspend++; l->suspended = 1; logf_("SUSPEND(%d)", id); return 0;
    case PT_RESUME:   l->suspended = 0; return 0;
    case PT_CLEARSTEP: l->stepping = 0; return 0;
    }
    errno = EINVAL;
    return -1;
}

long ptrace_elev(int op, int pid, void *addr, int data) {
    struct elev_state es;
    if (elev_save_and_set(&es) != 0) { errno = EPERM; return -1; }
    return ptrace_raw(op, pid, addr, data);
}

int proc_read_mem_status(uint32_t pid, uint64_t addr, uint64_t len, void *buf) {
    if (pid != FK_PID || !fk.alive || fk.mem_unmapped || addr < FK_MEM_BASE
        || len > FK_MEM_SIZE || addr - FK_MEM_BASE > FK_MEM_SIZE - len)
        return -1;
    memcpy(buf, fk.mem + (addr - FK_MEM_BASE), len);
    return 0;
}

int proc_write_mem(uint32_t pid, uint64_t addr, uint64_t len, const void *buf) {
    if (pid != FK_PID || !fk.alive || fk.mem_write_fail || fk.mem_unmapped || addr < FK_MEM_BASE
        || len > FK_MEM_SIZE || addr - FK_MEM_BASE > FK_MEM_SIZE - len)
        return -1;
    memcpy(fk.mem + (addr - FK_MEM_BASE), buf, len);
    return 0;
}

// ---- kernel reads ----

bool fw_uses_kernel_dbreg_path(void) { return fk.kern_path != 0; }

int kern_get_dbregs(int pid, int lwpid, void *buf) {
    struct fk_lwp *l = fk_find(lwpid);
    if (pid != FK_PID || !l) return -1;
    fk.n_getdbregs_kern++;
    memcpy(buf, l->kern_dbregs, 0x40);     // as kern_dbreg.c: DR0-DR3, DR6, DR7 (0x80 layout)
    return 0;
}

int kern_set_dbregs(int pid, int lwpid, void *buf) {
    struct fk_lwp *l = fk_find(lwpid);
    if (pid != FK_PID || !l) return -1;
    memcpy(l->dbregs, buf, 0x40);          // as kern_dbreg.c: DR0-DR3, DR6, DR7
    if (!l->kern_differs) memcpy(l->kern_dbregs, l->dbregs, sizeof(l->dbregs));
    return 0;
}

int kern_get_fpregs(int pid, int lwpid, void *buf) {
    (void)pid; (void)lwpid;
    memset(buf, 0, 0x340);
    return 0;
}

int kern_get_fsgsbase(int pid, int lwpid, void *out16) {
    (void)pid; (void)lwpid;
    memset(out16, 0, 16);
    return 0;
}

int32_t kernel_copyout_fast(intptr_t kaddr, void *dst, size_t len) {
    if (!kaddr) return -1;
    memcpy(dst, (const void *)kaddr, len);  // test "kernel memory" is host memory
    return 0;
}

intptr_t kernel_get_proc_fast(pid_t pid) { (void)pid; return (intptr_t)fk.kproc; }

int proc_get_field_offsets(struct proc_field_offsets *out) {
    memset(out, 0, sizeof(*out));
    return -1;
}

int sceApplicationContinue(int app_id) { (void)app_id; return 0; }
int _sceApplicationGetAppId(int pid, int *app_id) { (void)pid; (void)app_id; return -1; }

// ---- sockets: host descriptors ----

int sceNetSocket(const char *n, int f, int t, int p) { (void)n; return socket(f, t, p); }
int sceNetSocketClose(int fd) { return close(fd); }
int sceNetBind(int fd, void *a, int l) { (void)fd; (void)a; (void)l; return -1; }
int sceNetListen(int fd, int b) { (void)fd; (void)b; return -1; }
int sceNetAccept(int fd, void *a, void *l) { (void)fd; (void)a; (void)l; return -1; }
int sceNetSetsockopt(int fd, int lv, int o, const void *v, int l) {
    (void)fd; (void)lv; (void)o; (void)v; (void)l;
    return 0;
}
unsigned short sceNetHtons(unsigned short v) { return (unsigned short)((v >> 8) | (v << 8)); }
int *sceNetErrnoLoc(void) { return &errno; }

int sceNetRecv(int fd, void *buf, size_t len, int flags) {
    if (fk.eintr_recv > 0) { fk.eintr_recv--; errno = EINTR; return -1; }
    return (int)recv(fd, buf, len, flags);
}

int sceNetSend(int fd, const void *buf, size_t len, int flags) {
    if (fk.lock_depth) fk.sends_locked++;
    if (fk.eintr_send > 0) { fk.eintr_send--; errno = EINTR; return -1; }
    return (int)send(fd, buf, len, flags | MSG_NOSIGNAL);
}
