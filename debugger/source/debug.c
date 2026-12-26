// SPDX-License-Identifier: GPL-3.0-only

#include "protocol.h"
#include "sdk_shim.h"
#include "net.h"
#include "debug.h"
#include "proc.h"
#include "kern_rw_fast.h"
#include "debug_state.h"
#include "Zydis.h"

volatile uint32_t g_debug_fast_poll;

struct server_client {
    uint32_t active;
    int      fd;
    uint32_t debugging;
    uint8_t  client_addr[16];
    uint8_t  pad_1c[4];
    uint8_t  dbgctx[0x358];
};

extern struct server_client g_clients[12];
extern void    *curdbgcli;
extern void    *curdbgctx;
extern uint32_t g_debug_attached;
extern void    *g_server_mutex;
extern void    *g_proc_rw_mutex;

#define DEBUG_WAIT_POLL_US 250u
#define DEBUG_WAIT_POLLS   8000u

static int debug_wait4_bounded(int pid, int *out_status) {
    int status = 0;
    for (unsigned int i = 0; i < DEBUG_WAIT_POLLS; i++) {
        int rc = wait4(pid, &status, 1, NULL);
        if (rc > 0) {
            if (out_status) *out_status = status;
            return 1;
        }
        if (rc < 0) return -1;
        sceKernelUsleep(DEBUG_WAIT_POLL_US);
    }
    return 0;
}

struct dbgctx {
    uint32_t pid;
    int      dbgfd;

};

static int g_cached_app_pid = 0;
static int g_cached_app_id  = 0;

#define LWP_CACHE_MAX 512
static int      g_lwp_cache_pid   = 0;
static uint32_t g_lwp_cache_list[LWP_CACHE_MAX];
static int      g_lwp_cache_count = 0;
static uint32_t g_lwp_cache_gen   = 0;

static int get_lwp_list_cached(int pid, uint32_t **out_list, int *out_count) {

    if (pid != g_lwp_cache_pid || g_lwp_cache_count == 0 || g_lwp_cache_gen >= 1024) {
        int num = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
        if (num <= 0 || num > LWP_CACHE_MAX) return -1;
        long r = ptrace_raw(PT_GETLWPLIST, pid, g_lwp_cache_list, num);
        if (r <= 0) return -1;
        g_lwp_cache_count = (int)r;
        g_lwp_cache_pid   = pid;
        g_lwp_cache_gen   = 0;
    } else {
        g_lwp_cache_gen++;
    }
    *out_list  = g_lwp_cache_list;
    *out_count = g_lwp_cache_count;
    return 0;
}

static void lwp_list_cache_flush(void) {
    g_lwp_cache_pid   = 0;
    g_lwp_cache_count = 0;
    g_lwp_cache_gen   = 0;
}

extern intptr_t kern_thread_addr(int pid, int lwpid);

#define RIP_CACHE_N 128
static struct {
    int32_t  pid;
    int32_t  lwpid;
    intptr_t rip_kaddr;
} g_rip_cache[RIP_CACHE_N];
static int      g_rip_cache_next = 0;
static uint32_t g_rip_cache_gen  = 0;

static int kern_get_rip_fast(int pid, int lwpid, uint64_t *out_rip) {

    if (++g_rip_cache_gen >= 1024) {
        for (int i = 0; i < RIP_CACHE_N; i++) g_rip_cache[i].rip_kaddr = 0;
        g_rip_cache_gen = 0;
    }

    for (int i = 0; i < RIP_CACHE_N; i++) {
        if (g_rip_cache[i].pid == pid && g_rip_cache[i].lwpid == lwpid
            && g_rip_cache[i].rip_kaddr) {
            return kernel_copyout_fast(g_rip_cache[i].rip_kaddr, out_rip, 8) < 0 ? 1 : 0;
        }
    }

    intptr_t kthread = kern_thread_addr(pid, lwpid);
    if (!kthread) return 1;
    intptr_t frame_addr;
    if (kernel_copyout_fast(kthread + 0x460, &frame_addr, 8) < 0) return 1;
    int slot = g_rip_cache_next;
    g_rip_cache[slot].pid       = pid;
    g_rip_cache[slot].lwpid     = lwpid;
    g_rip_cache[slot].rip_kaddr = frame_addr + 0xe8;
    g_rip_cache_next = (g_rip_cache_next + 1) % RIP_CACHE_N;
    return kernel_copyout_fast(frame_addr + 0xe8, out_rip, 8) < 0 ? 1 : 0;
}

static int kern_set_rip_fast(int pid, int lwpid, uint64_t new_rip) {
    for (int i = 0; i < RIP_CACHE_N; i++) {
        if (g_rip_cache[i].pid == pid && g_rip_cache[i].lwpid == lwpid
            && g_rip_cache[i].rip_kaddr) {
            return kernel_copyin_fast(&new_rip, g_rip_cache[i].rip_kaddr, 8) < 0 ? 1 : 0;
        }
    }
    intptr_t kthread = kern_thread_addr(pid, lwpid);
    if (!kthread) return 1;
    intptr_t frame_addr;
    if (kernel_copyout_fast(kthread + 0x460, &frame_addr, 8) < 0) return 1;
    int slot = g_rip_cache_next;
    g_rip_cache[slot].pid       = pid;
    g_rip_cache[slot].lwpid     = lwpid;
    g_rip_cache[slot].rip_kaddr = frame_addr + 0xe8;
    g_rip_cache_next = (g_rip_cache_next + 1) % RIP_CACHE_N;
    return kernel_copyin_fast(&new_rip, frame_addr + 0xe8, 8) < 0 ? 1 : 0;
}

static void rip_cache_flush(void) {
    for (int i = 0; i < RIP_CACHE_N; i++) {
        g_rip_cache[i].pid = 0;
        g_rip_cache[i].lwpid = 0;
        g_rip_cache[i].rip_kaddr = 0;
    }
    g_rip_cache_next = 0;
    g_rip_cache_gen  = 0;
}

void debug_resume_cache_flush(void) {
    g_cached_app_pid = 0;
    g_cached_app_id  = 0;
    lwp_list_cache_flush();
    rip_cache_flush();
}

static int resume_app_via_self_id(int pid) {
    int app_id;
    if (pid != 0 && pid == g_cached_app_pid && g_cached_app_id != 0) {
        app_id = g_cached_app_id;
    } else {
        int rc = _sceApplicationGetAppId(pid, &app_id);
        if (rc != 0) return rc;
        g_cached_app_pid = pid;
        g_cached_app_id  = app_id;
    }
    return sceApplicationContinue(app_id);
}

static inline void resume_app_unelev(struct elev_state *es, int pid) {
    int was_valid = es->valid;
    if (was_valid) elev_restore(es);
    resume_app_via_self_id(pid);
    if (was_valid) (void)elev_save_and_set(es);
}

static inline int authid_bump_safe(uint64_t *out_saved) {
    intptr_t ucred = kernel_get_proc_ucred_fast((pid_t)getpid());
    if (ucred == 0) return -1;
    if (kernel_copyout_fast(ucred + 0x58, out_saved, 8) != 0) return -1;
    if (*out_saved == 0) return -1;
    uint64_t priv_authid = 0x4800000000000006ULL;
    if (kernel_copyin_fast(&priv_authid, ucred + 0x58, 8) != 0) return -1;
    return 0;
}

static inline void authid_restore_safe(uint64_t saved_authid) {
    intptr_t ucred = kernel_get_proc_ucred_fast((pid_t)getpid());
    if (ucred != 0) {
        kernel_copyin_fast(&saved_authid, ucred + 0x58, 8);
    }
}

extern bool fw_uses_kernel_dbreg_path(void);
extern bool fw_hwdbg_unsupported(void);
extern bool kern_thread_step_walker(int pid);
extern int  kern_get_dbregs(int pid, int lwpid, void *dbreg_buf);
extern int  kern_set_dbregs(int pid, int lwpid, void *dbreg_buf);
extern int  kern_proc_install_dbregs(int pid, int lwpid, void *fpu_buf);
extern int  kern_get_proc_info_by_pid(int pid, int lwpid, void *regs_buf);
extern int  kern_apply_thread_dbgctx(int pid, int lwpid, void *regs_buf);
extern int  kern_get_lwp_full_state(int pid, int lwpid, void *regs, void *dbreg, void *fpu);
extern int  kern_get_fpregs(int pid, int lwpid, void *fpu_buf);
extern int  kern_set_fpregs(int pid, int lwpid, const void *fpu_buf);
extern int  kern_get_fsgsbase(int pid, int lwpid, void *out16);
extern int  kern_set_fsgsbase(int pid, int lwpid, const void *in16);
extern void kern_thread_cache_flush(void);

#define REG_BLOB_SIZE      0xB0
#define FPREG_BLOB_SIZE    0x340
#define DBREG_BLOB_SIZE    0x80
#define FSGSBASE_BLOB_SIZE 0x10

/* The PS5 kernel's struct dbreg is 0xB8 bytes, not FreeBSD's 0x80: sys_ptrace
 * copies 0xB8 bytes for PT_GETDBREGS/PT_SETDBREGS (FW 13.20 kernel). After
 * dr[0..15] come seven AMD MSRs - the DR0-DR3 breakpoint address masks
 * (C001_1027, C001_1019-101B) and C001_1025, C001_1026, C001_1024 - which
 * set_dbregs stores in the pcb and cpu_switch loads together with DR0-DR7.
 *
 * Handing the kernel a 0x80-byte block therefore loads whatever follows it
 * into those MSRs: an address mask makes an execution breakpoint match a
 * whole block of addresses (hits reported away from the breakpoint) and data
 * watchpoints stop triggering; PT_GETDBREGS overruns the buffer by 0x38.
 * These wrappers keep the 0x80-byte layout everywhere else (shadow state,
 * interrupt packet, wire protocol) and give the kernel a full structure whose
 * extra fields are zero, as in a thread that never had debug registers set. */
#define KERN_DBREG_SIZE    0xB8

static long ptrace_setdbregs_full(int lwpid, const void *dbregs, bool elevated) {
    if (fw_hwdbg_unsupported()) { errno = ENOTSUP; return -1; }
    uint64_t full[KERN_DBREG_SIZE / 8];
    memset(full, 0, sizeof(full));
    memcpy(full, dbregs, DBREG_BLOB_SIZE);
    return elevated ? ptrace_elev(PT_SETDBREGS, lwpid, full, 0)
                    : ptrace_raw(PT_SETDBREGS, lwpid, full, 0);
}

static long ptrace_getdbregs_full(int lwpid, void *dbregs, bool elevated) {
    uint64_t full[KERN_DBREG_SIZE / 8];
    memset(full, 0, sizeof(full));
    long rc = elevated ? ptrace_elev(PT_GETDBREGS, lwpid, full, 0)
                       : ptrace_raw(PT_GETDBREGS, lwpid, full, 0);
    if (rc == 0) memcpy(dbregs, full, DBREG_BLOB_SIZE);   /* on failure the caller's buffer is left as is */
    return rc;
}

struct cmd_debug_lwp_packet {
    uint32_t lwpid;
} __attribute__((packed));

struct cmd_debug_setreg_packet {
    uint32_t lwpid;
    uint32_t length;
} __attribute__((packed));

#define DBGCTX() ((struct dbgctx *)curdbgctx)

int connect_debugger(struct dbgctx *ctx, void *client_sockaddr_in) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(755);

    addr.sin_addr.s_addr = *(uint32_t *)((uint8_t *)client_sockaddr_in + 4);

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    ctx->dbgfd = sock;
    if (sock <= 0) return 1;

    extern void configure_socket(int fd);
    configure_socket(sock);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        ctx->dbgfd = -1;
        return 1;
    }
    return 0;
}

uint32_t g_stepping_lwpid = 0;

#define DBG_STORM_FATAL_SIGS(sig) \
    ((sig) == 11  || (sig) == 7  || (sig) == 4  || (sig) == 8 )
#define DBG_STORM_LIMIT 32
static uint32_t g_storm_lwpid  = 0;
static uint64_t g_storm_rip    = 0;
static uint8_t  g_storm_sig    = 0;
static uint32_t g_storm_count  = 0;

extern int sys_proc_vm_map(uint32_t pid, void **out_maps, int *out_count);
extern int gettimeofday(struct timeval *tp, void *tzp);

#define INT3_REWIND_MAX 16
#define DBG_BP_SLOT_SIZE 0x18
static uint64_t g_recently_disabled_bps[INT3_REWIND_MAX];
static int      g_recently_disabled_count = 0;

static int int3_scan_stuck(int pid, const uint64_t *bp_addrs, int n_bps,
                           int *out_lwpids, int out_cap, int *out_n) {
    if (out_n) *out_n = 0;
    int stuck = 0;
    if (n_bps <= 0) return 0;

    int numlwps = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
    if (numlwps <= 0) return 0;

    int *lwpids = (int *)net_alloc_buffer((unsigned long)(numlwps * 4));
    if (!lwpids) return 0;

    long lr = ptrace_raw(PT_GETLWPLIST, pid, lwpids, numlwps);
    if (lr > 0) {
        uint8_t regs_buf[176];
        for (int i = 0; i < numlwps; i++) {
            errno = 0;
            if (ptrace_raw(PT_GETREGS, lwpids[i], regs_buf, 0) != 0) continue;
            uint64_t rip = *(uint64_t *)(regs_buf + 0x88);
            for (int b = 0; b < n_bps; b++) {
                uint64_t a = bp_addrs[b];
                int hit = 0;
                if (rip == a + 1) {

                    uint8_t li_buf[160];
                    if (ptrace_raw(PT_LWPINFO, lwpids[i], li_buf, 160) != 0) {
                        continue;
                    }
                    if (*(int32_t *)(li_buf + 0x04) != 1 ) continue;
                    if (*(int32_t *)(li_buf + 0x30) != 5 )        continue;
                    if (*(int32_t *)(li_buf + 0x38) != 1 )     continue;
                    *(uint64_t *)(regs_buf + 0x88) = a;
                    ptrace_raw(PT_SETREGS, lwpids[i], regs_buf, 0);
                    hit = 1;
                } else if (rip == a) {
                    hit = 1;
                } else if (rip > a + 1 && rip < a + 16) {
                    hit = 1;
                }
                if (hit) {
                    if (out_lwpids && stuck < out_cap) out_lwpids[stuck] = lwpids[i];
                    stuck++;
                    break;
                }
            }
        }
    }
    free(lwpids);
    if (out_n) *out_n = (stuck < out_cap) ? stuck : out_cap;
    return stuck;
}

static int int3_lwp_stopped(int lwp) {
    uint8_t rb[176];
    errno = 0;
    if (ptrace_raw(PT_GETREGS, lwp, rb, 0) == 0) return 1;
    return (errno == 16) ? -1 : 0;
}

static void int3_resume_lwps(int pid, const int *lwpids, int n) {
    for (int i = 0; i < n && i < 256; i++) {
        int lw = lwpids[i];
        if (int3_lwp_stopped(lw) == 0) continue;
        for (int tries = 0; tries < 12; tries++) {
            errno = 0;
            ptrace_raw(PT_CONTINUE, lw, (void *)1, 0);
            int e1 = errno;
            if (int3_lwp_stopped(lw) == 0) break;
            errno = 0;
            ptrace_raw(PT_CONTINUE, pid, (void *)1, 0);
            int e2 = errno;
            if (int3_lwp_stopped(lw) == 0) break;
            sceKernelUsleep((e1 == 16 || e2 == 16) ? 1500 : 400);
        }
    }
}

static void int3_iterative_sweep(int pid, const uint64_t *bp_addrs, int n_bps) {
    if (n_bps <= 0) return;
    for (int round = 0; round < 4; round++) {
        int lw[INT3_REWIND_MAX]; int n = 0;
        int stuck = int3_scan_stuck(pid, bp_addrs, n_bps, lw, INT3_REWIND_MAX, &n);
        if (stuck == 0) break;
        int3_resume_lwps(pid, lw, n);
        sceKernelUsleep(5000);
    }
}

static void debug_clear_breakpoint_slots(void *svc) {
    if (!svc) return;

    for (int i = 0; i < MAX_BREAKPOINTS; i++) {
        char *bp_entry = (char *)svc + i * DBG_BP_SLOT_SIZE;
        *(uint32_t *)(bp_entry + 0x08) = 0;
        *(uint64_t *)(bp_entry + 0x10) = 0;
    }
}

static void debug_clear_watchpoint_shadow(void *svc);

/* =========================================================================
 * FW 14.00+ Software & 4 KiB Page-Guard Watchpoints (slots 0..3)
 *
 * Strictly gated to fw_hwdbg_unsupported() (FW >= 14.00); FW 13.60 and below
 * never execute any code in this subsystem.
 *   - EXEC (breaktype 0): managed INT3 trap with T_TRCTRAP (10) attribution
 *     and transparent 0xCC unmasking in proc_read_handle().
 *   - WRONLY (breaktype 1): 4 KiB sub-page guard (PG_RW clear on watched 4K,
 *     restored on non-watched cow-safe 4K sub-pages), zero-mprotect DMAP
 *     unprotect, and single SYS_mprotect(PROT_READ) re-arm TLB shootdown.
 *   - RDWR (breaktype 3): 4 KiB PG_U=0 sub-page guard on writable pages with
 *     automatic self-check fallback to 16 KiB PROT_NONE.
 * ========================================================================= */
#define SW_WP_PAGE_SIZE       0x4000ULL
#define SW_WP_PAGE_MASK       (~(SW_WP_PAGE_SIZE - 1ULL))
#define SW_WP_SYS_MPROTECT    74
#define SW_WP_NID_SYSCALL     "W0xkN0+ZkCE"
#define SW_WP_HOLD_INLINE_MAX 256
#define SW_WP_CLIENT_SUSP_MAX 256

struct sw_watchpoint {
    uint8_t  enabled;
    uint8_t  breaktype;       /* 0 = EXEC, 1 = WRITE, 3 = RW */
    uint8_t  length_code;     /* 0..3 -> 1, 2, 8, 4 */
    uint8_t  width;
    uint64_t address;
    uint8_t  exec_saved_byte;
    uint8_t  exec_armed;
    uint64_t page_base;
};

struct sw_wp_page {
    uint8_t  active;
    uint8_t  fast_4k_ok;       /* 1 if split 16 KiB vm_entry + 4 leaf PTEs resolved */
    uint8_t  rw_pgu_mode;      /* 1 if RDWR uses 4 KiB PG_U=0 instead of 16 KiB PROT_NONE */
    uint8_t  cow_safe_mask;    /* bit k = 4 KiB sub-page k was present+RW before arm */
    uint64_t page_base;
    int      orig_prot;
    int      armed_prot;
    uint64_t vm_entry_kaddr;
    uint64_t pte_kaddr[4];
};

struct sw_wp_hold_set {
    uint32_t  inline_lwps[SW_WP_HOLD_INLINE_MAX];
    uint32_t *heap_lwps;
    int       cap;
    int       count;
    uint32_t  ack_lwp;
};

struct sw_wp_retired_segv {
    uint32_t lwpid;
    uint64_t page_base;
    struct sw_wp_retired_segv *next;
};

struct sw_wp_perf {
    uint32_t last_sec;
    uint32_t faults;
    uint32_t hits;
    uint32_t fp;
    uint64_t hold_us;
    uint64_t unprot_us;
    uint64_t step_us;
    uint64_t rearm_us;
    uint64_t rel_us;
};

static struct sw_watchpoint     g_sw_wp[4];
static struct sw_wp_page        g_sw_pg[4];
static struct sw_wp_perf        g_sw_perf;
static struct sw_wp_retired_segv *g_sw_retired_segv;
static int                      g_sw_syscall_pid;
static uint64_t                 g_sw_syscall_addr;
static uint32_t                 g_sw_client_susp[SW_WP_CLIENT_SUSP_MAX];
static int                      g_sw_client_susp_n;

static inline uint64_t sw_wp_now_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}

static void sw_wp_perf_account(int is_hit, uint64_t hold_us, uint64_t unprot_us,
                               uint64_t step_us, uint64_t rearm_us, uint64_t rel_us) {
#if PS5DEBUG_WRITE_DIAGNOSTICS
    g_sw_perf.faults++;
    if (is_hit) g_sw_perf.hits++;
    else g_sw_perf.fp++;
    g_sw_perf.hold_us   += hold_us;
    g_sw_perf.unprot_us += unprot_us;
    g_sw_perf.step_us   += step_us;
    g_sw_perf.rearm_us  += rearm_us;
    g_sw_perf.rel_us    += rel_us;
    struct timeval now;
    gettimeofday(&now, NULL);
    if (g_sw_perf.last_sec == 0) {
        g_sw_perf.last_sec = (uint32_t)now.tv_sec;
    } else if ((uint32_t)now.tv_sec != g_sw_perf.last_sec) {
        klog_printf("[sw_wp] 1s: faults=%u hits=%u fp=%u hold=%llums unprot=%llums "
                    "step=%llums rearm=%llums rel=%llums\n",
                    g_sw_perf.faults, g_sw_perf.hits, g_sw_perf.fp,
                    (unsigned long long)(g_sw_perf.hold_us / 1000ULL),
                    (unsigned long long)(g_sw_perf.unprot_us / 1000ULL),
                    (unsigned long long)(g_sw_perf.step_us / 1000ULL),
                    (unsigned long long)(g_sw_perf.rearm_us / 1000ULL),
                    (unsigned long long)(g_sw_perf.rel_us / 1000ULL));
        memset(&g_sw_perf, 0, sizeof(g_sw_perf));
        g_sw_perf.last_sec = (uint32_t)now.tv_sec;
    }
#else
    (void)is_hit; (void)hold_us; (void)unprot_us;
    (void)step_us; (void)rearm_us; (void)rel_us;
#endif
}

static int sw_wp_is_client_suspended(uint32_t lwpid) {
    for (int i = 0; i < g_sw_client_susp_n; i++) {
        if (g_sw_client_susp[i] == lwpid) return 1;
    }
    return 0;
}

static void sw_wp_mark_client_suspended(uint32_t lwpid, int suspended) {
    if (!fw_hwdbg_unsupported() || !lwpid) return;
    for (int i = 0; i < g_sw_client_susp_n; i++) {
        if (g_sw_client_susp[i] == lwpid) {
            if (!suspended) {
                g_sw_client_susp[i] = g_sw_client_susp[g_sw_client_susp_n - 1];
                g_sw_client_susp_n--;
            }
            return;
        }
    }
    if (suspended && g_sw_client_susp_n < SW_WP_CLIENT_SUSP_MAX) {
        g_sw_client_susp[g_sw_client_susp_n++] = lwpid;
    }
}

static void sw_wp_forget_retired_segvs(void) {
    while (g_sw_retired_segv) {
        struct sw_wp_retired_segv *p = g_sw_retired_segv;
        g_sw_retired_segv = p->next;
        free(p);
    }
}

static void sw_wp_reset_state(void) {
    memset(g_sw_wp, 0, sizeof(g_sw_wp));
    memset(g_sw_pg, 0, sizeof(g_sw_pg));
    memset(&g_sw_perf, 0, sizeof(g_sw_perf));
    sw_wp_forget_retired_segvs();
    g_sw_syscall_pid   = 0;
    g_sw_syscall_addr  = 0;
    g_sw_client_susp_n = 0;
    g_debug_fast_poll  = 0;
}

static int sw_wp_has_active_pages(void) {
    for (int i = 0; i < 4; i++)
        if (g_sw_pg[i].active) return 1;
    return 0;
}

static struct sw_wp_page *sw_wp_find_page(uint64_t page_base) {
    for (int i = 0; i < 4; i++) {
        if (g_sw_pg[i].active && g_sw_pg[i].page_base == page_base)
            return &g_sw_pg[i];
    }
    return NULL;
}

static struct sw_wp_page *sw_wp_alloc_page(uint64_t page_base, int orig_prot) {
    for (int i = 0; i < 4; i++) {
        if (!g_sw_pg[i].active) {
            memset(&g_sw_pg[i], 0, sizeof(g_sw_pg[i]));
            g_sw_pg[i].active     = 1;
            g_sw_pg[i].page_base  = page_base;
            g_sw_pg[i].orig_prot  = orig_prot;
            g_sw_pg[i].armed_prot = orig_prot;
            return &g_sw_pg[i];
        }
    }
    return NULL;
}

static void sw_wp_hold_init(struct sw_wp_hold_set *hs) {
    hs->heap_lwps = NULL;
    hs->cap       = SW_WP_HOLD_INLINE_MAX;
    hs->count     = 0;
    hs->ack_lwp   = 0;
}

static uint32_t *sw_wp_hold_buf(struct sw_wp_hold_set *hs) {
    return hs->heap_lwps ? hs->heap_lwps : hs->inline_lwps;
}

static int sw_wp_hold_contains(const struct sw_wp_hold_set *hs, uint32_t lwpid) {
    const uint32_t *buf = hs->heap_lwps ? hs->heap_lwps : hs->inline_lwps;
    for (int i = 0; i < hs->count; i++) {
        if (buf[i] == lwpid) return 1;
    }
    return 0;
}

static int sw_wp_hold_record(struct sw_wp_hold_set *hs, uint32_t lwpid) {
    if (sw_wp_hold_contains(hs, lwpid)) return 0;
    if (hs->count >= hs->cap) {
        int new_cap = hs->cap * 2;
        uint32_t *nb = (uint32_t *)malloc((size_t)new_cap * sizeof(uint32_t));
        if (!nb) return 1;
        memcpy(nb, sw_wp_hold_buf(hs), (size_t)hs->count * sizeof(uint32_t));
        if (hs->heap_lwps) free(hs->heap_lwps);
        hs->heap_lwps = nb;
        hs->cap       = new_cap;
    }
    sw_wp_hold_buf(hs)[hs->count++] = lwpid;
    return 0;
}

static int sw_wp_hold_add(struct sw_wp_hold_set *hs, uint32_t lwpid) {
    if (!lwpid || sw_wp_is_client_suspended(lwpid) || sw_wp_hold_contains(hs, lwpid))
        return 0;
    if (ptrace_elev(PT_SUSPEND, (int)lwpid, NULL, 0) != 0 && errno != ESRCH)
        return 1;
    return sw_wp_hold_record(hs, lwpid);
}

static int sw_wp_hold_siblings(int pid, struct sw_wp_hold_set *hs, uint32_t owner) {
    struct elev_state es;
    if (elev_save_and_set(&es) != 0) return 1;

    int count = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
    if (count <= 0 || count > 0x1FFFFFFF) {
        elev_restore(&es);
        return 1;
    }

    uint32_t stack_list[SW_WP_HOLD_INLINE_MAX];
    uint32_t *lwpids = (count <= SW_WP_HOLD_INLINE_MAX)
        ? stack_list
        : (uint32_t *)net_alloc_buffer((unsigned long)((size_t)count * sizeof(uint32_t)));
    if (!lwpids) {
        elev_restore(&es);
        return 1;
    }

    int listed = (int)ptrace_raw(PT_GETLWPLIST, pid, lwpids, count);
    int failed = (listed <= 0 || listed > count);
    for (int i = 0; !failed && i < listed; i++) {
        uint32_t lw = lwpids[i];
        if (lw == owner || sw_wp_is_client_suspended(lw) || sw_wp_hold_contains(hs, lw))
            continue;
        errno = 0;
        if (ptrace_raw(PT_SUSPEND, (int)lw, NULL, 0) != 0 && errno != ESRCH) {
            failed = 1;
            break;
        }
        if (sw_wp_hold_record(hs, lw) != 0) {
            failed = 1;
            break;
        }
    }
    if (lwpids != stack_list) free(lwpids);
    elev_restore(&es);
    return failed;
}

static int sw_wp_release_siblings(struct sw_wp_hold_set *hs, uint32_t cont_lwp) {
    int rc = 0;
    if (hs->count > 0 || cont_lwp != 0) {
        struct elev_state es;
        if (elev_save_and_set(&es) != 0) {
            rc = 1;
        } else {
            uint32_t *buf = sw_wp_hold_buf(hs);
            for (int i = 0; i < hs->count; i++) {
                errno = 0;
                if (ptrace_raw(PT_RESUME, (int)buf[i], NULL, 0) != 0 && errno != ESRCH)
                    rc = 1;
            }
            if (rc == 0 && cont_lwp != 0) {
                if (ptrace_raw(PT_CONTINUE, (int)cont_lwp, (void *)1, 0) != 0)
                    rc = 1;
            }
            elev_restore(&es);
        }
    }
    if (hs->heap_lwps) {
        free(hs->heap_lwps);
        hs->heap_lwps = NULL;
    }
    hs->cap   = SW_WP_HOLD_INLINE_MAX;
    hs->count = 0;
    return rc;
}

static inline int sw_wp_kptr_valid(uint64_t addr) {
    return (addr >> 47) == 0x1FFFFULL;
}

/* Capture which 4 KiB sub-pages inside page_base are already PRESENT + RW
 * before arming PROT_READ, so we never bypass Copy-on-Write on .data pages. */
static uint8_t sw_wp_capture_cow_safe_mask(int pid, uint64_t page_base) {
    uint8_t mask = 0;
    for (int k = 0; k < 4; k++) {
        uint64_t phys = 0, pgsz = 0, pte = 0;
        int lvl = -1;
        if (proc_ptwalk_probe((uint32_t)pid, page_base + (uint64_t)k * 0x1000ULL,
                              &phys, &lvl, &pgsz, &pte) == 0
            && (pte & 1ULL) && (pte & 2ULL)) {
            mask |= (uint8_t)(1u << k);
        }
    }
    return mask;
}

static uint64_t sw_wp_find_split_vmentry(int pid, uint64_t page_base) {
    intptr_t kproc = kernel_get_proc_fast((pid_t)pid);
    if (!kproc) return 0;
    uint64_t vmspace = 0;
    if (kernel_copyout_fast(kproc + 0x200, &vmspace, 8) != 0
        || !sw_wp_kptr_valid(vmspace)) return 0;
    uint64_t cur = 0;
    if (kernel_copyout_fast((intptr_t)(vmspace + 8), &cur, 8) != 0) return 0;
    for (int guard = 0; cur && cur != vmspace && guard < 65536; guard++) {
        if (!sw_wp_kptr_valid(cur)) return 0;
        uint64_t hdr[6];
        if (kernel_copyout_fast((intptr_t)cur, hdr, sizeof(hdr)) != 0) return 0;
        uint64_t start = hdr[4]; /* +0x20 */
        uint64_t end   = hdr[5]; /* +0x28 */
        if (start == page_base && end == page_base + SW_WP_PAGE_SIZE)
            return cur;
        if (start > page_base) break;
        cur = hdr[1]; /* +0x08 next */
    }
    return 0;
}

static void sw_wp_refresh_fast_4k(int pid, struct sw_wp_page *pg) {
    pg->fast_4k_ok     = 0;
    pg->vm_entry_kaddr = 0;
    memset(pg->pte_kaddr, 0, sizeof(pg->pte_kaddr));
    if (pg->armed_prot == 0 && !pg->rw_pgu_mode) return;
    uint64_t ent = sw_wp_find_split_vmentry(pid, pg->page_base);
    if (!ent) return;
    for (int k = 0; k < 4; k++) {
        uint64_t kaddr = 0, val = 0;
        int lvl = -1;
        if (proc_ptwalk_leaf_addr((uint32_t)pid,
                                  pg->page_base + (uint64_t)k * 0x1000ULL,
                                  &kaddr, &val, &lvl) != 0 || lvl != 3)
            return;
        pg->pte_kaddr[k] = kaddr;
    }
    pg->vm_entry_kaddr = ent;
    pg->fast_4k_ok     = 1;
}

static void sw_wp_subpage_masks(uint64_t page_base,
                                uint8_t *out_wronly, uint8_t *out_rdwr) {
    uint8_t wm = 0, rm = 0;
    for (int i = 0; i < 4; i++) {
        if (!g_sw_wp[i].enabled || g_sw_wp[i].breaktype == 0) continue;
        if (g_sw_wp[i].page_base != page_base) continue;
        uint64_t off_start = g_sw_wp[i].address - page_base;
        uint64_t off_end   = off_start + g_sw_wp[i].width - 1;
        uint8_t bits = (uint8_t)((1u << (off_start >> 12)) | (1u << (off_end >> 12)));
        if (g_sw_wp[i].breaktype == 3) rm |= bits;
        else wm |= bits;
    }
    if (out_wronly) *out_wronly = wm;
    if (out_rdwr)   *out_rdwr   = rm;
}

static void sw_wp_restore_all_pgu(struct sw_wp_page *pg) {
    if (!pg || !pg->fast_4k_ok) return;
    for (int k = 0; k < 4; k++) {
        uint64_t pte = 0;
        if (kernel_copyout_fast((intptr_t)pg->pte_kaddr[k], &pte, 8) == 0
            && (pte & 1ULL) && !(pte & 4ULL)) {
            uint64_t u_pte = pte | 4ULL;
            (void)kernel_copyin_fast(&u_pte, (intptr_t)pg->pte_kaddr[k], 8);
        }
    }
}

static void sw_wp_apply_4k_wronly_subpages(struct sw_wp_page *pg) {
    if (!pg || !pg->fast_4k_ok || pg->armed_prot == 0) return;
    uint8_t wm = 0, rm = 0;
    sw_wp_subpage_masks(pg->page_base, &wm, &rm);
    uint8_t watched_mask = wm | rm;
    for (int k = 0; k < 4; k++) {
        if (!(pg->cow_safe_mask & (1u << k))) continue;
        if (watched_mask & (1u << k)) continue;
        uint64_t pte = 0;
        if (kernel_copyout_fast((intptr_t)pg->pte_kaddr[k], &pte, 8) == 0
            && (pte & 1ULL) && !(pte & 2ULL)) {
            uint64_t rw_pte = pte | 2ULL;
            (void)kernel_copyin_fast(&rw_pte, (intptr_t)pg->pte_kaddr[k], 8);
        }
    }
}

static int sw_wp_fast_unprotect(struct sw_wp_page *pg, uint64_t fault_addr) {
    if (!pg || !pg->fast_4k_ok) return 1;
    if (pg->armed_prot == 0 && !pg->rw_pgu_mode) return 1;
    int sub = (int)((fault_addr - pg->page_base) >> 12);
    if (sub < 0 || sub > 3) return 1;
    uint8_t prot = (uint8_t)pg->orig_prot;
    if (kernel_copyin_fast(&prot, (intptr_t)(pg->vm_entry_kaddr + 0x64), 1) != 0)
        return 1;
    uint64_t pte = 0;
    if (kernel_copyout_fast((intptr_t)pg->pte_kaddr[sub], &pte, 8) != 0)
        return 1;
    uint64_t need = pg->rw_pgu_mode ? 6ULL : 2ULL;
    if ((pte & 1ULL) && ((pte & need) != need)) {
        uint64_t next_pte = pte | need;
        if (kernel_copyin_fast(&next_pte, (intptr_t)pg->pte_kaddr[sub], 8) != 0)
            return 1;
    }
    return 0;
}

static uint64_t sw_wp_resolve_syscall_gadget(int pid) {
    if (g_sw_syscall_pid == pid && g_sw_syscall_addr != 0)
        return g_sw_syscall_addr;
    uint64_t nid_addr = kernel_dynlib_resolve_fast(pid, 1, SW_WP_NID_SYSCALL);
    if (!nid_addr)
        nid_addr = kernel_dynlib_resolve_fast(pid, 0x2001, SW_WP_NID_SYSCALL);
    if (!nid_addr) return 0;

    uint64_t gadget = nid_addr + 0x0A;
    uint8_t stub[0x20];
    if (proc_read_mem_status((uint32_t)pid, nid_addr, sizeof(stub), stub) == 0) {
        if (!(stub[0x0A] == 0x0Fu && stub[0x0B] == 0x05u)) {
            for (size_t k = 0; k + 1 < sizeof(stub); k++) {
                if (stub[k] == 0x0Fu && stub[k + 1] == 0x05u) {
                    gadget = nid_addr + k;
                    break;
                }
            }
        }
    }
    g_sw_syscall_pid  = pid;
    g_sw_syscall_addr = gadget;
    return gadget;
}

static int sw_wp_target_mprotect(int pid, struct sw_wp_hold_set *outer_hs,
                                 uint32_t borrower, uint64_t page_base, int prot) {
    uint64_t syscall_addr = sw_wp_resolve_syscall_gadget(pid);
    if (!syscall_addr) {
        klog_printf("[sw_wp] pid=%d failed to resolve libkernel syscall gadget\n", pid);
        return 1;
    }

    struct sw_wp_hold_set local_hs;
    sw_wp_hold_init(&local_hs);
    struct sw_wp_hold_set *hs = outer_hs ? outer_hs : &local_hs;
    int owns_hs = (outer_hs == NULL);
    int temp_resumed_client_hold = 0;

    if (owns_hs) {
        if (!borrower) {
            uint8_t li[160] = {0};
            if (ptrace_elev(PT_LWPINFO, pid, li, sizeof(li)) == 0 && *(uint32_t *)li) {
                borrower    = *(uint32_t *)li;
                hs->ack_lwp = borrower;
            }
        }
        if (!borrower) {
            int count = (int)ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0);
            if (count > 0 && count <= 0x1FFFFFFF) {
                uint32_t *lwps = (uint32_t *)net_alloc_buffer((unsigned long)((size_t)count * sizeof(*lwps)));
                if (lwps) {
                    int n = (int)ptrace_elev(PT_GETLWPLIST, pid, lwps, count);
                    for (int i = 0; i < n; i++) {
                        if (!sw_wp_is_client_suspended(lwps[i])) {
                            borrower = lwps[i];
                            break;
                        }
                    }
                    if (!borrower && n > 0) borrower = lwps[0];
                    free(lwps);
                }
            }
        }
        if (!borrower) return 1;
        if (sw_wp_hold_siblings(pid, hs, borrower) != 0) {
            (void)sw_wp_release_siblings(hs, 0);
            return 1;
        }
        if (sw_wp_is_client_suspended(borrower)) {
            if (ptrace_elev(PT_RESUME, (int)borrower, NULL, 0) != 0) {
                (void)sw_wp_release_siblings(hs, 0);
                return 1;
            }
            temp_resumed_client_hold = 1;
        }
    } else if (!borrower) {
        return 1;
    }

    struct reg saved, mod;
    memset(&saved, 0, sizeof(saved));
    int failed = 0;
    int syscall_ok = 0;
    int step_armed = 0;

    {
        struct elev_state es;
        if (elev_save_and_set(&es) != 0) {
            failed = 1;
        } else {
            if (ptrace_raw(PT_GETREGS, (int)borrower, &saved, 0) != 0) {
                failed = 1;
            } else {
                mod = saved;
                mod.r_rip     = (int64_t)syscall_addr;
                mod.r_rax     = (int64_t)SW_WP_SYS_MPROTECT;
                mod.r_rdi     = (int64_t)page_base;
                mod.r_rsi     = (int64_t)SW_WP_PAGE_SIZE;
                mod.r_rdx     = (int64_t)(unsigned int)prot;
                mod.r_r10     = 0;
                mod.r_r8      = 0;
                mod.r_r9      = 0;
                mod.r_rflags &= ~(0x500LL);
                if (ptrace_raw(PT_SETREGS, (int)borrower, &mod, 0) != 0) {
                    failed = 1;
                } else {
                    uint32_t ack = hs->ack_lwp;
                    if (!ack) {
                        uint8_t li[160] = {0};
                        if (ptrace_raw(PT_LWPINFO, pid, li, sizeof(li)) == 0)
                            ack = *(uint32_t *)li;
                    }
                    if (!ack || ack == borrower) {
                        failed = ptrace_raw(PT_STEP, (int)borrower, (void *)1, 0) != 0;
                    } else if (ptrace_raw(PT_SETSTEP, (int)borrower, NULL, 0) != 0) {
                        failed = 1;
                    } else if (ptrace_raw(PT_CONTINUE, (int)ack, (void *)1, 0) != 0) {
                        failed = 1;
                    }
                    if (!failed) {
                        step_armed  = 1;
                        hs->ack_lwp = 0;
                    }
                }
            }
            elev_restore(&es);
        }
    }

    unsigned int polls_left = failed ? 0 : 64u;
    struct timeval started, now;
    gettimeofday(&started, NULL);

    int restored_in_loop = 0;
    while (!failed) {
        gettimeofday(&now, NULL);
        int64_t elapsed = ((int64_t)now.tv_sec - started.tv_sec) * 1000000
                        + (int64_t)now.tv_usec - started.tv_usec;
        if (elapsed >= 200000 || elapsed < 0) { failed = 1; break; }
        int status = 0;
        int wr = wait4(pid, &status, WNOHANG, NULL);
        if (wr < 0) { failed = 1; break; }
        if (!wr) {
            if (polls_left) polls_left--;
            else if (elapsed < 2000) scePthreadYield();
            else sceKernelUsleep(50);
            continue;
        }
        if (((status >> 8) & 0xFF) == SIGKILL || WIFEXITED(status) || WIFSIGNALED(status)) {
            failed = 1;
            break;
        }
        uint8_t li[160] = {0};
        struct reg after;
        uint32_t hit_lwp = 0;
        int is_borrower = 0;
        {
            struct elev_state es;
            if (elev_save_and_set(&es) != 0) {
                failed = 1;
            } else {
                if (ptrace_raw(PT_LWPINFO, pid, li, sizeof(li)) != 0
                    || !(hit_lwp = *(uint32_t *)li)) {
                    failed = 1;
                } else if (hit_lwp == borrower) {
                    is_borrower = 1;
                    if (ptrace_raw(PT_GETREGS, (int)borrower, &after, 0) != 0) {
                        failed = 1;
                    } else {
                        if (step_armed) {
                            if (ptrace_raw(PT_CLEARSTEP, (int)borrower, NULL, 0) == 0 || errno == ESRCH)
                                step_armed = 0;
                            else
                                failed = 1;
                        }
                        if (ptrace_raw(PT_SETREGS, (int)borrower, &saved, 0) != 0 && errno != ESRCH)
                            failed = 1;
                        if (temp_resumed_client_hold) {
                            if (ptrace_raw(PT_SUSPEND, (int)borrower, NULL, 0) != 0 && errno != ESRCH)
                                failed = 1;
                        }
                        restored_in_loop = 1;
                    }
                }
                elev_restore(&es);
            }
        }
        if (failed) break;
        hs->ack_lwp = hit_lwp;
        if (is_borrower) {
            uint64_t after_rip = (uint64_t)after.r_rip;
            uint64_t after_rax = (uint64_t)after.r_rax;
            uint64_t after_efl = (uint64_t)after.r_rflags;
            if (after_rip == syscall_addr + 2) {
                syscall_ok = ((after_efl & 1ULL) == 0 && after_rax == 0);
            } else if (after_rip > syscall_addr + 2 && after_rip <= syscall_addr + 8) {
                syscall_ok = (after_rax == 0);
            } else {
                klog_printf("[sw_wp] mprotect step unexpected rip=0x%llx (sys=0x%llx) rax=0x%llx\n",
                            (unsigned long long)after_rip,
                            (unsigned long long)syscall_addr,
                            (unsigned long long)after_rax);
            }
            break;
        }
        if (sw_wp_hold_add(hs, hit_lwp) != 0
            || ptrace_elev(PT_CONTINUE, (int)hit_lwp, (void *)1, 0) != 0) {
            failed = 1;
            break;
        }
        hs->ack_lwp = 0;
    }

    if (!restored_in_loop) {
        struct elev_state es;
        if (elev_save_and_set(&es) == 0) {
            if (step_armed) (void)ptrace_raw(PT_CLEARSTEP, (int)borrower, NULL, 0);
            (void)ptrace_raw(PT_SETREGS, (int)borrower, &saved, 0);
            if (temp_resumed_client_hold)
                (void)ptrace_raw(PT_SUSPEND, (int)borrower, NULL, 0);
            elev_restore(&es);
        }
    }
    if (owns_hs) {
        if (sw_wp_release_siblings(hs, 0) != 0) failed = 1;
    }

    if (failed || !syscall_ok) {
        klog_printf("[sw_wp] mprotect pid=%d page=0x%llx prot=%d failed=%d ok=%d\n",
                    pid, (unsigned long long)page_base, prot, failed, syscall_ok);
        return 1;
    }
    return 0;
}

static int sw_wp_rearm_4k_pgu(int pid, struct sw_wp_hold_set *hs,
                              uint32_t owner, struct sw_wp_page *pg) {
    if (!pg || !pg->fast_4k_ok || !(pg->orig_prot & 2)) return 1;
    uint8_t wm = 0, rm = 0;
    sw_wp_subpage_masks(pg->page_base, &wm, &rm);
    if (rm == 0 || (rm & ~pg->cow_safe_mask) != 0) return 1;

    uint8_t orig = (uint8_t)pg->orig_prot;
    if (kernel_copyin_fast(&orig, (intptr_t)(pg->vm_entry_kaddr + 0x64), 1) != 0)
        return 1;
    for (int k = 0; k < 4; k++) {
        uint64_t pte = 0;
        if (kernel_copyout_fast((intptr_t)pg->pte_kaddr[k], &pte, 8) != 0)
            return 1;
        if (!(pte & 1ULL)) {
            if (rm & (1u << k)) return 1;
            continue;
        }
        uint64_t want = (rm & (1u << k)) ? ((pte | 2ULL) & ~4ULL) : (pte | 4ULL);
        if (want != pte
            && kernel_copyin_fast(&want, (intptr_t)pg->pte_kaddr[k], 8) != 0)
            return 1;
    }

    if (sw_wp_target_mprotect(pid, hs, owner, pg->page_base,
                              pg->orig_prot & ~2) != 0) {
        sw_wp_restore_all_pgu(pg);
        return 1;
    }

    for (int k = 0; k < 4; k++) {
        if (!(rm & (1u << k))) continue;
        uint64_t pte = 0;
        if (kernel_copyout_fast((intptr_t)pg->pte_kaddr[k], &pte, 8) != 0
            || !(pte & 1ULL) || (pte & 4ULL)) {
            klog_printf("[sw_wp] pmap_protect reset PG_U on sub=%d (pte=0x%llx); using 16K PROT_NONE\n",
                        k, (unsigned long long)pte);
            sw_wp_restore_all_pgu(pg);
            return 1;
        }
    }

    uint8_t zero_prot = 0;
    if (kernel_copyin_fast(&zero_prot, (intptr_t)(pg->vm_entry_kaddr + 0x64), 1) != 0) {
        sw_wp_restore_all_pgu(pg);
        return 1;
    }

    uint8_t any_watched = wm | rm;
    for (int k = 0; k < 4; k++) {
        if (!(pg->cow_safe_mask & (1u << k))) continue;
        if (any_watched & (1u << k)) continue;
        uint64_t pte = 0;
        if (kernel_copyout_fast((intptr_t)pg->pte_kaddr[k], &pte, 8) == 0
            && (pte & 1ULL) && !(pte & 2ULL)) {
            uint64_t rw_pte = pte | 2ULL;
            (void)kernel_copyin_fast(&rw_pte, (intptr_t)pg->pte_kaddr[k], 8);
        }
    }
    return 0;
}

static int sw_wp_owns_exec_addr(uint64_t addr) {
    if (!fw_hwdbg_unsupported() || !addr) return 0;
    for (int i = 0; i < 4; i++) {
        if (g_sw_wp[i].enabled && g_sw_wp[i].exec_armed
            && g_sw_wp[i].address == addr)
            return 1;
    }
    return 0;
}

static int sw_wp_find_exec_slot(uint64_t addr) {
    if (!fw_hwdbg_unsupported() || !addr) return -1;
    for (int i = 0; i < 4; i++) {
        if (g_sw_wp[i].enabled && g_sw_wp[i].exec_armed
            && g_sw_wp[i].address == addr)
            return i;
    }
    return -1;
}

void sw_wp_unmask_exec_bytes(uint32_t pid, uint64_t addr, uint64_t len, void *buf) {
    if (!fw_hwdbg_unsupported() || !g_debug_attached || !curdbgctx
        || !buf || len == 0 || DBGCTX()->pid != pid)
        return;
    uint64_t end = addr + len;
    if (end < addr) return;
    uint8_t *out = (uint8_t *)buf;
    for (int i = 0; i < 4; i++) {
        if (!g_sw_wp[i].enabled || !g_sw_wp[i].exec_armed) continue;
        uint64_t wa = g_sw_wp[i].address;
        if (wa >= addr && wa < end)
            out[wa - addr] = g_sw_wp[i].exec_saved_byte;
    }
}

static void sw_wp_update_shadow_dbreg(void) {
    if (!curdbgctx) return;
    struct dbreg shadow;
    memset(&shadow, 0, sizeof(shadow));
    for (int i = 0; i < 4; i++) {
        if (!g_sw_wp[i].enabled) continue;
        shadow.dr[i] = g_sw_wp[i].address;
        shadow.dr[7] |= (3ULL << (2 * i))
            | ((uint64_t)(g_sw_wp[i].breaktype | (4u * g_sw_wp[i].length_code))
               << (16 + 4 * i));
    }
    *(struct dbreg *)((char *)curdbgctx + 0x2D8) = shadow;
}

static void sw_wp_fill_shadow_dbreg(struct dbreg *out, uint64_t dr6_mask) {
    if (!out) return;
    if (curdbgctx)
        *out = *(struct dbreg *)((char *)curdbgctx + 0x2D8);
    else
        memset(out, 0, sizeof(*out));
    out->dr[6] = dr6_mask;
}

static int sw_wp_near_any_slot(uint64_t page_base, uint64_t fault_addr) {
    for (int i = 0; i < 4; i++) {
        if (!g_sw_wp[i].enabled || g_sw_wp[i].breaktype == 0) continue;
        if (g_sw_wp[i].page_base != page_base) continue;
        uint64_t lo = g_sw_wp[i].address >= 64 ? g_sw_wp[i].address - 64 : 0;
        uint64_t hi = g_sw_wp[i].address + g_sw_wp[i].width;
        if (fault_addr >= lo && fault_addr < hi) return 1;
    }
    return 0;
}

static void sw_wp_record_retired_segvs(int pid, uint64_t page_base) {
    int count = (int)ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0);
    if (count <= 0 || count > 0x1FFFFFFF) return;
    uint32_t *lwpids = (uint32_t *)net_alloc_buffer((unsigned long)((size_t)count * sizeof(*lwpids)));
    if (!lwpids) return;
    int listed = (int)ptrace_elev(PT_GETLWPLIST, pid, lwpids, count);
    for (int i = 0; i < listed && i < count; i++) {
        uint8_t li[160] = {0};
        if (ptrace_elev(PT_LWPINFO, (int)lwpids[i], li, sizeof(li)) != 0) continue;
        if (*(uint32_t *)li != lwpids[i]) continue;
        if (*(int32_t *)(li + 4) != 1 || !(*(uint32_t *)(li + 8) & 0x20)) continue;
        if (*(int32_t *)(li + 0x30) != SIGSEGV || *(int32_t *)(li + 0x38) != 2) continue;
        uint64_t fa = *(uint64_t *)(li + 0x48);
        if ((fa & SW_WP_PAGE_MASK) != page_base) continue;
        struct sw_wp_retired_segv *r = (struct sw_wp_retired_segv *)malloc(sizeof(*r));
        if (!r) break;
        r->lwpid     = lwpids[i];
        r->page_base = page_base;
        r->next      = g_sw_retired_segv;
        g_sw_retired_segv = r;
    }
    free(lwpids);
}

static int sw_wp_consume_retired_segv_raw(uint32_t lwpid, uint64_t fault_addr) {
    if (!fw_hwdbg_unsupported() || !g_sw_retired_segv) return 0;
    uint64_t page_base = fault_addr & SW_WP_PAGE_MASK;
    struct sw_wp_retired_segv **link = &g_sw_retired_segv;
    while (*link) {
        if ((*link)->lwpid == lwpid && (*link)->page_base == page_base) {
            struct sw_wp_retired_segv *r = *link;
            *link = r->next;
            free(r);
            return 1;
        }
        link = &(*link)->next;
    }
    return 0;
}

static void sw_wp_decode_access(int pid, uint64_t rip,
                                uint32_t trapno, uint32_t err,
                                int armed_prot, int rw_pgu_mode,
                                uint64_t *out_size, int *out_read, int *out_write) {
    uint64_t max_bytes = 0;
    int is_read = 0, is_write = 0;
    uint8_t code[15];
    if (!proc_xom_va_overlaps((uint32_t)pid, rip, sizeof(code))) {
        if (proc_read_mem_status((uint32_t)pid, rip, sizeof(code), code) == 0) {
            ZydisDecoder dec;
            ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
            ZydisDecodedInstruction insn;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, code, sizeof(code), &insn, ops))) {
                for (ZyanU8 i = 0; i < insn.operand_count; i++) {
                    const ZydisDecodedOperand *op = &ops[i];
                    if (op->type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
                    if (op->mem.type == ZYDIS_MEMOP_TYPE_AGEN) continue;
                    uint64_t sz = (uint64_t)((op->size + 7u) / 8u);
                    if (sz > max_bytes) max_bytes = sz;
                    if (op->actions & ZYDIS_OPERAND_ACTION_MASK_READ)  is_read  = 1;
                    if (op->actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) is_write = 1;
                }
            }
        } else if ((rip & 0xFFFULL) <= (0x1000ULL - sizeof(code))) {
            /* Cache unreadable XOM code page so subsequent data watchpoint
               faults from this NPT XO page skip failing mdbg syscalls. */
            uint64_t p16k = rip & ~0x3FFFULL;
            proc_xom_record_range((uint32_t)pid, p16k, p16k + 0x4000ULL);
        }
    }
    if (max_bytes == 0) max_bytes = 8;
    if (!is_read && !is_write) {
        if (armed_prot != 0 && !rw_pgu_mode) {
            /* PROT_READ (WRONLY-only) page: hardware #PF can only be a write. */
            is_write = 1;
        } else if (trapno == 12 /* T_PAGEFLT */ && (err & 0x04u /* PGEX_U */)) {
            /* Hardware x86-64 #PF error code: PGEX_W (bit 1) distinguishes
               write vs read even when RIP lies in HV-enforced NPT XO .text. */
            if (err & 0x02u) is_write = 1;
            else             is_read  = 1;
        } else {
            is_read = 1;
            is_write = 1;
        }
    }
    *out_size  = max_bytes;
    *out_read  = is_read;
    *out_write = is_write;
}

static uint64_t sw_wp_match_slots(uint64_t page_base, uint64_t fault_addr,
                                  uint64_t access_size, int is_read, int is_write) {
    uint64_t mask = 0;
    uint64_t f_end = fault_addr + access_size;
    if (f_end < fault_addr) f_end = ~0ULL;
    for (int i = 0; i < 4; i++) {
        if (!g_sw_wp[i].enabled || g_sw_wp[i].breaktype == 0) continue;
        if (g_sw_wp[i].page_base != page_base) continue;
        if (g_sw_wp[i].breaktype == 1 && !is_write) continue;
        if (g_sw_wp[i].breaktype == 3 && !is_read && !is_write) continue;
        uint64_t w_start = g_sw_wp[i].address;
        uint64_t w_end   = w_start + g_sw_wp[i].width;
        if (fault_addr < w_end && w_start < f_end)
            mask |= (1ULL << i);
    }
    return mask;
}

static int sw_wp_page_desired_prot(uint64_t page_base, int orig_prot) {
    int has_write = 0, has_rw = 0;
    for (int i = 0; i < 4; i++) {
        if (!g_sw_wp[i].enabled || g_sw_wp[i].breaktype == 0) continue;
        if (g_sw_wp[i].page_base != page_base) continue;
        if (g_sw_wp[i].breaktype == 3) has_rw = 1;
        else if (g_sw_wp[i].breaktype == 1) has_write = 1;
    }
    if (has_rw)    return 0;
    if (has_write) return orig_prot & ~2;
    return -1;
}

static int sw_wp_lookup_vm_prot(int pid, uint64_t page_base, int *out_prot) {
    void *maps = NULL;
    int count = 0;
    if (sys_proc_vm_map((uint32_t)pid, &maps, &count) != 0 || !maps || count <= 0) {
        if (maps) free(maps);
        return 1;
    }
    int found = 0, prot = 0;
    struct proc_vm_map_entry *ents = (struct proc_vm_map_entry *)maps;
    for (int i = 0; i < count; i++) {
        if (page_base >= ents[i].start && page_base + SW_WP_PAGE_SIZE <= ents[i].end) {
            prot  = (int)ents[i].prot;
            found = 1;
            break;
        }
    }
    free(maps);
    if (!found || prot == 0 || (prot & 4)) return 1;
    *out_prot = prot;
    return 0;
}

static int sw_wp_disarm_slot(int pid, int idx) {
    struct sw_watchpoint *s = &g_sw_wp[idx];
    if (!s->enabled) return 0;

    if (s->breaktype == 0 && s->exec_armed) {
        uint64_t bp_addr = s->address;
        uint8_t  orig    = s->exec_saved_byte;
        struct elev_state es;
        int es_active = (elev_save_and_set(&es) == 0);
        int stuck_lw[INT3_REWIND_MAX];
        int stuck_n = 0;
        int stuck = int3_scan_stuck(pid, &bp_addr, 1, stuck_lw, INT3_REWIND_MAX, &stuck_n);
        int wr_rc = proc_write_mem((uint32_t)pid, bp_addr, 1, &orig);
        if (stuck > 0) int3_resume_lwps(pid, stuck_lw, stuck_n);
        if (es_active) elev_restore(&es);
        if (wr_rc != 0) return 1;
        if (g_recently_disabled_count < INT3_REWIND_MAX)
            g_recently_disabled_bps[g_recently_disabled_count++] = bp_addr;
        memset(s, 0, sizeof(*s));
        return 0;
    }

    uint64_t old_page = s->page_base;
    struct sw_watchpoint saved = *s;
    memset(s, 0, sizeof(*s));

    struct sw_wp_page *pg = sw_wp_find_page(old_page);
    if (!pg) return 0;

    int desired = sw_wp_page_desired_prot(old_page, pg->orig_prot);
    int target_prot = (desired < 0) ? pg->orig_prot : desired;
    if (pg->rw_pgu_mode) sw_wp_restore_all_pgu(pg);
    if (pg->armed_prot != target_prot || pg->rw_pgu_mode) {
        if (desired == 0 && pg->fast_4k_ok && (pg->orig_prot & 2)
            && sw_wp_rearm_4k_pgu(pid, NULL, 0, pg) == 0) {
            pg->armed_prot  = 0;
            pg->rw_pgu_mode = 1;
        } else if (sw_wp_target_mprotect(pid, NULL, 0, old_page, target_prot) != 0) {
            *s = saved;
            return 1;
        } else {
            pg->armed_prot  = target_prot;
            pg->rw_pgu_mode = 0;
            if (desired < 0) {
                pg->active     = 0;
                pg->fast_4k_ok = 0;
                sw_wp_record_retired_segvs(pid, old_page);
            } else {
                sw_wp_refresh_fast_4k(pid, pg);
                sw_wp_apply_4k_wronly_subpages(pg);
            }
        }
    } else if (desired < 0) {
        pg->active      = 0;
        pg->fast_4k_ok  = 0;
        pg->rw_pgu_mode = 0;
    } else if (pg->armed_prot != 0) {
        sw_wp_apply_4k_wronly_subpages(pg);
    }
    return 0;
}

static int sw_wp_set_handle(int fd, struct cmd_debug_watchpt_packet *wp) {
    static const uint8_t widths[4] = {1, 2, 8, 4};
    if (wp->index > 3) { net_send_int32(fd, CMD_INVALID_INDEX); return 1; }
    int pid = (int)DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 0; }
    if (wp->enabled) {
        if (wp->length > 3 || (wp->breaktype != 0 && wp->breaktype != 1 && wp->breaktype != 3)
            || (wp->breaktype == 0 && wp->length != 0)
            || wp->address == 0
            || (wp->address & (widths[wp->length] - 1u)) != 0
            || proc_xom_va_overlaps((uint32_t)pid, wp->address, widths[wp->length])) {
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }
    }

    int we_stopped = 0;
    errno = 0;
    if (ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0) == -1) {
        if (errno != 16 /* EBUSY */) {
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }
        if (kill(pid, 17) != 0 || debug_wait4_bounded(pid, NULL) != 1) {
            g_debug_phase = DEBUG_PHASE_BROKEN;
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }
        we_stopped = 1;
    }

    int failed = 0;
    if (sw_wp_disarm_slot(pid, (int)wp->index) != 0) {
        failed = 1;
    } else if (wp->enabled) {
        uint8_t width = widths[wp->length];
        if (wp->breaktype == 0) {
            int collision = sw_wp_owns_exec_addr(wp->address);
            for (int i = 0; !collision && i < MAX_BREAKPOINTS; i++) {
                char *other = (char *)curdbgctx + i * DBG_BP_SLOT_SIZE;
                if (*(uint32_t *)(other + 0x08)
                    && *(uint64_t *)(other + 0x10) == wp->address)
                    collision = 1;
            }
            unsigned char orig = 0;
            unsigned char int3 = 0xCC;
            if (collision || proc_read_mem_status((uint32_t)pid, wp->address, 1, &orig) != 0) {
                klog_printf("[sw_wp] EXEC pid=%d idx=%u va=0x%llx rejected (collision=%d or unreadable/XOM)\n",
                            pid, wp->index, (unsigned long long)wp->address, collision);
                failed = 1;
            } else if (proc_write_mem((uint32_t)pid, wp->address, 1, &int3) != 0) {
                klog_printf("[sw_wp] EXEC pid=%d idx=%u va=0x%llx write failed\n",
                            pid, wp->index, (unsigned long long)wp->address);
                (void)proc_write_mem((uint32_t)pid, wp->address, 1, &orig);
                failed = 1;
            } else {
                struct sw_watchpoint *s = &g_sw_wp[wp->index];
                s->enabled         = 1;
                s->breaktype       = 0;
                s->length_code     = (uint8_t)wp->length;
                s->width           = 1;
                s->address         = wp->address;
                s->exec_saved_byte = orig;
                s->exec_armed      = 1;
                s->page_base       = 0;
            }
        } else {
            uint64_t page_base = wp->address & SW_WP_PAGE_MASK;
            if (proc_xom_va_overlaps((uint32_t)pid, page_base, SW_WP_PAGE_SIZE)) {
                failed = 1;
            } else {
                struct sw_wp_page *pg = sw_wp_find_page(page_base);
                int newly_alloc = 0;
                if (!pg) {
                    int orig_prot = 0;
                    if (sw_wp_lookup_vm_prot(pid, page_base, &orig_prot) != 0) {
                        klog_printf("[sw_wp] DATA pid=%d idx=%u va=0x%llx rejected (vm_prot lookup/exec page)\n",
                                    pid, wp->index, (unsigned long long)wp->address);
                        failed = 1;
                    } else if (wp->breaktype == 1 && !(orig_prot & 2)) {
                        klog_printf("[sw_wp] DATA pid=%d idx=%u va=0x%llx rejected (WRONLY on non-writable prot=%d)\n",
                                    pid, wp->index, (unsigned long long)wp->address, orig_prot);
                        failed = 1;
                    } else {
                        pg = sw_wp_alloc_page(page_base, orig_prot);
                        if (!pg) failed = 1;
                        else newly_alloc = 1;
                    }
                } else if (wp->breaktype == 1 && !(pg->orig_prot & 2)) {
                    failed = 1;
                }
                if (!failed && pg) {
                    struct sw_watchpoint *s = &g_sw_wp[wp->index];
                    s->enabled     = 1;
                    s->breaktype   = (uint8_t)wp->breaktype;
                    s->length_code = (uint8_t)wp->length;
                    s->width       = width;
                    s->address     = wp->address;
                    s->page_base   = page_base;
                    int desired = sw_wp_page_desired_prot(page_base, pg->orig_prot);
                    if (newly_alloc)
                        pg->cow_safe_mask = sw_wp_capture_cow_safe_mask(pid, page_base);
                    if (desired == 0) {
                        int pgu_ok = 0;
                        if (pg->orig_prot & 2) {
                            if (!pg->fast_4k_ok) {
                                if (sw_wp_target_mprotect(pid, NULL, 0, page_base,
                                                          pg->orig_prot & ~2) == 0) {
                                    pg->armed_prot = pg->orig_prot & ~2;
                                    sw_wp_refresh_fast_4k(pid, pg);
                                }
                            }
                            if (pg->fast_4k_ok
                                && sw_wp_rearm_4k_pgu(pid, NULL, 0, pg) == 0) {
                                pg->armed_prot  = 0;
                                pg->rw_pgu_mode = 1;
                                pgu_ok = 1;
#if PS5DEBUG_WRITE_DIAGNOSTICS
                                klog_printf("[sw_wp] armed 4K PG_U=0 RDWR on page=0x%llx (cow=0x%x)\n",
                                            (unsigned long long)page_base, pg->cow_safe_mask);
#endif
                            }
                        }
                        if (!pgu_ok) {
                            pg->rw_pgu_mode = 0;
                            if (pg->armed_prot != 0
                                && sw_wp_target_mprotect(pid, NULL, 0, page_base, 0) != 0) {
                                memset(s, 0, sizeof(*s));
                                if (newly_alloc) pg->active = 0;
                                failed = 1;
                            } else {
                                pg->armed_prot = 0;
                                pg->fast_4k_ok = 0;
                            }
                        }
                    } else if (pg->armed_prot != desired) {
                        if (pg->rw_pgu_mode) sw_wp_restore_all_pgu(pg);
                        pg->rw_pgu_mode = 0;
                        if (sw_wp_target_mprotect(pid, NULL, 0, page_base, desired) != 0) {
                            memset(s, 0, sizeof(*s));
                            if (newly_alloc) pg->active = 0;
                            failed = 1;
                        } else {
                            pg->armed_prot = desired;
                            sw_wp_refresh_fast_4k(pid, pg);
                            sw_wp_apply_4k_wronly_subpages(pg);
                        }
                    } else if (pg->armed_prot != 0) {
                        if (sw_wp_target_mprotect(pid, NULL, 0, page_base, desired) == 0) {
                            sw_wp_refresh_fast_4k(pid, pg);
                            sw_wp_apply_4k_wronly_subpages(pg);
                        }
                    }
                }
            }
        }
    }

    sw_wp_update_shadow_dbreg();
    if (we_stopped) {
        resume_app_via_self_id(pid);
        if (ptrace_elev(PT_CONTINUE, pid, (void *)1, 0) != 0) failed = 1;
    }
    net_send_int32(fd, failed ? CMD_ERROR : CMD_SUCCESS);
    return 0;
}

static int sw_wp_step_one_fast(int pid, struct sw_wp_hold_set *hs, uint32_t owner) {
    if (sw_wp_is_client_suspended(owner)) return 0;

    int failed = 0;
    int step_armed = 0;
    {
        struct elev_state es;
        if (elev_save_and_set(&es) != 0) {
            failed = 1;
        } else {
            uint32_t ack = hs->ack_lwp;
            if (!ack || ack == owner) {
                failed = ptrace_raw(PT_STEP, (int)owner, (void *)1, 0) != 0;
            } else if (ptrace_raw(PT_SETSTEP, (int)owner, NULL, 0) != 0) {
                failed = 1;
            } else if (ptrace_raw(PT_CONTINUE, (int)ack, (void *)1, 0) != 0) {
                failed = 1;
            }
            if (!failed) {
                step_armed  = 1;
                hs->ack_lwp = 0;
            }
            elev_restore(&es);
        }
    }

    unsigned int polls_left = failed ? 0 : 64u;
    struct timeval started, now;
    gettimeofday(&started, NULL);

    while (!failed) {
        gettimeofday(&now, NULL);
        int64_t elapsed = ((int64_t)now.tv_sec - started.tv_sec) * 1000000
                        + (int64_t)now.tv_usec - started.tv_usec;
        if (elapsed >= 200000 || elapsed < 0) { failed = 1; break; }
        int status = 0;
        int wr = wait4(pid, &status, WNOHANG, NULL);
        if (wr < 0) { failed = 1; break; }
        if (!wr) {
            if (polls_left) polls_left--;
            else if (elapsed < 2000) scePthreadYield();
            else sceKernelUsleep(50);
            continue;
        }
        if (((status >> 8) & 0xFF) == SIGKILL || WIFEXITED(status) || WIFSIGNALED(status)) {
            failed = 1;
            break;
        }
        uint8_t li[160] = {0};
        uint32_t hit_lwp = 0;
        {
            struct elev_state es;
            if (elev_save_and_set(&es) != 0) {
                failed = 1;
            } else {
                if (ptrace_raw(PT_LWPINFO, pid, li, sizeof(li)) != 0
                    || !(hit_lwp = *(uint32_t *)li)) {
                    failed = 1;
                } else if (hit_lwp == owner && step_armed) {
                    if (ptrace_raw(PT_CLEARSTEP, (int)owner, NULL, 0) == 0 || errno == ESRCH)
                        step_armed = 0;
                    else
                        failed = 1;
                }
                elev_restore(&es);
            }
        }
        if (failed) break;
        hs->ack_lwp = hit_lwp;
        if (hit_lwp == owner) break;

        if (sw_wp_hold_add(hs, hit_lwp) != 0
            || ptrace_elev(PT_CONTINUE, (int)hit_lwp, (void *)1, 0) != 0) {
            failed = 1;
            break;
        }
        hs->ack_lwp = 0;
    }

    if (step_armed) {
        (void)ptrace_elev(PT_CLEARSTEP, (int)owner, NULL, 0);
    }
    return failed;
}

static int sw_wp_handle_segv_fast(int pid, uint32_t owner, uint64_t fault_addr,
                                  const uint8_t *orig_lwpi) {
    uint64_t page_base = fault_addr & SW_WP_PAGE_MASK;
    struct sw_wp_page *pg = sw_wp_find_page(page_base);
    if (!pg) return 1;

    uint64_t matched_mask = 0;
    if (sw_wp_near_any_slot(page_base, fault_addr)) {
        struct reg regs;
        memset(&regs, 0, sizeof(regs));
        if (ptrace_elev(PT_GETREGS, (int)owner, &regs, 0) == 0) {
            uint64_t access_size = 8;
            int is_read = 1, is_write = 1;
            sw_wp_decode_access(pid, (uint64_t)regs.r_rip,
                                regs.r_trapno, regs.r_err,
                                pg->armed_prot, pg->rw_pgu_mode,
                                &access_size, &is_read, &is_write);
            matched_mask = sw_wp_match_slots(page_base, fault_addr,
                                             access_size, is_read, is_write);
        }
    }

    struct sw_wp_hold_set hs;
    sw_wp_hold_init(&hs);
    hs.ack_lwp = owner;

    uint64_t t0 = sw_wp_now_us();
    int failed = sw_wp_hold_siblings(pid, &hs, owner);
    uint64_t t1 = sw_wp_now_us();

    if (!failed) {
        if (sw_wp_fast_unprotect(pg, fault_addr) != 0) {
            failed = sw_wp_target_mprotect(pid, &hs, owner, page_base, pg->orig_prot);
        }
    }
    uint64_t t2 = sw_wp_now_us();

    if (!failed) {
        failed = sw_wp_step_one_fast(pid, &hs, owner);
    }
    uint64_t t3 = sw_wp_now_us();

    if (!failed) {
        if (pg->rw_pgu_mode) {
            if (sw_wp_rearm_4k_pgu(pid, &hs, owner, pg) != 0) {
                pg->rw_pgu_mode = 0;
                pg->fast_4k_ok  = 0;
                if (sw_wp_target_mprotect(pid, &hs, owner, page_base, pg->armed_prot) != 0)
                    failed = 1;
            }
        } else if (sw_wp_target_mprotect(pid, &hs, owner, page_base, pg->armed_prot) != 0) {
            failed = 1;
        } else if (pg->armed_prot != 0) {
            sw_wp_apply_4k_wronly_subpages(pg);
        }
    }
    uint64_t t4 = sw_wp_now_us();

    if (failed) {
        (void)sw_wp_release_siblings(&hs, 0);
        g_debug_phase = DEBUG_PHASE_BROKEN;
        return 1;
    }

    if (matched_mask == 0) {
        uint32_t cont_lwp = hs.ack_lwp ? hs.ack_lwp : owner;
        int rc = sw_wp_release_siblings(&hs, cont_lwp);
        g_debug_phase = rc ? DEBUG_PHASE_BROKEN : DEBUG_PHASE_RUNNING;
        sw_wp_perf_account(0, t1 - t0, t2 - t1, t3 - t2, t4 - t3, sw_wp_now_us() - t4);
        return rc != 0;
    }

    /* True data watchpoint hit: release sibling holds while target remains
       stopped, build the 1184-byte wire packet with T_TRCTRAP (10) and shadow
       DR0-DR3/DR6/DR7, and deliver to the client. */
    if (sw_wp_release_siblings(&hs, 0) != 0) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        return 1;
    }

    char pkt[1184];
    memset(pkt, 0, sizeof(pkt));
    *(uint32_t *)(pkt + 0x000) = owner;
    *(uint32_t *)(pkt + 0x004) = (uint32_t)((SIGTRAP << 8) | 0x7F);
    if (orig_lwpi) memcpy(pkt + 0x008, orig_lwpi + 0x80, 24);

    uint8_t regs_buf[REG_BLOB_SIZE];
    uint8_t fpu_buf[FPREG_BLOB_SIZE];
    uint8_t dummy_dbreg[DBREG_BLOB_SIZE];
    memset(regs_buf, 0, sizeof(regs_buf));
    memset(fpu_buf,  0, sizeof(fpu_buf));

    bool got_regs = false, got_fpu = false;
    if (fw_uses_kernel_dbreg_path()
        && kern_get_lwp_full_state(pid, (int)owner, regs_buf, dummy_dbreg, fpu_buf) == 0) {
        got_regs = true;
        got_fpu  = true;
    }
    if (!got_regs) {
        if (ptrace_elev(PT_GETREGS, (int)owner, regs_buf, 0) != 0) {
            resume_app_via_self_id(pid);
            g_debug_phase = DEBUG_PHASE_BROKEN;
            return 1;
        }
    }
    if (!got_fpu) {
        if (ptrace_elev(PT_GETFPREGS, (int)owner, fpu_buf, 0) != 0) {
            resume_app_via_self_id(pid);
            g_debug_phase = DEBUG_PHASE_BROKEN;
            return 1;
        }
    }

    memcpy(pkt + 0x030, regs_buf, REG_BLOB_SIZE);
    memcpy(pkt + 0x0E0, fpu_buf,  FPREG_BLOB_SIZE);
    ((struct reg *)(pkt + 0x030))->r_trapno = 10; /* T_TRCTRAP */
    sw_wp_fill_shadow_dbreg((struct dbreg *)(pkt + 0x420), matched_mask);

    g_debug_phase = DEBUG_PHASE_EVENT_STOPPED;
    if (net_send_all(DBGCTX()->dbgfd, pkt, 1184) < 0) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        return 1;
    }
    resume_app_via_self_id(pid);
    sw_wp_perf_account(1, t1 - t0, t2 - t1, t3 - t2, t4 - t3, sw_wp_now_us() - t4);
    return 2;
}

static void sw_wp_teardown_pages(int pid) {
    if (!fw_hwdbg_unsupported()) return;
    for (int i = 0; i < 4; i++) {
        if (g_sw_pg[i].active && (g_sw_pg[i].armed_prot != g_sw_pg[i].orig_prot
                                  || g_sw_pg[i].rw_pgu_mode)) {
            if (g_sw_pg[i].rw_pgu_mode) sw_wp_restore_all_pgu(&g_sw_pg[i]);
            (void)sw_wp_target_mprotect(pid, NULL, 0,
                                        g_sw_pg[i].page_base, g_sw_pg[i].orig_prot);
            g_sw_pg[i].armed_prot  = g_sw_pg[i].orig_prot;
            g_sw_pg[i].rw_pgu_mode = 0;
            g_sw_pg[i].fast_4k_ok  = 0;
            g_sw_pg[i].active      = 0;
        }
    }
}

static void debug_clear_watchpoint_shadow(void *svc) {
    if (!svc) return;

    memset((char *)svc + 0x2D8, 0, DBREG_BLOB_SIZE);
    sw_wp_reset_state();
}

void debug_full_teardown(void *svc) {
    if (!g_debug_attached) {
        debug_clear_breakpoint_slots(svc);
        debug_clear_watchpoint_shadow(svc);
        g_debug_pending_wait_valid = 0;
        g_debug_pending_wait_pid = 0;
        g_debug_pending_wait_status = 0;
        g_debug_phase = DEBUG_PHASE_DETACHED;
        return;
    }

    g_debug_phase = DEBUG_PHASE_DETACHING;

    g_recently_disabled_count = 0;

    debug_resume_cache_flush();
    kern_proc_cache_flush();
    kern_thread_cache_flush();

    struct elev_state es;
    int es_active = (elev_save_and_set(&es) == 0);

    void *old_cli = curdbgcli;
    curdbgcli = NULL;
    if (old_cli) {
        *(uint32_t *)((char *)old_cli + 8) = 0;
    }
    curdbgctx = NULL;
    g_debug_attached = 0;

    uint32_t prev_state = g_stopgo_mode;
    g_stopgo_resume_signal = 0xFFFFFFFFu;
    g_stopgo_resume_pid  = 0;
    if (prev_state == 2) {
        g_stopgo_mode = 0;
        g_stopgo_last_signal = 0xFFFFFFFFu;
        g_stopgo_target_pid  = 0;
    }

    int      pid   = svc ? *(int *)svc : 0;
    uint32_t dbgfd = svc ? *(uint32_t *)((char *)svc + 4) : 0;

    int   vm_count = 0;
    void *vm_maps  = NULL;
    int   alive_rc = sys_proc_vm_map((uint32_t)pid, &vm_maps, &vm_count);
    if (alive_rc != 0) {
        if (vm_maps) free(vm_maps);
        ptrace_raw(PT_DETACH, pid, NULL, 0);
        goto close_socket_and_unlock;
    }
    if (vm_maps) free(vm_maps);

    uint64_t teardown_bp_addrs[INT3_REWIND_MAX];
    int teardown_n_bps = 0;
    for (int i = 0; i < MAX_BREAKPOINTS; i++) {
        char *bp_entry = (char *)svc + i * DBG_BP_SLOT_SIZE;
        uint32_t enabled = *(uint32_t *)(bp_entry + 0x08);
        uint64_t address = *(uint64_t *)(bp_entry + 0x10);
        if (enabled && address) {
            proc_write_mem((uint32_t)pid, address, 1,
                           bp_entry + DBG_BP_SLOT_SIZE);
            if (teardown_n_bps < INT3_REWIND_MAX) {
                teardown_bp_addrs[teardown_n_bps++] = address;
            }
        }
    }
    if (fw_hwdbg_unsupported()) {
        for (int i = 0; i < 4; i++) {
            if (g_sw_wp[i].enabled && g_sw_wp[i].exec_armed && g_sw_wp[i].address) {
                proc_write_mem((uint32_t)pid, g_sw_wp[i].address, 1,
                               &g_sw_wp[i].exec_saved_byte);
                if (teardown_n_bps < INT3_REWIND_MAX) {
                    teardown_bp_addrs[teardown_n_bps++] = g_sw_wp[i].address;
                }
                g_sw_wp[i].exec_armed = 0;
            }
        }
    }

    int3_iterative_sweep(pid, teardown_bp_addrs, teardown_n_bps);

    /* Stop a running target before clearing registers/pages and calling
       PT_DETACH: FreeBSD ptrace returns EBUSY if PT_DETACH runs while the
       target is still executing. */
    char dr_buf[0x100];
    int *lwpids = NULL;
    int  count  = 0;

    int rc = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
    if (rc == -1) {
        if (errno != 16) {
            goto free_and_detach;
        }
        if (kill(pid, 17) != 0
            || debug_wait4_bounded(pid, NULL) != 1) {
            goto free_and_detach;
        }
        rc = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
        if (rc <= 0) {
            goto free_and_detach;
        }
    }

    if (fw_hwdbg_unsupported()) {
        if (sw_wp_has_active_pages()) {
            sw_wp_teardown_pages(pid);
        }
        goto free_and_detach;
    }

    count = rc;
    lwpids = (int *)net_alloc_buffer((unsigned long)(count * 4));
    if (!lwpids) {
        goto free_and_detach;
    }
    count = (int)ptrace_raw(PT_GETLWPLIST, pid, lwpids, count);
    if (count == -1) {
        goto free_and_detach;
    }

    if (count == 0) {
        goto free_and_detach;
    }

    memset(dr_buf, 0, sizeof(dr_buf));
    bool use_kernel_path = fw_uses_kernel_dbreg_path();
    for (int i = 0; i < count; i++) {
        int lwpid = lwpids[i];
        if (use_kernel_path) {
            if (kern_set_dbregs(pid, lwpid, dr_buf) != 0) {
                ptrace_setdbregs_full(lwpid, dr_buf, false);
            }
        } else {
            ptrace_setdbregs_full(lwpid, dr_buf, false);
        }
    }

free_and_detach:
    if (lwpids) free(lwpids);
    resume_app_unelev(&es, pid);
    ptrace_raw(PT_DETACH, pid, NULL, 0);

close_socket_and_unlock:
    if (dbgfd > 0) {
        close((int)dbgfd);
    }

    /* A command connection can attach again without being recreated. Clear
       every slot after any live-target restores, including the dead-target
       liveness-failure path, so a later arm cannot match stale state. */
    debug_clear_breakpoint_slots(svc);
    debug_clear_watchpoint_shadow(svc);

    g_debug_pending_wait_valid = 0;
    g_debug_pending_wait_pid = 0;
    g_debug_pending_wait_status = 0;
    g_debug_phase = DEBUG_PHASE_DETACHED;
    if (es_active) elev_restore(&es);
}

static const uint32_t k_stopgo_signal_table[3] = { 19u , 17u , 9u  };

int debug_stopgo_handle(int pid, char action) {
    scePthreadMutexLock(&g_server_mutex);
    g_stopgo_target_pid = (uint32_t)pid;

    if (g_debug_attached) {
        if (action == 0) {
            if (g_debug_phase == DEBUG_PHASE_RUNNING) {
                scePthreadMutexUnlock(&g_server_mutex);
                return 0;
            }
            if (g_debug_phase != DEBUG_PHASE_EVENT_STOPPED) {
                scePthreadMutexUnlock(&g_server_mutex);
                return -1;
            }
            g_debug_phase = DEBUG_PHASE_RESUMING;
            g_stopgo_resume_signal = 0;
            g_stopgo_resume_pid  = (uint32_t)pid;
            g_stopgo_last_signal = 0;
            g_stopgo_mode = 2;
        } else if (action == 1) {
            if (g_debug_phase == DEBUG_PHASE_EVENT_STOPPED) {
                scePthreadMutexUnlock(&g_server_mutex);
                return 0;
            }
            if (g_debug_phase != DEBUG_PHASE_RUNNING) {
                scePthreadMutexUnlock(&g_server_mutex);
                return -1;
            }
            int stop_status = 0;
            if (kill(pid, 0x11) != 0
                || debug_wait4_bounded(pid, &stop_status) != 1) {
                g_debug_phase = DEBUG_PHASE_BROKEN;
                scePthreadMutexUnlock(&g_server_mutex);
                return -1;
            }
            if (((stop_status >> 8) & 0xFF) != 0x11) {
                g_debug_pending_wait_pid = (uint32_t)pid;
                g_debug_pending_wait_status = stop_status;
                g_debug_pending_wait_valid = 1;
                g_debug_phase = DEBUG_PHASE_EVENT_PENDING;
                scePthreadMutexUnlock(&g_server_mutex);
                return 0;
            }
            g_stopgo_last_signal = 0x11;
            g_debug_phase = DEBUG_PHASE_EVENT_STOPPED;
            g_stopgo_mode = 2;
        } else if (action == 2) {
            g_debug_phase = DEBUG_PHASE_DETACHING;
            g_stopgo_resume_signal = 9;
            g_stopgo_resume_pid  = (uint32_t)pid;
            g_stopgo_last_signal = 9;
            g_stopgo_mode = 2;
        }
    } else {
        if ((unsigned char)action <= 2) {
            uint32_t sig = k_stopgo_signal_table[(unsigned char)action];
            g_stopgo_mode = 1;
            g_stopgo_last_signal = sig;
            if (kill(pid, (int)sig) != 0 || debug_wait4_bounded(pid, NULL) != 1) {
                scePthreadMutexUnlock(&g_server_mutex);
                return -1;
            }
            if (action == 0 && g_debug_attached) {
                resume_app_via_self_id((int)g_stopgo_resume_pid);
            }
        } else {
            if (kill(pid, 0) != 0 || debug_wait4_bounded(pid, NULL) != 1) {
                scePthreadMutexUnlock(&g_server_mutex);
                return -1;
            }
        }
    }

    scePthreadMutexUnlock(&g_server_mutex);
    return 0;
}

int debug_process_stop_handle(int fd, struct cmd_packet *packet) {
    void *data = packet->data;
    if (!data) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    unsigned char action = ((unsigned char *)data)[4];
    if (action > 2) { net_send_int32(fd, CMD_ERROR); return 1; }

    int pid = *(int *)data;
    if (pid == 0)   { net_send_int32(fd, CMD_ERROR); return 1; }

    if (debug_stopgo_handle(pid, (char)action) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

extern long ptrace_raw(int op, int pid, void *addr, int data);

int debug_attach_handle(int fd, struct cmd_packet *packet) {
    if (g_debug_attached || g_debug_phase != DEBUG_PHASE_DETACHED) {
        net_send_int32(fd, CMD_ALREADY_DEBUG);
        return 1;
    }

    struct cmd_debug_attach_packet *ap =
        (struct cmd_debug_attach_packet *)packet->data;
    if (!ap) {
        curdbgcli = NULL;
        curdbgctx = NULL;
        net_send_int32(fd, CMD_DATA_NULL);
        return 1;
    }

    g_debug_phase = DEBUG_PHASE_ATTACHING;
    DBGCTX()->pid = ap->pid;
    DBGCTX()->dbgfd = -1;

    struct elev_state es;
    if (elev_save_and_set(&es) != 0) {
        g_debug_phase = DEBUG_PHASE_DETACHED;
        curdbgcli = NULL;
        curdbgctx = NULL;
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }

    if (ptrace_raw(PT_ATTACH, ap->pid, NULL, 0) == -1) {
        elev_restore(&es);
        g_debug_phase = DEBUG_PHASE_DETACHED;
        curdbgcli = NULL;
        curdbgctx = NULL;
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }

    elev_restore(&es);

    /* From this point on free_client must run the full remote teardown on any
       error. Claim the lifecycle only after PT_ATTACH has actually succeeded. */
    sw_wp_reset_state();
    g_debug_attached = 1;
    *(uint32_t *)((char *)curdbgcli + 8) = 1;

    int wait_status = 0;
    if (debug_wait4_bounded(ap->pid, &wait_status) != 1) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }

    resume_app_via_self_id(ap->pid);

    if (elev_save_and_set(&es) != 0) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }
    if (ptrace_raw(PT_CONTINUE, ap->pid, (void *)1, 0) != 0) {
        elev_restore(&es);
        g_debug_phase = DEBUG_PHASE_BROKEN;
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }

    elev_restore(&es);

    void *evt_client_sockaddr = (char *)curdbgcli + 0x0C;
    if (connect_debugger(DBGCTX(), evt_client_sockaddr) != 0) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }

    g_debug_phase = DEBUG_PHASE_RUNNING;
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int debug_detach_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    debug_full_teardown(curdbgctx);
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int debug_set_breakpoint_handle(int fd, struct cmd_packet *packet) {
    if (!g_debug_attached) { net_send_int32(fd, CMD_ERROR); return 1; }
    int pid = DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 1; }

    struct cmd_debug_breakpt_packet *bp =
        (struct cmd_debug_breakpt_packet *)packet->data;
    if (!bp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }
    if (bp->index > MAX_BREAKPOINTS - 1) {
        net_send_int32(fd, CMD_INVALID_INDEX);
        return 1;
    }

    char *bp_entry  = (char *)curdbgctx + bp->index * DBG_BP_SLOT_SIZE;
    char *saved_byte_slot = bp_entry + DBG_BP_SLOT_SIZE;

    if (bp->enabled) {
        if (bp->address == 0) {
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }

        uint32_t was_enabled = *(uint32_t *)(bp_entry + 0x08);
        uint64_t old_address = *(uint64_t *)(bp_entry + 0x10);

        /* Repeating the exact same arm is idempotent. Re-reading here would
           save the already-patched 0xCC and destroy the restore byte. Moving
           an enabled slot must be expressed as a disarm followed by an arm. */
        if (was_enabled) {
            if (old_address == bp->address) {
                net_send_int32(fd, CMD_SUCCESS);
                return 0;
            }
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }

        /* Debug commands are serialized by handle_client's debugger locks.
           Enforce one physical INT3 owner per address while those locks are
           held so no second slot can save 0xCC as its original byte. */
        for (int i = 0; i < MAX_BREAKPOINTS; i++) {
            if (i == (int)bp->index) continue;
            char *other = (char *)curdbgctx + i * DBG_BP_SLOT_SIZE;
            if (*(uint32_t *)(other + 0x08)
                && *(uint64_t *)(other + 0x10) == bp->address) {
                net_send_int32(fd, CMD_ERROR);
                return 0;
            }
        }
        if (sw_wp_owns_exec_addr(bp->address)) {
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }

        unsigned char orig = 0;
        if (proc_xom_va_overlaps((uint32_t)pid, bp->address, 1)
            || proc_read_mem_status((uint32_t)pid, bp->address, 1, &orig) != 0) {
            klog_printf("[bp] pid=%d va=0x%llx rejected (unreadable/XOM)\n",
                        pid, (unsigned long long)bp->address);
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }

        unsigned char int3 = 0xCC;
        if (proc_write_mem((uint32_t)pid, bp->address, 1, &int3) != 0) {
            klog_printf("[bp] pid=%d va=0x%llx write failed\n",
                        pid, (unsigned long long)bp->address);
            net_send_int32(fd, CMD_ERROR);
            return 0;
        }

        *saved_byte_slot = (char)orig;
        *(uint32_t *)(bp_entry + 0x08) = 1;
        *(uint64_t *)(bp_entry + 0x10) = bp->address;
    } else {

        uint32_t was_enabled = *(uint32_t *)(bp_entry + 0x08);
        uint64_t bp_addr     = *(uint64_t *)(bp_entry + 0x10);

        if (was_enabled && bp_addr) {
            struct elev_state es;
            int es_active = (elev_save_and_set(&es) == 0);

            int stuck_lw[INT3_REWIND_MAX]; int stuck_n = 0;
            int stuck = int3_scan_stuck(pid, &bp_addr, 1, stuck_lw, INT3_REWIND_MAX, &stuck_n);

            proc_write_mem((uint32_t)pid, bp_addr, 1, saved_byte_slot);

            if (stuck > 0) {
                int3_resume_lwps(pid, stuck_lw, stuck_n);
            }
            ptrace_raw(PT_CONTINUE, pid, (void *)1, 0);

            if (es_active) elev_restore(&es);

            if (g_recently_disabled_count < INT3_REWIND_MAX) {
                g_recently_disabled_bps[g_recently_disabled_count++] = bp_addr;
            }
        }

        *(uint32_t *)(bp_entry + 0x08) = 0;
        *(uint64_t *)(bp_entry + 0x10) = 0;
    }

    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int debug_set_watchpoint_handle(int fd, struct cmd_packet *packet) {
    if (!g_debug_attached) { net_send_int32(fd, CMD_ERROR); return 1; }
    int pid = DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 1; }

    struct cmd_debug_watchpt_packet *wp =
        (struct cmd_debug_watchpt_packet *)packet->data;
    if (!wp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }
    if (fw_hwdbg_unsupported()) return sw_wp_set_handle(fd, wp);
    if (wp->index > 3) { net_send_int32(fd, CMD_INVALID_INDEX); return 1; }

    struct elev_state es;
    if (elev_save_and_set(&es) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }

    int  count;
    int *lwpids = NULL;
    int  we_stopped;
    int  ret_rc;

    int rc = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
    if (rc != -1) {
        count = rc; we_stopped = 0;
        lwpids = (int *)net_alloc_buffer((unsigned long)(count * 4));
        if (!lwpids) goto wp_err_no_resume;
        if (ptrace_raw(PT_GETLWPLIST, pid, lwpids, count) == -1) {
            free(lwpids); goto wp_err_no_resume;
        }
    } else {
        if (errno != 16 ) goto wp_err_no_resume;
        if (kill(pid, 17) != 0
            || debug_wait4_bounded(pid, NULL) != 1) {
            g_debug_phase = DEBUG_PHASE_BROKEN;
            goto wp_err_no_resume;
        }
        count = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
        we_stopped = 1;
        lwpids = (int *)net_alloc_buffer((unsigned long)(count * 4));
        if (!lwpids) goto wp_resume_and_err;
        if (ptrace_raw(PT_GETLWPLIST, pid, lwpids, count) == -1) {
            free(lwpids); goto wp_resume_and_err;
        }
    }

    char     *ctx     = (char *)curdbgctx;
    uint64_t *dr_addr = (uint64_t *)(ctx + 0x2D8);
    uint64_t *dr7     = (uint64_t *)(ctx + 0x310);

    int idx = (int)wp->index;
    int cl1 = idx * 2;
    int cl2 = idx * 4 + 16;

    uint64_t mask = ((uint64_t)0xFu << cl2)
                  | (uint64_t)(int64_t)(int32_t)(3 << cl1);
    *dr7 &= ~mask;

    if (wp->enabled) {
        dr_addr[idx] = wp->address;
        uint64_t low_bits  = (uint64_t)(int64_t)(int32_t)(3 << cl1);
        uint64_t high_bits = (((uint64_t)wp->length << 2) | (uint64_t)wp->breaktype) << cl2;
        *dr7 |= low_bits | high_bits;
    } else {
        dr_addr[idx] = 0;
    }

    void *dr_block = (void *)(ctx + 0x2D8);
    for (int i = 0; i < count; i++) {
        if (ptrace_setdbregs_full(lwpids[i], dr_block, false) == -1) {
            if (errno != 0) {
                free(lwpids);
                if (we_stopped) goto wp_resume_and_err;
                goto wp_err_no_resume;
            }
        }
    }

    if (we_stopped) {
        resume_app_unelev(&es, pid);
        ptrace_raw(PT_CONTINUE, pid, (void *)1, 0);
    }
    net_send_int32(fd, CMD_SUCCESS);
    free(lwpids);
    ret_rc = 0;
    goto wp_done;

wp_resume_and_err:
    resume_app_unelev(&es, pid);
    ptrace_raw(PT_CONTINUE, pid, (void *)1, 0);
wp_err_no_resume:
    net_send_int32(fd, CMD_ERROR);
    ret_rc = 1;
wp_done:
    elev_restore(&es);
    return ret_rc;
}

int debug_get_thread_list_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    if (!g_debug_attached) { net_send_int32(fd, CMD_ERROR); return 1; }
    int pid = DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 1; }

    int count = (int)ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0);
    int we_stopped = 0;
    int *buf = NULL;

    if (count == -1) {
        if (errno != 16 ) { net_send_int32(fd, CMD_ERROR); return 1; }
        if (kill(pid, 17) != 0
            || debug_wait4_bounded(pid, NULL) != 1) {
            g_debug_phase = DEBUG_PHASE_BROKEN;
            net_send_int32(fd, CMD_ERROR);
            return 1;
        }
        count = (int)ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0);
        we_stopped = 1;
    }

    if (count <= 0 || count > INT32_MAX / 4) goto err;
    int size = count * 4;
    buf = (int *)net_alloc_buffer((unsigned long)size);
    if (!buf) goto err;
    int listed = (int)ptrace_elev(PT_GETLWPLIST, pid, buf, count);
    if (listed < 0 || listed > count) goto err;
    count = listed;
    size = count * 4;

    if (we_stopped) {
        resume_app_via_self_id(pid);
        ptrace_elev(PT_CONTINUE, pid, (void *)1, 0);
    }

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &count, 4);
    net_send_all(fd, buf, size);
    free(buf);
    return 0;

err:
    if (we_stopped) ptrace_elev(PT_CONTINUE, pid, (void *)1, 0);
    if (buf) free(buf);
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_suspend_thread_handle(int fd, struct cmd_packet *packet) {
    void *data = packet->data;
    if (DBGCTX()->pid == 0) { net_send_int32(fd, CMD_ERROR);     return 1; }
    if (!data)              { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    if (ptrace_elev(PT_SUSPEND, *(int *)data, NULL, 0) == -1) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }
    sw_wp_mark_client_suspended(*(uint32_t *)data, 1);
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int debug_resume_thread_handle(int fd, struct cmd_packet *packet) {
    void *data = packet->data;
    if (DBGCTX()->pid == 0) { net_send_int32(fd, CMD_ERROR);     return 1; }
    if (!data)              { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    if (ptrace_elev(PT_RESUME, *(int *)data, NULL, 0) == -1) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }
    sw_wp_mark_client_suspended(*(uint32_t *)data, 0);
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int debug_getregs_handle(int fd, struct cmd_packet *packet) {
    char buf[REG_BLOB_SIZE];
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_lwp_packet *gp = (struct cmd_debug_lwp_packet *)packet->data;
    if (!gp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    memset(buf, 0, REG_BLOB_SIZE);
    if (ptrace_elev(PT_GETREGS, gp->lwpid, buf, 0) == -1 && errno != 0) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, buf, REG_BLOB_SIZE);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_setregs_handle(int fd, struct cmd_packet *packet) {
    char buf[REG_BLOB_SIZE];
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_setreg_packet *sp = (struct cmd_debug_setreg_packet *)packet->data;
    if (!sp || packet->datalen < sizeof(*sp) || sp->length != REG_BLOB_SIZE) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    if (net_recv_all(fd, buf, REG_BLOB_SIZE, 1) < 0) goto err;

    if (ptrace_elev(PT_SETREGS, pid, buf, 0) == -1 && errno != 0) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_getfpregs_handle(int fd, struct cmd_packet *packet) {
    char buf[FPREG_BLOB_SIZE] __attribute__((aligned(64)));
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_lwp_packet *gp = (struct cmd_debug_lwp_packet *)packet->data;
    if (!gp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    memset(buf, 0, FPREG_BLOB_SIZE);

    if (kern_get_fpregs(pid, gp->lwpid, buf) != 0) {
        if (ptrace_elev(PT_GETFPREGS, gp->lwpid, buf, 0) == -1 && errno != 0) goto err;
    }

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, buf, FPREG_BLOB_SIZE);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_setfpregs_handle(int fd, struct cmd_packet *packet) {
    char buf[FPREG_BLOB_SIZE] __attribute__((aligned(64)));
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_setreg_packet *sp = (struct cmd_debug_setreg_packet *)packet->data;
    if (!sp) goto err;
    if (sp->length > FPREG_BLOB_SIZE) goto err;

    memset(buf, 0, FPREG_BLOB_SIZE);
    net_send_int32(fd, CMD_SUCCESS);
    if (net_recv_all(fd, buf, sp->length, 1) < 0) goto err;

    int applied = 0;
    if (sp->length == FPREG_BLOB_SIZE)
        applied = (kern_set_fpregs(pid, sp->lwpid, buf) == 0);
    if (!applied) {
        if (ptrace_elev(PT_SETFPREGS, pid, buf, 0) == -1 && errno != 0) goto err;
    }

    net_send_int32(fd, CMD_SUCCESS);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_getdbregs_handle(int fd, struct cmd_packet *packet) {
    char buf[DBREG_BLOB_SIZE];
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_lwp_packet *gp = (struct cmd_debug_lwp_packet *)packet->data;
    if (!gp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    if (fw_hwdbg_unsupported()) {
        struct dbreg shadow;
        sw_wp_fill_shadow_dbreg(&shadow, 0);
        net_send_int32(fd, CMD_SUCCESS);
        net_send_all(fd, &shadow, DBREG_BLOB_SIZE);
        return 0;
    }

    /* PT_GETNUMLWPS succeeds on a stopped target and fails with EBUSY while
       it runs, as in debug_set_watchpoint_handle. is_process_stopped() saw
       only a stop nobody had collected yet, so a target waiting at a
       breakpoint looked running: the SIGSTOP sent to it never produced a
       stop and the wait timed out. */
    int we_stopped = 0;
    errno = 0;
    if (ptrace_elev(PT_GETNUMLWPS, pid, NULL, 0) == -1) {
        if (errno != 16 /* EBUSY: running */) goto err;
        if (kill(pid, 17) != 0
            || debug_wait4_bounded(pid, NULL) != 1) {
            g_debug_phase = DEBUG_PHASE_BROKEN;
            goto err;
        }
        we_stopped = 1;
    }

    memset(buf, 0, DBREG_BLOB_SIZE);

    bool ok;
    if (fw_uses_kernel_dbreg_path()) {
        ok = kern_get_dbregs(pid, gp->lwpid, buf) == 0;
    } else {
        ok = !(ptrace_getdbregs_full(gp->lwpid, buf, true) == -1 && errno != 0);
    }

    /* Resume a target this handler stopped, also when the read failed
       (e.g. an unknown LWP), so an error never leaves it stopped. */
    if (we_stopped) {
        resume_app_via_self_id(pid);
        ptrace_elev(PT_CONTINUE, pid, (void *)1, 0);
    }
    if (!ok) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, buf, DBREG_BLOB_SIZE);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_setdbregs_handle(int fd, struct cmd_packet *packet) {
    char buf[DBREG_BLOB_SIZE];
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_setreg_packet *sp = (struct cmd_debug_setreg_packet *)packet->data;
    if (!sp) goto err;
    if (sp->length != DBREG_BLOB_SIZE) goto err;   /* as debug_setfsgsbase_handle */
    if (fw_hwdbg_unsupported()) { net_send_int32(fd, CMD_ERROR); return 0; }

    net_send_int32(fd, CMD_SUCCESS);
    if (net_recv_all(fd, buf, DBREG_BLOB_SIZE, 1) < 0) goto err;

    if (ptrace_elev(PT_CONTINUE, pid, (void *)1, 0) != 0
        || kill(pid, 17) != 0
        || debug_wait4_bounded(pid, NULL) != 1) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        goto err;
    }

    /* Resume the target this handler stopped, also when the write failed
       (e.g. an unknown LWP). */
    bool ok = !(ptrace_setdbregs_full(sp->lwpid, buf, true) == -1 && errno != 0);
    resume_app_via_self_id(pid);
    ptrace_elev(PT_CONTINUE, pid, (void *)1, 0);
    if (!ok) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_getfsgsbase_handle(int fd, struct cmd_packet *packet) {
    char buf[FSGSBASE_BLOB_SIZE];
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_lwp_packet *gp = (struct cmd_debug_lwp_packet *)packet->data;
    if (!gp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    memset(buf, 0, FSGSBASE_BLOB_SIZE);

    if (kern_get_fsgsbase(pid, gp->lwpid, buf) != 0) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, buf, FSGSBASE_BLOB_SIZE);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_setfsgsbase_handle(int fd, struct cmd_packet *packet) {
    char buf[FSGSBASE_BLOB_SIZE];
    if (!g_debug_attached) goto err;
    int pid = DBGCTX()->pid;
    if (pid == 0) goto err;

    struct cmd_debug_setreg_packet *sp = (struct cmd_debug_setreg_packet *)packet->data;
    if (!sp) goto err;
    if (sp->length != FSGSBASE_BLOB_SIZE) goto err;

    memset(buf, 0, FSGSBASE_BLOB_SIZE);
    net_send_int32(fd, CMD_SUCCESS);
    if (net_recv_all(fd, buf, sp->length, 1) < 0) goto err;

    if (kern_set_fsgsbase(pid, sp->lwpid, buf) != 0) goto err;

    net_send_int32(fd, CMD_SUCCESS);
    return 0;
err:
    net_send_int32(fd, CMD_ERROR);
    return 1;
}

int debug_continue_handle(int fd, struct cmd_packet *packet) {
    int pid = DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 1; }

    void *data = packet->data;
    if (!data) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    if (debug_stopgo_handle(pid, *(char *)data) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

struct dbg_thrinfo_response {
    uint32_t lwpid;
    uint32_t priority;
    char     tdname[32];
} __attribute__((packed));

static int kern_get_thread_info(int pid, uint32_t *thrinfo_out)
{
    if (pid == 0)        return 1;
    if (!thrinfo_out)    return 1;

    intptr_t kproc = kernel_get_proc_fast(pid);
    if (!kproc)          return 1;

    uint8_t  chain_hdr[0x30];
    if (kernel_copyout_fast(kproc + 0x10, chain_hdr, 0x30) != 0) return 1;

    uint64_t kthread = *(uint64_t *)chain_hdr;
    if (!kthread)        return 1;

    uint8_t tbuf[0x680];
    for (;;) {
        if (kernel_copyout_fast((intptr_t)kthread, tbuf, 0x680) != 0) return 1;
        if (*(uint32_t *)(tbuf + 0x9c) == thrinfo_out[0]) {
            thrinfo_out[1] = *(uint16_t *)(tbuf + 0x3c0);
            memcpy((char *)thrinfo_out + 8, tbuf + 0x294, 0x20);
            return 0;
        }
        kthread = *(uint64_t *)(tbuf + 0x10);
        if (!kthread)    return 1;
    }
}

int debug_thread_info_handle(int fd, struct cmd_packet *packet) {
    if (!g_debug_attached) { net_send_int32(fd, CMD_ERROR); return 1; }
    int pid = DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 1; }

    struct cmd_debug_lwp_packet *gp = (struct cmd_debug_lwp_packet *)packet->data;
    if (!gp) { net_send_int32(fd, CMD_DATA_NULL); return 1; }

    uint32_t thrinfo[10];
    memset(thrinfo, 0, sizeof(thrinfo));
    thrinfo[0] = gp->lwpid;
    if (kern_get_thread_info(pid, thrinfo) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 0;
    }

    struct dbg_thrinfo_response resp;
    memset(&resp, 0, sizeof(resp));
    resp.lwpid    = thrinfo[0];
    resp.priority = thrinfo[1];
    memcpy(resp.tdname, (char *)thrinfo + 8, 32);
    resp.tdname[31] = 0;

    net_send_int32(fd, CMD_SUCCESS);
    net_send_all(fd, &resp, sizeof(resp));
    return 0;
}

int debug_step_handle(int fd, struct cmd_packet *packet) {
    (void)packet;
    if (!g_debug_attached) { net_send_int32(fd, CMD_ERROR); return 1; }
    int pid = DBGCTX()->pid;
    if (pid == 0) {
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }
    if (ptrace_elev(PT_STEP, pid, (void *)1, 0) != 0) {
        net_send_int32(fd, CMD_ERROR);
        return 1;
    }
    g_debug_phase = DEBUG_PHASE_STEPPING;
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

int debug_step_thread_handle(int fd, struct cmd_packet *packet) {
    if (!g_debug_attached) { net_send_int32(fd, CMD_ERROR); return 1; }
    int pid = DBGCTX()->pid;
    if (pid == 0) { net_send_int32(fd, CMD_ERROR); return 1; }

    struct cmd_debug_lwp_packet *gp = (struct cmd_debug_lwp_packet *)packet->data;

    long rc;
    if (gp) {
        scePthreadMutexLock(&g_server_mutex);

        int drain_status = 0;
        int drain_count = 0;
        while (drain_count < 64 && wait4(pid, &drain_status, 1, NULL) > 0) {
            drain_count++;
        }

        g_stepping_lwpid = gp->lwpid;
        rc = ptrace_elev(PT_STEP, (int)gp->lwpid, (void *)1, 0);
        scePthreadMutexUnlock(&g_server_mutex);
    } else {
        rc = ptrace_elev(PT_STEP, pid, (void *)1, 0);
    }

    if (rc != 0) { net_send_int32(fd, CMD_ERROR); return 1; }
    g_debug_phase = DEBUG_PHASE_STEPPING;
    net_send_int32(fd, CMD_SUCCESS);
    return 0;
}

static void debug_handle_breakpoint_resume(void) {
    if (!g_debug_attached) return;
    int sig = (int)g_stopgo_resume_signal;
    if (sig == -1) return;

    int pid = (int)g_stopgo_resume_pid;

    if (sig == 0 && g_recently_disabled_count > 0) {
        int3_iterative_sweep(pid, g_recently_disabled_bps, g_recently_disabled_count);
        g_recently_disabled_count = 0;
    }

    if (sig == 0) {
        resume_app_via_self_id(pid);
        sig = (int)g_stopgo_resume_signal;
    }

    errno = 0;
    long continue_rc = ptrace_raw(PT_CONTINUE, pid, (void *)1, sig);
    int continue_errno = errno;

    if ((int)g_stopgo_resume_signal == 17) {
        if (debug_wait4_bounded(pid, NULL) != 1) continue_rc = -1;
    }

    g_debug_phase = (continue_rc == 0
        || (sig == 0 && continue_rc == -1 && continue_errno == 16))
        ? DEBUG_PHASE_RUNNING
        : DEBUG_PHASE_BROKEN;

    g_stopgo_resume_signal = 0xFFFFFFFFu;
    g_stopgo_resume_pid  = 0;
}

static uint32_t g_last_alive_check = 0;

static int dispatch_one_debug_event(int debug_pid, int status) {
    #define DDE_RETURN(v) return (v)

    g_debug_phase = DEBUG_PHASE_PROCESSING_EVENT;

    uint8_t sig = (uint8_t)((status >> 8) & 0xFF);
    if (sig == 17) {
        g_debug_phase = DEBUG_PHASE_EVENT_STOPPED;
        DDE_RETURN(2);
    }

    if (sig == 9) {
        int dead_pid = debug_pid;
        debug_full_teardown(curdbgctx);
        ptrace_raw(PT_CONTINUE, dead_pid, (void *)1, 9);
        DDE_RETURN(2);
    }

    /* Fast path on FW 14.00+: inspect SIGSEGV via PT_LWPINFO before paying for
       a full savefpu/dbreg capture when a page-guard watchpoint is active. */
    if (fw_hwdbg_unsupported() && sig == SIGSEGV
        && (sw_wp_has_active_pages() || g_sw_retired_segv)) {
        uint8_t segv_li[160] = {0};
        if (ptrace_elev(PT_LWPINFO, debug_pid, segv_li, sizeof(segv_li)) == 0
            && *(uint32_t *)segv_li) {
            uint32_t segv_lwp = *(uint32_t *)segv_li;
            if ((*(uint32_t *)(segv_li + 8) & 0x20)
                && *(int32_t *)(segv_li + 0x30) == SIGSEGV
                && *(int32_t *)(segv_li + 0x38) == 2 /* SEGV_ACCERR */) {
                uint64_t fault_addr = *(uint64_t *)(segv_li + 0x48);
                if (sw_wp_consume_retired_segv_raw(segv_lwp, fault_addr)) {
                    int rc = ptrace_elev(PT_CONTINUE, (int)segv_lwp, (void *)1, 0);
                    g_debug_phase = (rc == 0) ? DEBUG_PHASE_RUNNING : DEBUG_PHASE_BROKEN;
                    DDE_RETURN(rc != 0 ? 1 : 0);
                }
                if (sw_wp_find_page(fault_addr & SW_WP_PAGE_MASK)) {
                    DDE_RETURN(sw_wp_handle_segv_fast(debug_pid, segv_lwp, fault_addr, segv_li));
                }
            }
        }
    }

    uint8_t lwpi[160];
    if (ptrace_raw(PT_LWPINFO, (int)DBGCTX()->pid, lwpi, 160) != 0) {
        resume_app_via_self_id((int)DBGCTX()->pid);
        g_debug_phase = DEBUG_PHASE_BROKEN;
        DDE_RETURN(1);
    }

    if (*(int32_t *)(lwpi + 0x38) == 2 ) {
        int      _abs_lwpid = (int)*(uint32_t *)lwpi;
        uint64_t _abs_rip   = 0;
        if (kern_get_rip_fast((int)DBGCTX()->pid, _abs_lwpid, &_abs_rip) == 0) {
            uint64_t _abs_rm1  = _abs_rip - 1;
            char    *_abs_base = (char *)curdbgctx + 0x10;
            for (int _i = 0; _i < 30; _i++) {
                uint64_t _a = *(uint64_t *)(_abs_base + _i * 0x18);
                if (_a != 0 && _a == _abs_rm1) {
                    long rc = ptrace_raw(PT_CONTINUE, (int)DBGCTX()->pid, (void *)1, 0);
                    g_debug_phase = (rc == 0) ? DEBUG_PHASE_RUNNING : DEBUG_PHASE_BROKEN;
                    DDE_RETURN(0);
                }
            }
        }
    }

    if (*(int32_t *)(lwpi + 0x38) == 1 ) {
        int      _pabs_lwpid = (int)*(uint32_t *)lwpi;
        uint64_t _pabs_rip   = 0;
        if (kern_get_rip_fast((int)DBGCTX()->pid, _pabs_lwpid, &_pabs_rip) == 0) {
            char *_pabs_base = (char *)curdbgctx + 0x10;
            for (int _i = 0; _i < 30; _i++) {
                uint64_t _a = *(uint64_t *)(_pabs_base + _i * 0x18);
                if (_a != 0 && _a == _pabs_rip) {
                    long rc = ptrace_raw(PT_CONTINUE, (int)DBGCTX()->pid, (void *)1, 0);
                    g_debug_phase = (rc == 0) ? DEBUG_PHASE_RUNNING : DEBUG_PHASE_BROKEN;
                    DDE_RETURN(0);
                }
            }
        }
    }

    char pkt[1184];
    memset(pkt, 0, 1184);
    *(uint32_t *)(pkt + 0x000) = *(uint32_t *)lwpi;
    *(uint32_t *)(pkt + 0x004) = (uint32_t)status;
    memcpy(pkt + 0x008, lwpi + 0x80, 24);

    uint8_t regs_buf[176];
    uint8_t fpu_buf[832];
    uint8_t dbreg_buf[128];
    int  pid   = (int)DBGCTX()->pid;
    int  lwpid = (int)*(uint32_t *)lwpi;
    bool got_dbreg = false;

    memset(regs_buf,  0, 176);
    memset(dbreg_buf, 0, 128);

    bool use_kernel = fw_uses_kernel_dbreg_path();
    if (use_kernel) {
        if (kern_get_lwp_full_state(pid, lwpid, regs_buf, dbreg_buf, fpu_buf) == 0) {
            got_dbreg = true;
        } else {
            if (kern_get_proc_info_by_pid(pid, lwpid, regs_buf) != 0
                && ptrace_raw(PT_GETREGS, lwpid, regs_buf, 0) != 0) {
                resume_app_via_self_id(pid);
                g_debug_phase = DEBUG_PHASE_BROKEN;
                DDE_RETURN(1);
            }
            if (kern_proc_install_dbregs(pid, lwpid, fpu_buf) != 0
                && ptrace_raw(PT_GETFPREGS, lwpid, fpu_buf, 0) != 0) {
                resume_app_via_self_id(pid);
                g_debug_phase = DEBUG_PHASE_BROKEN;
                DDE_RETURN(1);
            }
            if (kern_get_dbregs(pid, lwpid, dbreg_buf) == 0) {
                got_dbreg = true;
            }
        }
    } else {
        if (ptrace_raw(PT_GETREGS, lwpid, regs_buf, 0) != 0) {
            resume_app_via_self_id(pid);
            g_debug_phase = DEBUG_PHASE_BROKEN;
            DDE_RETURN(1);
        }
        memset(fpu_buf, 0, 832);
        if (ptrace_raw(PT_GETFPREGS, lwpid, fpu_buf, 0) != 0) {
            resume_app_via_self_id(pid);
            g_debug_phase = DEBUG_PHASE_BROKEN;
            DDE_RETURN(1);
        }
    }

    if (!got_dbreg) {
        if (ptrace_getdbregs_full(lwpid, dbreg_buf, false) != 0) {
            resume_app_via_self_id(pid);
            g_debug_phase = DEBUG_PHASE_BROKEN;
            DDE_RETURN(1);
        }
    }

    memcpy(pkt + 0x030, regs_buf,  176);
    memcpy(pkt + 0x0E0, fpu_buf,   832);
    memcpy(pkt + 0x420, dbreg_buf, 128);

    uint64_t pkt_rip = *(uint64_t *)(pkt + 0x030 + 0x88);
    uint64_t rip_minus_1 = pkt_rip - 1;
    char *bp_addrs_base = (char *)curdbgctx + 0x10;
    char *matched_bp_v34 = NULL;
    for (int i = 0; i < 30; i++) {
        uint64_t addr = *(uint64_t *)(bp_addrs_base + i * 0x18);
        if (addr != 0 && addr == rip_minus_1) {
            matched_bp_v34 = (char *)curdbgctx + i * 0x18 + 8;
            break;
        }
    }

    int matched_sw_exec = -1;
    if (matched_bp_v34 == NULL && fw_hwdbg_unsupported()) {
        matched_sw_exec = sw_wp_find_exec_slot(rip_minus_1);
    }

    int matched_wp = -1;
    uint64_t *pkt_dr = (uint64_t *)(pkt + 0x420);
    /* Internal DBREG writes clear live DR6; retain this event's cause for the client. */
    uint64_t event_dr6 = pkt_dr[6];
    bool report_event_dr6 = true;
    for (int i = 0; i < 4; i++) {
        if (pkt_dr[i] != 0 && pkt_dr[i] == pkt_rip) { matched_wp = i; break; }
    }

    if ((matched_bp_v34 != NULL || matched_sw_exec >= 0) &&
        *(int32_t *)(lwpi + 0x38) == 2 ) {

        long rc = ptrace_raw(PT_CONTINUE, (int)DBGCTX()->pid, (void *)1, 0);
        g_debug_phase = (rc == 0) ? DEBUG_PHASE_RUNNING : DEBUG_PHASE_BROKEN;
        DDE_RETURN(0);
    }

    if (*(int32_t *)(lwpi + 0x38) == 2) {
        pkt_dr[6] = 0;
    }

    uint8_t length_buf[176];

    if (matched_wp >= 0) {
        int      cl1 = matched_wp * 2;
        int      cl2 = matched_wp * 4 + 16;
        uint64_t saved_dr7 = pkt_dr[7];
        uint64_t rw_bits   = (saved_dr7 >> cl2) & 3;
        uint64_t clear_mask = ~(((uint64_t)0xF << cl2) | ((uint64_t)3 << cl1));

        int numlwps = (int)ptrace_raw(PT_GETNUMLWPS, pid, NULL, 0);
        if (numlwps > 0) {
            uint32_t *lwpids = (uint32_t *)net_alloc_buffer((uint64_t)numlwps * 4);
            if (lwpids) {
                if (ptrace_raw(PT_GETLWPLIST, pid, lwpids, numlwps) > 0) {
                    for (int i = 0; i < numlwps; i++) {
                        int lwp = (int)lwpids[i];
                        if (lwp == lwpid) {
                            if (rw_bits == 0) {
                                uint64_t saved_pkt_dr7 = pkt_dr[7];
                                pkt_dr[7] &= clear_mask;
                                if (use_kernel) {
                                    if (kern_set_dbregs(pid, lwpid, pkt + 0x420) != 0) {
                                        ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
                                    }
                                } else {
                                    ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
                                }
                                ptrace_raw(PT_STEP, lwpid, (void *)1, 0);
                                int s2 = 0;
                                while (wait4(pid, &s2, 1, NULL) == 0) {
                                    sceKernelUsleep(50);
                                }
                                pkt_dr[7] = saved_pkt_dr7;
                                if (use_kernel) {
                                    kern_set_dbregs(pid, lwpid, pkt + 0x420);
                                } else {
                                    ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
                                }
                            }
                            continue;
                        }
                        if (use_kernel) {
                            if (kern_get_proc_info_by_pid(pid, lwp, length_buf) != 0) {
                                ptrace_raw(PT_GETREGS, lwp, length_buf, 0);
                            }
                        } else {
                            ptrace_raw(PT_GETREGS, lwp, length_buf, 0);
                        }
                        uint64_t thr_rip = *(uint64_t *)(length_buf + 0x88);
                        if (thr_rip != pkt_rip) continue;
                        uint8_t small_dbreg[128];
                        memset(small_dbreg, 0, sizeof(small_dbreg));   /* a failed read leaves it zero */
                        ptrace_getdbregs_full(lwp, small_dbreg, false);
                        uint64_t thr_dr7 = *(uint64_t *)(small_dbreg + 0x38);
                        if (((thr_dr7 >> cl2) & 3) != 0) continue;
                        uint64_t saved_thr_dr7 = thr_dr7;
                        *(uint64_t *)(small_dbreg + 0x38) = thr_dr7 & clear_mask;
                        ptrace_setdbregs_full(lwp, small_dbreg, false);
                        ptrace_raw(PT_STEP, lwp, (void *)1, 0);
                        int s3 = 0;
                        while (wait4(pid, &s3, 1, NULL) == 0) {
                            sceKernelUsleep(50);
                        }
                        *(uint64_t *)(small_dbreg + 0x38) = saved_thr_dr7;
                        if (use_kernel) {
                            kern_set_dbregs(pid, lwp, small_dbreg);
                        } else {
                            ptrace_setdbregs_full(lwp, small_dbreg, false);
                        }
                    }
                }
                free(lwpids);
            }
        } else if (rw_bits == 0) {
            uint64_t saved_pkt_dr7 = pkt_dr[7];
            pkt_dr[7] = saved_pkt_dr7 & clear_mask;
            if (use_kernel) {
                if (kern_set_dbregs(pid, lwpid, pkt + 0x420) != 0) {
                    ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
                }
            } else {
                ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
            }
            ptrace_raw(PT_STEP, lwpid, (void *)1, 0);
            int s4 = 0;
            while (wait4(pid, &s4, 1, NULL) == 0) sceKernelUsleep(50);
            pkt_dr[7] = saved_pkt_dr7;
            if (use_kernel) {
                kern_set_dbregs(pid, lwpid, pkt + 0x420);
            } else {
                ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
            }
        }
    }

    if (matched_bp_v34 == NULL && matched_wp < 0 && *(int32_t *)(lwpi + 0x38) == 2) {
        uint64_t _dr7 = pkt_dr[7];
        int _is_data_wp = 0;
        for (int _i = 0; _i < 4; _i++) {
            int _en = (int)((_dr7 >> (_i * 2)) & 3);
            int _rw = (int)((_dr7 >> (16 + _i * 4)) & 3);
            if (_en && _rw != 0 && pkt_dr[_i] != 0) { _is_data_wp = 1; break; }
        }
        if (_is_data_wp) {
            uint64_t _saved_dr6 = pkt_dr[6];
            pkt_dr[6] = 0;
            if (use_kernel) {
                if (kern_set_dbregs(pid, lwpid, pkt + 0x420) != 0)
                    ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
            } else {
                ptrace_setdbregs_full(lwpid, pkt + 0x420, false);
            }
            pkt_dr[6] = _saved_dr6;
        }
    }

    if (matched_bp_v34 != NULL || matched_sw_exec >= 0) {
        uint64_t bp_addr        = matched_bp_v34
                                ? *(uint64_t *)(matched_bp_v34 + 8)
                                : g_sw_wp[matched_sw_exec].address;
        char    *saved_byte_ptr = matched_bp_v34
                                ? (matched_bp_v34 + 16)
                                : (char *)&g_sw_wp[matched_sw_exec].exec_saved_byte;
        uint8_t  int3           = 0xCC;

        if (matched_sw_exec >= 0) {
            sw_wp_fill_shadow_dbreg((struct dbreg *)(pkt + 0x420), (1ULL << matched_sw_exec));
            event_dr6 = (1ULL << matched_sw_exec);
            ((struct reg *)(pkt + 0x030))->r_trapno = 10; /* T_TRCTRAP */
        }

        uint64_t saved_authid_1 = 0;
        int authid_bumped_1 = (authid_bump_safe(&saved_authid_1) == 0);

        proc_write_mem((uint32_t)pid, bp_addr, 1, saved_byte_ptr);
        *(uint64_t *)(pkt + 0x030 + 0x88) -= 1;

        if (use_kernel) {
            uint64_t _new_rip = *(uint64_t *)(pkt + 0x030 + 0x88);
            if (kern_set_rip_fast(pid, lwpid, _new_rip) != 0) {
                if (kern_apply_thread_dbgctx(pid, lwpid, pkt + 0x030) != 0) {
                    ptrace_raw(PT_SETREGS, lwpid, pkt + 0x030, 0);
                }
            }
        } else {
            ptrace_raw(PT_SETREGS, lwpid, pkt + 0x030, 0);
        }
        ptrace_raw(PT_STEP, lwpid, (void *)1, 0);

        if (authid_bumped_1) {
            authid_restore_safe(saved_authid_1);
            authid_bumped_1 = 0;
        }

        int s_step = 0;
        while (wait4(pid, &s_step, 1, NULL) == 0) sceKernelUsleep(50);

        uint64_t saved_authid_2 = 0;
        int authid_bumped_2 = (authid_bump_safe(&saved_authid_2) == 0);

        int need_scan = 0;
        int cons_lw   = -1;
        {
            uint8_t lwpi_peek[160];
            if (ptrace_raw(PT_LWPINFO, pid, lwpi_peek, 160) == 0) {
                cons_lw = (int)*(uint32_t *)lwpi_peek;
                if (cons_lw != 0 && cons_lw != lwpid) need_scan = 1;
            } else {
                need_scan = 1;
            }
        }

        if (need_scan) {
            uint64_t target_rip = bp_addr + 1;
            int rewound = 0;

            if (cons_lw > 0 && cons_lw != lwpid) {
                uint64_t cons_rip = 0;
                if (kern_get_rip_fast(pid, cons_lw, &cons_rip) == 0
                    && cons_rip == target_rip) {
                    uint8_t cons_li[160];
                    if (ptrace_raw(PT_LWPINFO, cons_lw, cons_li, 160) == 0
                        && *(int32_t *)(cons_li + 0x04) == 1
                        && *(int32_t *)(cons_li + 0x30) == 5
                        && *(int32_t *)(cons_li + 0x38) == 1 ) {
                        uint8_t cons_regs[176];
                        if (kern_get_proc_info_by_pid(pid, cons_lw, cons_regs) == 0
                            && *(uint64_t *)(cons_regs + 0x88) == target_rip) {
                            *(uint64_t *)(cons_regs + 0x88) = bp_addr;
                            kern_apply_thread_dbgctx(pid, cons_lw, cons_regs);
                            rewound = 1;
                        }
                    }
                }
            }

            if (!rewound) {
                uint32_t *sib_lwpids = NULL;
                int sib_count = 0;
                if (get_lwp_list_cached(pid, &sib_lwpids, &sib_count) == 0) {
                    for (int i = 0; i < sib_count; i++) {
                        int sib_lw = (int)sib_lwpids[i];
                        if (sib_lw == lwpid) continue;
                        if (sib_lw == cons_lw) continue;
                        uint64_t sib_rip = 0;
                        if (kern_get_rip_fast(pid, sib_lw, &sib_rip) != 0) continue;
                        if (sib_rip != target_rip) continue;

                        uint8_t sib_li[160];
                        if (ptrace_raw(PT_LWPINFO, sib_lw, sib_li, 160) != 0)
                            continue;
                        if (*(int32_t *)(sib_li + 0x04) != 1 ) continue;
                        if (*(int32_t *)(sib_li + 0x30) != 5 )        continue;
                        if (*(int32_t *)(sib_li + 0x38) != 1 )     continue;

                        uint8_t sib_regs[176];
                        if (kern_get_proc_info_by_pid(pid, sib_lw, sib_regs) != 0) continue;
                        if (*(uint64_t *)(sib_regs + 0x88) == target_rip) {
                            *(uint64_t *)(sib_regs + 0x88) = bp_addr;
                            kern_apply_thread_dbgctx(pid, sib_lw, sib_regs);
                        }
                    }
                }
            }
        }
        proc_write_mem((uint32_t)pid, bp_addr, 1, &int3);

        if (authid_bumped_2) authid_restore_safe(saved_authid_2);
    }

    uint32_t pkt_lwpid = *(uint32_t *)pkt;
    int stepping = (int)g_stepping_lwpid;
    if (stepping > 0) {
        if ((int)pkt_lwpid != stepping) {
            long rc = ptrace_raw(PT_CONTINUE, (int)pkt_lwpid, (void *)1, 0);
            g_debug_phase = (rc == 0) ? DEBUG_PHASE_STEPPING : DEBUG_PHASE_BROKEN;
            DDE_RETURN(0);
        }
        *(uint64_t *)(pkt + 0x420 + 0x30) = 0;
        report_event_dr6 = false;
    }
    g_stepping_lwpid = 0;

    {
        uint32_t  _final_lwpid = *(uint32_t *)pkt;
        uint64_t  _final_rip   = *(uint64_t *)(pkt + 0x030 + 0x88);
        uint8_t   _final_sig   = sig;
        int       _is_fatal    = DBG_STORM_FATAL_SIGS(_final_sig);
        int       _match_last  = (_final_lwpid == g_storm_lwpid) &&
                                 (_final_rip   == g_storm_rip)   &&
                                 (_final_sig   == g_storm_sig);
        if (_is_fatal && _match_last) {
            if (++g_storm_count > DBG_STORM_LIMIT) {

                g_debug_phase = DEBUG_PHASE_EVENT_STOPPED;
                DDE_RETURN(0);
            }
        } else {
            g_storm_count = 0;
        }
        g_storm_lwpid = _final_lwpid;
        g_storm_rip   = _final_rip;
        g_storm_sig   = _final_sig;
    }

    g_debug_phase = DEBUG_PHASE_EVENT_STOPPED;
    if (report_event_dr6) pkt_dr[6] = event_dr6;
    if (net_send_all(DBGCTX()->dbgfd, pkt, 1184) < 0) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        DDE_RETURN(1);
    }
    resume_app_via_self_id((int)DBGCTX()->pid);
    DDE_RETURN(2);

    #undef DDE_RETURN
}

int dispatch_debug_events(void) {
    debug_handle_breakpoint_resume();

    struct { uint64_t tv_sec; uint64_t tv_usec; } now = {0,0};

    gettimeofday((struct timeval *)&now, NULL);
    if (((uint32_t)now.tv_sec - g_last_alive_check) > 4) {
        if (!kern_thread_step_walker((int)DBGCTX()->pid)) {
            g_debug_phase = DEBUG_PHASE_BROKEN;
            return 1;
        }
        g_last_alive_check = (uint32_t)now.tv_sec;
    }

    int debug_pid = (int)DBGCTX()->pid;
    int status = 0;
    int wait_rc;
    if (g_debug_pending_wait_valid
        && g_debug_pending_wait_pid == (uint32_t)debug_pid) {
        status = g_debug_pending_wait_status;
        g_debug_pending_wait_valid = 0;
        g_debug_pending_wait_pid = 0;
        g_debug_pending_wait_status = 0;
        wait_rc = debug_pid;
    } else {
        wait_rc = wait4(debug_pid, &status, 1 , NULL);
    }
    if (wait_rc == 0) return 0;
    if (wait_rc < 0) {
        g_debug_phase = DEBUG_PHASE_BROKEN;
        return 1;
    }

    int taken = dispatch_one_debug_event(debug_pid, status);
    if (taken == 0 && fw_hwdbg_unsupported() && sw_wp_has_active_pages()) {
        /* Micro-batch drain consecutive suppressed page-guard faults within a
           4 ms budget so main.c never sleeps 250 us between faults while still
           yielding quickly for incoming TCP commands (Disable WP / Detach). */
        g_debug_fast_poll = 1;
        struct timeval drain_start, drain_now;
        gettimeofday(&drain_start, NULL);
        for (int burst = 0; burst < 31 && g_debug_phase == DEBUG_PHASE_RUNNING; burst++) {
            gettimeofday(&drain_now, NULL);
            int64_t elapsed = ((int64_t)drain_now.tv_sec - drain_start.tv_sec) * 1000000
                            + (int64_t)drain_now.tv_usec - drain_start.tv_usec;
            if (elapsed >= 4000 || elapsed < 0) break;
            status = 0;
            wait_rc = wait4(debug_pid, &status, 1, NULL);
            if (wait_rc == 0) break;
            if (wait_rc < 0) {
                g_debug_phase = DEBUG_PHASE_BROKEN;
                return 1;
            }
            taken = dispatch_one_debug_event(debug_pid, status);
            if (taken != 0) break;
        }
    }
    return taken == 1 ? 1 : 0;
}

int debug_handle(int fd, struct cmd_packet *packet) {
    switch (packet->cmd) {
    case 0xBDBB0500u: return debug_process_stop_handle(fd, packet);
    case 0xBDBB0001u: return debug_attach_handle(fd, packet);
    case 0xBDBB0002u: return debug_detach_handle(fd, packet);
    case 0xBDBB0003u: return debug_set_breakpoint_handle(fd, packet);
    case 0xBDBB0004u: return debug_set_watchpoint_handle(fd, packet);
    case 0xBDBB0005u: return debug_get_thread_list_handle(fd, packet);
    case 0xBDBB0006u: return debug_suspend_thread_handle(fd, packet);
    case 0xBDBB0007u: return debug_resume_thread_handle(fd, packet);
    case 0xBDBB0008u: return debug_getregs_handle(fd, packet);
    case 0xBDBB0009u: return debug_setregs_handle(fd, packet);
    case 0xBDBB000Au: return debug_getfpregs_handle(fd, packet);
    case 0xBDBB000Bu: return debug_setfpregs_handle(fd, packet);
    case 0xBDBB000Cu: return debug_getdbregs_handle(fd, packet);
    case 0xBDBB000Du: return debug_setdbregs_handle(fd, packet);
    case 0xBDBB000Eu: return debug_getfsgsbase_handle(fd, packet);
    case 0xBDBB000Fu: return debug_setfsgsbase_handle(fd, packet);
    case 0xBDBB0010u: return debug_continue_handle(fd, packet);
    case 0xBDBB0011u: return debug_thread_info_handle(fd, packet);
    case 0xBDBB0012u: return debug_step_handle(fd, packet);
    case 0xBDBB0013u: return debug_step_thread_handle(fd, packet);
    }
    net_send_int32(fd, CMD_ERROR);
    return 0;
}
