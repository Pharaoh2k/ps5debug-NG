// SPDX-License-Identifier: GPL-3.0-only
//
// A fake PS5 for host tests and live protocol runs without a console: a few
// processes, modules and threads with fixed call stacks, so tests and live
// runs are repeatable.

#include "fake_target.h"

#include <stdio.h>
#include <string.h>

static const struct { int pid; const char *name, *path, *title; } k_procs[] = {
    {58, "SceShellCore", "/system/vsh/SceShellCore.elf", "SceShellCore"},
    {59, "SceShellUI", "/system/vsh/app/NPXS40087/eboot.bin", "SceShellUI"},
    {55, "SceSysCore.elf", "/system/sys/SceSysCore.elf", "SceSysCore"},
    {57, "AgcCompositor.elf", "/system/sys/AgcCompositor.elf", "AgcCompositor"},
    {79, "elfldr.elf", "/data/elfldr.elf", "ELF Loader"},
};
#define NPROCS (int)(sizeof(k_procs) / sizeof(k_procs[0]))

// Fake call stacks: per thread, (module index, offset, frame size), top first.
static const struct { int tid, n; struct { int mod; uint64_t off, size; } f[4]; } k_stacks[] = {
    {100001, 4, {{0, 0x1A30, 0x48}, {0, 0x1500, 0x70}, {2, 0x23F0, 0x40}, {1, 0x41C0, 0x30}}},
    {100002, 3, {{1, 0x1100, 0x08}, {1, 0x2200, 0x50}, {2, 0x3300, 0x40}}},
};

static fake_target *F(vr_target *t) { return (fake_target *)t; }

static int ft_process(vr_target *t, int pid, vr_process *out) {
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < NPROCS; i++)
        if (k_procs[i].pid == pid) {
            out->pid = pid;
            snprintf(out->name, sizeof(out->name), "%s", k_procs[i].name);
            snprintf(out->path, sizeof(out->path), "%s", k_procs[i].path);
            snprintf(out->title, sizeof(out->title), "%s", k_procs[i].title);
            return 0;
        }
    out->pid = pid;
    snprintf(out->name, sizeof(out->name), "pid%d", pid);
    snprintf(out->path, sizeof(out->path), "/system/vsh/pid%d", pid);
    snprintf(out->title, sizeof(out->title), "pid%d", pid);
    return 0;
}

static int ft_processes(vr_target *t, vr_process *out, int max) {
    int n = 0;
    for (int i = 0; i < NPROCS && n < max; i++) ft_process(t, k_procs[i].pid, &out[n++]);
    return n;
}

static int ft_modules(vr_target *t, int pid, vr_module *out, int max) {
    vr_process p;
    ft_process(t, pid, &p);
    if (max < 3) return 0;
    memset(out, 0, sizeof(vr_module) * 3);
    const char *slash = strrchr(p.path, '/');
    snprintf(out[0].name, sizeof(out[0].name), "%s", slash ? slash + 1 : p.path);
    snprintf(out[0].path, sizeof(out[0].path), "%s", p.path);
    out[0].base = 0x0000000000400000ULL; out[0].size = 0x01000000;
    snprintf(out[1].name, sizeof(out[1].name), "libkernel_sys.sprx");
    snprintf(out[1].path, sizeof(out[1].path), "/system/common/lib/libkernel_sys.sprx");
    out[1].base = 0x0000000800000000ULL; out[1].size = 0x00050000;
    snprintf(out[2].name, sizeof(out[2].name), "libSceLibcInternal.sprx");
    snprintf(out[2].path, sizeof(out[2].path), "/system/common/lib/libSceLibcInternal.sprx");
    out[2].base = 0x0000000800100000ULL; out[2].size = 0x00120000;
    return 3;
}

static int ft_threads(vr_target *t, int pid, vr_thread *out, int max) {
    if (max < 2) return 0;
    memset(out, 0, sizeof(vr_thread) * 2);
    out[0].tid = 100001; out[0].start = 0x401000; out[0].is_main = 1; out[0].teb = 0x7FFFFFFF0000ULL;
    snprintf(out[0].name, sizeof(out[0].name), "SceShellCoreMain");
    out[1].tid = 100002; out[1].start = 0x800010000ULL; out[1].teb = 0x7FFFFFFE0000ULL;
    return 2;
}

static int ft_stack_range(vr_target *t, int pid, int tid, uint64_t *base, uint64_t *limit) {
    *base = 0x00007FFFFFF00000ULL - (uint64_t)(tid - 100001) * 0x100000;
    *limit = *base - 0x40000;
    return 0;
}

static int ft_stack(vr_target *t, int pid, int tid, vr_frame *out, int max) {
    vr_module mods[3];
    uint64_t base, limit;
    ft_modules(t, pid, mods, 3);
    ft_stack_range(t, pid, tid, &base, &limit);
    uint64_t rsp = base - 0x800;
    for (size_t s = 0; s < sizeof(k_stacks) / sizeof(k_stacks[0]); s++) {
        if (k_stacks[s].tid != tid) continue;
        int n = 0;
        for (; n < k_stacks[s].n && n < max; n++) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].ip = mods[k_stacks[s].f[n].mod].base + k_stacks[s].f[n].off;
            out[n].rsp = rsp;
            out[n].size = k_stacks[s].f[n].size;
            rsp += out[n].size;
        }
        return n;
    }
    return 0;
}

static int ft_registers(vr_target *t, int pid, int tid, vr_regs *r) {
    vr_frame top[1];
    int n = ft_stack(t, pid, tid, top, 1);
    memset(r, 0, sizeof(*r));
    r->gp[VR_RBX] = F(t)->rbx_override ? F(t)->rbx_override : 0x1000 + (uint64_t)tid;
    r->gp[VR_RBP] = n ? top[0].rsp + 0x40 : 0;
    r->gp[VR_RSP] = n ? top[0].rsp : 0;
    r->rip = n ? top[0].ip : 0;
    r->rflags = 0x246;
    r->cs = 0x43; r->ss = 0x3B; r->ds = 0x3B; r->es = 0x3B; r->fs = 0x13; r->gs = 0x1B;
    return 0;
}

static size_t ft_stack_token(vr_target *t, int pid, int tid, uint8_t *out, size_t max) {
    vr_regs r;
    ft_registers(t, pid, tid, &r);
    size_t n = sizeof(r.gp) + sizeof(r.rip) < max ? sizeof(r.gp) + sizeof(r.rip) : max;
    memcpy(out, &r, n);
    return n;
}

static int ft_read_memory(vr_target *t, int pid, uint64_t addr, void *buf, size_t size) {
    vr_module mods[3];
    ft_modules(t, pid, mods, 3);
    for (int i = 0; i < 3; i++)
        if (mods[i].base <= addr && addr + size <= mods[i].base + mods[i].size) {
            memset(buf, 0x90, size);                          // code: NOPs
            return 0;
        }
    vr_thread th[2];
    int nt = ft_threads(t, pid, th, 2);
    for (int i = 0; i < nt; i++) {
        uint64_t base, limit;
        ft_stack_range(t, pid, th[i].tid, &base, &limit);
        if (limit <= addr && addr + size <= base) {
            uint8_t *mem = (uint8_t *)buf;                    // stack: return addresses
            memset(mem, 0, size);
            vr_frame f[4];
            int n = ft_stack(t, pid, th[i].tid, f, 4);
            for (int k = 0; k + 1 < n; k++) {
                uint64_t slot = f[k].rsp + f[k].size - 8;
                for (int b = 0; b < 8; b++)
                    if (addr <= slot + b && slot + b < addr + size)
                        mem[slot + b - addr] = (uint8_t)(f[k + 1].ip >> (8 * b));
            }
            return 0;
        }
    }
    return -1;
}

static int ft_write_memory(vr_target *t, int pid, uint64_t addr, const void *buf, size_t n) {
    fake_target *f = F(t);
    f->wrote_addr = addr;
    f->nwrote = n < sizeof(f->wrote) ? n : sizeof(f->wrote);
    memcpy(f->wrote, buf, f->nwrote);
    return 0;
}

static int ft_set_register(vr_target *t, int pid, int tid, int reg, uint64_t value) {
    fake_target *f = F(t);
    f->set_tid = tid;
    f->set_reg = reg;
    f->set_value = value;
    if (reg == VR_RBX) f->rbx_override = value;
    return 0;
}

static int ft_suspend(vr_target *t, int pid, int tid, int delta) {
    fake_target *f = F(t);
    int i = 0;
    while (i < f->nsusp && f->susp[i].tid != tid) i++;
    if (i == f->nsusp) {
        if (i == 8) return -1;
        f->susp[f->nsusp].tid = tid;
        f->susp[f->nsusp++].count = 0;
    }
    int prev = f->susp[i].count;
    if (delta > 0) f->susp[i].count++;
    if (delta < 0 && prev) f->susp[i].count--;
    return prev;
}

static void ft_resume(vr_target *t, int pid) { F(t)->resumes++; }

static void push(fake_target *f, const vr_event *ev) {
    if (f->nevents < FAKE_MAX_EVENTS) f->events[f->nevents++] = *ev;
    if (f->base.on_event) f->base.on_event(f->base.on_event_ctx);
}

static int ft_attach(vr_target *t, int pid) { F(t)->nevents = 0; return 0; }
static void ft_nop_pid(vr_target *t, int pid) {}
static void ft_terminate(vr_target *t, int pid, int code) {}
static void ft_close(vr_target *t) {}

static int ft_poll_event(vr_target *t, vr_event *ev) {
    fake_target *f = F(t);
    if (!f->nevents) return 0;
    *ev = f->events[0];
    memmove(f->events, f->events + 1, sizeof(vr_event) * (size_t)--f->nevents);
    return 1;
}

static void ft_stop(vr_target *t, int pid) {
    vr_event ev = {.kind = VR_EV_STOPPED, .tid = 100001, .sig = 2, .requested = 1, .reason = VR_STOP_INTERRUPT};
    push(F(t), &ev);
}

static void ft_step(vr_target *t, int pid, int tid) {
    vr_regs r;
    ft_registers(t, pid, tid, &r);
    vr_event ev = {.kind = VR_EV_STOPPED, .tid = tid, .sig = 5, .reason = VR_STOP_STEP, .addr = r.rip};
    push(F(t), &ev);
}

static int owners_of(fake_bp *list, int n, uint64_t addr, vr_uuid *out, int max) {
    int k = 0;
    for (int i = 0; i < n && k < max; i++)
        if (list[i].addr == addr) out[k++] = list[i].owner;
    return k;
}

static void remove_owner(fake_bp *list, int *n, uint64_t addr, const vr_uuid *owner) {
    for (int i = 0; i < *n; i++)
        if (list[i].addr == addr && !memcmp(&list[i].owner, owner, sizeof(*owner))) {
            list[i] = list[--*n];
            return;
        }
}

static int ft_add_bp(vr_target *t, uint64_t addr, const vr_uuid *owner, const char **kind) {
    fake_target *f = F(t);
    if (f->nbps == FAKE_MAX_BPS) return -1;
    f->bps[f->nbps].addr = addr;
    f->bps[f->nbps].owner = *owner;
    f->nbps++;
    *kind = "hw";
    return 0;
}

static void ft_remove_bp(vr_target *t, uint64_t addr, const vr_uuid *owner) { remove_owner(F(t)->bps, &F(t)->nbps, addr, owner); }
static int ft_bp_owners(vr_target *t, uint64_t addr, vr_uuid *out, int max) { return owners_of(F(t)->bps, F(t)->nbps, addr, out, max); }

static const char *ft_wp_problem(vr_target *t, uint64_t addr, int size, vr_access a) {
    return (size == 1 || size == 2 || size == 4 || size == 8) && addr % (uint64_t)size == 0 ? NULL : "unaligned";
}

static int ft_add_wp(vr_target *t, uint64_t addr, int size, vr_access a, const vr_uuid *owner) {
    fake_target *f = F(t);
    if (f->nwps == FAKE_MAX_BPS) return -1;
    f->wps[f->nwps].addr = addr;
    f->wps[f->nwps].owner = *owner;
    f->nwps++;
    return 0;
}

static void ft_remove_wp(vr_target *t, uint64_t addr, int size, vr_access a, const vr_uuid *owner) { remove_owner(F(t)->wps, &F(t)->nwps, addr, owner); }
static int ft_wp_owners(vr_target *t, uint64_t addr, vr_uuid *out, int max) { return owners_of(F(t)->wps, F(t)->nwps, addr, out, max); }

static const vr_target_ops k_fake_ops = {
    .processes = ft_processes, .process = ft_process, .attach = ft_attach, .detach = ft_nop_pid,
    .terminate = ft_terminate, .close = ft_close, .modules = ft_modules, .threads = ft_threads,
    .registers = ft_registers, .stack = ft_stack, .stack_range = ft_stack_range,
    .stack_token = ft_stack_token, .read_memory = ft_read_memory, .describe = NULL,
    .write_memory = ft_write_memory, .set_register = ft_set_register, .suspend = ft_suspend,
    .function_start = NULL, .resume = ft_resume, .stop = ft_stop, .step = ft_step,
    .poll_event = ft_poll_event, .add_breakpoint = ft_add_bp, .remove_breakpoint = ft_remove_bp,
    .breakpoint_owners = ft_bp_owners, .watchpoint_problem = ft_wp_problem,
    .add_watchpoint = ft_add_wp, .remove_watchpoint = ft_remove_wp, .watchpoint_owners = ft_wp_owners,
};

void fake_target_init(fake_target *f) {
    memset(f, 0, sizeof(*f));
    f->base.ops = &k_fake_ops;
}
