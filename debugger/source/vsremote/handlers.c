// SPDX-License-Identifier: GPL-3.0-only
//
// Operation handlers: f(session, op node, message) -> vr_result, one per
// msvsmon operation VS calls (table k_handlers at the end).
// Out-parameter results carry a fill function and a context allocated in the
// message's arena, which lives until the reply has been written.

#include "session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *msg_alloc(vr_msg *m, size_t n) {
    void *p = vr_arena_alloc(&m->arena, n);
    if (p) memset(p, 0, n);
    return p;
}

static vr_result out(void (*fill)(vr_session *, vr_writer *, void *), void *ctx) {
    vr_result r = {VR_RES_OUT, 0, fill, NULL, ctx};
    return r;
}

static int same_uuid(const vr_uuid *a, const vr_uuid *b) { return memcmp(a->b, b->b, 16) == 0; }

// ---- processes and system --------------------------------------------------------------

typedef struct { vr_process *p; int n; } procs_ctx;

static void fill_enum(vr_session *s, vr_writer *w, void *ctx) {
    procs_ctx *pc = (procs_ctx *)ctx;
    for (int i = 0; i < pc->n; i++) {
        vr_process *p = &pc->p[i];
        vr_w_start(w, "Processes");
        vr_w_leaf_int(w, "Id", p->pid);
        vr_w_leaf_int(w, "StartTime", 0);
        vr_w_leaf_int(w, "SessionId", 0);
        vr_w_leaf_str(w, "Name", p->name);
        vr_w_leaf_str(w, "Title", p->title);
        vr_w_null(w, "UserName"); vr_w_null(w, "ClrVersions"); vr_w_null(w, "CommandLine");
        vr_w_null(w, "CurrentDirectory"); vr_w_null(w, "EnvironmentBlock");
        vr_w_leaf_int(w, "IntegrityLevel", 0xFFFFFFFF);
        vr_w_null(w, "PublishedPrograms");
        vr_w_leaf_int(w, "Flags", 4);
        vr_w_leaf_int(w, "ProcessorArchitecture", 9);
        vr_w_end(w, 1);
    }
}

static vr_result h_enum(vr_session *s, vr_node *op, vr_msg *m) {
    procs_ctx *pc = (procs_ctx *)msg_alloc(m, sizeof(procs_ctx));
    if (!pc || !(pc->p = (vr_process *)msg_alloc(m, sizeof(vr_process) * 512))) return vr_status(VR_E_FAIL);
    pc->n = s->target->ops->processes(s->target, pc->p, 512);
    if (pc->n < 0) pc->n = 0;
    return out(fill_enum, pc);
}

typedef struct { vr_process p; int full; } proc_info_ctx;

static void fill_process_info(vr_session *s, vr_writer *w, void *ctx) {
    proc_info_ctx *pc = (proc_info_ctx *)ctx;
    vr_process *p = &pc->p;
    vr_w_start(w, "ProcessInfo");
    vr_w_leaf_int(w, "Id", p->pid);
    vr_w_leaf_int(w, "StartTime", 0);
    if (pc->full) {         // PrepareForDebuggingProcess shape
        vr_w_leaf_int(w, "SessionId", 1);
        vr_w_leaf_str(w, "Name", p->path);
        vr_w_null(w, "Title");
        vr_w_leaf_str(w, "UserName", "root");
        vr_w_null(w, "ClrVersions");
        vr_w_leaf_str(w, "CommandLine", p->path);
        vr_w_null(w, "CurrentDirectory");
        vr_w_null(w, "EnvironmentBlock");
        vr_w_leaf_int(w, "IntegrityLevel", 0x2000);
        vr_w_null(w, "PublishedPrograms");
        vr_w_leaf_int(w, "Flags", 0);
        vr_w_leaf_int(w, "ProcessorArchitecture", 9);
    } else {                // GetRunningProcessInfo shape
        vr_w_leaf_int(w, "SessionId", 0xFFFFFFFF);
        static const char *const nulls[] = {"Name", "Title", "UserName", "ClrVersions", "CommandLine",
                                            "CurrentDirectory", "EnvironmentBlock"};
        for (size_t i = 0; i < sizeof(nulls) / sizeof(nulls[0]); i++) vr_w_null(w, nulls[i]);
        vr_w_leaf_int(w, "IntegrityLevel", 0xFFFFFFFF);
        vr_w_null(w, "PublishedPrograms");
        vr_w_leaf_int(w, "Flags", 0);
        vr_w_leaf_int(w, "ProcessorArchitecture", 0xFFFF);
    }
    vr_w_end(w, 1);
}

static vr_result process_info(vr_session *s, vr_node *op, vr_msg *m, int full) {
    proc_info_ctx *pc = (proc_info_ctx *)msg_alloc(m, sizeof(proc_info_ctx));
    if (!pc) return vr_status(VR_E_FAIL);
    int pid = (int)vr_get_int(vr_find(op, "Id"), 0);
    if (s->target->ops->process(s->target, pid, &pc->p)) {
        pc->p.pid = pid;
        snprintf(pc->p.name, sizeof(pc->p.name), "pid%d", pid);
        snprintf(pc->p.path, sizeof(pc->p.path), "/system/vsh/pid%d", pid);
        snprintf(pc->p.title, sizeof(pc->p.title), "pid%d", pid);
    }
    pc->full = full;
    return out(fill_process_info, pc);
}

static vr_result h_prepare(vr_session *s, vr_node *op, vr_msg *m) { return process_info(s, op, m, 1); }
static vr_result h_running_info(vr_session *s, vr_node *op, vr_msg *m) { return process_info(s, op, m, 0); }

static void fill_sysinfo(vr_session *s, vr_writer *w, void *ctx) {
    vr_w_start(w, "SystemInfo");
    vr_write_system_information(w);
    vr_w_end(w, 1);
}
static vr_result h_sysinfo(vr_session *s, vr_node *op, vr_msg *m) { return out(fill_sysinfo, NULL); }

static void fill_dns(vr_session *s, vr_writer *w, void *ctx) { vr_w_leaf_str(w, "Name", "PS5"); }
static vr_result h_dns(vr_session *s, vr_node *op, vr_msg *m) { return out(fill_dns, NULL); }

static vr_result h_empty_out(vr_session *s, vr_node *op, vr_msg *m) { return out(NULL, NULL); }

// The thread's name (PS5 td_name), or null as msvsmon sends for unnamed threads.
static void fill_thread_name(vr_session *s, vr_writer *w, void *ctx) {
    const char *name = (const char *)ctx;
    if (name && *name) vr_w_leaf_str(w, "Name", name);
    else vr_w_null(w, "Name");
}

static vr_result h_thread_name(vr_session *s, vr_node *op, vr_msg *m) {
    vr_uuid id;
    char *name = NULL;
    int tid = vr_get_uuid(vr_path(op, "Thread", "UniqueId", NULL), &id) ? -1 : vr_thread_tid(s, &id);
    if (tid >= 0 && s->attached) {
        vr_thread *t = (vr_thread *)malloc(sizeof(vr_thread) * VR_MAX_THREADS);
        int n = t ? s->target->ops->threads(s->target, s->proc.pid, t, VR_MAX_THREADS) : 0;
        for (int i = 0; i < n; i++)
            if (t[i].tid == tid && t[i].name[0] && (name = (char *)msg_alloc(m, sizeof(t[i].name))))
                memcpy(name, t[i].name, sizeof(t[i].name));
        free(t);
    }
    return out(fill_thread_name, name);
}

// ---- stack walk -------------------------------------------------------------------------

// CodeView AMD64 register ids in DkmX64FrameRegisters/UnwoundRegisters.
enum { CV_RIP = 33, CV_EFLAGS = 34, CV_RAX = 328, CV_RETURN_ADDRESS_SLOT = 30006 };

static void reg(vr_writer *w, int cv, const void *value, size_t n) {
    vr_w_start(w, "UnwoundRegisters");
    vr_w_leaf_int(w, "Identifier", cv);
    vr_w_leaf_bytes(w, "Value", value, n);
    vr_w_end(w, 1);
}

static void reg_u64(vr_writer *w, int cv, uint64_t v, size_t n) {
    uint8_t b[8];
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(v >> (8 * i));
    reg(w, cv, b, n);
}

// One frame's registers, in real msvsmon's order and sizes.  The top frame
// carries the full context (segments, flags, debug registers, x87/MMX/SSE/AVX
// state); caller frames only RIP, the general registers and the return-address
// slot.
static void write_frame_registers(vr_writer *w, const vr_regs *regs, const vr_frame *f, int top) {
    static const uint8_t zero[16] = {0};
    uint64_t gp[VR_NGP];
    memcpy(gp, f->has_gp ? f->gp : regs->gp, sizeof(gp));
    gp[VR_RSP] = f->rsp;
    int fpu = regs->has_fpu;
    if (top) {
        // FXSAVE keeps an abridged tag byte: bit i set = physical register i not empty.
        uint32_t ftag = fpu ? regs->ftag : 0xFFFF;
        uint8_t abridged = 0, st[8][16];
        for (int i = 0; i < 8; i++) {
            if (((ftag >> (2 * i)) & 3) != 3) abridged |= (uint8_t)(1 << i);
            memset(st[i], 0, 16);
            if (fpu) memcpy(st[i], regs->st[i], 10);
        }
        const uint16_t segs[6] = {regs->es, regs->cs, regs->ss, regs->ds, regs->fs, regs->gs};
        for (int i = 0; i < 6; i++) reg_u64(w, 25 + i, segs[i], 2);
        reg_u64(w, CV_RIP, f->ip, 8);
        reg_u64(w, CV_EFLAGS, regs->rflags, 4);
        static const int drs[] = {90, 91, 92, 93, 96, 97};          // DR0-3, DR6, DR7
        for (int i = 0; i < 6; i++) reg(w, drs[i], zero, 8);
        for (int i = 0; i < 8; i++) reg(w, 128 + i, st[i], 16);      // ST0-7
        reg_u64(w, 136, fpu ? regs->fctrl : 0x27F, 4);              // FCW
        reg_u64(w, 137, fpu ? regs->fstat : 0, 4);                  // FSW
        reg(w, 138, &abridged, 1);                                  // FTW (abridged)
        reg(w, 139, zero, 2);
        reg_u64(w, 140, fpu ? regs->fiseg : 0, 2);                  // x87 last instruction /
        reg(w, 141, zero, 2);
        reg_u64(w, 142, fpu ? regs->foseg : 0, 2);                  // operand selectors
        reg_u64(w, 144, fpu ? regs->fioff : 0, 4);                  // and offsets
        reg_u64(w, 145, fpu ? regs->fooff : 0, 4);
        for (int i = 0; i < 8; i++) reg(w, 146 + i, st[i], 16);      // MM0-7 (alias ST)
        for (int i = 0; i < 8; i++) reg(w, 154 + i, fpu ? regs->xmm[i] : zero, 16);   // XMM0-7
        reg_u64(w, 211, fpu ? regs->mxcsr : 0x1F80, 4);             // MXCSR
        for (int i = 0; i < 8; i++) reg(w, 252 + i, fpu ? regs->xmm[8 + i] : zero, 16);  // XMM8-15
    } else {
        reg_u64(w, CV_RIP, f->ip, 8);
    }
    for (int i = 0; i < VR_NGP; i++) reg_u64(w, CV_RAX + i, gp[i], 8);
    if (top) {
        for (int i = 0; i < 16; i++) reg(w, 384 + i, fpu ? regs->ymmh[i] : zero, 16);  // YMM0H-15H
        for (int i = 688; i < 692; i++) reg(w, i, zero, 16);
        reg(w, 692, zero, 8);
        reg(w, 693, zero, 8);
    }
    reg_u64(w, CV_RETURN_ADDRESS_SLOT, f->rsp + f->size - 8, 8);
}

static void write_frame(vr_session *s, vr_writer *w, const vr_walk *walk, const vr_frame *f,
                        const vr_regs *regs, int top) {
    vr_w_start(w, "Frames");
    vr_write_thread_ref(s, w, &walk->thread);
    vr_w_start(w, "InstructionAddress");
    vr_w_start(w, "DkmNativeInstructionAddress");
    vr_write_native_address(s, w, f->ip);
    vr_w_end(w, 2);
    vr_w_leaf_u64(w, "FrameBase", f->rsp + f->size);
    vr_w_leaf_u64(w, "FrameSize", f->size);
    vr_w_leaf_int(w, "Flags", top ? 0x201 : 0x200);
    // VS shows a frame's Description as its name ("module!description").
    char desc[256];
    if (s->target->ops->describe && s->target->ops->describe(s->target, s->proc.pid, f->ip, desc, sizeof(desc)))
        vr_w_leaf_str(w, "Description", desc);
    else
        vr_w_null(w, "Description");
    vr_w_start(w, "Registers");
    vr_w_start(w, "DkmX64FrameRegisters");
    write_frame_registers(w, regs, f, top);
    vr_w_leaf_u64(w, "Rip", f->ip);
    vr_w_leaf_u64(w, "Rsp", f->rsp);
    vr_w_end(w, 2);
    vr_w_null(w, "Annotations");
    uint8_t id[16];
    vr_random_bytes(id, 16);
    vr_w_leaf_uuid(w, "UniqueId", id);
    vr_w_end(w, 1);
}

// 64 opaque bytes per (prefix, token): VS only compares and sends them back.
static void stack_digest(const char *prefix, const uint8_t *token, size_t n, uint8_t out[64]) {
    for (int k = 0; k < 8; k++) {
        uint64_t h = 1469598103934665603ULL ^ (uint64_t)(k * 0x9E3779B97F4A7C15ULL);
        for (const char *p = prefix; *p; p++) h = (h ^ (uint8_t)*p) * 1099511628211ULL;
        for (size_t i = 0; i < n; i++) h = (h ^ token[i]) * 1099511628211ULL;
        memcpy(out + 8 * k, &h, 8);
    }
}

static void stack_hash(vr_session *s, int tid, vr_walk *into) {
    uint8_t token[512];
    size_t n = s->target->ops->stack_token(s->target, s->proc.pid, tid, token, sizeof(token));
    s->target->ops->stack_range(s->target, s->proc.pid, tid, &into->stack_base, &into->stack_limit);
    stack_digest("registers:", token, n, into->reg_hash);
    stack_digest("memory:", token, n, into->mem_hash);
}

static void write_thread_and_hash(vr_session *s, vr_writer *w, const vr_walk *walk) {
    vr_write_thread_ref(s, w, &walk->thread);
    vr_w_start(w, "StackMemoryRange");
    vr_w_leaf_u64(w, "StackBase", walk->stack_base);
    vr_w_leaf_u64(w, "StackLimit", walk->stack_limit);
    vr_w_end(w, 1);
    const char *names[2] = {"RegisterHash", "MemoryHash"};
    const uint8_t *digests[2] = {walk->reg_hash, walk->mem_hash};
    for (int i = 0; i < 2; i++) {
        vr_w_start(w, names[i]);
        vr_w_leaf_str(w, "Algorithm", "SHA512");
        vr_w_leaf_bytes(w, "Bytes", digests[i], 64);
        vr_w_end(w, 1);
    }
}

typedef struct {
    int     walk;           // index into s->walks
    int     first, count, valid;
    vr_regs regs;
} walk_ctx;

// The DkmStackWalkContext real msvsmon creates for a walk (header NewObjects).
static void new_walk_context(vr_session *s, vr_writer *w, void *ctx) {
    walk_ctx *wc = (walk_ctx *)ctx;
    vr_walk *walk = &s->walks[wc->walk];
    vr_w_start(w, "DkmStackWalkContext");
    vr_write_thread_ref(s, w, &walk->thread);
    vr_w_null(w, "ThreadContext");
    vr_w_leaf_uuid(w, "UniqueId", walk->ctx_id.b);
    vr_w_leaf_u64(w, "TopStackPointer", walk->nframes ? walk->frames[0].rsp : 0);
    vr_w_leaf_int(w, "Flags", 3);
    vr_w_end(w, 1);
}

static void fill_walk(vr_session *s, vr_writer *w, void *ctx) {
    walk_ctx *wc = (walk_ctx *)ctx;
    vr_walk *walk = &s->walks[wc->walk];
    for (int i = 0; i < wc->count; i++)
        write_frame(s, w, walk, &walk->frames[wc->first + i], &wc->regs, wc->first + i == 0);
    vr_w_leaf_bool(w, "EndOfStack", walk->pos >= walk->nframes);
    vr_w_start(w, "ActualStackHash");
    write_thread_and_hash(s, w, walk);
    vr_w_end(w, 1);
    vr_w_start(w, "ActualStackWalkContext");
    vr_write_thread_ref(s, w, &walk->thread);
    vr_w_leaf_uuid(w, "UniqueId", walk->ctx_id.b);
    vr_w_end(w, 1);
    vr_w_leaf_bool(w, "IsCacheValid", wc->valid);
}

static int next_walk_slot;

// Target stack, cut at the first frame outside a known module.
// TODO: real msvsmon's shape for such frames is not captured yet.
static void unwind(vr_session *s, vr_walk *walk) {
    walk->frames = (vr_frame *)malloc(sizeof(vr_frame) * VR_MAX_FRAMES);
    int n = walk->frames ? s->target->ops->stack(s->target, s->proc.pid, walk->tid, walk->frames, VR_MAX_FRAMES) : 0;
    walk->nframes = 0;
    for (int i = 0; i < n; i++) {
        if (!vr_module_for(s, walk->frames[i].ip, NULL, NULL)) {
            vr_log("  [TODO] frame ip=%#llx is outside every module; stack cut there",
                   (unsigned long long)walk->frames[i].ip);
            break;
        }
        walk->nframes++;
    }
}

// Return the next frames of a thread's stack.  VS opens a walk with a context
// it created; the reply names the server's own context and a stack hash.  VS
// continues on that context, sending the hash back as CachedHash: if the stack
// is unchanged the walk resumes (IsCacheValid true), else it restarts.
static vr_result h_stack_walk(vr_session *s, vr_node *op, vr_msg *m) {
    vr_node *ctx = vr_find(op, "StackWalkContext");
    vr_uuid thread, ctx_id;
    if (!s->attached || vr_get_uuid(vr_path(ctx, "Thread", "UniqueId", NULL), &thread))
        return vr_status(VR_E_FAIL);
    int tid = vr_thread_tid(s, &thread);
    if (tid < 0) return vr_status(VR_E_FAIL);
    walk_ctx *wc = (walk_ctx *)msg_alloc(m, sizeof(walk_ctx));
    if (!wc) return vr_status(VR_E_FAIL);

    vr_walk current = {0};
    current.tid = tid;
    stack_hash(s, tid, &current);
    int idx = -1;
    if (!vr_get_uuid(vr_find(ctx, "UniqueId"), &ctx_id))
        for (int i = 0; i < VR_MAX_WALKS && idx < 0; i++)
            if (s->walks[i].used && same_uuid(&s->walks[i].ctx_id, &ctx_id)) idx = i;
    int valid = vr_find(op, "CachedHash") && idx >= 0
                && s->walks[idx].stack_base == current.stack_base && s->walks[idx].stack_limit == current.stack_limit
                && !memcmp(s->walks[idx].reg_hash, current.reg_hash, 64)
                && !memcmp(s->walks[idx].mem_hash, current.mem_hash, 64);
    vr_result r = out(fill_walk, wc);
    if (!valid) {
        // New walk, or the stack changed: walk from the top on a fresh server
        // context, announced to VS as a new DkmStackWalkContext.
        idx = next_walk_slot;
        next_walk_slot = (next_walk_slot + 1) % VR_MAX_WALKS;
        vr_walk *walk = &s->walks[idx];
        free(walk->frames);
        *walk = current;
        walk->used = 1;
        walk->thread = thread;
        vr_random_bytes(walk->ctx_id.b, 16);
        unwind(s, walk);
        r.new_object = new_walk_context;
    }
    vr_walk *walk = &s->walks[idx];
    int64_t hint = vr_get_int(vr_find(op, valid ? "RequestSizeHintIfCacheIsValid"
                                                : "RequestSizeHintIfCacheIsInvalid"), 10);
    if (hint < 0) hint = 0;
    wc->walk = idx;
    wc->valid = valid;
    wc->first = walk->pos;
    wc->count = walk->nframes - walk->pos < hint ? walk->nframes - walk->pos : (int)hint;
    walk->pos += wc->count;
    if (s->target->ops->registers(s->target, s->proc.pid, tid, &wc->regs)) memset(&wc->regs, 0, sizeof(wc->regs));
    return r;
}

// ---- memory and misc --------------------------------------------------------------------

typedef struct { uint8_t *data; size_t n; } buf_ctx;

static void fill_buffer(vr_session *s, vr_writer *w, void *ctx) {
    buf_ctx *bc = (buf_ctx *)ctx;
    vr_w_leaf_bytes(w, "Buffer", bc->data, bc->n);
}

static vr_result h_read_memory(vr_session *s, vr_node *op, vr_msg *m) {
    if (!s->attached) return vr_status(VR_E_FAIL);
    uint64_t addr = vr_get_u64(vr_find(op, "Address"), 0);
    int64_t size = vr_get_int(vr_find(op, "Size"), 0);
    if (size < 0 || size > (16 << 20)) return vr_status(VR_E_FAIL);
    buf_ctx *bc = (buf_ctx *)msg_alloc(m, sizeof(buf_ctx));
    if (!bc || !(bc->data = (uint8_t *)vr_arena_alloc(&m->arena, (size_t)size + 1))) return vr_status(VR_E_FAIL);
    bc->n = (size_t)size;
    if (s->target->ops->read_memory(s->target, s->proc.pid, addr, bc->data, bc->n)) return vr_status(VR_E_PARTIAL_COPY);
    return out(fill_buffer, bc);
}

static void fill_winrt(vr_session *s, vr_writer *w, void *ctx) { vr_w_leaf_int(w, "WinRTErrorInfo", 0); }
static vr_result h_winrt_error(vr_session *s, vr_node *op, vr_msg *m) { return out(fill_winrt, NULL); }
static vr_result h_managed_thread(vr_session *s, vr_node *op, vr_msg *m) { return vr_status(VR_E_NOT_MANAGED_THREAD); }
static vr_result h_thread_display(vr_session *s, vr_node *op, vr_msg *m) { return vr_status(VR_E_NO_DISPLAY_PROPERTIES); }
static vr_result h_ok(vr_session *s, vr_node *op, vr_msg *m) { return vr_status(VR_S_OK); }
static vr_result h_notimpl(vr_session *s, vr_node *op, vr_msg *m) { return vr_status(VR_E_NOTIMPL); }

// VS's Diagnostic Tools deploy a Windows collector (a PE image) and read back a
// .diagsession report through these.  Meaningless on a PS5: refused, and VS
// carries on without them.
static vr_result h_no_deployment(vr_session *s, vr_node *op, vr_msg *m) {
    vr_log("  [INFO] %s: file deployment is not supported -> E_NOTIMPL", op->name);
    return vr_status(VR_E_NOTIMPL);
}

static vr_result h_wait_init(vr_session *s, vr_node *op, vr_msg *m) {
    if (s->debugger_initialized) return vr_status(VR_S_OK);
    vr_result r = {VR_RES_DEFER, 0, 0, 0, 0};
    return r;
}

static vr_result h_set_init(vr_session *s, vr_node *op, vr_msg *m) {
    s->debugger_initialized = 1;
    s->complete_deferred_after_reply = 1;         // the waiter is answered after this reply
    return vr_status(VR_S_OK);
}

static void fill_counters(vr_session *s, vr_writer *w, void *ctx) {
    vr_w_start(w, "Counters");
    vr_w_leaf_int(w, "StartStopCounter", 1);
    vr_w_leaf_int(w, "SystemTime", 1);
    static const char *const zeros[] = {"UserTime", "KernelTime", "RuntimeOverhead", "OSOverhead", "TotalOverhead"};
    for (size_t i = 0; i < sizeof(zeros) / sizeof(zeros[0]); i++) vr_w_leaf_int(w, zeros[i], 0);
    vr_w_leaf_int(w, "Id", (int64_t)vr_time_100ns());
    vr_w_end(w, 1);
}
static vr_result h_perf_counters(vr_session *s, vr_node *op, vr_msg *m) { return out(fill_counters, NULL); }

// ---- attach, run control ----------------------------------------------------------------

static void fill_attach(vr_session *s, vr_writer *w, void *ctx) { vr_w_leaf_uuid(w, "Process", s->proc_uuid.b); }

static vr_result h_attach(vr_session *s, vr_node *op, vr_msg *m) {
    vr_node *req = vr_find(op, "Request");
    int pid = (int)vr_get_int(vr_find(req, "ProcessId"), -1);
    if (s->target->ops->attach(s->target, pid)) {
        vr_log("  [ERR] attach to pid %d failed", pid);
        return vr_status(VR_E_FAIL);
    }
    if (s->target->ops->process(s->target, pid, &s->proc)) {
        memset(&s->proc, 0, sizeof(s->proc));
        s->proc.pid = pid;
    }
    if (vr_get_uuid(vr_find(req, "UniqueProcessId"), &s->proc_uuid))     // VS chooses the id
        vr_random_bytes(s->proc_uuid.b, 16);
    s->attached = 1;
    vr_log("  [STATE] attaching to pid %d (%s)", pid, s->proc.name);
    vr_callback(s, "IDkmClientUIDispatcherService_GetClientUI", NULL, NULL, 0);
    vr_cb_process_create(s);
    vr_add_job(s, vr_job_post_attach, 0);
    return out(fill_attach, NULL);
}

static vr_result h_async_break(vr_session *s, vr_node *op, vr_msg *m) {
    if (s->attached) s->target->ops->stop(s->target, s->proc.pid);   // the stop event follows
    return vr_status(VR_S_OK);
}

static vr_result h_continue(vr_session *s, vr_node *op, vr_msg *m) {
    if (!s->attached) return vr_status(VR_E_FAIL);
    if (vr_get_bool(vr_find(op, "ClearStepState"), 0) && s->step.active) vr_cancel_step(s);
    vr_node *new_stepper = vr_find(op, "NewStepper");
    if (new_stepper) {
        vr_uuid sid, thread;
        const vr_vsobj *stepper = vr_get_uuid(vr_find(new_stepper, "UniqueId"), &sid) ? NULL : vr_find_vsobj(s, &sid);
        int tid = vr_get_uuid(vr_path(op, "Thread", "UniqueId", NULL), &thread) ? -1 : vr_thread_tid(s, &thread);
        if (!stepper || stepper->type != VR_OBJ_STEPPER || tid < 0) {
            vr_log("  [ERR] step request for an unknown stepper or thread");
            return vr_status(VR_E_FAIL);
        }
        vr_start_step(s, stepper, tid);
        return vr_status(VR_S_OK);
    }
    vr_log("  [STATE] continue");
    s->target->ops->resume(s->target, s->proc.pid);
    return vr_status(VR_S_OK);
}

static vr_access access_of(int a) {          // DkmRuntimeHardwareDataBreakpoint.Access
    return a == 2 ? VR_ACCESS_READ : a == 3 ? VR_ACCESS_ANY : VR_ACCESS_WRITE;   // 1 = "When changes"
}

static const vr_vsobj *op_breakpoint(vr_session *s, vr_node *op, vr_uuid *id) {
    if (vr_get_uuid(vr_path(op, "RuntimeBreakpoint", "UniqueId", NULL), id)) return NULL;
    return vr_find_vsobj(s, id);
}

// Can this breakpoint be set?  Data breakpoints need a free, suitable debug
// register; code breakpoints can always be set.
static vr_result h_test_breakpoint(vr_session *s, vr_node *op, vr_msg *m) {
    vr_uuid id;
    const vr_vsobj *bp = op_breakpoint(s, op, &id);
    if (bp && bp->type == VR_OBJ_DATA_BP) {
        const char *problem = s->target->ops->watchpoint_problem(s->target, bp->address, bp->size, access_of(bp->access));
        if (problem) {
            vr_log("  [STATE] data breakpoint at %#llx cannot be set: %s", (unsigned long long)bp->address, problem);
            return vr_status(VR_E_FAIL);
        }
    }
    return vr_status(VR_S_OK);
}

static void remember_bp(vr_session *s, const vr_uuid *id, uint64_t addr, int size, int access, int data) {
    if (s->nbps == VR_MAX_BPS) return;
    s->bps[s->nbps].id = *id;
    s->bps[s->nbps].addr = addr;
    s->bps[s->nbps].size = size;
    s->bps[s->nbps].access = access;
    s->bps[s->nbps].data = data;
    s->nbps++;
}

static vr_result h_enable_breakpoint(vr_session *s, vr_node *op, vr_msg *m) {
    vr_uuid id;
    const vr_vsobj *bp = op_breakpoint(s, op, &id);
    if (bp && bp->type == VR_OBJ_DATA_BP) {
        if (s->target->ops->add_watchpoint(s->target, bp->address, bp->size, access_of(bp->access), &id)) {
            vr_log("  [ERR] data breakpoint at %#llx not set", (unsigned long long)bp->address);
            return vr_status(VR_E_FAIL);
        }
        remember_bp(s, &id, bp->address, bp->size, bp->access, 1);
        vr_log("  [STATE] data breakpoint: access %d, %d bytes at %#llx", bp->access, bp->size,
               (unsigned long long)bp->address);
        return vr_status(VR_S_OK);
    }
    if (!bp || bp->type != VR_OBJ_INSTR_BP) {
        vr_log("  [TODO] enable of an unknown breakpoint object");
        return vr_status(VR_E_NOTIMPL);
    }
    const char *kind = "?";
    if (s->target->ops->add_breakpoint(s->target, bp->address, &id, &kind)) {
        vr_log("  [ERR] breakpoint at %#llx not set", (unsigned long long)bp->address);
        return vr_status(VR_E_FAIL);
    }
    remember_bp(s, &id, bp->address, 0, 0, 0);
    vr_log("  [STATE] %s breakpoint at %#llx", kind, (unsigned long long)bp->address);
    return vr_status(VR_S_OK);
}

static vr_result h_disable_breakpoint(vr_session *s, vr_node *op, vr_msg *m) {
    vr_uuid id;
    if (vr_get_uuid(vr_path(op, "RuntimeBreakpoint", "UniqueId", NULL), &id)) return vr_status(VR_S_OK);
    for (int i = 0; i < s->nbps; i++) {
        if (!same_uuid(&s->bps[i].id, &id)) continue;
        if (s->bps[i].data)
            s->target->ops->remove_watchpoint(s->target, s->bps[i].addr, s->bps[i].size, access_of(s->bps[i].access), &id);
        else
            s->target->ops->remove_breakpoint(s->target, s->bps[i].addr, &id);
        vr_log("  [STATE] %s at %#llx removed", s->bps[i].data ? "data breakpoint" : "breakpoint",
               (unsigned long long)s->bps[i].addr);
        s->bps[i] = s->bps[--s->nbps];
        break;
    }
    return vr_status(VR_S_OK);
}

static vr_result h_detach(vr_session *s, vr_node *op, vr_msg *m) {
    vr_log("  [STATE] detach");
    if (s->attached) {
        s->target->ops->detach(s->target, s->proc.pid);
        vr_add_job(s, vr_job_process_gone, 0);
    }
    return vr_status(VR_S_OK);
}

static vr_result h_terminate(vr_session *s, vr_node *op, vr_msg *m) {
    vr_log("  [STATE] terminate");
    if (s->attached) {
        int code = (int)vr_get_int(vr_find(op, "ExitCode"), -1);
        s->target->ops->terminate(s->target, s->proc.pid, code);
        vr_add_job(s, vr_job_process_gone, code);
    }
    return vr_status(VR_S_OK);
}

static vr_result h_terminate_running(vr_session *s, vr_node *op, vr_msg *m) {
    s->target->ops->terminate(s->target, (int)vr_get_int(vr_find(op, "Id"), -1),
                              (int)vr_get_int(vr_find(op, "ExitCode"), -1));
    return vr_status(VR_S_OK);
}

// ---- ExecuteQuery: VS's compiled inspection IL -----------------------------------------
//
// VS compiles expressions it needs evaluated monitor-side (a data breakpoint's
// address, a register in Watch) into a small stack program.  Seen so far:
// PushConstant, RegisterRead (from the frame registers sent with the query),
// Convert and ReturnTop; each ReturnTop yields one Results entry naming the
// instruction that produced the value (SourceId).

typedef struct { vr_uuid source; uint8_t bytes[16]; size_t n; } il_value;
typedef struct { il_value results[8]; int nresults; } il_ctx;

// DkmILConvert type codes 0..7: Int8, UInt8, Int16, UInt16, Int32, UInt32, Int64, UInt64.
static int il_type(int64_t t, size_t *size, int *is_signed) {
    if (t < 0 || t > 7) return 0;
    *size = (size_t)1 << (t / 2);
    *is_signed = (t % 2) == 0;
    return 1;
}

// CodeView sub-registers: id -> (full register id, byte offset, size).
static int cv_subreg(int64_t id, int *full, size_t *off, size_t *size) {
    static const int rcdb[4] = {328, 330, 331, 329};                    // RAX RCX RDX RBX
    static const int all8[8] = {328, 330, 331, 329, 335, 334, 332, 333}; // RAX RCX RDX RBX RSP RBP RSI RDI
    if (id >= 1 && id <= 4) { *full = rcdb[id - 1]; *off = 0; *size = 1; return 1; }     // AL CL DL BL
    if (id >= 5 && id <= 8) { *full = rcdb[id - 5]; *off = 1; *size = 1; return 1; }     // AH CH DH BH
    if (id >= 9 && id <= 16) { *full = all8[id - 9]; *off = 0; *size = 2; return 1; }    // AX .. DI
    if (id >= 17 && id <= 24) { *full = all8[id - 17]; *off = 0; *size = 4; return 1; }  // EAX .. EDI
    return 0;
}

static vr_node *frame_register(vr_node *frame_regs, int64_t id) {
    for (vr_node *r = frame_regs ? frame_regs->child : NULL; r; r = r->next)
        if (strcmp(r->name, "UnwoundRegisters") == 0 && vr_get_int(vr_find(r, "Identifier"), -1) == id)
            return vr_find(r, "Value");
    return NULL;
}

static void fill_query(vr_session *s, vr_writer *w, void *ctx) {
    il_ctx *ic = (il_ctx *)ctx;
    for (int i = 0; i < ic->nresults; i++) {
        vr_w_start(w, "Results");
        vr_w_leaf_uuid(w, "SourceId", ic->results[i].source.b);
        vr_w_leaf_bytes(w, "ResultBytes", ic->results[i].bytes, ic->results[i].n);
        vr_w_leaf_bool(w, "IsPseudoAddress", 0);
        vr_w_null(w, "DereferencedBytes");
        vr_w_leaf_int(w, "BackingRegisterId", 0);
        vr_w_leaf_int(w, "BackingRegisterByteOffset", 0);
        vr_w_end(w, 1);
    }
    vr_w_leaf_int(w, "FailureReason", 0);
}

static vr_result h_execute_query(vr_session *s, vr_node *op, vr_msg *m) {
    vr_node *query = vr_path(op, "Query", "DkmCompiledILInspectionQuery", NULL);
    if (!query) {
        vr_log("  [TODO] ExecuteQuery with a query other than DkmCompiledILInspectionQuery");
        return vr_status(VR_E_NOTIMPL);
    }
    vr_node *frame_regs = vr_path(op, "ILContext", "StackFrame", "Registers", "DkmX64FrameRegisters", NULL);
    il_ctx *ic = (il_ctx *)msg_alloc(m, sizeof(il_ctx));
    il_value stack[16];
    int sp = 0;
    if (!ic) return vr_status(VR_E_FAIL);
    for (vr_node *group = query->child; group; group = group->next) {
        if (strcmp(group->name, "Instructions") != 0) continue;
        for (vr_node *ins = group->child; ins; ins = ins->next) {
            vr_uuid uid;
            memset(&uid, 0, sizeof(uid));
            vr_get_uuid(vr_find(ins, "UniqueId"), &uid);
            if (strcmp(ins->name, "DkmILPushConstant") == 0) {
                vr_node *v = vr_find(ins, "Value");
                if (sp == 16 || !v || v->value.len > 16) goto unsupported;
                stack[sp].source = uid;
                stack[sp].n = v->value.len;
                memcpy(stack[sp].bytes, v->value.data, v->value.len);
                sp++;
            } else if (strcmp(ins->name, "DkmILRegisterRead") == 0) {
                int64_t id = vr_get_int(vr_find(ins, "RegisterId"), -1);
                vr_node *v = frame_register(frame_regs, id);
                int full;
                size_t off = 0, size = 0;
                if (!v && cv_subreg(id, &full, &off, &size)) v = frame_register(frame_regs, full);
                else if (v) size = v->value.len;
                if (sp == 16 || !v || off + size > v->value.len || size > 16) {
                    vr_log("  [TODO] ExecuteQuery: register %lld not in the frame's registers", (long long)id);
                    return vr_status(VR_E_NOTIMPL);
                }
                stack[sp].source = uid;
                stack[sp].n = size;
                memcpy(stack[sp].bytes, v->value.data + off, size);
                sp++;
            } else if (strcmp(ins->name, "DkmILConvert") == 0) {
                size_t ssize, dsize;
                int ssigned, dsigned;
                if (!sp || !il_type(vr_get_int(vr_find(ins, "OriginalType"), -1), &ssize, &ssigned)
                    || !il_type(vr_get_int(vr_find(ins, "TargetType"), -1), &dsize, &dsigned))
                    goto unsupported;
                il_value *top = &stack[sp - 1];
                uint64_t v = 0;
                for (size_t i = 0; i < ssize; i++) v |= (uint64_t)(i < top->n ? top->bytes[i] : 0) << (8 * i);
                if (ssigned && ssize < 8 && (v >> (8 * ssize - 1)) & 1) v |= ~0ULL << (8 * ssize);
                top->source = uid;
                top->n = dsize;
                memset(top->bytes, 0, sizeof(top->bytes));
                for (size_t i = 0; i < dsize; i++) top->bytes[i] = (uint8_t)(v >> (8 * i));
            } else if (strcmp(ins->name, "DkmILReturnTop") == 0) {
                if (!sp || ic->nresults == 8) goto unsupported;
                ic->results[ic->nresults++] = stack[sp - 1];
            } else {
                vr_log("  [TODO] ExecuteQuery: IL instruction %s -> E_NOTIMPL", ins->name);
                return vr_status(VR_E_NOTIMPL);
            }
        }
    }
    return out(fill_query, ic);
unsupported:
    vr_log("  [TODO] ExecuteQuery: unsupported IL program -> E_NOTIMPL");
    return vr_status(VR_E_NOTIMPL);
}

// ---- table ------------------------------------------------------------------------------

static const struct { const char *name; vr_handler fn; } k_handlers[] = {
    {"IDkmRunningProcessInfoProvider_EnumRunningProcesses", h_enum},
    {"IDkmRunningProcessInfoProvider_PrepareForDebuggingProcess", h_prepare},
    {"IDkmRunningProcessInfoProvider_GetRunningProcessInfo", h_running_info},
    {"IDkmRunningProcessInfoProvider_GetSystemInformation", h_sysinfo},
    {"IDkmRunningProcessInfoProvider_TerminateRunningProcess", h_terminate_running},
    {"IDkmMonitorDeploymentAgent_GetDNSName", h_dns},
    {"IDkmCustomMessageForwardReceiver_SendLower", h_empty_out},
    {"IDkmThreadSynchronizationObjectsProvider_GetSynchronizationObjects", h_empty_out},
    {"IDkmTopFrameReturnValueProvider1714_GetTopFrameReturnValue1714", h_empty_out},
    {"IDkmLaunchTimeTelemetryService160_GetLaunchCompleteMonitorTelemetryProperties", h_empty_out},
    {"IDkmNativeExportTableDecoder_FindExportName", h_empty_out},   // no export (msvsmon, for 'qword')
    {"IDkmThreadNameQuery_GetThreadName", h_thread_name},
    {"IDkmMergedMonitorStackWalk164_RuntimeWalkNextFramesAndCheckCache164", h_stack_walk},
    {"IDkmMemoryOperation_ReadMemory", h_read_memory},
    {"IDkmThreadCurrentWinRtExceptionQuery_GetThreadCurrentWinRtErrorInfo", h_winrt_error},
    {"IDkmManagedThreadProperties_GetManagedThreadProperties", h_managed_thread},
    {"IDkmThreadDisplayPropertiesQuery_GetThreadDisplayProperties", h_thread_display},
    {"IDkmCausalityMonitor_OnAttachToProcess", h_ok},
    {"IDkmExceptionManager_AddExceptionTrigger", h_ok},
    {"IDkmExceptionManager_RemoveExceptionTrigger", h_ok},
    {"DkmEngineSettings_SetDotnetVisualizerExtensionInfos", h_ok},
    {"DkmEngineSettings_SetAllowOutOfProcessSymbolLoading", h_ok},
    {"DkmEngineSettings_SetIsAutomaticDecompilationEnabled", h_ok},
    {"DkmEngineSettings_SetIsFastEvaluateAllowed", h_ok},
    {"DkmEngineSettings_SetStepOverPropertiesAndOperatorsEnabled", h_ok},
    {"DkmEngineSettings_SetSuppressOptimizationsEnabled", h_ok},
    {"DkmEngineSettings_SetSymbolPaths", h_ok},
    {"DkmNativeEESettings_SetNatvisComplexityLimit", h_ok},
    {"IDkmTransportDispatcherService_FlushClosedObjectQueue", h_ok},
    {"IDkmAppPackageDebugCleanup_SyncAppPackageDebuggingCleanup", h_ok},
    {"IDkmPerformanceMeasurementDispatcherService_ResetPerformanceCounters", h_ok},
    {"IDkmCausalityMonitor_OnDetachFromProcess", h_ok},
    {"IDkmBeforeStopDebuggingNotification_BeforeStopDebugging", h_ok},
    {"IDkmProcessDebuggerInitializeWaiter_WaitForDebuggerInitialize", h_wait_init},
    {"IDkmProcessDebuggerInitializeWaiter_SetDebuggerInitialized", h_set_init},
    {"IDkmStartDebuggingOperations_AttachToProcess", h_attach},
    {"IDkmAsyncBreak_AsyncBreak", h_async_break},
    {"IDkmStoppingEventManagerDispatcherService_MonitorContinueExecution", h_continue},
    {"IDkmRuntimeMonitorBreakpointHandler_TestRuntimeBreakpoint", h_test_breakpoint},
    {"IDkmRuntimeMonitorBreakpointHandler_EnableRuntimeBreakpoint", h_enable_breakpoint},
    {"IDkmRuntimeMonitorBreakpointHandler_DisableRuntimeBreakpoint", h_disable_breakpoint},
    {"IDkmCompiledInspectionQueryProcessor_ExecuteQuery", h_execute_query},
    {"IDkmPerformanceMeasurement140_QueryPerformanceCounters", h_perf_counters},
    {"IDkmDebuggerOverheadService167_GetDebuggerOverhead", h_notimpl},   // real msvsmon: E_NOTIMPL too
    {"IDkmMonitorDeploymentAgent_WriteFirst", h_no_deployment},
    {"IDkmMonitorDeploymentAgent_WriteNext", h_no_deployment},
    {"IDkmMonitorDeploymentAgent_ReadFirst", h_no_deployment},
    {"IDkmMonitorDeploymentAgent_ReadNext", h_no_deployment},
    {"IDkmMonitorDeploymentAgent_DeleteFile", h_no_deployment},
    {"IDkmStopDebuggingOperations_Detach", h_detach},
    {"IDkmStopDebuggingOperations_Terminate", h_terminate},
};

vr_handler vr_find_handler(const char *op_name) {
    for (size_t i = 0; i < sizeof(k_handlers) / sizeof(k_handlers[0]); i++)
        if (strcmp(k_handlers[i].name, op_name) == 0) return k_handlers[i].fn;
    return NULL;
}
