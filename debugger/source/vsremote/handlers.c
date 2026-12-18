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
    vr_write_instruction_address(s, w, f->ip);
    vr_w_end(w, 1);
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
    for (int i = 0; top && i < s->nthreads; i++)
        if (s->threads[i].tid == walk->tid) {
            s->threads[i].top_ip = f->ip;
            s->threads[i].top_base = f->rsp + f->size;
        }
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

// What a walk's reply needs, copied when the operation runs: replies are
// written after the whole batch, and later walks in it may reuse the walk's
// slot in s->walks.
typedef struct {
    vr_walk   walk;         // the walk's thread, context and stack hash (frames: NULL)
    vr_frame *frames;       // frames [first, first + count), in the message's arena
    int       first, count, valid, end;
    uint64_t  top_sp;
    vr_regs   regs;
} walk_ctx;

// The DkmStackWalkContext real msvsmon creates for a walk (header NewObjects).
static void new_walk_context(vr_session *s, vr_writer *w, void *ctx) {
    walk_ctx *wc = (walk_ctx *)ctx;
    vr_w_start(w, "DkmStackWalkContext");
    vr_write_thread_ref(s, w, &wc->walk.thread);
    vr_w_null(w, "ThreadContext");
    vr_w_leaf_uuid(w, "UniqueId", wc->walk.ctx_id.b);
    vr_w_leaf_u64(w, "TopStackPointer", wc->top_sp);
    vr_w_leaf_int(w, "Flags", 3);
    vr_w_end(w, 1);
}

static void fill_walk(vr_session *s, vr_writer *w, void *ctx) {
    walk_ctx *wc = (walk_ctx *)ctx;
    const vr_walk *walk = &wc->walk;
    for (int i = 0; i < wc->count; i++)
        write_frame(s, w, walk, &wc->frames[i], &wc->regs, wc->first + i == 0);
    vr_w_leaf_bool(w, "EndOfStack", wc->end);
    vr_w_start(w, "ActualStackHash");
    write_thread_and_hash(s, w, walk);
    vr_w_end(w, 1);
    vr_w_start(w, "ActualStackWalkContext");
    vr_write_thread_ref(s, w, &walk->thread);
    vr_w_leaf_uuid(w, "UniqueId", walk->ctx_id.b);
    vr_w_end(w, 1);
    vr_w_leaf_bool(w, "IsCacheValid", wc->valid);
}

// Target stack.  A top frame outside every module (a jump through a bad
// pointer) is kept, as msvsmon shows it; deeper ones end the walk.
static void unwind(vr_session *s, vr_walk *walk) {
    walk->frames = (vr_frame *)malloc(sizeof(vr_frame) * VR_MAX_FRAMES);
    int n = walk->frames ? s->target->ops->stack(s->target, s->proc.pid, walk->tid, walk->frames, VR_MAX_FRAMES) : 0;
    walk->nframes = 0;
    for (int i = 0; i < n; i++) {
        if (i > 0 && !vr_module_for(s, walk->frames[i].ip, NULL, NULL)) break;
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
        idx = s->next_walk_slot;
        s->next_walk_slot = (s->next_walk_slot + 1) % VR_MAX_WALKS;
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
    wc->valid = valid;
    wc->first = walk->pos;
    wc->count = walk->nframes - walk->pos < hint ? walk->nframes - walk->pos : (int)hint;
    walk->pos += wc->count;
    wc->end = walk->pos >= walk->nframes;
    wc->top_sp = walk->nframes ? walk->frames[0].rsp : 0;
    wc->walk = *walk;
    wc->walk.frames = NULL;
    if (wc->count && !(wc->frames = (vr_frame *)msg_alloc(m, sizeof(vr_frame) * (size_t)wc->count)))
        return vr_status(VR_E_FAIL);
    if (wc->count) memcpy(wc->frames, walk->frames + wc->first, sizeof(vr_frame) * (size_t)wc->count);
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
    if (size < 0 || size > (int64_t)VR_MAX_READ) return vr_status(VR_E_FAIL);
    // The buffer lives in the message's arena, whose limit (VR_MAX_MSG_ARENA)
    // also bounds a batch of reads.
    buf_ctx *bc = (buf_ctx *)msg_alloc(m, sizeof(buf_ctx));
    if (!bc || !(bc->data = (uint8_t *)vr_arena_alloc(&m->arena, (size_t)size + 1))) return vr_status(VR_E_FAIL);
    bc->n = (size_t)size;
    if (s->target->ops->read_memory(s->target, s->proc.pid, addr, bc->data, bc->n)) {
        // Flags 1 (partial reads allowed): the readable start of the range,
        // e.g. the Memory window showing the top of a stack.
        int64_t flags = vr_get_int(vr_find(op, "Flags"), 0);
        size_t got = (flags & 1) && s->target->ops->read_memory_prefix
            ? s->target->ops->read_memory_prefix(s->target, s->proc.pid, addr, bc->data, bc->n) : 0;
        if (!got) return vr_status(VR_E_PARTIAL_COPY);
        bc->n = got;
    }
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
    if (s->attached) {                    // one process per session, as msvsmon's VS client expects
        vr_log("  [ERR] attach refused: already attached to pid %d", s->proc.pid);
        return vr_status(VR_E_FAIL);
    }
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
    s->break_tries = 0;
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
    if (s->break_pending) s->target->ops->stop(s->target, s->proc.pid);   // the waiting Break All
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

// ---- VS's compiled inspection IL ---------------------------------------------------------
//
// VS compiles expressions it needs evaluated monitor-side into a small stack
// program: in ExecuteQuery (a data breakpoint's address, Watch on registers,
// assignments) and as breakpoint conditions.  A program is compiled once
// into il_ins (so a condition outlives its message) and run against a
// register source: the frame registers sent with a query, or the live
// registers of the thread at a breakpoint.  Types follow
// DkmPrimitiveObjectType (Int8..UInt64, Float, Double); comparisons push an
// Int32 0/1.  Each ReturnTop yields a result naming its instruction.

static int top_frame_thread(vr_session *s, vr_node *frame);
static int cv_writable(int64_t id, int *reg, size_t *off, size_t *size);
static int write_register(vr_session *s, int tid, int64_t id, const uint8_t *bytes, size_t n);

enum { IL_PUSH, IL_REG_READ, IL_REG_WRITE, IL_CONVERT, IL_CMP_EQ, IL_CMP_NE, IL_CMP_LT, IL_CMP_LE,
       IL_CMP_GT, IL_CMP_GE, IL_ADD, IL_SUB, IL_MUL, IL_DIV, IL_REM, IL_AND, IL_OR, IL_XOR, IL_SHL,
       IL_SHR, IL_NOT, IL_IS_TRUE, IL_IS_FALSE, IL_MEM_READ, IL_JUMP, IL_JUMP_FALSE, IL_JUMP_TRUE,
       IL_DUP, IL_POP, IL_LOAD, IL_SAVE, IL_RETURN };

static const struct { const char *name; uint8_t op; } k_il_ops[] = {
    {"DkmILPushConstant", IL_PUSH}, {"DkmILRegisterRead", IL_REG_READ},
    {"DkmILRegisterWrite", IL_REG_WRITE}, {"DkmILConvert", IL_CONVERT},
    {"DkmILCompareEqual", IL_CMP_EQ}, {"DkmILCompareNotEqual", IL_CMP_NE},
    {"DkmILCompareLessThan", IL_CMP_LT}, {"DkmILCompareLessThanOrEqual", IL_CMP_LE},
    {"DkmILCompareGreaterThan", IL_CMP_GT}, {"DkmILCompareGreaterThanOrEqual", IL_CMP_GE},
    {"DkmILAdd", IL_ADD}, {"DkmILSubtract", IL_SUB}, {"DkmILMultiply", IL_MUL},
    {"DkmILDivide", IL_DIV}, {"DkmILRemainder", IL_REM}, {"DkmILBitAnd", IL_AND},
    {"DkmILBitOr", IL_OR}, {"DkmILBitXor", IL_XOR}, {"DkmILBitShiftLeft", IL_SHL},
    {"DkmILBitShiftRight", IL_SHR}, {"DkmILBitNot", IL_NOT}, {"DkmILIsTrue", IL_IS_TRUE},
    {"DkmILIsFalse", IL_IS_FALSE}, {"DkmILMemoryRead", IL_MEM_READ}, {"DkmILJump", IL_JUMP},
    {"DkmILJumpIfFalse", IL_JUMP_FALSE}, {"DkmILJumpIfTrue", IL_JUMP_TRUE},
    {"DkmILDuplicateTop", IL_DUP}, {"DkmILPop", IL_POP}, {"DkmILLoad", IL_LOAD},
    {"DkmILSave", IL_SAVE}, {"DkmILReturnTop", IL_RETURN},
};

typedef struct { vr_uuid source; uint8_t bytes[16]; size_t n; } il_value;
typedef struct { il_value results[8]; int nresults; } il_ctx;

// Register source: the value of CodeView register id, as bytes.  1 = found.
typedef int (*il_reg_fn)(vr_session *s, void *ctx, int64_t id, uint8_t *out, size_t *n);

// DkmPrimitiveObjectType 0..7: Int8, UInt8, Int16, UInt16, Int32, UInt32, Int64, UInt64.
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

// (vr_node *) of a <DkmCompiledILInspectionQuery> -> prog.  0 = every
// instruction known (the caller then never meets an unsupported one later).
static int il_compile(vr_node *query, il_ins *prog, int max, int *n) {
    *n = 0;
    for (vr_node *group = query ? query->child : NULL; group; group = group->next) {
        if (strcmp(group->name, "Instructions") != 0) continue;
        for (vr_node *x = group->child; x; x = x->next) {
            size_t k = 0;
            while (k < sizeof(k_il_ops) / sizeof(k_il_ops[0]) && strcmp(k_il_ops[k].name, x->name)) k++;
            if (k == sizeof(k_il_ops) / sizeof(k_il_ops[0]) || *n == max) {
                vr_log("  [TODO] IL instruction %s not supported", x->name);
                return -1;
            }
            il_ins *in = &prog[(*n)++];
            memset(in, 0, sizeof(*in));
            in->op = k_il_ops[k].op;
            vr_get_uuid(vr_find(x, "UniqueId"), &in->id);
            in->type = (uint8_t)vr_get_int(vr_find(x, "Type"), vr_get_int(vr_find(x, "OriginalType"), 0));
            in->type2 = (uint8_t)vr_get_int(vr_find(x, "TargetType"), 0);
            in->arg = vr_get_int(vr_find(x, "RegisterId"), 0);
            if (in->op == IL_MEM_READ) in->arg = vr_get_int(vr_find(x, "Size"), 0);
            if (in->op == IL_JUMP || in->op == IL_JUMP_FALSE || in->op == IL_JUMP_TRUE) in->arg = vr_get_int(vr_find(x, "Target"), -1);
            if (in->op == IL_LOAD || in->op == IL_SAVE) in->arg = vr_get_int(vr_find(x, "Index"), -1);
            if (in->op == IL_PUSH) {
                vr_node *v = vr_find(x, "Value");
                if (!v || v->value.len > 16) return -1;
                in->n = (uint8_t)v->value.len;
                memcpy(in->bytes, v->value.data, v->value.len);
            }
            if ((in->op >= IL_CMP_EQ && in->op <= IL_IS_FALSE && in->type > 9)
                || (in->op == IL_CONVERT && (in->type > 7 || in->type2 > 7))
                || (in->op == IL_MEM_READ && (in->arg <= 0 || in->arg > 16))) {
                vr_log("  [TODO] IL %s with type %u/%u not supported", x->name, in->type, in->type2);
                return -1;
            }
        }
    }
    return 0;
}

static uint64_t il_u64(const il_value *v) {
    uint64_t x = 0;
    for (size_t i = 0; i < v->n && i < 8; i++) x |= (uint64_t)v->bytes[i] << (8 * i);
    return x;
}

static void il_set(il_value *v, uint64_t x, size_t n) {
    memset(v->bytes, 0, sizeof(v->bytes));
    v->n = n;
    for (size_t i = 0; i < n && i < 8; i++) v->bytes[i] = (uint8_t)(x >> (8 * i));
}

// Integer of type t (sign-extended when signed), or a double for Float/Double.
static int64_t il_int(const il_value *v, int t) {
    size_t size;
    int sgn;
    uint64_t x = il_u64(v);
    if (il_type(t, &size, &sgn) && size < 8) {
        x &= (1ULL << (8 * size)) - 1;
        if (sgn && (x >> (8 * size - 1)) & 1) x |= ~0ULL << (8 * size);
    }
    return (int64_t)x;
}

static double il_dbl(const il_value *v, int t) {
    if (t == 8) { float f; memcpy(&f, v->bytes, 4); return f; }
    double d; memcpy(&d, v->bytes, 8); return d;
}

// Run prog.  write: registers may be written (ExecuteQuery), else
// RegisterWrite fails.  0 = ok, 1 = unsupported here, -1 = failed.
static int il_run(vr_session *s, const il_ins *prog, int n, il_reg_fn reg, void *reg_ctx, int write_tid,
                  il_ctx *out) {
    il_value stack[16], locals[8];
    int sp = 0, steps = 0;
    memset(locals, 0, sizeof(locals));
    for (int pc = 0; pc < n; pc++) {
        const il_ins *in = &prog[pc];
        if (++steps > 4096) return -1;                                   // a loop
        switch (in->op) {
        case IL_PUSH:
            if (sp == 16) return -1;
            stack[sp].source = in->id; stack[sp].n = in->n;
            memset(stack[sp].bytes, 0, 16); memcpy(stack[sp].bytes, in->bytes, in->n);
            sp++;
            break;
        case IL_REG_READ: {
            if (sp == 16) return -1;
            size_t len = 0;
            if (!reg(s, reg_ctx, in->arg, stack[sp].bytes, &len)) {
                vr_log("  [TODO] IL: register %lld not available", (long long)in->arg);
                return 1;
            }
            stack[sp].source = in->id; stack[sp].n = len;
            sp++;
            break;
        }
        case IL_REG_WRITE: {
            if (!sp || write_tid < 0) return 1;
            il_value *v = &stack[--sp];
            int rc = write_register(s, write_tid, in->arg, v->bytes, v->n);
            if (rc) return rc > 0 ? 1 : -1;
            break;
        }
        case IL_CONVERT: {
            size_t ssize, dsize;
            int ssigned, dsigned;
            if (!sp || !il_type(in->type, &ssize, &ssigned) || !il_type(in->type2, &dsize, &dsigned)) return 1;
            uint64_t x = (uint64_t)il_int(&stack[sp - 1], in->type);
            stack[sp - 1].source = in->id;
            il_set(&stack[sp - 1], x, dsize);
            break;
        }
        case IL_CMP_EQ: case IL_CMP_NE: case IL_CMP_LT: case IL_CMP_LE: case IL_CMP_GT: case IL_CMP_GE:
        case IL_ADD: case IL_SUB: case IL_MUL: case IL_DIV: case IL_REM:
        case IL_AND: case IL_OR: case IL_XOR: case IL_SHL: case IL_SHR: {
            if (sp < 2) return -1;
            il_value *a = &stack[sp - 2], *b = &stack[sp - 1];
            size_t size = 8;
            int sgn = 0, fl = in->type == 8 || in->type == 9;
            if (!fl && !il_type(in->type, &size, &sgn)) return 1;
            uint64_t r = 0;
            if (in->op <= IL_CMP_GE) {
                int c;
                if (fl) { double x = il_dbl(a, in->type), y = il_dbl(b, in->type); c = x < y ? -1 : x > y ? 1 : 0; }
                else if (sgn) { int64_t x = il_int(a, in->type), y = il_int(b, in->type); c = x < y ? -1 : x > y; }
                else { uint64_t x = (uint64_t)il_int(a, in->type), y = (uint64_t)il_int(b, in->type); c = x < y ? -1 : x > y; }
                r = in->op == IL_CMP_EQ ? c == 0 : in->op == IL_CMP_NE ? c != 0 : in->op == IL_CMP_LT ? c < 0
                  : in->op == IL_CMP_LE ? c <= 0 : in->op == IL_CMP_GT ? c > 0 : c >= 0;
                size = 4;
            } else if (fl) {
                double x = il_dbl(a, in->type), y = il_dbl(b, in->type), z;
                if (in->op == IL_ADD) z = x + y; else if (in->op == IL_SUB) z = x - y;
                else if (in->op == IL_MUL) z = x * y; else if (in->op == IL_DIV && y != 0) z = x / y;
                else return 1;
                if (in->type == 8) { float f = (float)z; memcpy(&r, &f, 4); size = 4; } else memcpy(&r, &z, 8);
            } else {
                uint64_t x = (uint64_t)il_int(a, in->type), y = (uint64_t)il_int(b, in->type);
                switch (in->op) {
                case IL_ADD: r = x + y; break;
                case IL_SUB: r = x - y; break;
                case IL_MUL: r = x * y; break;
                case IL_DIV: if (!y) return -1; r = sgn ? (uint64_t)((int64_t)x / (int64_t)y) : x / y; break;
                case IL_REM: if (!y) return -1; r = sgn ? (uint64_t)((int64_t)x % (int64_t)y) : x % y; break;
                case IL_AND: r = x & y; break;
                case IL_OR:  r = x | y; break;
                case IL_XOR: r = x ^ y; break;
                case IL_SHL: r = y < 64 ? x << y : 0; break;
                default:     r = y < 64 ? (sgn ? (uint64_t)((int64_t)x >> y) : x >> y) : 0; break;
                }
            }
            sp--;
            stack[sp - 1].source = in->id;
            il_set(&stack[sp - 1], r, size);
            break;
        }
        case IL_NOT: case IL_IS_TRUE: case IL_IS_FALSE: {
            if (!sp) return -1;
            size_t size = 8;
            int sgn;
            if (in->type <= 7) il_type(in->type, &size, &sgn);
            uint64_t x = (uint64_t)il_int(&stack[sp - 1], in->type);
            if (in->type > 7) x = il_dbl(&stack[sp - 1], in->type) != 0;
            uint64_t r = in->op == IL_NOT ? ~x : in->op == IL_IS_TRUE ? x != 0 : x == 0;
            stack[sp - 1].source = in->id;
            il_set(&stack[sp - 1], r, in->op == IL_NOT ? size : 4);
            break;
        }
        case IL_MEM_READ: {
            if (!sp) return -1;
            uint64_t addr = il_u64(&stack[sp - 1]);
            il_value *v = &stack[sp - 1];
            memset(v->bytes, 0, sizeof(v->bytes));
            if (s->target->ops->read_memory(s->target, s->proc.pid, addr, v->bytes, (size_t)in->arg)) return -1;
            v->source = in->id;
            v->n = (size_t)in->arg;
            break;
        }
        case IL_JUMP: case IL_JUMP_FALSE: case IL_JUMP_TRUE: {
            int take = 1;
            if (in->op != IL_JUMP) {
                if (!sp) return -1;
                int t = il_u64(&stack[--sp]) != 0;
                take = in->op == IL_JUMP_TRUE ? t : !t;
            }
            if (take) {
                if (in->arg < 0 || in->arg > n) return -1;
                pc = (int)in->arg - 1;
            }
            break;
        }
        case IL_DUP:
            if (!sp || sp == 16) return -1;
            stack[sp] = stack[sp - 1];
            sp++;
            break;
        case IL_POP:
            if (!sp) return -1;
            sp--;
            break;
        case IL_SAVE:
            if (!sp || in->arg < 0 || in->arg >= 8) return 1;
            locals[in->arg] = stack[--sp];
            break;
        case IL_LOAD:
            if (sp == 16 || in->arg < 0 || in->arg >= 8) return 1;
            stack[sp] = locals[in->arg];
            stack[sp++].source = in->id;
            break;
        case IL_RETURN:
            if (!sp || out->nresults == 8) return -1;
            out->results[out->nresults++] = stack[--sp];   // e.g. an lvalue: its address, then its value
            break;
        }
    }
    return 0;
}

// Register source of an ExecuteQuery: the frame registers VS sent with it.
static vr_node *frame_register(vr_node *frame_regs, int64_t id) {
    for (vr_node *r = frame_regs ? frame_regs->child : NULL; r; r = r->next)
        if (strcmp(r->name, "UnwoundRegisters") == 0 && vr_get_int(vr_find(r, "Identifier"), -1) == id)
            return vr_find(r, "Value");
    return NULL;
}

static int frame_reg(vr_session *s, void *ctx, int64_t id, uint8_t *out, size_t *n) {
    vr_node *frame_regs = (vr_node *)ctx;
    vr_node *v = frame_register(frame_regs, id);
    int full;
    size_t off = 0, size = 0;
    if (!v && cv_subreg(id, &full, &off, &size)) v = frame_register(frame_regs, full);
    else if (v) size = v->value.len;
    if (!v || off + size > v->value.len || size > 16) return 0;
    memset(out, 0, 16);
    memcpy(out, v->value.data + off, size);
    *n = size;
    return 1;
}

// Register source at a breakpoint: the thread's live registers.
static int live_reg(vr_session *s, void *ctx, int64_t id, uint8_t *out, size_t *n) {
    int tid = *(int *)ctx;
    vr_regs r;
    if (s->target->ops->registers(s->target, s->proc.pid, tid, &r)) return 0;
    int full = (int)id;
    size_t off = 0, size = 8;
    if (cv_subreg(id, &full, &off, &size)) id = full;
    uint64_t v;
    if (id >= 328 && id < 328 + VR_NGP) v = r.gp[id - 328];
    else if (id == 33) v = r.rip;
    else if (id == 34) { v = r.rflags; size = 4; }
    else return 0;
    memset(out, 0, 16);
    for (size_t i = 0; i < size; i++) out[i] = (uint8_t)(v >> (8 * (off + i)));
    *n = size;
    return 1;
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
    il_ins prog[VR_MAX_IL];
    int n;
    il_ctx *ic = (il_ctx *)msg_alloc(m, sizeof(il_ctx));
    if (!ic) return vr_status(VR_E_FAIL);
    if (il_compile(query, prog, VR_MAX_IL, &n)) return vr_status(VR_E_NOTIMPL);
    vr_node *frame_regs = vr_path(op, "ILContext", "StackFrame", "Registers", "DkmX64FrameRegisters", NULL);
    // An assignment (RegisterWrite) changes the live registers of the
    // query's frame, if it is the top frame of its thread.
    int tid = top_frame_thread(s, vr_path(op, "ILContext", "StackFrame", NULL));
    int rc = il_run(s, prog, n, frame_reg, frame_regs, tid, ic);
    if (rc) {
        vr_log("  [TODO] ExecuteQuery: program %s", rc > 0 ? "not supported here" : "failed");
        return vr_status(rc > 0 ? VR_E_NOTIMPL : VR_E_FAIL);
    }
    return out(fill_query, ic);
}

// ---- breakpoint conditions -----------------------------------------------------------------
//
// VS hands hit counts and conditions to the monitor (msvsmon evaluates
// them): SetHitCountCondition (DkmBreakpointHitCountConditionOperator: 0
// Equal, 1 EqualOrGreater, 2 Modulo; HitCountValue sets the count,
// 0xFFFFFFFF keeps it), SetCompiledCondition (DkmBreakpointConditionOperator:
// 0 BreakWhenTrue, 1 BreakWhenChanged), GetHitCountConditionStatus and
// ClearHitCountCondition (both answer CurrentHitCount).

// The last 3 bytes of a breakpoint id, as the log names objects.
static unsigned bp_tail(const vr_uuid *u) { return (unsigned)u->b[13] << 16 | (unsigned)u->b[14] << 8 | u->b[15]; }

static vr_bp_cond *bp_cond(vr_session *s, const vr_uuid *bp, int create) {
    for (int i = 0; i < s->nconds; i++)
        if (same_uuid(&s->conds[i].bp, bp)) return &s->conds[i];
    if (!create || s->nconds == VR_MAX_CONDS) return NULL;
    vr_bp_cond *c = &s->conds[s->nconds++];
    memset(c, 0, sizeof(*c));
    c->bp = *bp;
    return c;
}

static int cond_bp_id(vr_node *op, vr_uuid *id) {
    static const char *const names[] = {"RuntimeBreakpoint", "InstructionBreakpoint", "DataBreakpoint"};
    for (size_t i = 0; i < 3; i++)
        if (!vr_get_uuid(vr_path(op, names[i], "UniqueId", NULL), id)) return 0;
    return -1;
}

static vr_result h_set_hit_count(vr_session *s, vr_node *op, vr_msg *m) {
    vr_uuid id;
    int64_t oper = vr_get_int(vr_path(op, "Condition", "Operator", NULL), -1);
    if (cond_bp_id(op, &id) || oper < 0 || oper > 2) return vr_status(VR_E_NOTIMPL);
    vr_bp_cond *c = bp_cond(s, &id, 1);
    if (!c) return vr_status(VR_E_FAIL);
    c->has_hc = 1;
    c->hc_op = (int)oper;
    c->hc_operand = (uint32_t)vr_get_int(vr_path(op, "Condition", "Operand", NULL), 0);
    uint32_t value = (uint32_t)vr_get_int(vr_find(op, "HitCountValue"), 0xFFFFFFFF);
    if (value != 0xFFFFFFFFu) c->count = value;
    vr_log("  [COND] breakpoint %06x: hit count %s %u (count %u)", bp_tail(&id),
           c->hc_op == 0 ? "=" : c->hc_op == 1 ? ">=" : "multiple of", c->hc_operand, c->count);
    return vr_status(VR_S_OK);
}

static void fill_hit_count(vr_session *s, vr_writer *w, void *ctx) {
    vr_w_leaf_int(w, "CurrentHitCount", *(uint32_t *)ctx);
}

static vr_result hit_count_reply(vr_session *s, vr_node *op, vr_msg *m, int clear) {
    vr_uuid id;
    if (cond_bp_id(op, &id)) return vr_status(VR_E_FAIL);
    vr_bp_cond *c = bp_cond(s, &id, 0);
    uint32_t *count = (uint32_t *)msg_alloc(m, sizeof(uint32_t));
    if (!count) return vr_status(VR_E_FAIL);
    *count = c ? c->count : 0;
    if (c && clear) c->has_hc = 0;
    return out(fill_hit_count, count);
}

static vr_result h_get_hit_count(vr_session *s, vr_node *op, vr_msg *m) { return hit_count_reply(s, op, m, 0); }
static vr_result h_clear_hit_count(vr_session *s, vr_node *op, vr_msg *m) { return hit_count_reply(s, op, m, 1); }

static vr_result h_set_condition(vr_session *s, vr_node *op, vr_msg *m) {
    vr_uuid id;
    if (cond_bp_id(op, &id)) return vr_status(VR_E_FAIL);
    vr_node *query = vr_path(op, "CompiledCondition", "DkmCompiledILInspectionQuery", NULL);
    int64_t oper = vr_get_int(vr_find(op, "ConditionOperator"), 0);
    vr_bp_cond *c = bp_cond(s, &id, query != NULL);
    if (!query) {                                    // no condition (not captured; assumed)
        if (c) c->has_expr = 0;
        vr_log("  [COND] breakpoint %06x: condition removed", bp_tail(&id));
        return vr_status(VR_S_OK);
    }
    if (!c || oper < 0 || oper > 1) return vr_status(oper < 0 || oper > 1 ? VR_E_NOTIMPL : VR_E_FAIL);
    int n;
    if (il_compile(query, c->prog, VR_MAX_IL, &n)) {
        c->has_expr = 0;
        return vr_status(VR_E_NOTIMPL);              // VS: "the condition could not be set"
    }
    c->nprog = n;
    c->has_expr = 1;
    c->when_changed = (int)oper;
    c->has_last = 0;
    vr_log("  [COND] breakpoint %06x: condition of %d instructions, break when %s", bp_tail(&id), n,
           oper ? "changed" : "true");
    return vr_status(VR_S_OK);
}

// At a hit of breakpoint bp on thread tid: 1 = stop (VS gets the event),
// 0 = condition not met (resume).  An evaluation error stops: never skip a
// breakpoint silently.  The hit count counts hits whose condition holds
// (believed to be VS's behaviour; not verified with both set).
int vr_breakpoint_should_stop(vr_session *s, const vr_uuid *bp, int tid) {
    vr_bp_cond *c = bp_cond(s, bp, 0);
    if (!c) return 1;
    if (c->has_expr) {
        il_ctx res;
        memset(&res, 0, sizeof(res));
        int rc = il_run(s, c->prog, c->nprog, live_reg, &tid, -1, &res);
        if (rc || !res.nresults) {
            vr_log("  [COND] breakpoint %06x: condition could not be evaluated; stopping", bp_tail(bp));
            return 1;
        }
        il_value *v = &res.results[res.nresults - 1];
        if (c->when_changed) {
            int changed = c->has_last && (c->last.n != v->n || memcmp(c->last.bytes, v->bytes, v->n));
            int first = !c->has_last;
            memcpy(&c->last, v, sizeof(c->last));
            c->has_last = 1;
            if (first || !changed) return 0;
        } else {
            int truth = 0;
            for (size_t i = 0; i < v->n; i++) truth |= v->bytes[i];
            if (!truth) return 0;
        }
    }
    c->count++;
    if (!c->has_hc) return 1;
    if (c->hc_op == 0) return c->count == c->hc_operand;
    if (c->hc_op == 1) return c->count >= c->hc_operand;
    return c->hc_operand && c->count % c->hc_operand == 0;
}

// ---- changes: memory, registers, Set Next Statement, Freeze / Thaw ---------------------

static vr_result h_write_memory(vr_session *s, vr_node *op, vr_msg *m) {
    if (!s->attached || !s->target->ops->write_memory) return vr_status(VR_E_FAIL);
    uint64_t addr = vr_get_u64(vr_find(op, "Address"), 0);
    vr_node *data = vr_find(op, "Data");
    if (!data || data->value.kind != VR_V_BYTES || !data->value.len) return vr_status(VR_E_FAIL);
    vr_log("  [EDIT] write %zu byte(s) at %#llx", data->value.len, (unsigned long long)addr);
    if (s->target->ops->write_memory(s->target, s->proc.pid, addr, data->value.data, data->value.len))
        return vr_status(VR_E_PARTIAL_COPY);
    return vr_status(VR_S_OK);
}

// The thread of a frame VS sends back, if the frame is the top of a recent
// walk (live registers); -1 otherwise.  VS keeps sending the frame it walked
// until it walks again (e.g. one write per digit typed), so a frame is
// matched by what that walk reported, not by the live RIP.
static int top_frame_thread(vr_session *s, vr_node *frame) {
    vr_uuid thread;
    if (vr_get_uuid(vr_path(frame, "Thread", "UniqueId", NULL), &thread)) return -1;
    int tid = vr_thread_tid(s, &thread);
    uint64_t ip = vr_get_u64(vr_path(frame, "InstructionAddress", "DkmNativeInstructionAddress",
                                     "CPUInstruction", "InstructionPointer", NULL), 0);
    uint64_t base = vr_get_u64(vr_find(frame, "FrameBase"), 0);
    for (int i = 0; i < s->nthreads; i++)
        if (tid > 0 && s->threads[i].tid == tid && s->threads[i].top_ip == ip && s->threads[i].top_base == base)
            return tid;
    return -1;
}

// CodeView id -> (VR_RAX..VR_RFLAGS, byte offset, size).
static int cv_writable(int64_t id, int *reg, size_t *off, size_t *size) {
    int full;
    if (cv_subreg(id, &full, off, size)) id = full;
    else *off = 0, *size = id == CV_EFLAGS ? 4 : 8;
    if (id >= CV_RAX && id < CV_RAX + VR_NGP) *reg = (int)(id - CV_RAX);
    else if (id == CV_RIP) *reg = VR_RIP;
    else if (id == CV_EFLAGS) *reg = VR_RFLAGS;
    else return 0;
    return 1;
}

// CodeView register id <- little-endian bytes (merged into the full
// register for a part such as EAX).  0 = written, 1 = not a writable
// register, -1 = failed.
static int write_register(vr_session *s, int tid, int64_t id, const uint8_t *bytes, size_t n) {
    int reg;
    size_t off, size;
    if (!s->target->ops->set_register || !cv_writable(id, &reg, &off, &size)) return 1;
    vr_regs regs;
    if (s->target->ops->registers(s->target, s->proc.pid, tid, &regs)) return -1;
    uint64_t v = reg == VR_RIP ? regs.rip : reg == VR_RFLAGS ? regs.rflags : regs.gp[reg];
    for (size_t i = 0; i < size; i++) {
        uint64_t b = i < n ? bytes[i] : 0;
        v = (v & ~(0xFFull << (8 * (off + i)))) | b << (8 * (off + i));
    }
    vr_log("  [EDIT] thread %#x register %lld = %#llx", tid, (long long)id, (unsigned long long)v);
    return s->target->ops->set_register(s->target, s->proc.pid, tid, reg, v) ? -1 : 0;
}

static vr_result h_set_register(vr_session *s, vr_node *op, vr_msg *m) {
    if (!s->attached) return vr_status(VR_E_FAIL);
    int64_t id = vr_get_int(vr_find(op, "RegisterIndex"), -1);
    vr_node *value = vr_find(op, "Value");
    int tid = top_frame_thread(s, vr_find(op, "StackWalkFrame"));
    if (tid < 0 || !value || value->value.kind != VR_V_BYTES) {
        vr_log("  [EDIT] register %lld: not a register of a top frame", (long long)id);
        return vr_status(VR_E_NOTIMPL);
    }
    int rc = write_register(s, tid, id, value->value.data, value->value.len);
    if (rc > 0) vr_log("  [EDIT] register %lld is not writable", (long long)id);
    return vr_status(rc > 0 ? VR_E_NOTIMPL : rc < 0 ? VR_E_FAIL : VR_S_OK);
}

static vr_result h_set_next_statement(vr_session *s, vr_node *op, vr_msg *m) {
    if (!s->attached || !s->target->ops->set_register) return vr_status(VR_E_FAIL);
    int tid = top_frame_thread(s, vr_find(op, "Frame"));
    vr_node *ip = vr_path(op, "NewStatement", "DkmNativeInstructionAddress", "CPUInstruction",
                          "InstructionPointer", NULL);
    if (tid < 0 || !ip) {
        vr_log("  [EDIT] Set Next Statement: not the top frame of a known thread");
        return vr_status(VR_E_NOTIMPL);
    }
    uint64_t rip = vr_get_u64(ip, 0);
    vr_log("  [EDIT] thread %#x: next statement %#llx", tid, (unsigned long long)rip);
    if (s->target->ops->set_register(s->target, s->proc.pid, tid, VR_RIP, rip)) return vr_status(VR_E_FAIL);
    return vr_status(VR_S_OK);
}

typedef struct { const char *name; int64_t count; } count_ctx;

static void fill_count(vr_session *s, vr_writer *w, void *ctx) {
    count_ctx *c = (count_ctx *)ctx;
    vr_w_leaf_int(w, c->name, c->count);
}

// Suspend / Resume answer the count before the call; GetSuspensionCount the count.
static vr_result suspension(vr_session *s, vr_node *op, vr_msg *m, int delta) {
    vr_uuid thread;
    if (!s->attached || !s->target->ops->suspend
        || vr_get_uuid(vr_path(op, "Thread", "UniqueId", NULL), &thread))
        return vr_status(VR_E_FAIL);
    int tid = vr_thread_tid(s, &thread);
    int prev = tid < 0 ? -1 : s->target->ops->suspend(s->target, s->proc.pid, tid, delta);
    if (prev < 0) return vr_status(VR_E_FAIL);
    vr_log("  [EDIT] thread %#x: %s (count was %d)", tid,
           delta > 0 ? "freeze" : delta < 0 ? "thaw" : "query", prev);
    count_ctx *c = (count_ctx *)msg_alloc(m, sizeof(count_ctx));
    if (!c) return vr_status(VR_E_FAIL);
    c->name = delta ? "ExternalSuspensionCount" : "SuspensionCount";
    c->count = prev;
    return out(fill_count, c);
}

static vr_result h_suspend(vr_session *s, vr_node *op, vr_msg *m) { return suspension(s, op, m, 1); }
static vr_result h_resume(vr_session *s, vr_node *op, vr_msg *m) { return suspension(s, op, m, -1); }
static vr_result h_suspension_count(vr_session *s, vr_node *op, vr_msg *m) { return suspension(s, op, m, 0); }

// VS registers its Exception Settings as triggers, and the monitor decides
// from them which exceptions to report (VS stops for every event it gets).
// Kept: Win32 code triggers (a later one for the same code wins), the Win32
// category trigger and the global trigger; their SourceId names the hit.
static const uint8_t k_win32_category[16] = {0x35, 0x6d, 0x47, 0x3b, 0x01, 0xa4, 0xd2, 0x11,
                                             0xaa, 0xd4, 0x00, 0xc0, 0x4f, 0x99, 0x01, 0x71};

static void exception_trigger(vr_session *s, vr_node *op, int add) {
    vr_node *t = vr_find(op, "Trigger");
    vr_node *code_t = vr_find(t, "DkmExceptionCodeTrigger");
    vr_node *cat_t = vr_find(t, "DkmExceptionCategoryTrigger");
    vr_node *glob_t = vr_find(t, "DkmExceptionGlobalTrigger");
    vr_node *any = code_t ? code_t : cat_t ? cat_t : glob_t;
    if (!any) return;
    int stage = (int)vr_get_int(vr_find(any, "ProcessingStage"), 0);
    vr_uuid cat;
    int win32 = !vr_get_uuid(vr_find(any, "ExceptionCategory"), &cat) && !memcmp(cat.b, k_win32_category, 16);
    if (code_t && win32) {
        vr_get_uuid(vr_find(op, "SourceId"), &s->exc_source);
        uint32_t code = (uint32_t)vr_get_int(vr_find(code_t, "Code"), 0);
        int i = 0;
        while (i < s->nexc_codes && s->exc_codes[i].code != code) i++;
        if (!add) {
            if (i < s->nexc_codes) s->exc_codes[i] = s->exc_codes[--s->nexc_codes];
        } else if (i < s->nexc_codes || s->nexc_codes < (int)(sizeof(s->exc_codes) / sizeof(s->exc_codes[0]))) {
            if (i == s->nexc_codes) s->nexc_codes++;
            s->exc_codes[i].code = code;
            s->exc_codes[i].stage = (uint8_t)stage;
        }
    } else if (cat_t && win32) {
        s->exc_win32_stage = add ? stage : -1;
    } else if (glob_t && stage < 0x80) {         // the 0x80 one is not about breaking
        s->exc_global_stage = add ? stage : -1;
    }
}

static vr_result h_exception_trigger(vr_session *s, vr_node *op, vr_msg *m) {
    exception_trigger(s, op, 1);
    return vr_status(VR_S_OK);
}

static vr_result h_exception_trigger_remove(vr_session *s, vr_node *op, vr_msg *m) {
    exception_trigger(s, op, 0);
    return vr_status(VR_S_OK);
}

// No export near an address (msvsmon's answer for an address in a module's
// own data), and the end of a walk VS did not open with the cached variant.
static void fill_no_export(vr_session *s, vr_writer *w, void *ctx) {
    vr_w_null(w, "ExportName");
    vr_w_leaf_int(w, "ByteOffset", 0);
}
static vr_result h_no_export(vr_session *s, vr_node *op, vr_msg *m) { return out(fill_no_export, NULL); }
static void fill_end_of_stack(vr_session *s, vr_writer *w, void *ctx) { vr_w_leaf_bool(w, "EndOfStack", 1); }
static vr_result h_walk_next_frames(vr_session *s, vr_node *op, vr_msg *m) { return out(fill_end_of_stack, NULL); }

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
    {"IDkmNativeExportTableDecoder_FindNearestExport", h_no_export},
    {"IDkmMergedMonitorStackWalk_RuntimeWalkNextFrames", h_walk_next_frames},
    {"IDkmThreadNameQuery_GetThreadName", h_thread_name},
    {"IDkmMergedMonitorStackWalk164_RuntimeWalkNextFramesAndCheckCache164", h_stack_walk},
    {"IDkmMemoryOperation_ReadMemory", h_read_memory},
    {"IDkmThreadCurrentWinRtExceptionQuery_GetThreadCurrentWinRtErrorInfo", h_winrt_error},
    {"IDkmManagedThreadProperties_GetManagedThreadProperties", h_managed_thread},
    {"IDkmThreadDisplayPropertiesQuery_GetThreadDisplayProperties", h_thread_display},
    {"IDkmCausalityMonitor_OnAttachToProcess", h_ok},
    {"IDkmExceptionManager_AddExceptionTrigger", h_exception_trigger},
    {"IDkmExceptionManager_RemoveExceptionTrigger", h_exception_trigger_remove},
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
    {"IDkmMemoryOperation_WriteMemory", h_write_memory},
    {"IDkmBreakpointConditionProcessor_SetHitCountCondition", h_set_hit_count},
    {"IDkmBreakpointConditionProcessor_GetHitCountConditionStatus", h_get_hit_count},
    {"IDkmBreakpointConditionProcessor_ClearHitCountCondition", h_clear_hit_count},
    {"IDkmBreakpointConditionProcessor_SetCompiledCondition", h_set_condition},
    {"IDkmRegisterWrite_SetRegisterValue", h_set_register},
    {"IDkmRuntimeSetNextStatement_SetNextStatement", h_set_next_statement},
    {"IDkmAfterSetNextStatementNotification_OnSetNextStatementCompleted", h_ok},
    {"IDkmThreadSuspension_Suspend", h_suspend},
    {"IDkmThreadSuspension_Resume", h_resume},
    {"IDkmThreadSuspension_GetSuspensionCount", h_suspension_count},
    {"IDkmStopDebuggingOperations_Terminate", h_terminate},
};

vr_handler vr_find_handler(const char *op_name) {
    for (size_t i = 0; i < sizeof(k_handlers) / sizeof(k_handlers[0]); i++)
        if (strcmp(k_handlers[i].name, op_name) == 0) return k_handlers[i].fn;
    return NULL;
}
