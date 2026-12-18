// SPDX-License-Identifier: GPL-3.0-only
//
// Hostile inputs for the protocol layers, built in memory (no captures or
// console needed).  Each case must be refused or handled with bounded
// memory and time.  Exit status 0 only if every check passed.
//
//   ./limits_test

#define _POSIX_C_SOURCE 200809L
#include "../session.c"
#include "../handlers.c"
#include "fake_target.h"
#include "host_sys.h"
size_t __sanitizer_get_current_allocated_bytes(void);   // ASan runtime

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_fail;

static void check(const char *what, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", what, detail && *detail ? "  -- " : "", detail ? detail : "");
    if (!ok) g_fail = 1;
}

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static size_t mb32(uint8_t *p, uint32_t v) {
    size_t n = 0;
    do { uint8_t b = v & 0x7F; v >>= 7; p[n++] = (uint8_t)(b | (v ? 0x80 : 0)); } while (v);
    return n;
}

// ---- NBFX -------------------------------------------------------------------

// N chunked Bytes8 records (0x9E, 1 byte each) into the document node.  The
// bytes are joined into one value: memory must grow with N, not with N^2.
static void test_nbfx_chunked_bytes(void) {
    const uint32_t N = 200000;
    size_t len = 1 + 3 * (size_t)N;
    uint8_t *buf = (uint8_t *)malloc(len);
    size_t k = 0;
    buf[k++] = 0;                                   // empty session string table
    for (uint32_t i = 0; i < N; i++) { buf[k++] = 0x9E; buf[k++] = 1; buf[k++] = (uint8_t)i; }
    vr_rsession s = {0};
    vr_arena a = {0};
    const char *err = NULL;
    double t0 = now_s();
    vr_node *doc = vr_parse(&s, &a, buf, k, &err);
    double dt = now_s() - t0;
    size_t used = vr_arena_size(&a);
    char d[160];
    snprintf(d, sizeof(d), "%u chunks: %.2f s, arena %zu KB, value %zu bytes%s%s", N, dt, used / 1024,
             doc ? doc->value.len : 0, err ? ", error " : "", err ? err : "");
    check("NBFX: chunked bytes are joined with memory linear in their size",
          doc && doc->value.len == N && used < 8 * (size_t)N + (1u << 20) && dt < 2.0, d);
    vr_arena_free(&a);
    vr_rsession_free(&s);
    free(buf);
}

// The session string table persists for the connection: it must be capped.
static void test_nbfx_session_strings(void) {
    const uint32_t N = 100000;                      // 100k one-byte strings in one envelope
    size_t len = 8 + 2 * (size_t)N;
    uint8_t *buf = (uint8_t *)malloc(len);
    size_t k = mb32(buf, 2 * N);
    for (uint32_t i = 0; i < N; i++) { buf[k++] = 1; buf[k++] = (uint8_t)('a' + i % 26); }
    vr_rsession s = {0};
    vr_arena a = {0};
    const char *err = NULL;
    vr_node *doc = vr_parse(&s, &a, buf, k, &err);
    char d[160];
    snprintf(d, sizeof(d), "%zu strings kept, %s", s.count, doc ? "envelope accepted" : (err ? err : "refused"));
    check("NBFX: an oversized session string table is refused", !doc && s.count <= 1024, d);
    vr_arena_free(&a);
    vr_rsession_free(&s);
    free(buf);
}

// ---- NMF --------------------------------------------------------------------

typedef struct {
    const uint8_t *d;
    size_t n, p;
    int recvs;                 // recv calls so far
    size_t heap_at_payload;    // ASan's allocated bytes when the payload is first read
    size_t payload_off;        // stream offset where the payload starts
} mem_stream;

static long ms_recv(void *ctx, void *buf, size_t n) {
    mem_stream *m = (mem_stream *)ctx;
    m->recvs++;
    if (m->p == m->payload_off && !m->heap_at_payload)
        m->heap_at_payload = __sanitizer_get_current_allocated_bytes();
    if (m->p >= m->n) return 0;
    size_t k = n < m->n - m->p ? n : m->n - m->p;
    memcpy(buf, m->d + m->p, k);
    m->p += k;
    return (long)k;
}

static long ms_send(void *ctx, const void *buf, size_t n) { (void)ctx; (void)buf; return (long)n; }

// An upgrade request whose length is near 2^31 must be refused at once,
// not read one byte at a time.
static void test_nmf_upgrade_length(void) {
    uint8_t pre[64];
    size_t k = 0;
    pre[k++] = 0x04;
    k += mb32(pre + k, 0x7FFFFFFF);
    size_t hdr = k;
    memset(pre + k, 'x', 32);
    k += 32;
    mem_stream m = {pre, k, 0, 0, 0, (size_t)-1};
    vr_io io = {&m, ms_recv, ms_send, NULL};
    vr_nmf c;
    memset(&c, 0, sizeof(c));
    c.io = &io;
    int rc = vr_nmf_accept_preamble(&c);
    char d[96];
    snprintf(d, sizeof(d), "rc %d, %zu bytes read past the length", rc, m.p - hdr);
    check("NMF: an oversized upgrade request is refused without reading it", rc != 0 && m.p == hdr, d);
}

// An envelope header announcing more than a real VS envelope is refused;
// one within the limit is only allocated as its bytes arrive.
static void test_nmf_envelope_size(void) {
    uint8_t hdr[8];
    size_t k = 0;
    hdr[k++] = 0x06;
    k += mb32(hdr + k, 2u << 20);                   // 2 MiB announced and sent
    uint8_t *big = (uint8_t *)calloc(1, k + (2u << 20));
    memcpy(big, hdr, k);
    mem_stream m = {big, k + (2u << 20), 0, 0, 0, k};
    vr_io io = {&m, ms_recv, ms_send, NULL};
    vr_nmf c = {&io, ""};
    size_t len = 0;
    uint8_t *p = vr_nmf_recv_envelope(&c, &len);
    check("NMF: a 2 MiB envelope is refused (VS sends at most about 260 KB)", p == NULL && m.p == k, NULL);
    free(p);
    free(big);

    k = 0;
    hdr[k++] = 0x06;
    k += mb32(hdr + k, 1000000);                    // ~1 MB announced, 10 bytes sent
    uint8_t *buf = (uint8_t *)calloc(1, k + 10);
    memcpy(buf, hdr, k);
    mem_stream m2 = {buf, k + 10, 0, 0, 0, k};
    vr_io io2 = {&m2, ms_recv, ms_send, NULL};
    vr_nmf c2 = {&io2, ""};
    size_t before = __sanitizer_get_current_allocated_bytes();
    p = vr_nmf_recv_envelope(&c2, &len);
    char d[128];
    snprintf(d, sizeof(d), "%zu KB allocated before any payload byte arrived",
             m2.heap_at_payload > before ? (m2.heap_at_payload - before) / 1024 : 0);
    check("NMF: a large envelope is not allocated before its payload arrives",
          p == NULL && m2.heap_at_payload && m2.heap_at_payload - before < (128u << 10), d);
    free(p);
    free(buf);
}

// ---- session: messages from VS --------------------------------------------

static vr_node *mk(vr_arena *a, const char *name) {
    vr_node *n = (vr_node *)vr_arena_alloc(a, sizeof(vr_node));
    memset(n, 0, sizeof(*n));
    n->name = name;
    return n;
}

static vr_node *add(vr_node *parent, vr_node *c) {
    if (parent->last_child) parent->last_child->next = c; else parent->child = c;
    parent->last_child = c;
    return c;
}

static vr_node *leaf_int(vr_arena *a, const char *name, int64_t v) {
    vr_node *n = mk(a, name);
    n->value.kind = VR_V_INT; n->value.i = v;
    return n;
}

typedef struct { uint8_t *d; size_t n, p; uint8_t *out; size_t outn, outcap; } stream;

static long st_recv(void *ctx, void *buf, size_t n) {
    stream *m = (stream *)ctx;
    if (m->p >= m->n) return 0;
    size_t k = n < m->n - m->p ? n : m->n - m->p;
    memcpy(buf, m->d + m->p, k);
    m->p += k;
    return (long)k;
}

static long st_send(void *ctx, const void *buf, size_t n) {
    stream *m = (stream *)ctx;
    if (m->outn + n > m->outcap) { m->outcap = (m->outn + n) * 2; m->out = (uint8_t *)realloc(m->out, m->outcap); }
    memcpy(m->out + m->outn, buf, n);
    m->outn += n;
    return (long)n;
}

typedef void (*ops_fn)(vr_writer *w, void *ctx);

// Append one DuplexRequest envelope (NMF-framed) whose Request holds ops().
static void add_request(stream *in, vr_wsession *vs, ops_fn ops, void *ctx) {
    vr_writer w;
    vr_w_init(&w, vs);
    vr_w_envelope_start(&w, VR_ACTION "DuplexRequest", NULL);
    vr_w_start(&w, "DuplexRequestType");
    vr_w_xmlns(&w, VR_NS);
    vr_w_start(&w, "Header");
    uint8_t lt[16];
    vr_random_bytes(lt, 16);
    vr_w_leaf_uuid(&w, "LogicalThreadId", lt);
    vr_w_empty(&w, "ClosedObjects");
    vr_w_empty(&w, "NewObjects");
    vr_w_end(&w, 1);
    vr_w_start(&w, "Request");
    ops(&w, ctx);
    vr_w_end(&w, 4);                         // Request, DuplexRequestType, s:Body, s:Envelope
    size_t len = 0;
    uint8_t *p = vr_w_finish(&w, &len);
    vr_w_free(&w);
    in->d = (uint8_t *)realloc(in->d, in->n + len + 8);
    in->d[in->n++] = 0x06;
    in->n += mb32(in->d + in->n, (uint32_t)len);
    memcpy(in->d + in->n, p, len);
    in->n += len;
    free(p);
}

static vr_session *new_session(stream *io_s, vr_io *io, fake_target *ft) {
    fake_target_init(ft);
    io->ctx = io_s; io->recv = st_recv; io->send = st_send; io->wait = NULL;
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    vr_session_init(s, io, &ft->base, 1);
    return s;
}

static void many_ops(vr_writer *w, void *ctx) {
    for (int i = 0; i < *(int *)ctx; i++) vr_w_empty(w, "IDkmTest_Nothing");
}

static void one_op_many_children(vr_writer *w, void *ctx) {
    vr_w_start(w, "IDkmTest_Nothing");
    for (int i = 0; i < *(int *)ctx; i++) vr_w_empty(w, "a");
    vr_w_end(w, 1);
}

static void test_session_message_limits(void) {
    vr_log_quiet = 1;
    // 5000 operations in one message
    {
        stream in = {0}; vr_io io; fake_target ft;
        vr_wsession vs; vr_wsession_init(&vs);
        int n = 5000;
        add_request(&in, &vs, many_ops, &n);
        vr_session *s = new_session(&in, &io, &ft);
        vr_msg *m = recv_msg(s);
        char d[96];
        snprintf(d, sizeof(d), "%s", m ? "accepted" : "refused");
        if (m) { snprintf(d, sizeof(d), "accepted with %d operations", m->nops); msg_free(m); }
        check("session: a message with 5000 operations is refused", m == NULL, d);
        vr_wsession_free(&vs); free(in.d); free(in.out); vr_session_close(s); free(s);
    }
    // one operation with 250,000 tiny children: <1 MB on the wire, ~24 MB as a tree
    {
        stream in = {0}; vr_io io; fake_target ft;
        vr_wsession vs; vr_wsession_init(&vs);
        int n = 250000;
        add_request(&in, &vs, one_op_many_children, &n);
        vr_session *s = new_session(&in, &io, &ft);
        vr_msg *m = recv_msg(s);
        char d[96];
        snprintf(d, sizeof(d), "envelope %zu KB, %s", in.n / 1024, m ? "parsed" : "refused");
        if (m) { snprintf(d, sizeof(d), "envelope %zu KB parsed into %zu KB", in.n / 1024, vr_arena_size(&m->arena) / 1024); msg_free(m); }
        check("session: a message whose parse tree exceeds the budget is refused", m == NULL, d);
        vr_wsession_free(&vs); free(in.d); free(in.out); vr_session_close(s); free(s);
    }
}

typedef struct { int count; int64_t size; uint64_t addr; } reads_ctx;

static void read_ops(vr_writer *w, void *ctx) {
    reads_ctx *r = (reads_ctx *)ctx;
    for (int i = 0; i < r->count; i++) {
        vr_w_start(w, "IDkmMemoryOperation_ReadMemory");
        vr_w_leaf_u64(w, "Address", r->addr);
        vr_w_leaf_int(w, "Flags", 0);
        vr_w_leaf_int(w, "Size", r->size);
        vr_w_end(w, 1);
    }
}

static void test_read_memory_budget(void) {
    stream in = {0}; vr_io io; fake_target ft;
    vr_wsession vs; vr_wsession_init(&vs);
    vr_session *s = new_session(&in, &io, &ft);
    s->attached = 1;
    ft.base.ops->process(&ft.base, 58, &s->proc);
    vr_module mods[3];
    ft.base.ops->modules(&ft.base, 58, mods, 3);
    reads_ctx eight = {8, 1 << 20, mods[0].base};
    add_request(&in, &vs, read_ops, &eight);
    reads_ctx two_mib = {1, 2 << 20, mods[0].base};
    add_request(&in, &vs, read_ops, &two_mib);

    vr_msg *m = recv_msg(s);
    for (int i = 0; m && i < m->nops; i++) vr_find_handler(m->ops[i]->name)(s, m->ops[i], m);
    size_t used = m ? vr_arena_size(&m->arena) : 0;
    char d[96];
    snprintf(d, sizeof(d), "message arena %zu KB", used / 1024);
    check("session: eight 1 MiB ReadMemory in one message stay within 4 MiB", m && used <= (4u << 20), d);
    if (m) msg_free(m);

    m = recv_msg(s);
    vr_result r = m && m->nops ? vr_find_handler(m->ops[0]->name)(s, m->ops[0], m) : vr_status(VR_E_FAIL);
    snprintf(d, sizeof(d), "%s", r.kind == VR_RES_OUT ? "served" : "refused");
    check("session: a 2 MiB ReadMemory is refused", r.kind != VR_RES_OUT, d);
    if (m) msg_free(m);
    vr_wsession_free(&vs); free(in.d); free(in.out); vr_session_close(s); free(s);
}

// VS answering the attach's GetClientUI callback with Detach + Attach, over
// and over: each attach would make another nested callback.
static int g_attach_calls;
static int (*g_real_attach)(vr_target *, int);
static int counting_attach(vr_target *t, int pid) { g_attach_calls++; return g_real_attach(t, pid); }

static void detach_attach_ops(vr_writer *w, void *ctx) {
    vr_w_empty(w, "IDkmStopDebuggingOperations_Detach");
    vr_w_start(w, "IDkmStartDebuggingOperations_AttachToProcess");
    vr_w_start(w, "Request");
    vr_w_leaf_int(w, "ProcessId", 58);
    vr_w_end(w, 2);
}

static void test_callback_nesting(void) {
    stream in = {0}; vr_io io; fake_target ft;
    vr_wsession vs; vr_wsession_init(&vs);
    for (int i = 0; i < 50; i++) add_request(&in, &vs, detach_attach_ops, NULL);
    vr_session *s = new_session(&in, &io, &ft);
    static vr_target_ops ops;
    ops = *ft.base.ops;
    g_real_attach = ops.attach;
    ops.attach = counting_attach;
    ft.base.ops = &ops;
    vr_arena a = {0};
    vr_node *op = mk(&a, "IDkmStartDebuggingOperations_AttachToProcess");
    vr_node *req = add(op, mk(&a, "Request"));
    add(req, leaf_int(&a, "ProcessId", 58));
    vr_msg msg;
    memset(&msg, 0, sizeof(msg));
    g_attach_calls = 0;
    h_attach(s, op, &msg);
    char d[96];
    snprintf(d, sizeof(d), "%d attaches for 50 rounds of Detach + Attach", g_attach_calls);
    check("session: Attach inside the attach callback does not nest", g_attach_calls <= 8, d);
    vr_arena_free(&a);
    vr_wsession_free(&vs); free(in.d); free(in.out); vr_session_close(s); free(s);
}

// ---- stack walks ------------------------------------------------------------

static vr_node *leaf_uuid(vr_arena *a, const char *name, const vr_uuid *u) {
    vr_node *n = mk(a, name);
    uint8_t *b = (uint8_t *)vr_arena_alloc(a, 16);
    memcpy(b, u->b, 16);
    n->value.kind = VR_V_UUID; n->value.data = b; n->value.len = 16;
    return n;
}

static vr_node *walk_op(vr_arena *a, const vr_uuid *proc, const vr_uuid *thread) {
    vr_uuid ctx;
    vr_random_bytes(ctx.b, 16);                   // a context VS just created: a new walk
    vr_node *op = mk(a, "IDkmMergedMonitorStackWalk164_RuntimeWalkNextFramesAndCheckCache164");
    vr_node *swc = add(op, mk(a, "StackWalkContext"));
    vr_node *th = add(swc, mk(a, "Thread"));
    add(th, leaf_uuid(a, "Process", proc));
    add(th, leaf_uuid(a, "UniqueId", thread));
    add(swc, leaf_uuid(a, "UniqueId", &ctx));
    add(op, leaf_int(a, "RequestSizeHintIfCacheIsValid", 10));
    add(op, leaf_int(a, "RequestSizeHintIfCacheIsInvalid", 10));
    return op;
}

// The reply to an operation, encoded as the session would.
static uint8_t *encode_reply(vr_session *s, vr_result r, size_t *n) {
    vr_wsession ws;
    vr_wsession_init(&ws);
    vr_writer w;
    vr_w_init(&w, &ws);
    vr_w_start(&w, "Reply");
    if (r.fill) r.fill(s, &w, r.ctx);
    vr_w_end(&w, 1);
    uint8_t *p = vr_w_finish(&w, n);
    vr_w_free(&w);
    vr_wsession_free(&ws);
    return p;
}

static int contains(const uint8_t *p, size_t n, const uint8_t *needle, size_t k) {
    for (size_t i = 0; i + k <= n; i++) if (!memcmp(p + i, needle, k)) return 1;
    return 0;
}

// Replies are written after every operation of the batch has run.  With
// more new walks in one batch than the session keeps (64), the first walk's
// slot is reused before its reply is written.
static void test_walk_batch(void) {
    stream in = {0}; vr_io io; fake_target ft;
    vr_session *s = new_session(&in, &io, &ft);
    s->attached = 1;
    ft.base.ops->process(&ft.base, 58, &s->proc);
    vr_random_bytes(s->threads[0].id.b, 16); s->threads[0].tid = 100001;
    vr_random_bytes(s->threads[1].id.b, 16); s->threads[1].tid = 100002;
    s->nthreads = 2;
    vr_arena a = {0};
    vr_msg msg;
    memset(&msg, 0, sizeof(msg));
    vr_result first = h_stack_walk(s, walk_op(&a, &s->proc_uuid, &s->threads[0].id), &msg);
    for (int i = 0; i < 64; i++) h_stack_walk(s, walk_op(&a, &s->proc_uuid, &s->threads[1].id), &msg);
    size_t n = 0;
    uint8_t *p = encode_reply(s, first, &n);
    int has_a = p && contains(p, n, s->threads[0].id.b, 16), has_b = p && contains(p, n, s->threads[1].id.b, 16);
    char d[96];
    snprintf(d, sizeof(d), "first reply names thread A: %s, thread B: %s", has_a ? "yes" : "no", has_b ? "yes" : "no");
    check("stack walk: 65 new walks in one batch, the first reply still shows its own thread", has_a && !has_b, d);
    free(p);
    vr_arena_free(&msg.arena);
    vr_arena_free(&a);
    free(in.d); free(in.out);
    vr_session_close(s); free(s);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_nbfx_chunked_bytes();
    test_nbfx_session_strings();
    test_nmf_upgrade_length();
    test_nmf_envelope_size();
    test_session_message_limits();
    test_read_memory_budget();
    test_callback_nesting();
    test_walk_batch();
    printf(g_fail ? "FAIL\n" : "PASS\n");
    return g_fail;
}
