// SPDX-License-Identifier: GPL-3.0-only
//
// Host test of the session against real msvsmon captures:
//
//   [1] replay  - VS's recorded half of a session is fed to the C session on
//                 the fake target; everything we send must decode, our
//                 callbacks must match a shape real msvsmon sent, and no
//                 handler may log [ERR] or [TODO].
//   [2] stack walk conversation (captures with stack-walk replies): open /
//                 continue with cache / restart after a stack change, and the
//                 frames' register layout must match real msvsmon's.
//   [3] stopping events (captures with a step): breakpoint hit, step complete,
//                 async break and return values must match real shapes.
//
//   replay <capture.hexlog> [...]

#define _POSIX_C_SOURCE 200809L

#include "../session.c"
#include "../handlers.c"
#include "fake_target.h"
#include "host_sys.h"

#include <stdio.h>

// ---- capture loading --------------------------------------------------------------

typedef struct { int dir; uint8_t *data; size_t len; } env_t;      // dir: '<' VS->server, '>' server->VS
typedef struct { char key[32]; env_t *e; int n, cap; } capture_t;

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int load_hexlog(const char *path, capture_t *caps, int maxcaps) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }
    int ncaps = 0, untagged = 0;
    size_t cap = 1 << 20;
    char *line = (char *)malloc(cap);
    while (fgets(line, (int)cap, f)) {
        size_t ll = strlen(line);
        while (ll == cap - 1 && line[ll - 1] != '\n') {
            cap *= 2;
            line = (char *)realloc(line, cap);
            if (!fgets(line + ll, (int)(cap - ll), f)) break;
            ll = strlen(line);
        }
        if (strncmp(line, "[CONN] New connection", 21) == 0) { untagged++; continue; }
        if (strncmp(line, "HEX", 3) != 0 || (line[3] != '<' && line[3] != '>')) continue;
        char *p = line + 4, key[32];
        int kn = 0;
        while (*p >= '0' && *p <= '9' && kn < 30) key[kn++] = *p++;
        if (*p != ' ') continue;
        if (kn == 0) kn = snprintf(key, sizeof(key), "u%d", untagged);
        key[kn] = '\0';
        p++;
        capture_t *c = NULL;
        for (int i = 0; i < ncaps; i++) if (!strcmp(caps[i].key, key)) c = &caps[i];
        if (!c) {
            if (ncaps == maxcaps) continue;
            c = &caps[ncaps++];
            memset(c, 0, sizeof(*c));
            strcpy(c->key, key);
        }
        size_t n = 0, len = strlen(p) / 2;
        uint8_t *bin = (uint8_t *)malloc(len + 1);
        for (; hexval(p[0]) >= 0 && hexval(p[1]) >= 0; p += 2) bin[n++] = (uint8_t)(hexval(p[0]) << 4 | hexval(p[1]));
        if (c->n == c->cap) { c->cap = c->cap ? c->cap * 2 : 256; c->e = (env_t *)realloc(c->e, sizeof(env_t) * (size_t)c->cap); }
        c->e[c->n].dir = line[3];
        c->e[c->n].data = bin;
        c->e[c->n].len = n;
        c->n++;
    }
    fclose(f);
    free(line);
    return ncaps;
}

// ---- shapes -----------------------------------------------------------------------

typedef struct { char *s; size_t len, cap; } sbuf;

static void sb_add(sbuf *b, const char *s) {
    size_t n = strlen(s);
    if (b->len + n + 1 > b->cap) {
        b->cap = (b->len + n + 1) * 2;
        b->s = (char *)realloc(b->s, b->cap);
    }
    memcpy(b->s + b->len, s, n + 1);
    b->len += n;
}

// Element-name skeleton of a tree (values dropped).
static void shape(const vr_node *n, int depth, sbuf *out) {
    char line[512];
    snprintf(line, sizeof(line), "%*s%s%s\n", depth * 2, "", n->name, vr_is_null(n) ? " [null]" : "");
    sb_add(out, line);
    for (const vr_node *c = n->child; c; c = c->next) shape(c, depth + 1, out);
}

#define MAX_SHAPES 4096
typedef struct { char *op[MAX_SHAPES]; char *sk[MAX_SHAPES]; int n; } shape_set;

static int shape_has(const shape_set *set, const char *op, const char *sk) {
    for (int i = 0; i < set->n; i++)
        if (!strcmp(set->op[i], op) && (!sk || !strcmp(set->sk[i], sk))) return 1;
    return 0;
}

static void shape_add(shape_set *set, const char *op, const char *sk) {
    if (set->n == MAX_SHAPES || shape_has(set, op, sk)) return;
    set->op[set->n] = strdup(op);
    set->sk[set->n] = strdup(sk);
    set->n++;
}

static vr_node *body_of(vr_node *root) {
    vr_node *b = vr_path(root, "s:Envelope", "s:Body", NULL);
    return b ? b->child : NULL;
}

// Callback-request operation shapes of a server->VS envelope stream.
static void callback_shapes(env_t *e, int n, int dir, shape_set *set) {
    vr_rsession rs = {0};
    for (int i = 0; i < n; i++) {
        if (e[i].dir != dir) continue;
        vr_arena a = {0};
        const char *err;
        vr_node *root = vr_parse(&rs, &a, e[i].data, e[i].len, &err);
        vr_node *body = root ? body_of(root) : NULL;
        vr_node *req = vr_find(body, "Request");
        if (body && req && !strcmp(body->name, "DuplexCallbackRequestType"))
            for (vr_node *op = req->child; op; op = op->next) {
                sbuf b = {0};
                shape(op, 0, &b);
                shape_add(set, op->name, b.s);
                free(b.s);
            }
        vr_arena_free(&a);
    }
    vr_rsession_free(&rs);
}

// ---- in-memory io ------------------------------------------------------------------

typedef struct { const uint8_t *in; size_t inlen, inpos; uint8_t *out; size_t outlen, outcap; } mem_io;

static long mem_recv(void *ctx, void *buf, size_t n) {
    mem_io *m = (mem_io *)ctx;
    if (m->inpos >= m->inlen) return 0;
    if (n > m->inlen - m->inpos) n = m->inlen - m->inpos;
    memcpy(buf, m->in + m->inpos, n);
    m->inpos += n;
    return (long)n;
}

static long mem_send(void *ctx, const void *buf, size_t n) {
    mem_io *m = (mem_io *)ctx;
    if (m->outlen + n > m->outcap) {
        m->outcap = (m->outlen + n) * 2;
        m->out = (uint8_t *)realloc(m->out, m->outcap);
    }
    memcpy(m->out + m->outlen, buf, n);
    m->outlen += n;
    return (long)n;
}

static void put_mb32(uint8_t *b, size_t *n, uint32_t v) {
    do { uint8_t x = v & 0x7F; v >>= 7; b[(*n)++] = x | (v ? 0x80 : 0); } while (v);
}

// Split our NMF output into envelope payloads (after the preamble ack).
static int split_nmf(const uint8_t *p, size_t n, env_t **out) {
    size_t i = (n && p[0] == 0x0B) ? 1 : 0;
    int cnt = 0, cap = 0;
    *out = NULL;
    while (i < n && p[i] == 0x06) {
        i++;
        uint32_t len = 0;
        for (int shift = 0; i < n; shift += 7) {
            uint8_t b = p[i++];
            len |= (uint32_t)(b & 0x7F) << shift;
            if (!(b & 0x80)) break;
        }
        if (len > n - i) break;
        if (cnt == cap) { cap = cap ? cap * 2 : 64; *out = (env_t *)realloc(*out, sizeof(env_t) * (size_t)cap); }
        (*out)[cnt].dir = '>';
        (*out)[cnt].data = (uint8_t *)p + i;
        (*out)[cnt].len = len;
        cnt++;
        i += len;
    }
    return cnt;
}

static int g_problems;
static void count_problems(const char *line) {
    // In a replay, VS's step requests name VS's recorded thread ids, which the
    // fake target's threads (fresh ids) cannot match: expected, not a bug.
    if (strstr(line, "unknown stepper or thread")) return;
    if (strstr(line, "[ERR]") || strstr(line, "[TODO]")) {
        if (g_problems++ < 10) fprintf(stderr, "    %s\n", line);
    }
}

// ---- [1] replay ----------------------------------------------------------------------

static int check_replay(capture_t *c) {
    // Real msvsmon's event logical thread = the one VS answers callbacks on.
    vr_uuid event_ltid;
    int have_ltid = 0;
    vr_rsession rs = {0};
    for (int i = 0; i < c->n && !have_ltid; i++) {
        if (c->e[i].dir != '<') continue;
        vr_arena a = {0};
        const char *err;
        vr_node *root = vr_parse(&rs, &a, c->e[i].data, c->e[i].len, &err);
        vr_node *body = root ? body_of(root) : NULL;
        if (body && !strcmp(body->name, "DuplexCallbackReplyType"))
            have_ltid = vr_get_uuid(vr_path(body, "Header", "LogicalThreadId", NULL), &event_ltid) == 0;
        vr_arena_free(&a);
    }
    vr_rsession_free(&rs);

    const char *via = "net.tcp://127.0.0.1:4126/Microsoft/VisualStudio/msvsmon";
    size_t total = 64 + strlen(via);
    for (int i = 0; i < c->n; i++) if (c->e[i].dir == '<') total += c->e[i].len + 6;
    uint8_t *stream = (uint8_t *)malloc(total);
    size_t n = 0;
    memcpy(stream, "\x00\x01\x00\x01\x02\x02", 6); n = 6;
    put_mb32(stream, &n, (uint32_t)strlen(via));
    memcpy(stream + n, via, strlen(via)); n += strlen(via);
    memcpy(stream + n, "\x03\x08\x0c", 3); n += 3;
    for (int i = 0; i < c->n; i++) {
        if (c->e[i].dir != '<') continue;
        stream[n++] = 0x06;
        put_mb32(stream, &n, (uint32_t)c->e[i].len);
        memcpy(stream + n, c->e[i].data, c->e[i].len);
        n += c->e[i].len;
    }

    mem_io m = {stream, n, 0, NULL, 0, 0};
    vr_io io = {&m, mem_recv, mem_send, NULL};
    fake_target ft;
    fake_target_init(&ft);
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    vr_session_init(s, &io, &ft.base, 1);
    if (have_ltid) s->event_ltid = event_ltid;
    g_problems = 0;
    vr_log_hook = count_problems;
    vr_session_run(s);
    vr_session_close(s);
    vr_log_hook = NULL;

    env_t *ours;
    int nours = split_nmf(m.out, m.outlen, &ours);
    int errors = 0;
    vr_rsession check = {0};
    for (int i = 0; i < nours; i++) {
        vr_arena a = {0};
        const char *err = NULL;
        if (!vr_parse(&check, &a, ours[i].data, ours[i].len, &err)) {
            if (errors++ < 3) printf("  [FAIL] our env %d does not decode: %s\n", i + 1, err);
        }
        vr_arena_free(&a);
    }
    vr_rsession_free(&check);
    printf("[1] replay (#%s): sent %d envelopes, %d decode errors, %d handler errors/TODOs\n",
           c->key, nours, errors, g_problems);

    shape_set *real = (shape_set *)calloc(1, sizeof(shape_set));
    shape_set *mine = (shape_set *)calloc(1, sizeof(shape_set));
    callback_shapes(c->e, c->n, '>', real);
    callback_shapes(ours, nours, '>', mine);
    int ok = errors == 0 && g_problems == 0;
    for (int i = 0; i < mine->n; i++) {
        if (!shape_has(real, mine->op[i], NULL)) {
            printf("    %s: no reference in capture\n", mine->op[i]);
            continue;
        }
        int match = shape_has(real, mine->op[i], mine->sk[i]);
        printf("    %s: %s\n", mine->op[i], match ? "matches a real msvsmon variant" : "DIFFERS from real msvsmon");
        if (!match) { ok = 0; printf("%s", mine->sk[i]); }
    }
    free(ours);
    free(m.out);
    free(stream);
    free(s);
    return ok;
}

// ---- [2] stack walk ----------------------------------------------------------------------

#define WALK_OP "IDkmMergedMonitorStackWalk164_RuntimeWalkNextFramesAndCheckCache164"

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

static vr_node *leaf_uuid(vr_arena *a, const char *name, const vr_uuid *u) {
    vr_node *n = mk(a, name);
    uint8_t *b = (uint8_t *)vr_arena_alloc(a, 16);
    memcpy(b, u->b, 16);
    n->value.kind = VR_V_UUID; n->value.data = b; n->value.len = 16;
    return n;
}

static vr_node *leaf_int(vr_arena *a, const char *name, int64_t v) {
    vr_node *n = mk(a, name);
    n->value.kind = VR_V_INT; n->value.i = v;
    return n;
}

static vr_node *walk_request(vr_arena *a, const vr_uuid *proc, const vr_uuid *thread, const vr_uuid *ctx, int hint, int cached) {
    vr_node *op = mk(a, WALK_OP);
    vr_node *swc = add(op, mk(a, "StackWalkContext"));
    vr_node *th = add(swc, mk(a, "Thread"));
    add(th, leaf_uuid(a, "Process", proc));
    add(th, leaf_uuid(a, "UniqueId", thread));
    add(swc, leaf_uuid(a, "UniqueId", ctx));
    add(op, leaf_int(a, "RequestSizeHintIfCacheIsValid", hint));
    add(op, leaf_int(a, "RequestSizeHintIfCacheIsInvalid", hint));
    if (cached) add(op, mk(a, "CachedHash"));
    return op;
}

// Skeleton of one Frames element, with (register id, value width) pairs.
static void frame_shape(const vr_node *frame, sbuf *out) {
    for (const vr_node *c = frame->child; c; c = c->next) {
        if (strcmp(c->name, "Registers") == 0) {
            const vr_node *regs = vr_find(c, "DkmX64FrameRegisters");
            sb_add(out, "R:");
            for (const vr_node *u = regs ? regs->child : NULL; u; u = u->next) {
                char tmp[64];
                if (!strcmp(u->name, "UnwoundRegisters"))
                    snprintf(tmp, sizeof(tmp), "%lld/%zu,", (long long)vr_get_int(vr_find(u, "Identifier"), -1),
                             vr_find(u, "Value") ? vr_find(u, "Value")->value.len : 0);
                else
                    snprintf(tmp, sizeof(tmp), "<%s>", u->name);
                sb_add(out, tmp);
            }
            sb_add(out, "\n");
        } else {
            shape(c, 0, out);
        }
    }
}

typedef struct { vr_rsession rs; vr_arena a; } reader_t;

static vr_node *reply_op(reader_t *r, mem_io *m, vr_node **new_objects) {
    env_t *e;
    int n = split_nmf(m->out, m->outlen, &e);
    const char *err;
    // Decoded values point into the payload: keep a copy that outlives m->out.
    uint8_t *copy = n ? (uint8_t *)vr_arena_alloc(&r->a, e[n - 1].len + 1) : NULL;
    if (copy) memcpy(copy, e[n - 1].data, e[n - 1].len);
    vr_node *root = copy ? vr_parse(&r->rs, &r->a, copy, e[n - 1].len, &err) : NULL;
    free(e);
    vr_node *body = root ? body_of(root) : NULL;
    *new_objects = vr_path(body, "Header", "NewObjects", NULL);
    return vr_path(body, "Reply", NULL) ? vr_path(body, "Reply", NULL)->child : NULL;
}

static int check_stack_walk(capture_t *c) {
    shape_set *top = (shape_set *)calloc(1, sizeof(shape_set)), *caller = (shape_set *)calloc(1, sizeof(shape_set));
    shape_set *tail = (shape_set *)calloc(1, sizeof(shape_set)), *objs = (shape_set *)calloc(1, sizeof(shape_set));
    vr_rsession rs = {0};
    int nreal = 0;
    for (int i = 0; i < c->n; i++) {
        if (c->e[i].dir != '>') continue;
        vr_arena a = {0};
        const char *err;
        vr_node *root = vr_parse(&rs, &a, c->e[i].data, c->e[i].len, &err);
        vr_node *body = root ? body_of(root) : NULL;
        vr_node *rep = vr_find(body, "Reply");
        for (vr_node *op = rep ? rep->child : NULL; op; op = op->next) {
            if (strcmp(op->name, WALK_OP)) continue;
            nreal++;
            sbuf ob = {0}, tb = {0};
            shape(vr_path(body, "Header", "NewObjects", NULL), 0, &ob);
            shape_add(objs, "objs", ob.s);
            for (vr_node *f = op->child; f; f = f->next) {
                if (strcmp(f->name, "Frames")) { sb_add(&tb, f->name); sb_add(&tb, ","); continue; }
                sbuf fb = {0};
                frame_shape(f, &fb);
                shape_add(vr_get_int(vr_find(f, "Flags"), 0) == 0x201 ? top : caller, "f", fb.s);
                free(fb.s);
            }
            shape_add(tail, "tail", tb.s ? tb.s : "");
            free(ob.s); free(tb.s);
        }
        vr_arena_free(&a);
    }
    vr_rsession_free(&rs);
    if (!nreal) return 1;

    mem_io m = {NULL, 0, 0, NULL, 0, 0};
    vr_io io = {&m, mem_recv, mem_send, NULL};
    fake_target ft;
    fake_target_init(&ft);
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    vr_session_init(s, &io, &ft.base, 1);
    s->attached = 1;
    ft.base.ops->process(&ft.base, 58, &s->proc);
    vr_random_bytes(s->proc_uuid.b, 16);
    vr_module mods[3];
    int nm = ft.base.ops->modules(&ft.base, 58, mods, 3);
    for (int i = 0; i < nm; i++) { s->modules[i].m = mods[i]; vr_random_bytes(s->modules[i].id.b, 16); }
    s->nmodules = nm;
    vr_uuid t_uuid;
    vr_random_bytes(t_uuid.b, 16);
    s->threads[0].tid = 100001; s->threads[0].id = t_uuid; s->nthreads = 1;
    vr_frame fr[8];
    int expected = ft.base.ops->stack(&ft.base, 58, 100001, fr, 8);

    reader_t rd = {{0}, {0}};
    vr_node *results[3], *headers[3];
    vr_uuid vs_ctx, ctx;
    vr_random_bytes(vs_ctx.b, 16);
    g_problems = 0;
    vr_log_hook = count_problems;
    for (int k = 0; k < 3; k++) {
        vr_msg msg;
        memset(&msg, 0, sizeof(msg));
        vr_random_bytes(msg.ltid.b, 16);
        msg.has_ltid = 1;
        if (k == 2) ft.rbx_override = 0xDEAD;                    // the stack changes
        vr_node *op = k == 0 ? walk_request(&msg.arena, &s->proc_uuid, &t_uuid, &vs_ctx, 2, 0)
                             : walk_request(&msg.arena, &s->proc_uuid, &t_uuid, &ctx, 5000, 1);
        msg.ops[0] = op;
        msg.nops = 1;
        vr_result r = h_stack_walk(s, op, &msg);
        m.outlen = 0;
        vr_reply(s, &msg, &r);
        vr_arena_free(&msg.arena);
        ft.rbx_override = 0;
        results[k] = reply_op(&rd, &m, &headers[k]);
        if (k == 0) vr_get_uuid(vr_path(results[0], "ActualStackWalkContext", "UniqueId", NULL), &ctx);
    }
    vr_log_hook = NULL;

    int count[3] = {0};
    for (int k = 0; k < 3; k++)
        for (vr_node *f = results[k] ? results[k]->child : NULL; f; f = f->next) count[k] += !strcmp(f->name, "Frames");
    vr_uuid ctx2, ctx3, ann0, ann2;
    int ok = results[0] && results[1] && results[2];
    ok = ok && count[0] == 2 && !vr_get_bool(vr_find(results[0], "EndOfStack"), 1) && !vr_get_bool(vr_find(results[0], "IsCacheValid"), 1);
    ok = ok && count[1] == expected - 2 && vr_get_bool(vr_find(results[1], "EndOfStack"), 0) && vr_get_bool(vr_find(results[1], "IsCacheValid"), 0);
    ok = ok && !vr_get_uuid(vr_path(results[1], "ActualStackWalkContext", "UniqueId", NULL), &ctx2) && same_uuid(&ctx2, &ctx);
    ok = ok && count[2] == expected && !vr_get_bool(vr_find(results[2], "IsCacheValid"), 1);
    // a new server context is announced in NewObjects on open/restart, not on resume
    ok = ok && headers[0] && headers[0]->child && !vr_get_uuid(vr_find(headers[0]->child, "UniqueId"), &ann0) && same_uuid(&ann0, &ctx);
    ok = ok && headers[1] && !headers[1]->child;
    ok = ok && headers[2] && headers[2]->child && !vr_get_uuid(vr_find(headers[2]->child, "UniqueId"), &ann2)
         && !vr_get_uuid(vr_path(results[2], "ActualStackWalkContext", "UniqueId", NULL), &ctx3)
         && same_uuid(&ann2, &ctx3) && !same_uuid(&ctx3, &ctx);
    if (!ok) {
        vr_uuid a, b, d, e;
        int ga = vr_get_uuid(vr_path(results[1], "ActualStackWalkContext", "UniqueId", NULL), &a);
        int gb = vr_get_uuid(vr_find(headers[0]->child, "UniqueId"), &b);
        int gd = vr_get_uuid(vr_find(headers[2]->child, "UniqueId"), &d);
        int ge = vr_get_uuid(vr_path(results[2], "ActualStackWalkContext", "UniqueId", NULL), &e);
        printf("    ctx2==ctx %d(%d) ann0==ctx %d(%d) ann2==ctx3 %d(%d,%d) ctx3!=ctx %d\n",
               same_uuid(&a, &ctx), ga, same_uuid(&b, &ctx), gb, same_uuid(&d, &e), gd, ge, !same_uuid(&e, &ctx));
        printf("    eos0=%d valid0=%d eos1=%d valid1=%d valid2=%d hdr0=%p child0=%p hdr1child=%p hdr2child=%p\n",
               vr_get_bool(vr_find(results[0], "EndOfStack"), -1), vr_get_bool(vr_find(results[0], "IsCacheValid"), -1),
               vr_get_bool(vr_find(results[1], "EndOfStack"), -1), vr_get_bool(vr_find(results[1], "IsCacheValid"), -1),
               vr_get_bool(vr_find(results[2], "IsCacheValid"), -1), (void *)headers[0],
               headers[0] ? (void *)headers[0]->child : NULL, headers[1] ? (void *)headers[1]->child : NULL,
               headers[2] ? (void *)headers[2]->child : NULL);
    }
    printf("[2] stack walk conversation (#%s): %s (frames %d+%d of %d, restart %d)\n", c->key,
           ok ? "ok" : "WRONG", count[0], count[1], expected, count[2]);

    int top_ok = 1, caller_ok = 1, tail_ok = 1, objs_ok = 1, first = 1;
    for (int k = 0; k < 2; k++)
        for (vr_node *f = results[k] ? results[k]->child : NULL; f; f = f->next) {
            if (strcmp(f->name, "Frames")) continue;
            sbuf fb = {0};
            frame_shape(f, &fb);
            if (first) top_ok = shape_has(top, "f", fb.s);
            else caller_ok &= shape_has(caller, "f", fb.s);
            first = 0;
            free(fb.s);
        }
    for (int k = 0; k < 3; k++) {
        sbuf tb = {0}, ob = {0};
        for (vr_node *f = results[k] ? results[k]->child : NULL; f; f = f->next)
            if (strcmp(f->name, "Frames")) { sb_add(&tb, f->name); sb_add(&tb, ","); }
        tail_ok &= shape_has(tail, "tail", tb.s ? tb.s : "");
        if (headers[k]) { shape(headers[k], 0, &ob); objs_ok &= shape_has(objs, "objs", ob.s); }
        free(tb.s); free(ob.s);
    }
    printf("    top frame matches real: %d; caller frames: %d; reply tail: %d; header NewObjects: %d\n",
           top_ok, caller_ok, tail_ok, objs_ok);
    vr_arena_free(&rd.a);
    vr_rsession_free(&rd.rs);
    vr_session_close(s);
    free(s); free(m.out);
    return ok && top_ok && caller_ok && tail_ok && objs_ok && g_problems == 0;
}

// ---- [3] stopping events -------------------------------------------------------------------

static int check_event_shapes(capture_t *c) {
    shape_set *real = (shape_set *)calloc(1, sizeof(shape_set));
    callback_shapes(c->e, c->n, '>', real);
    if (!shape_has(real, "IDkmStoppingEventManagerDispatcherService_SendStoppingEventsToIDE", NULL)) return 1;
    // only captures with a completed step carry all the shapes
    int has_step = 0;
    for (int i = 0; i < real->n; i++) has_step |= strstr(real->sk[i], "XapiStepCompleteEvent") != NULL;
    if (!has_step) return 1;

    mem_io m = {NULL, 0, 0, NULL, 0, 0};
    vr_io io = {&m, mem_recv, mem_send, NULL};
    fake_target ft;
    fake_target_init(&ft);
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    vr_session_init(s, &io, &ft.base, 1);
    s->attached = 1;
    ft.base.ops->process(&ft.base, 58, &s->proc);
    vr_random_bytes(s->proc_uuid.b, 16);
    vr_module mods[3];
    int nm = ft.base.ops->modules(&ft.base, 58, mods, 3);
    for (int i = 0; i < nm; i++) { s->modules[i].m = mods[i]; vr_random_bytes(s->modules[i].id.b, 16); }
    s->nmodules = nm;
    vr_uuid thread, bp;
    vr_random_bytes(thread.b, 16);
    vr_random_bytes(bp.b, 16);
    vr_log_quiet = 1;

    int ok = 1;
    for (int k = 0; k < 4; k++) {
        m.outlen = 0;
        vr_wsession_free(&s->wsess);         // each event decoded on its own: fresh dictionary
        vr_wsession_init(&s->wsess);
        const char *name = "?";
        if (k == 0) { name = "XapiRuntimeBreakpointEvent"; cb_breakpoint_hit(s, &bp, &thread); }
        if (k == 1) { name = "XapiStepCompleteEvent"; step_ctx sc = {bp, thread}; cb_stopping_event(s, name, fill_step_complete, &sc); }
        if (k == 2) { name = "XapiAsyncBreakCompleteEvent"; cb_async_break_complete(s, &thread); }
        if (k == 3) {
            name = "IDkmReturnValuesNotification_OnReturnValues";
            if (!shape_has(real, name, NULL)) continue;
            vr_step st;
            memset(&st, 0, sizeof(st));
            st.stepper = bp; st.tid = 100001; st.return_from = mods[0].base + 0x1000;
            cb_return_values(s, &st, &thread);
        }
        s->closed = 0;                       // no VS to answer: the callback just fails
        env_t *e;
        int n = split_nmf(m.out, m.outlen, &e);
        shape_set *mine = (shape_set *)calloc(1, sizeof(shape_set));
        callback_shapes(e, n, '>', mine);
        int match = mine->n > 0 && shape_has(real, mine->op[0], mine->sk[0]);
        printf("    %s: %s\n", name, match ? "matches real msvsmon" : "DIFFERS");
        if (!match && mine->n) {
            printf("--- ours (%d shapes):\n%s", mine->n, mine->sk[0]);
            for (int i = 0; i < real->n; i++)
                if (!strcmp(real->op[i], mine->op[0]) && strstr(real->sk[i], k == 3 ? "ReturnValues" : name)) {
                    printf("--- real:\n%s", real->sk[i]);
                    break;
                }
        }
        ok &= match;
        free(e);
    }
    vr_log_quiet = 0;
    printf("[3] stopping events vs capture (#%s): %s\n", c->key, ok ? "ok" : "FAILED");
    free(m.out); free(s);
    return ok;
}

int main(int argc, char **argv) {
    int ok = 1;
    vr_log_quiet = 1;
    for (int a = 1; a < argc; a++) {
        capture_t caps[16];
        int n = load_hexlog(argv[a], caps, 16);
        printf("== %s\n", strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a]);
        for (int i = 0; i < n; i++) {
            ok &= check_replay(&caps[i]);
            ok &= check_stack_walk(&caps[i]);
            ok &= check_event_shapes(&caps[i]);
        }
    }
    printf(ok ? "PASS\n" : "FAIL\n");
    return !ok;
}
