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
//   [4] changes (captures with a memory write): memory and register writes,
//                 Set Next Statement, Freeze/Thaw counts, the exception
//                 triggers' SourceId, and the exception event's shape.
//
//   [5] synthetic session (always, no captures needed): attach with VS's
//                 callback replies scripted, a stack walk, a memory read and a
//                 detach on the fake target; then the conditions checks.
//
//   replay <capture.hexlog> [...]
//   replay                         synthetic checks only

#define _POSIX_C_SOURCE 200809L

#include "../session.c"
#include "../handlers.c"
#include "fake_target.h"
#include "host_sys.h"

#include <stdio.h>

// ---- capture loading --------------------------------------------------------------

typedef struct { int dir; uint8_t *data; size_t len; } env_t;      // dir: '<' VS->server, '>' server->VS
typedef struct { char key[32]; env_t *e; int n, cap; } capture_t;

static void captures_free(capture_t *caps, int n) {
    for (int i = 0; i < n; i++) {
        for (int k = 0; k < caps[i].n; k++) free(caps[i].e[k].data);
        free(caps[i].e);
    }
}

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

static void shape_free(shape_set *set) {
    for (int i = 0; set && i < set->n; i++) { free(set->op[i]); free(set->sk[i]); }
    free(set);
}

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

// Callback shapes of every capture given: each is a real msvsmon variant.
static shape_set *g_real_shapes;

static int check_replay(capture_t *c) {
    // Real msvsmon's event logical thread = the one VS answers callbacks on.
    vr_uuid event_ltid;
    int have_ltid = 0;
    int av_stage = -1;          // VS's last setting for access violations, if sent
    vr_rsession rs = {0};
    for (int i = 0; i < c->n; i++) {
        if (c->e[i].dir != '<') continue;
        vr_arena a = {0};
        const char *err;
        vr_node *root = vr_parse(&rs, &a, c->e[i].data, c->e[i].len, &err);
        vr_node *body = root ? body_of(root) : NULL;
        if (!have_ltid && body && !strcmp(body->name, "DuplexCallbackReplyType"))
            have_ltid = vr_get_uuid(vr_path(body, "Header", "LogicalThreadId", NULL), &event_ltid) == 0;
        for (vr_node *op = vr_find(body, "Request") ? vr_find(body, "Request")->child : NULL; op; op = op->next) {
            vr_node *ct = vr_path(op, "Trigger", "DkmExceptionCodeTrigger", NULL);
            if (!strcmp(op->name, "IDkmExceptionManager_AddExceptionTrigger") && ct
                && (uint32_t)vr_get_int(vr_find(ct, "Code"), 0) == 0xC0000005)
                av_stage = (int)vr_get_int(vr_find(ct, "ProcessingStage"), -1);
        }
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
    // Every operation of a batch counts (VS sends 700+ exception triggers).
    int settings_ok = av_stage < 0 || exception_stage(s, 0xC0000005) == av_stage;
    if (!settings_ok) printf("    access violation setting %d, VS sent %d\n", exception_stage(s, 0xC0000005), av_stage);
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

    shape_set *real = g_real_shapes;
    shape_set *mine = (shape_set *)calloc(1, sizeof(shape_set));
    callback_shapes(ours, nours, '>', mine);
    int ok = errors == 0 && g_problems == 0 && settings_ok;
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
    shape_free(mine);
    vr_session_close(s); free(s);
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
    if (!nreal) { shape_free(top); shape_free(caller); shape_free(tail); shape_free(objs); return 1; }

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
        msg.ops = &op;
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
    shape_free(top); shape_free(caller); shape_free(tail); shape_free(objs);
    vr_session_close(s); free(s); free(m.out);
    return ok && top_ok && caller_ok && tail_ok && objs_ok && g_problems == 0;
}

// ---- [3] stopping events -------------------------------------------------------------------

static int check_event_shapes(capture_t *c) {
    shape_set *real = (shape_set *)calloc(1, sizeof(shape_set));
    callback_shapes(c->e, c->n, '>', real);
    if (!shape_has(real, "IDkmStoppingEventManagerDispatcherService_SendStoppingEventsToIDE", NULL)) { shape_free(real); return 1; }
    // only captures with a completed step carry all the shapes
    int has_step = 0;
    for (int i = 0; i < real->n; i++) has_step |= strstr(real->sk[i], "XapiStepCompleteEvent") != NULL;
    if (!has_step) { shape_free(real); return 1; }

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
        shape_free(mine);
        free(e);
    }
    vr_log_quiet = 0;
    printf("[3] stopping events vs capture (#%s): %s\n", c->key, ok ? "ok" : "FAILED");
    shape_free(real);
    free(m.out); vr_session_close(s); free(s);
    return ok;
}

// ---- [4] changes and exceptions ----------------------------------------------------------

static vr_node *leaf_bytes(vr_arena *a, const char *name, const void *v, size_t n) {
    vr_node *x = mk(a, name);
    uint8_t *b = (uint8_t *)vr_arena_alloc(a, n + 1);
    memcpy(b, v, n);
    x->value.kind = VR_V_BYTES; x->value.data = b; x->value.len = n;
    return x;
}

static vr_node *leaf_u64(vr_arena *a, const char *name, uint64_t v) {
    vr_node *x = mk(a, name);
    x->value.kind = VR_V_INT; x->value.i = (int64_t)v;
    return x;
}

static vr_node *frame_node(vr_arena *a, const char *name, const vr_uuid *thread, uint64_t ip, uint64_t base) {
    vr_node *f = mk(a, name);
    vr_node *th = add(f, mk(a, "Thread"));
    add(th, leaf_uuid(a, "UniqueId", thread));
    vr_node *cpu = add(add(add(f, mk(a, "InstructionAddress")), mk(a, "DkmNativeInstructionAddress")), mk(a, "CPUInstruction"));
    add(cpu, leaf_u64(a, "InstructionPointer", ip));
    add(f, leaf_u64(a, "FrameBase", base));
    vr_uuid id;
    vr_random_bytes(id.b, 16);                // VS's own frame id: not ours
    add(f, leaf_uuid(a, "UniqueId", &id));
    return f;
}

static int count_of(vr_result r) {
    return r.kind == VR_RES_OUT ? (int)((count_ctx *)r.ctx)->count : -100;
}

static int check_changes(capture_t *c) {
    int has_write = 0;
    vr_rsession rs = {0};
    vr_uuid source = {{0}};
    fake_target ft;
    fake_target_init(&ft);
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    mem_io m = {NULL, 0, 0, NULL, 0, 0};
    vr_io io = {&m, mem_recv, mem_send, NULL};
    vr_session_init(s, &io, &ft.base, 1);
    s->attached = 1;
    ft.base.ops->process(&ft.base, 58, &s->proc);
    vr_random_bytes(s->proc_uuid.b, 16);
    vr_module mods[3];
    int nm = ft.base.ops->modules(&ft.base, 58, mods, 3);
    for (int i = 0; i < nm; i++) { s->modules[i].m = mods[i]; vr_random_bytes(s->modules[i].id.b, 16); }
    s->nmodules = nm;

    // VS's recorded requests: the exception triggers set our SourceId.
    vr_msg dummy;
    memset(&dummy, 0, sizeof(dummy));
    for (int i = 0; i < c->n; i++) {
        if (c->e[i].dir != '<') continue;
        vr_arena a = {0};
        const char *err;
        vr_node *root = vr_parse(&rs, &a, c->e[i].data, c->e[i].len, &err);
        vr_node *req = vr_find(root ? body_of(root) : NULL, "Request");
        for (vr_node *op = req ? req->child : NULL; op; op = op->next) {
            if (!strcmp(op->name, "IDkmMemoryOperation_WriteMemory")) has_write = 1;
            if (!strcmp(op->name, "IDkmExceptionManager_AddExceptionTrigger")) h_exception_trigger(s, op, &dummy);
            if (!strcmp(op->name, "XapiExceptionTriggerHitEvent")) {}
        }
        vr_arena_free(&a);
    }
    vr_rsession_free(&rs);
    if (!has_write) { vr_session_close(s); free(s); free(m.out); return 1; }
    // The SourceId real msvsmon put in its hits.
    vr_rsession rs2 = {0};
    for (int i = 0; i < c->n; i++) {
        if (c->e[i].dir != '>') continue;
        vr_arena a = {0};
        const char *err;
        vr_node *root = vr_parse(&rs2, &a, c->e[i].data, c->e[i].len, &err);
        vr_node *hit = vr_path(root ? body_of(root) : NULL, "Request",
                               "IDkmStoppingEventManagerDispatcherService_SendStoppingEventsToIDE",
                               "Events", "XapiExceptionTriggerHitEvent", "Hit", NULL);
        if (hit) vr_get_uuid(vr_find(hit, "SourceId"), &source);
        vr_arena_free(&a);
    }
    vr_rsession_free(&rs2);
    int src_ok = same_uuid(&source, &s->exc_source) && source.b[0];
    // Exception Settings from VS's triggers: access violation breaks when
    // thrown (33), others when unhandled (the global 32).
    src_ok = src_ok && exception_stage(s, 0xC0000005) == 33 && exception_stage(s, 0xC000001D) == 32
             && exception_stage(s, 0x12345678) == (s->exc_global_stage >= 0 ? s->exc_global_stage : 0x20);

    vr_arena a = {0};
    vr_msg msg;
    memset(&msg, 0, sizeof(msg));
    vr_uuid thread;
    vr_random_bytes(thread.b, 16);
    s->threads[0].tid = 100001; s->threads[0].id = thread; s->nthreads = 1;
    s->threads[0].top_ip = 0x401a30; s->threads[0].top_base = 0x7ff0100;

    // memory
    vr_node *op = mk(&a, "IDkmMemoryOperation_WriteMemory");
    add(op, leaf_u64(&a, "Address", 0x7ff615482bd0ull));
    add(op, leaf_bytes(&a, "Data", "\x27\x28", 2));
    vr_result r = h_write_memory(s, op, &msg);
    int mem_ok = r.status == VR_S_OK && ft.wrote_addr == 0x7ff615482bd0ull && ft.nwrote == 2 && ft.wrote[1] == 0x28;

    // registers: RAX, then EAX (merged into RAX), then a caller frame (refused)
    op = mk(&a, "IDkmRegisterWrite_SetRegisterValue");
    add(op, frame_node(&a, "StackWalkFrame", &thread, 0x401a30, 0x7ff0100));
    add(op, leaf_int(&a, "RegisterIndex", 328));
    add(op, leaf_bytes(&a, "Value", "\x34\x12\0\0\0\0\0\0", 8));
    r = h_set_register(s, op, &msg);
    int reg_ok = r.status == VR_S_OK && ft.set_tid == 100001 && ft.set_reg == VR_RAX && ft.set_value == 0x1234;
    op = mk(&a, "IDkmRegisterWrite_SetRegisterValue");
    add(op, frame_node(&a, "StackWalkFrame", &thread, 0x401a30, 0x7ff0100));
    add(op, leaf_int(&a, "RegisterIndex", 18));                     // ECX
    add(op, leaf_bytes(&a, "Value", "\xef\xbe\xad\xde", 4));
    r = h_set_register(s, op, &msg);
    reg_ok = reg_ok && r.status == VR_S_OK && ft.set_reg == VR_RCX && ft.set_value == 0xdeadbeef;
    op = mk(&a, "IDkmRegisterWrite_SetRegisterValue");
    add(op, frame_node(&a, "StackWalkFrame", &thread, 0x401b00, 0x7ff0180));
    add(op, leaf_int(&a, "RegisterIndex", 328));
    add(op, leaf_bytes(&a, "Value", "\0\0\0\0\0\0\0\0", 8));
    ft.set_reg = -1;
    r = h_set_register(s, op, &msg);
    reg_ok = reg_ok && r.status == VR_E_NOTIMPL && ft.set_reg == -1;

    // Set Next Statement
    op = mk(&a, "IDkmRuntimeSetNextStatement_SetNextStatement");
    add(op, frame_node(&a, "Frame", &thread, 0x401a30, 0x7ff0100));
    vr_node *ns = add(add(add(op, mk(&a, "NewStatement")), mk(&a, "DkmNativeInstructionAddress")), mk(&a, "CPUInstruction"));
    add(ns, leaf_u64(&a, "InstructionPointer", 0x401a35));
    r = h_set_next_statement(s, op, &msg);
    int sns_ok = r.status == VR_S_OK && ft.set_reg == VR_RIP && ft.set_value == 0x401a35;

    // An assignment in the Watch window: PushConstant, RegisterWrite 33 (RIP).
    op = mk(&a, "IDkmCompiledInspectionQueryProcessor_ExecuteQuery");
    vr_node *q = add(add(op, mk(&a, "Query")), mk(&a, "DkmCompiledILInspectionQuery"));
    vr_node *pc = add(add(q, mk(&a, "Instructions")), mk(&a, "DkmILPushConstant"));
    add(pc, leaf_bytes(&a, "Value", "\x1a\x1a\x40\0\0\0\0\0", 8));
    vr_node *rw = add(add(q, mk(&a, "Instructions")), mk(&a, "DkmILRegisterWrite"));
    add(rw, leaf_int(&a, "RegisterId", 33));
    add(add(op, mk(&a, "ILContext")), frame_node(&a, "StackFrame", &thread, 0x401a30, 0x7ff0100));
    ft.set_reg = -1;
    r = h_execute_query(s, op, &msg);
    sns_ok = sns_ok && r.kind == VR_RES_OUT && ft.set_reg == VR_RIP && ft.set_value == 0x401a1a;

    // Freeze / Thaw: Suspend and Resume answer the count before; Get the count.
    op = mk(&a, "IDkmThreadSuspension_Suspend");
    vr_node *th = add(op, mk(&a, "Thread"));
    add(th, leaf_uuid(&a, "UniqueId", &thread));
    int c1 = count_of(h_suspend(s, op, &msg)), c2 = count_of(h_suspension_count(s, op, &msg));
    int c3 = count_of(h_resume(s, op, &msg)), c4 = count_of(h_suspension_count(s, op, &msg));
    int susp_ok = c1 == 0 && c2 == 1 && c3 == 1 && c4 == 0;
    vr_arena_free(&a);
    vr_arena_free(&msg.arena);

    // exception event shape vs real msvsmon's
    shape_set *real = g_real_shapes;
    vr_event ev = {.kind = VR_EV_STOPPED, .tid = 100001, .sig = 11, .reason = VR_STOP_SIGNAL,
                   .sig_code = 1, .fault_addr = 0x2a0, .ip = mods[0].base + 0x100};
    vr_log_quiet = 1;
    int exc_ok = 1;
    for (int k = 0; k < 3; k++) {
        m.outlen = 0;
        vr_wsession_free(&s->wsess);
        vr_wsession_init(&s->wsess);
        exc_ctx x;
        memset(&x, 0, sizeof(x));
        x.ev = &ev;
        x.thread = thread;
        if (k == 1) { ev.sig = 8; ev.sig_code = 2; }  // SIGFPE, integer division by zero: no parameters
        if (k == 2) { ev.sig = 11; ev.ip = ev.fault_addr = 0x6e038c; }   // a jump outside every module
        exception_code(&ev, &x);
        x.stage = k ? STAGE_UNHANDLED : STAGE_THROWN;
        cb_stopping_event(s, "XapiExceptionTriggerHitEvent", fill_exception, &x);
        s->closed = 0;
        env_t *e;
        int n = split_nmf(m.out, m.outlen, &e);
        shape_set *mine = (shape_set *)calloc(1, sizeof(shape_set));
        callback_shapes(e, n, '>', mine);
        int match = mine->n > 0 && shape_has(real, mine->op[0], mine->sk[0]);
        if (!match && mine->n) printf("--- ours:\n%s", mine->sk[0]);
        exc_ok &= match;
        shape_free(mine);
        free(e);
    }
    // A crashed process: every thread's exit, then the process's, with the
    // crash's Win32 code, each shaped as real msvsmon's.
    m.outlen = 0;
    vr_wsession_free(&s->wsess);
    vr_wsession_init(&s->wsess);
    vr_random_bytes(s->threads[1].id.b, 16);
    s->threads[1].tid = 100002;
    s->nthreads = 2;
    // VS's side: a StatusCode reply to each of the three callbacks.
    vr_wsession vs;
    vr_wsession_init(&vs);
    uint8_t *replies = NULL;
    size_t rlen = 0;
    for (int k = 0; k < 3; k++) {
        vr_writer w;
        vr_w_init(&w, &vs);
        vr_w_envelope_start(&w, VR_ACTION "DuplexCallbackReply", NULL);
        vr_w_start(&w, "DuplexCallbackReplyType");
        vr_w_xmlns(&w, VR_NS);
        vr_w_start(&w, "Header");
        vr_w_leaf_uuid(&w, "LogicalThreadId", s->event_ltid.b);
        vr_w_empty(&w, "ClosedObjects");
        vr_w_empty(&w, "NewObjects");
        vr_w_end(&w, 1);
        vr_w_start(&w, "Reply");
        vr_w_leaf_int(&w, "StatusCode", 0);
        vr_w_end(&w, 4);                     // Reply, DuplexCallbackReplyType, s:Body, s:Envelope
        size_t n = 0;
        uint8_t *p = vr_w_finish(&w, &n);
        vr_w_free(&w);
        replies = (uint8_t *)realloc(replies, rlen + n + 8);
        replies[rlen++] = 0x06;
        put_mb32(replies, &rlen, (uint32_t)n);
        memcpy(replies + rlen, p, n);
        rlen += n;
        free(p);
    }
    vr_wsession_free(&vs);
    m.in = replies; m.inlen = rlen; m.inpos = 0;
    vr_event gone = {.kind = VR_EV_KILLED, .code = 11};
    on_target_event(s, &gone);
    free(replies);
    s->closed = 0;
    env_t *ge;
    int gn = split_nmf(m.out, m.outlen, &ge);
    shape_set *gs = (shape_set *)calloc(1, sizeof(shape_set));
    int nthread_exit = 0, nproc_exit = 0, exit_ok = 1;
    vr_rsession grs = {0};
    for (int i = 0; i < gn; i++) {
        vr_arena ga = {0};
        const char *err;
        vr_node *root = vr_parse(&grs, &ga, ge[i].data, ge[i].len, &err);
        vr_node *req = vr_find(root ? body_of(root) : NULL, "Request");
        for (vr_node *o = req ? req->child : NULL; o; o = o->next) {
            if (!strcmp(o->name, "IDkmThreadExitNotification_OnThreadExit")) nthread_exit++;
            if (!strcmp(o->name, "IDkmProcessExitNotification_OnProcessExit")) {
                nproc_exit++;
                exit_ok &= vr_get_int(vr_find(o, "ExitCode"), 0) == 0xC0000005;    // unsigned, as VS reads it
            }
        }
        vr_arena_free(&ga);
    }
    vr_rsession_free(&grs);
    callback_shapes(ge, gn, '>', gs);
    for (int i = 0; i < gs->n; i++) exit_ok &= shape_has(g_real_shapes, gs->op[i], gs->sk[i]);
    shape_free(gs);
    exit_ok &= nthread_exit == 2 && nproc_exit == 1 && s->nthreads == 0;
    free(ge);
    vr_log_quiet = 0;
    printf("[4] changes (#%s): memory %d, registers %d, set next %d, freeze/thaw %d, "
           "exception SourceId %d, exception events match real %d, crash exit %d\n",
           c->key, mem_ok, reg_ok, sns_ok, susp_ok, src_ok, exc_ok, exit_ok);
    vr_session_close(s);
    free(m.out); vr_session_close(s); free(s);
    return mem_ok && reg_ok && sns_ok && susp_ok && src_ok && exc_ok && exit_ok;
}

// ---- [5] breakpoint conditions ----------------------------------------------------------

// One stop at the breakpoint; what the session did with it.
typedef struct { int resumed, hit, async_break; } hit_result;

static hit_result hit_once(vr_session *s, fake_target *ft, mem_io *m, uint64_t addr, int requested) {
    hit_result r = {0, 0, 0};
    int before = ft->resumes;
    m->outlen = 0;
    vr_wsession_free(&s->wsess);
    vr_wsession_init(&s->wsess);
    vr_event ev = {.kind = VR_EV_STOPPED, .tid = 100001, .sig = 5, .reason = VR_STOP_BREAKPOINT,
                   .addr = addr, .requested = requested};
    on_target_event(s, &ev);
    s->closed = 0;
    r.resumed = ft->resumes - before;
    env_t *e;
    int n = split_nmf(m->out, m->outlen, &e);
    shape_set *set = (shape_set *)calloc(1, sizeof(shape_set));
    callback_shapes(e, n, '>', set);
    for (int i = 0; i < set->n; i++) {
        r.hit |= strstr(set->sk[i], "XapiRuntimeBreakpointEvent") != NULL;
        r.async_break |= strstr(set->sk[i], "XapiAsyncBreakCompleteEvent") != NULL;
    }
    shape_free(set);
    free(e);
    return r;
}

static vr_node *cond_query(vr_arena *a, uint64_t value) {
    vr_node *q = mk(a, "DkmCompiledILInspectionQuery");
    vr_node *i = add(add(q, mk(a, "Instructions")), mk(a, "DkmILRegisterRead"));
    add(i, leaf_int(a, "RegisterId", 328));                          // rax
    i = add(add(q, mk(a, "Instructions")), mk(a, "DkmILPushConstant"));
    add(i, leaf_bytes(a, "Value", &value, 8));
    i = add(add(q, mk(a, "Instructions")), mk(a, "DkmILCompareEqual"));
    add(i, leaf_int(a, "Type", 7));
    i = add(add(q, mk(a, "Instructions")), mk(a, "DkmILConvert"));
    add(i, leaf_int(a, "OriginalType", 4));
    add(i, leaf_int(a, "TargetType", 0));
    add(add(q, mk(a, "Instructions")), mk(a, "DkmILReturnTop"));
    return q;
}

static int check_conditions(void) {
    fake_target ft;
    fake_target_init(&ft);
    mem_io m = {NULL, 0, 0, NULL, 0, 0};
    vr_io io = {&m, mem_recv, mem_send, NULL};
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    vr_session_init(s, &io, &ft.base, 1);
    s->attached = 1;
    ft.base.ops->process(&ft.base, 58, &s->proc);
    vr_module mods[3];
    int nm = ft.base.ops->modules(&ft.base, 58, mods, 3);
    for (int i = 0; i < nm; i++) { s->modules[i].m = mods[i]; vr_random_bytes(s->modules[i].id.b, 16); }
    s->nmodules = nm;
    vr_random_bytes(s->threads[0].id.b, 16);
    s->threads[0].tid = 100001;
    s->nthreads = 1;
    vr_uuid bp;
    vr_random_bytes(bp.b, 16);
    uint64_t addr = mods[0].base + 0x1049;
    const char *kind;
    ft.base.ops->add_breakpoint(&ft.base, addr, &bp, &kind);
    s->bps[0].id = bp; s->bps[0].addr = addr; s->nbps = 1;
    vr_log_quiet = 1;
    announce_target_changes(s);          // the fake's threads, so stops report at once
    s->closed = 0;

    vr_arena a = {0};
    vr_msg msg;
    memset(&msg, 0, sizeof(msg));
    // Hit count = 5: only the fifth hit stops.
    vr_node *op = mk(&a, "IDkmBreakpointConditionProcessor_SetHitCountCondition");
    add(add(op, mk(&a, "RuntimeBreakpoint")), leaf_uuid(&a, "UniqueId", &bp));
    vr_node *cond = add(op, mk(&a, "Condition"));
    add(cond, leaf_int(&a, "Operator", 0));
    add(cond, leaf_int(&a, "Operand", 5));
    add(op, leaf_int(&a, "HitCountValue", 0));
    int ok_hc = h_set_hit_count(s, op, &msg).status == VR_S_OK;
    int stops = 0, resumes = 0;
    for (int i = 1; i <= 6; i++) {
        hit_result r = hit_once(s, &ft, &m, addr, 0);
        stops += r.hit;
        resumes += r.resumed;
        if (i == 5) ok_hc &= r.hit && !r.resumed;
    }
    ok_hc &= stops == 1 && resumes == 5;
    op = mk(&a, "IDkmBreakpointConditionProcessor_GetHitCountConditionStatus");
    add(add(op, mk(&a, "RuntimeBreakpoint")), leaf_uuid(&a, "UniqueId", &bp));
    vr_result gr = h_get_hit_count(s, op, &msg);
    ok_hc &= gr.kind == VR_RES_OUT && *(uint32_t *)gr.ctx == 6;
    op = mk(&a, "IDkmBreakpointConditionProcessor_ClearHitCountCondition");
    add(add(op, mk(&a, "RuntimeBreakpoint")), leaf_uuid(&a, "UniqueId", &bp));
    h_clear_hit_count(s, op, &msg);

    // Condition rax == 0 (the fake target's rax is 0): stops; rax == 1: resumes.
    int ok_cond = 1;
    for (int k = 0; k < 2; k++) {
        op = mk(&a, "IDkmBreakpointConditionProcessor_SetCompiledCondition");
        add(add(op, mk(&a, "InstructionBreakpoint")), leaf_uuid(&a, "UniqueId", &bp));
        add(add(op, mk(&a, "CompiledCondition")), cond_query(&a, (uint64_t)k));
        add(op, leaf_int(&a, "ConditionOperator", 0));
        ok_cond &= h_set_condition(s, op, &msg).status == VR_S_OK;
        hit_result r = hit_once(s, &ft, &m, addr, 0);
        ok_cond &= k == 0 ? (r.hit && !r.resumed) : (!r.hit && r.resumed == 1);
    }
    // False condition while a step runs: the step goes on.
    s->step.active = 1;
    s->step.tid = 100001;
    s->step.kind = VR_STEP_OVER;
    hit_result r = hit_once(s, &ft, &m, addr, 0);
    int ok_step = s->step.active && r.resumed == 1 && !r.hit;
    s->step.active = 0;
    // False condition, but a Break All waits for this stop: reported as one.
    r = hit_once(s, &ft, &m, addr, 1);
    int ok_req = r.async_break && !r.resumed;
    vr_arena_free(&a);
    vr_arena_free(&msg.arena);
    vr_log_quiet = 0;
    printf("[5] breakpoint conditions: hit count %d, condition %d, step survives %d, Break All kept %d\n",
           ok_hc, ok_cond, ok_step, ok_req);
    vr_session_close(s);
    free(m.out); vr_session_close(s); free(s);
    return ok_hc && ok_cond && ok_step && ok_req;
}

// n StatusCode replies to the session's callbacks, NMF-framed.
static uint8_t *status_replies(vr_session *s, int n, size_t *len) {
    vr_wsession vs;
    vr_wsession_init(&vs);
    uint8_t *out = NULL;
    size_t olen = 0;
    for (int k = 0; k < n; k++) {
        vr_writer w;
        vr_w_init(&w, &vs);
        vr_w_envelope_start(&w, VR_ACTION "DuplexCallbackReply", NULL);
        vr_w_start(&w, "DuplexCallbackReplyType");
        vr_w_xmlns(&w, VR_NS);
        vr_w_start(&w, "Header");
        vr_w_leaf_uuid(&w, "LogicalThreadId", s->event_ltid.b);
        vr_w_empty(&w, "ClosedObjects");
        vr_w_empty(&w, "NewObjects");
        vr_w_end(&w, 1);
        vr_w_start(&w, "Reply");
        vr_w_leaf_int(&w, "StatusCode", 0);
        vr_w_end(&w, 4);
        size_t pn = 0;
        uint8_t *p = vr_w_finish(&w, &pn);
        vr_w_free(&w);
        out = (uint8_t *)realloc(out, olen + pn + 8);
        out[olen++] = 0x06;
        put_mb32(out, &olen, (uint32_t)pn);
        memcpy(out + olen, p, pn);
        olen += pn;
        free(p);
    }
    vr_wsession_free(&vs);
    *len = olen;
    return out;
}

// A whole session on the fake target, VS's side scripted: no captures needed.
static int check_synthetic_session(void) {
    fake_target ft;
    fake_target_init(&ft);
    mem_io m = {NULL, 0, 0, NULL, 0, 0};
    vr_io io = {&m, mem_recv, mem_send, NULL};
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    vr_session_init(s, &io, &ft.base, 1);
    size_t rlen = 0;
    uint8_t *replies = status_replies(s, 2, &rlen);            // GetClientUI, DkmProcess_Create
    m.in = replies; m.inlen = rlen; m.inpos = 0;
    vr_arena a = {0};
    vr_msg msg;
    memset(&msg, 0, sizeof(msg));

    vr_node *op = mk(&a, "IDkmStartDebuggingOperations_AttachToProcess");
    add(add(op, mk(&a, "Request")), leaf_int(&a, "ProcessId", 58));
    vr_result r = h_attach(s, op, &msg);
    int ok_attach = r.kind == VR_RES_OUT && s->attached && !s->closed && m.inpos == m.inlen;

    // Threads and modules as the post-attach job announces them.
    vr_module mods[3];
    int nm = ft.base.ops->modules(&ft.base, 58, mods, 3);
    for (int i = 0; i < nm; i++) { s->modules[i].m = mods[i]; vr_random_bytes(s->modules[i].id.b, 16); }
    s->nmodules = nm;
    vr_random_bytes(s->threads[0].id.b, 16);
    s->threads[0].tid = 100001;
    s->nthreads = 1;

    vr_uuid ctx;
    vr_random_bytes(ctx.b, 16);
    r = h_stack_walk(s, walk_request(&a, &s->proc_uuid, &s->threads[0].id, &ctx, 10, 0), &msg);
    walk_ctx *wc = (walk_ctx *)r.ctx;
    int ok_walk = r.kind == VR_RES_OUT && wc && wc->count > 0 && wc->frames[0].ip >= mods[0].base;

    op = mk(&a, "IDkmMemoryOperation_ReadMemory");
    add(op, leaf_u64(&a, "Address", mods[0].base + 0x1000));
    add(op, leaf_int(&a, "Flags", 0));
    add(op, leaf_int(&a, "Size", 16));
    r = h_read_memory(s, op, &msg);
    buf_ctx *bc = (buf_ctx *)r.ctx;
    int ok_read = r.kind == VR_RES_OUT && bc && bc->n == 16;
    for (size_t i = 0; ok_read && i < 16; i++) ok_read = bc->data[i] == 0x90;   // the fake's code

    free(replies);
    replies = status_replies(s, 64, &rlen);                    // whatever the detach job sends
    m.in = replies; m.inlen = rlen; m.inpos = 0;
    r = h_detach(s, mk(&a, "IDkmStopDebuggingOperations_Detach"), &msg);
    int ok_detach = r.kind == VR_RES_STATUS && r.status == VR_S_OK;
    while (s->njobs && !s->closed) {
        vr_job fn = s->jobs[0].fn;
        intptr_t arg = s->jobs[0].arg;
        memmove(s->jobs, s->jobs + 1, sizeof(s->jobs[0]) * (size_t)(--s->njobs));
        fn(s, arg);
    }
    ok_detach &= !s->attached;

    printf("[5] synthetic session: attach %d, stack walk %d, memory read %d, detach %d\n",
           ok_attach, ok_walk, ok_read, ok_detach);
    free(replies);
    free(m.out);
    vr_arena_free(&msg.arena);
    vr_arena_free(&a);
    vr_session_close(s); free(s);
    return ok_attach && ok_walk && ok_read && ok_detach;
}

int main(int argc, char **argv) {
    int ok = 1;
    vr_log_quiet = 1;
    g_real_shapes = (shape_set *)calloc(1, sizeof(shape_set));
    for (int a = 1; a < argc; a++) {
        capture_t caps[16];
        int n = load_hexlog(argv[a], caps, 16);
        for (int i = 0; i < n; i++) callback_shapes(caps[i].e, caps[i].n, '>', g_real_shapes);
        captures_free(caps, n);
    }
    if (argc < 2) printf("no captures given: synthetic checks only\n");
    for (int a = 1; a < argc; a++) {
        capture_t caps[16];
        int n = load_hexlog(argv[a], caps, 16);
        printf("== %s\n", strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a]);
        if (n <= 0) {                        // a file with no session is a failure, not a pass
            printf("[FAIL] %s: no captured session\n", argv[a]);
            ok = 0;
        }
        for (int i = 0; i < n; i++) {
            ok &= check_replay(&caps[i]);
            ok &= check_stack_walk(&caps[i]);
            ok &= check_event_shapes(&caps[i]);
            ok &= check_changes(&caps[i]);
        }
        captures_free(caps, n);
    }
    ok &= check_synthetic_session();
    ok &= check_conditions();
    shape_free(g_real_shapes);
    printf(ok ? "PASS\n" : "FAIL\n");
    return !ok;
}
