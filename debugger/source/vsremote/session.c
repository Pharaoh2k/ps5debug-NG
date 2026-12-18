// SPDX-License-Identifier: GPL-3.0-only
//
// VS session: transport, dispatch, debug-event callbacks and the step engine.

#include "session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- well-known ids (raw little-endian bytes, as on the wire) -------------------

const uint8_t VR_NATIVE_ENGINE_ID[16] = {0x35, 0x6d, 0x47, 0x3b, 0x01, 0xa4, 0xd2, 0x11,
                                         0xaa, 0xd4, 0x00, 0xc0, 0x4f, 0x99, 0x01, 0x71};
const uint8_t VR_BASE_DEBUG_MONITOR_ID[16] = {0x5e, 0x70, 0xd4, 0x8e, 0x1a, 0x40, 0x04, 0x4f,
                                              0xa0, 0xc9, 0x5b, 0x7d, 0x7c, 0x67, 0x9e, 0xc4};
const uint8_t VR_NATIVE_RUNTIME_TYPE[16] = {0xf9, 0x4d, 0xec, 0xac, 0xf4, 0x31, 0xfd, 0x46,
                                            0x94, 0x6d, 0x21, 0x94, 0xf6, 0x53, 0xfd, 0x26};
const uint8_t VR_PDB_SYMBOL_PROVIDER[16] = {0xcd, 0x83, 0xd0, 0x49, 0x93, 0xf3, 0x83, 0x43,
                                            0xad, 0x44, 0xa4, 0x7e, 0xb2, 0xbc, 0x82, 0x8d};
const uint8_t VR_ZERO_GUID[16] = {0};
const vr_uuid VR_STEP_OWNER = {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0x53, 0x54, 0x45, 0x50}};

// Real msvsmon sends LoadContext 'Win32'; VS accepts our modules with it.
#define MODULE_LOAD_CONTEXT "Win32"

static int uuid_eq(const vr_uuid *a, const vr_uuid *b) { return memcmp(a->b, b->b, 16) == 0; }
static void uuid_rand(vr_uuid *u) { vr_random_bytes(u->b, 16); }
static unsigned uuid_tail(const vr_uuid *u) { return (unsigned)(u->b[13] << 16 | u->b[14] << 8 | u->b[15]); }

// ---- values ----------------------------------------------------------------------

int vr_get_uuid(const vr_node *n, vr_uuid *out) {
    if (!n || (n->value.kind != VR_V_UUID && n->value.kind != VR_V_UNIQUEID) || n->value.len != 16)
        return -1;
    memcpy(out->b, n->value.data, 16);
    return 0;
}

int64_t vr_get_int(const vr_node *n, int64_t def) {
    if (!n) return def;
    switch (n->value.kind) {
        case VR_V_INT: case VR_V_BOOL: return n->value.i;
        case VR_V_U64: return (int64_t)n->value.u;
        default: return def;
    }
}

uint64_t vr_get_u64(const vr_node *n, uint64_t def) {
    if (!n) return def;
    if (n->value.kind == VR_V_U64) return n->value.u;
    if (n->value.kind == VR_V_INT) return (uint64_t)n->value.i;
    return def;
}

int vr_get_bool(const vr_node *n, int def) {
    if (!n) return def;
    if (n->value.kind == VR_V_BOOL || n->value.kind == VR_V_INT) return n->value.i != 0;
    return def;
}

// ---- messages and transport -------------------------------------------------------

static void msg_free(vr_msg *m) {
    if (!m) return;
    vr_arena_free(&m->arena);
    free(m->payload);
    free(m);
}

static void log_hex(char dir, int conn, const uint8_t *p, size_t n) {
    char *hex = (char *)malloc(n * 2 + 1);
    if (!hex) return;
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        hex[2 * i] = digits[p[i] >> 4];
        hex[2 * i + 1] = digits[p[i] & 15];
    }
    hex[2 * n] = '\0';
    vr_log("HEX%c%d %s", dir, conn, hex);
    free(hex);
}

static vr_msg *recv_msg(vr_session *s) {
    size_t len = 0;
    uint8_t *payload = vr_nmf_recv_envelope(&s->nmf, &len);
    if (!payload) return NULL;
    if (s->log_hex) log_hex('<', s->conn_id, payload, len);
    vr_msg *m = (vr_msg *)calloc(1, sizeof(vr_msg));
    if (!m) { free(payload); return NULL; }
    m->payload = payload;
    m->len = len;
    m->arena.limit = VR_MAX_MSG_ARENA;
    const char *err = NULL;
    m->root = vr_parse(&s->rsess, &m->arena, payload, len, &err);
    if (!m->root) {
        vr_log("  [ERR] decode failed: %s", err ? err : "?");
        msg_free(m);
        return NULL;
    }
    vr_node *env = vr_find(m->root, "s:Envelope");
    vr_node *body = vr_find(env, "s:Body");
    m->header = vr_find(env, "s:Header");
    m->body = body ? body->child : NULL;
    m->kind = m->body ? m->body->name : "?";
    if (m->body) {
        m->has_ltid = vr_get_uuid(vr_path(m->body, "Header", "LogicalThreadId", NULL), &m->ltid) == 0;
        vr_node *lst = vr_find(m->body, "Request");
        if (!lst) lst = vr_find(m->body, "Reply");
        int count = 0;
        for (vr_node *c = lst ? lst->child : NULL; c && count <= VR_MAX_OPS; c = c->next) count++;
        if (count > VR_MAX_OPS) {
            vr_log("  [ERR] message with more than %d operations refused", VR_MAX_OPS);
            msg_free(m);
            return NULL;
        }
        m->ops = count ? (vr_node **)vr_arena_alloc(&m->arena, sizeof(vr_node *) * (size_t)count) : NULL;
        for (vr_node *c = lst ? lst->child : NULL; c && m->ops; c = c->next)
            m->ops[m->nops++] = c;
    }
    vr_log("  <- %s lt=..%06x %s%s", m->kind, m->has_ltid ? uuid_tail(&m->ltid) : 0,
           m->nops ? m->ops[0]->name : "", m->nops > 1 ? " (+more)" : "");
    return m;
}

static int send_writer(vr_session *s, vr_writer *w) {
    size_t n = 0;
    uint8_t *p = vr_w_finish(w, &n);
    vr_w_free(w);
    if (!p) { vr_log("  [ERR] encode failed"); return -1; }
    if (s->log_hex) log_hex('>', s->conn_id, p, n);
    int rc = vr_nmf_send_envelope(&s->nmf, p, n);
    free(p);
    if (rc) s->closed = 1;
    return rc;
}

static void w_open(vr_session *s, vr_writer *w, const char *action, const char *body_type,
                   const vr_uuid *ltid, vr_result *results, int nres) {
    char act[192];
    snprintf(act, sizeof(act), "%s%s", VR_ACTION, action);
    vr_w_init(w, &s->wsess);
    vr_w_envelope_start(w, act, NULL);
    vr_w_start(w, body_type);
    vr_w_xmlns(w, VR_NS);
    if (!ltid) return;
    vr_w_start(w, "Header");
    vr_w_leaf_uuid(w, "LogicalThreadId", ltid->b);
    vr_w_empty(w, "ClosedObjects");
    int any = 0;
    for (int i = 0; i < nres; i++) any |= results[i].kind == VR_RES_OUT && results[i].new_object != NULL;
    if (any) {
        vr_w_start(w, "NewObjects");
        for (int i = 0; i < nres; i++)
            if (results[i].kind == VR_RES_OUT && results[i].new_object)
                results[i].new_object(s, w, results[i].ctx);
        vr_w_end(w, 1);
    } else {
        vr_w_empty(w, "NewObjects");
    }
    vr_w_end(w, 1);
}

static void complete_deferred(vr_session *s);

void vr_reply(vr_session *s, vr_msg *msg, vr_result *results) {
    vr_writer w;
    w_open(s, &w, "DuplexReply", "DuplexReplyType", &msg->ltid, results, msg->nops);
    vr_w_start(&w, "Reply");
    for (int i = 0; i < msg->nops; i++) {
        if (results[i].kind == VR_RES_OUT) {
            vr_w_start(&w, msg->ops[i]->name);
            if (results[i].fill) results[i].fill(s, &w, results[i].ctx);
            vr_w_end(&w, 1);
        } else {
            vr_w_leaf_int(&w, "StatusCode", results[i].status);
        }
    }
    vr_w_end(&w, 4);            // Reply, DuplexReplyType, s:Body, s:Envelope
    send_writer(s, &w);
    vr_log("  -> DuplexReply lt=..%06x %s x%d", uuid_tail(&msg->ltid),
           msg->nops ? msg->ops[0]->name : "", msg->nops);
    if (s->complete_deferred_after_reply) {
        s->complete_deferred_after_reply = 0;
        complete_deferred(s);
    }
}

static void dispatch(vr_session *s, vr_msg *m);

static int callback(vr_session *s, const char *op_name,
                    void (*fill)(vr_session *, vr_writer *, void *), void *ctx, int timestamp);

// A callback's pump handles VS's requests while it waits, and a request may
// make another callback: the nesting is bounded.
int vr_callback(vr_session *s, const char *op_name,
                void (*fill)(vr_session *, vr_writer *, void *), void *ctx, int timestamp) {
    if (s->cb_depth >= VR_MAX_CB_DEPTH) {
        vr_log("  [ERR] %s refused: callbacks nested %d deep", op_name, s->cb_depth);
        return -1;
    }
    s->cb_depth++;
    int rc = callback(s, op_name, fill, ctx, timestamp);
    s->cb_depth--;
    return rc;
}

static int callback(vr_session *s, const char *op_name,
                    void (*fill)(vr_session *, vr_writer *, void *), void *ctx, int timestamp) {
    if (s->closed) return -1;
    vr_writer w;
    w_open(s, &w, "DuplexCallbackRequest", "DuplexCallbackRequestType", &s->event_ltid, NULL, 0);
    vr_w_leaf_int(&w, "TimeStamp", timestamp ? (int64_t)vr_time_100ns() : 0);
    vr_w_leaf_uuid(&w, "WorkListId", VR_ZERO_GUID);
    vr_w_leaf_int(&w, "Flags", 0);
    vr_w_start(&w, "Request");
    vr_w_start(&w, op_name);
    if (fill) fill(s, &w, ctx);
    vr_w_end(&w, 5);            // op, Request, DuplexCallbackRequestType, s:Body, s:Envelope
    if (send_writer(s, &w)) return -1;
    vr_log("  -> DuplexCallbackRequest %s", op_name);
    s->cb_stop = 1;
    s->cb_status = 0;
    for (;;) {                  // pump: VS serves the callback, possibly asking us things first
        vr_msg *m = recv_msg(s);
        if (!m) {
            vr_log("  [CONN] closed while waiting for the %s reply", op_name);
            s->closed = 1;
            return -1;
        }
        if (strcmp(m->kind, "DuplexCallbackReplyType") == 0 && m->has_ltid && uuid_eq(&m->ltid, &s->event_ltid)) {
            if (m->nops && strcmp(m->ops[0]->name, "StatusCode") == 0) {
                int64_t st = vr_get_int(m->ops[0], 0);
                s->cb_status = st;
                if (st) vr_log("  [WARN] VS returned %#010x for %s", (unsigned)st, op_name);
            } else if (m->nops && vr_find(m->ops[0], "Stop")) {
                s->cb_stop = vr_get_bool(vr_find(m->ops[0], "Stop"), 1);
            }
            msg_free(m);
            return 0;
        }
        dispatch(s, m);
    }
}

// ---- object tables -------------------------------------------------------------------

const vr_vsobj *vr_find_vsobj(vr_session *s, const vr_uuid *id) {
    for (int i = 0; i < s->nvsobjs; i++)
        if (uuid_eq(&s->vsobjs[i].id, id)) return &s->vsobjs[i];
    return NULL;
}

int vr_thread_tid(vr_session *s, const vr_uuid *thread_uuid) {
    for (int i = 0; i < s->nthreads; i++)
        if (uuid_eq(&s->threads[i].id, thread_uuid)) return s->threads[i].tid;
    return -1;
}

int vr_thread_uuid(vr_session *s, int tid, vr_uuid *out) {
    for (int i = 0; i < s->nthreads; i++)
        if (s->threads[i].tid == tid) { *out = s->threads[i].id; return 0; }
    return -1;
}

int vr_module_for(vr_session *s, uint64_t ip, vr_module **m, vr_uuid **id) {
    for (int i = 0; i < s->nmodules; i++) {
        vr_module *x = &s->modules[i].m;
        if (x->base <= ip && ip < x->base + x->size) {
            if (m) *m = x;
            if (id) *id = &s->modules[i].id;
            return 1;
        }
    }
    return 0;
}

static int known_module(vr_session *s, uint64_t base) {
    for (int i = 0; i < s->nmodules; i++)
        if (s->modules[i].m.base == base) return 1;
    return 0;
}

void vr_add_job(vr_session *s, vr_job fn, intptr_t arg) {
    if (s->njobs == VR_MAX_JOBS) { vr_log("  [ERR] job queue full"); return; }
    s->jobs[s->njobs].fn = fn;
    s->jobs[s->njobs].arg = arg;
    s->njobs++;
}

static void register_new_objects(vr_session *s, vr_msg *m) {
    vr_node *new = vr_path(m->body, "Header", "NewObjects", NULL);
    for (vr_node *o = new ? new->child : NULL; o; o = o->next) {
        vr_vsobj obj;
        memset(&obj, 0, sizeof(obj));
        if (vr_get_uuid(vr_find(o, "UniqueId"), &obj.id)) continue;
        if (strcmp(o->name, "DkmRuntimeInstructionBreakpoint") == 0) {
            obj.type = VR_OBJ_INSTR_BP;
            obj.address = vr_get_u64(vr_path(o, "InstructionAddress", "DkmNativeInstructionAddress",
                                             "CPUInstruction", "InstructionPointer", NULL), 0);
        } else if (strcmp(o->name, "DkmRuntimeHardwareDataBreakpoint") == 0) {
            obj.type = VR_OBJ_DATA_BP;
            obj.address = vr_get_u64(vr_find(o, "Address"), 0);
            obj.size = (int)vr_get_int(vr_find(o, "Size"), 0);
            obj.access = (int)vr_get_int(vr_find(o, "Access"), 0);
        } else if (strcmp(o->name, "DkmStepper") == 0) {
            obj.type = VR_OBJ_STEPPER;
            obj.step_kind = (int)vr_get_int(vr_find(o, "StepKind"), 0);
            obj.capture_return = vr_get_bool(vr_find(o, "ShouldCaptureReturnValue"), 0);
        } else {
            continue;
        }
        int slot = -1;
        for (int i = 0; i < s->nvsobjs && slot < 0; i++)
            if (uuid_eq(&s->vsobjs[i].id, &obj.id)) slot = i;
        if (slot < 0) {
            if (s->nvsobjs == VR_MAX_VSOBJS) {        // oldest objects go first
                memmove(s->vsobjs, s->vsobjs + 1, sizeof(vr_vsobj) * (VR_MAX_VSOBJS - 1));
                s->nvsobjs--;
            }
            slot = s->nvsobjs++;
        }
        s->vsobjs[slot] = obj;
    }
}

// ---- dispatch -----------------------------------------------------------------------

static void on_initialize(vr_session *s, vr_msg *m) {
    s->client_version = vr_get_int(vr_find(m->body, "ClientVersion"), s->client_version);
    vr_uuid msg_id;
    if (vr_get_uuid(vr_find(m->header, "a:MessageID"), &msg_id)) memset(&msg_id, 0, sizeof(msg_id));
    vr_uuid instance;
    uuid_rand(&instance);
    vr_writer w;
    vr_w_init(&w, &s->wsess);
    vr_w_envelope_start(&w, VR_ACTION "InitializeReply", msg_id.b);
    vr_w_start(&w, "InitializeReplyType");
    vr_w_xmlns(&w, VR_NS);
    vr_w_leaf_int(&w, "StatusCode", VR_S_OK);
    vr_w_leaf_uuid(&w, "InstanceId", instance.b);
    vr_w_leaf_int(&w, "WOW64PortNumber", 4025);
    vr_w_leaf_int(&w, "ServerVersion", s->client_version);
    vr_w_leaf_int(&w, "DebuggerCpuArchitecture", 2);
    vr_w_end(&w, 3);
    send_writer(s, &w);
    vr_log("  -> InitializeReply");
}

static void on_request(vr_session *s, vr_msg *m) {
    register_new_objects(s, m);
    vr_result *res = (vr_result *)vr_arena_alloc(&m->arena, sizeof(vr_result) * (size_t)(m->nops ? m->nops : 1));
    if (!res) { msg_free(m); return; }
    int deferred = -1;
    for (int i = 0; i < m->nops; i++) {
        vr_handler h = vr_find_handler(m->ops[i]->name);
        if (!h) {
            vr_log("  [TODO] unhandled operation %s -> E_NOTIMPL", m->ops[i]->name);
            res[i] = vr_status(VR_E_NOTIMPL);
            continue;
        }
        res[i] = h(s, m->ops[i], m);
        if (res[i].kind == VR_RES_DEFER) deferred = i;
    }
    if (deferred >= 0 && s->ndeferred < VR_MAX_DEFERRED) {    // answered by complete_deferred()
        s->deferred[s->ndeferred] = m;
        s->deferred_results[s->ndeferred] = res;
        s->deferred_index[s->ndeferred] = deferred;
        s->ndeferred++;
        return;
    }
    if (deferred >= 0) res[deferred] = vr_status(VR_S_OK);
    vr_reply(s, m, res);
    msg_free(m);
}

static void complete_deferred(vr_session *s) {
    int n = s->ndeferred;
    s->ndeferred = 0;
    for (int i = 0; i < n; i++) {
        s->deferred_results[i][s->deferred_index[i]] = vr_status(VR_S_OK);
        vr_reply(s, s->deferred[i], s->deferred_results[i]);
        msg_free(s->deferred[i]);
    }
}

static void dispatch(vr_session *s, vr_msg *m) {
    if (strcmp(m->kind, "InitializeType") == 0) {
        on_initialize(s, m);
    } else if (strcmp(m->kind, "DuplexRequestType") == 0) {
        on_request(s, m);
        return;                                   // on_request owns m
    } else if (strcmp(m->kind, "DuplexCallbackReplyType") == 0) {
        vr_log("  [WARN] unexpected callback reply (no callback outstanding)");
    } else if (strcmp(m->kind, "DuplexCancelRequestType") == 0) {
        vr_log("  [INFO] VS cancelled a request");
    } else if (strlen(m->kind) > 11 && strcmp(m->kind + strlen(m->kind) - 11, "RequestType") == 0
               && m->has_ltid) {
        vr_log("  [WARN] unknown request kind %s, answering as DuplexRequest", m->kind);
        on_request(s, m);
        return;
    } else {
        vr_log("  [WARN] unhandled message kind %s", m->kind);
    }
    msg_free(m);
}

// ---- serializers ----------------------------------------------------------------------

void vr_write_runtime_ref(vr_session *s, vr_writer *w) {
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_start(w, "Id");
    vr_w_leaf_uuid(w, "RuntimeType", VR_NATIVE_RUNTIME_TYPE);
    vr_w_leaf_int(w, "InstanceId", 0);
    vr_w_end(w, 1);
}

void vr_write_thread_ref(vr_session *s, vr_writer *w, const vr_uuid *thread) {
    vr_w_start(w, "Thread");
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_uuid(w, "UniqueId", thread->b);
    vr_w_end(w, 1);
}

// The InstructionAddress choice: native (in a module), else unknown (only the
// runtime and the instruction pointer, as msvsmon writes a fault outside
// every module).
void vr_write_instruction_address(vr_session *s, vr_writer *w, uint64_t ip) {
    if (vr_module_for(s, ip, NULL, NULL)) {
        vr_w_start(w, "DkmNativeInstructionAddress");
        vr_write_native_address(s, w, ip);
    } else {
        vr_w_start(w, "DkmUnknownInstructionAddress");
        vr_w_start(w, "RuntimeInstance"); vr_write_runtime_ref(s, w); vr_w_end(w, 1);
        vr_w_start(w, "CPUInstruction"); vr_w_leaf_u64(w, "InstructionPointer", ip); vr_w_end(w, 1);
    }
    vr_w_end(w, 1);
}

void vr_write_native_address(vr_session *s, vr_writer *w, uint64_t ip) {
    vr_module *m = NULL;
    vr_uuid *mid = NULL;
    vr_module_for(s, ip, &m, &mid);
    vr_w_start(w, "RuntimeInstance"); vr_write_runtime_ref(s, w); vr_w_end(w, 1);
    vr_w_start(w, "ModuleInstance");
    vr_w_start(w, "RuntimeInstance"); vr_write_runtime_ref(s, w); vr_w_end(w, 1);
    vr_w_leaf_uuid(w, "UniqueId", mid ? mid->b : VR_ZERO_GUID);
    vr_w_end(w, 1);
    vr_w_leaf_int(w, "RVA", (int64_t)(ip - (m ? m->base : 0)));
    vr_w_start(w, "CPUInstruction"); vr_w_leaf_u64(w, "InstructionPointer", ip); vr_w_end(w, 1);
}

void vr_write_system_information(vr_writer *w) {
    vr_w_leaf_int(w, "ProcessorArchitecture", 9);            // AMD64
    vr_w_leaf_int(w, "PageSize", 0x1000);   // PS5 uses 16K pages; VS expects x64 values for now
    vr_w_leaf_int(w, "OperatingSystemVersion", 34209792);
    vr_w_leaf_int(w, "SuiteMask", 0x100);
    vr_w_leaf_int(w, "Flags", 5);
    vr_w_leaf_int(w, "ProcessorFeatures", 0x9F);
    vr_w_leaf_int(w, "MinidumpFlags", 0);
    vr_w_leaf_str(w, "SystemDirectory", "/system/common/lib");
    vr_w_leaf_str(w, "SystemWow64Directory", "/system/common/lib");
    vr_w_start(w, "DeviceInfo");
    vr_w_leaf_str(w, "DeviceFamily", "Windows.Desktop");
    vr_w_leaf_str(w, "DeviceFamilyVersion", "0");
    vr_w_leaf_str(w, "DeviceForm", "Unknown");
    vr_w_leaf_str(w, "DeviceID", "{50533500-0000-0000-0000-000000000000}");
    vr_w_end(w, 1);
    vr_w_leaf_int(w, "OperatingSystemBuildNumber", 19041);
    vr_w_leaf_int(w, "HostArchitecture", 9);
}

// Stable 16 bytes for a string (module Mvid): two FNV-1a 64 passes.
static void stable_guid(const char *tag, const char *s, uint8_t out[16]) {
    uint64_t h[2] = {1469598103934665603ULL, 0x6c62272e07bb0142ULL};
    for (int k = 0; k < 2; k++) {
        for (const char *p = tag; *p; p++) h[k] = (h[k] ^ (uint8_t)*p) * 1099511628211ULL;
        for (const char *p = s; *p; p++) h[k] = (h[k] ^ (uint8_t)*p) * 1099511628211ULL;
    }
    memcpy(out, h, 16);
}

// ---- debug-event callbacks -------------------------------------------------------------

static void fill_process_create(vr_session *s, vr_writer *w, void *ctx) {
    (void)ctx;
    vr_w_leaf_str(w, "Path", s->proc.path);
    vr_w_leaf_uuid(w, "UniqueId", s->proc_uuid.b);
    vr_w_leaf_int(w, "StartMethod", 1);                      // attach
    vr_w_leaf_uuid(w, "EngineSettings", VR_NATIVE_ENGINE_ID);
    vr_w_start(w, "DebugLaunchSettings");
    vr_w_leaf_str(w, "OptionsString", "");
    vr_w_leaf_bytes(w, "EngineFilter", VR_NATIVE_ENGINE_ID, 16);
    vr_w_end(w, 1);
    vr_w_start(w, "SystemInformation"); vr_write_system_information(w); vr_w_end(w, 1);
    vr_w_leaf_uuid(w, "BaseDebugMonitorId", VR_BASE_DEBUG_MONITOR_ID);
    vr_w_leaf_bool(w, "IsNativeDebuggingEnabled", 1);
    vr_w_start(w, "Live");
    vr_w_leaf_int(w, "Id", s->proc.pid);
    vr_w_leaf_int(w, "StartTime", 0);
    vr_w_end(w, 1);
    vr_w_leaf_bool(w, "IsAppPackage", 0);
    vr_w_leaf_bool(w, "IsMultiArch", 0);
}

void vr_cb_process_create(vr_session *s) {
    vr_callback(s, "DkmProcess_Create", fill_process_create, NULL, 1);
}

static void fill_runtime_create(vr_session *s, vr_writer *w, void *ctx) {
    (void)ctx;
    vr_write_runtime_ref(s, w);
    vr_w_leaf_int(w, "Capabilities", 5);
}

typedef struct { int index; int load_order; } module_ctx;

static void fill_module_create(vr_session *s, vr_writer *w, void *ctx) {
    module_ctx *mc = (module_ctx *)ctx;
    vr_module *m = &s->modules[mc->index].m;
    char pdb[VR_NAME_MAX + 8];
    uint8_t mvid[16];
    snprintf(pdb, sizeof(pdb), "%s", m->name);
    char *dot = strrchr(pdb, '.');
    if (dot) *dot = '\0';
    strcat(pdb, ".pdb");
    stable_guid("mvid|", m->path, mvid);
    vr_w_leaf_uuid(w, "UniqueId", s->modules[mc->index].id.b);
    vr_w_leaf_str(w, "Name", m->name);
    vr_w_leaf_str(w, "FullName", m->path);
    vr_w_leaf_int(w, "TimeDateStamp", 0);
    // <Version> omitted: real msvsmon leaves it out when a module has no version
    // resource.  <SymbolFileId> is always present.
    vr_w_start(w, "SymbolFileId");
    vr_w_start(w, "DkmPdbFileId");
    vr_w_leaf_uuid(w, "SymbolProviderId", VR_PDB_SYMBOL_PROVIDER);
    vr_w_leaf_uuid(w, "Mvid", mvid);
    vr_w_leaf_int(w, "Age", 1);
    vr_w_leaf_str(w, "PdbName", pdb);
    vr_w_leaf_int(w, "TimeDateStamp", 0);
    vr_w_leaf_int(w, "Version", 0);
    vr_w_null(w, "Checksums");
    vr_w_end(w, 2);
    vr_w_leaf_int(w, "Flags", 3);
    vr_w_leaf_int(w, "MemoryLayout", 1);
    vr_w_leaf_int(w, "LoadOrder", mc->load_order);
    vr_w_leaf_str(w, "LoadContext", MODULE_LOAD_CONTEXT);
    vr_w_start(w, "RuntimeInstance"); vr_write_runtime_ref(s, w); vr_w_end(w, 1);
    vr_w_leaf_u64(w, "BaseAddress", m->base);
    vr_w_leaf_u64(w, "Size", m->size);
    vr_w_leaf_int(w, "ClrHeaderStatus", 0);
    vr_w_leaf_bool(w, "IsDisabled", 0);
    vr_w_leaf_bool(w, "IsOutOfBand", 0);
}

static void cb_module_create(vr_session *s, const vr_module *m, int load_order) {
    if (s->nmodules == VR_MAX_MODULES) return;
    module_ctx mc = {s->nmodules, load_order};
    s->modules[s->nmodules].m = *m;
    uuid_rand(&s->modules[s->nmodules].id);
    s->nmodules++;
    vr_callback(s, "DkmNativeModuleInstance_Create", fill_module_create, &mc, 1);
}

typedef struct { const vr_thread *t; vr_uuid id; } thread_ctx;

static void fill_thread_create(vr_session *s, vr_writer *w, void *ctx) {
    thread_ctx *tc = (thread_ctx *)ctx;
    vr_w_leaf_uuid(w, "UniqueId", tc->id.b);
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_u64(w, "NativeStartAddress", tc->t->start);
    vr_w_leaf_u64(w, "TebAddress", tc->t->teb);
    vr_w_leaf_bool(w, "IsMainThread", tc->t->is_main);
    vr_w_start(w, "System"); vr_w_leaf_int(w, "Id", tc->t->tid); vr_w_end(w, 1);
    vr_w_leaf_bool(w, "IsOutOfBand", 0);
}

static void cb_thread_create(vr_session *s, const vr_thread *t) {
    if (s->nthreads == VR_MAX_THREADS) return;
    thread_ctx tc = {t, {{0}}};
    uuid_rand(&tc.id);
    memset(&s->threads[s->nthreads], 0, sizeof(s->threads[0]));
    s->threads[s->nthreads].tid = t->tid;
    s->threads[s->nthreads].id = tc.id;
    s->nthreads++;
    vr_callback(s, "DkmThread_Create", fill_thread_create, &tc, 1);
}

typedef struct { vr_uuid id; int exit_code; } exit_ctx;

static void fill_thread_exit(vr_session *s, vr_writer *w, void *ctx) {
    exit_ctx *ec = (exit_ctx *)ctx;
    vr_write_thread_ref(s, w, &ec->id);
    vr_w_leaf_int(w, "ExitCode", (uint32_t)ec->exit_code);   // a UInt32 for VS (0xC0000005, not negative)
}

static void cb_thread_exit(vr_session *s, int index, int exit_code) {
    exit_ctx ec = {s->threads[index].id, exit_code};
    s->threads[index] = s->threads[--s->nthreads];
    vr_callback(s, "IDkmThreadExitNotification_OnThreadExit", fill_thread_exit, &ec, 1);
}

static void fill_load_complete(vr_session *s, vr_writer *w, void *ctx) {
    (void)ctx;
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_bool(w, "IsOutOfBand", 0);
}

static void fill_modules_stabilized(vr_session *s, vr_writer *w, void *ctx) {
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_int(w, "RawLocalTime", (int64_t)vr_time_100ns());
    vr_w_leaf_int(w, "MsTimeSinceProcessCreate", 200);
    vr_w_leaf_int(w, "ModuleCount", *(int *)ctx);
    vr_w_leaf_int(w, "PauseCount", 0);
    vr_w_leaf_int(w, "PauseTime", 0);
}

static void fill_process_exit(vr_session *s, vr_writer *w, void *ctx) {
    // INFERRED from OnThreadExit (seen in the capture) and the Concord
    // IDkmProcessExitNotification signature; VS accepts it and finishes detach.
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_int(w, "ExitCode", (uint32_t)*(int *)ctx);
}

static void free_walks(vr_session *s) {
    for (int i = 0; i < VR_MAX_WALKS; i++) {
        free(s->walks[i].frames);
        memset(&s->walks[i], 0, sizeof(s->walks[i]));
    }
}

void vr_job_process_gone(vr_session *s, intptr_t exit_code) {
    if (!s->attached) return;
    int code = (int)exit_code;
    vr_callback(s, "IDkmProcessExitNotification_OnProcessExit", fill_process_exit, &code, 1);
    vr_log("  [STATE] process %d gone (exit code %d)", s->proc.pid, code);
    s->attached = 0;
    s->nmodules = s->nthreads = s->nbps = 0;
    s->step.active = 0;
    free_walks(s);
}

typedef struct {
    const char *event_name;
    void (*fill_event)(vr_session *, vr_writer *, void *);
    void *ctx;
    int64_t id;
} stopping_ctx;

static void fill_stopping(vr_session *s, vr_writer *w, void *ctx) {
    stopping_ctx *sc = (stopping_ctx *)ctx;
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_int(w, "EvalFlags", 0);
    vr_w_start(w, "Events");
    vr_w_start(w, sc->event_name);
    vr_w_leaf_int(w, "Id", sc->id);
    sc->fill_event(s, w, sc->ctx);
    vr_w_end(w, 2);
}

// SendStoppingEventsToIDE with one event (VS answers <Stop>true</Stop>).
static void cb_stopping_event(vr_session *s, const char *name,
                              void (*fill_event)(vr_session *, vr_writer *, void *), void *ctx) {
    stopping_ctx sc = {name, fill_event, ctx, ++s->event_id};
    vr_callback(s, "IDkmStoppingEventManagerDispatcherService_SendStoppingEventsToIDE",
                fill_stopping, &sc, 1);
}

static void fill_async_break(vr_session *s, vr_writer *w, void *ctx) {
    vr_w_leaf_uuid(w, "Process", s->proc_uuid.b);
    vr_w_leaf_int(w, "Status", 0);
    vr_write_thread_ref(s, w, (vr_uuid *)ctx);
}

typedef struct { vr_uuid bp, thread; } bp_hit_ctx;

static void fill_breakpoint_hit(vr_session *s, vr_writer *w, void *ctx) {
    bp_hit_ctx *bc = (bp_hit_ctx *)ctx;
    vr_w_start(w, "RuntimeBreakpoint");
    vr_w_start(w, "RuntimeInstance"); vr_write_runtime_ref(s, w); vr_w_end(w, 1);
    vr_w_leaf_uuid(w, "UniqueId", bc->bp.b);
    vr_w_end(w, 1);
    vr_write_thread_ref(s, w, &bc->thread);
    vr_w_leaf_bool(w, "HasException", 0);
}

typedef struct { vr_uuid stepper, thread; } step_ctx;

static void fill_step_complete(vr_session *s, vr_writer *w, void *ctx) {
    step_ctx *sc = (step_ctx *)ctx;
    vr_w_start(w, "Stepper");
    vr_write_thread_ref(s, w, &sc->thread);
    vr_w_leaf_uuid(w, "UniqueId", sc->stepper.b);
    vr_w_end(w, 1);
    vr_write_thread_ref(s, w, &sc->thread);
    vr_w_leaf_bool(w, "HasException", 0);
}

typedef struct { const vr_step *st; vr_uuid thread; vr_regs regs; } retval_ctx;

static void fill_return_values(vr_session *s, vr_writer *w, void *ctx) {
    retval_ctx *rc = (retval_ctx *)ctx;
    uint8_t rax[8], xmm0[16];
    for (int i = 0; i < 8; i++) rax[i] = (uint8_t)(rc->regs.gp[VR_RAX] >> (8 * i));
    if (rc->regs.has_fpu) memcpy(xmm0, rc->regs.xmm[0], 16);
    else memset(xmm0, 0, 16);
    vr_w_start(w, "Stepper");
    vr_write_thread_ref(s, w, &rc->thread);
    vr_w_leaf_uuid(w, "UniqueId", rc->st->stepper.b);
    vr_w_end(w, 1);
    vr_w_start(w, "ReturnValues");
    vr_w_start(w, "DkmRawReturnValue");
    vr_w_start(w, "DkmNativeRawReturnValue");
    vr_w_start(w, "ReturnFrom"); vr_w_start(w, "DkmNativeInstructionAddress");
    vr_write_native_address(s, w, rc->st->return_from);
    vr_w_end(w, 2);
    vr_w_start(w, "Registers"); vr_w_leaf_int(w, "Identifier", 328); vr_w_leaf_bytes(w, "Value", rax, 8); vr_w_end(w, 1);
    vr_w_start(w, "Registers"); vr_w_leaf_int(w, "Identifier", 154); vr_w_leaf_bytes(w, "Value", xmm0, 16); vr_w_end(w, 1);
    vr_w_empty(w, "Memory");
    vr_write_thread_ref(s, w, &rc->thread);
    vr_w_start(w, "AddressHint"); vr_w_start(w, "DkmNativeInstructionAddress");
    vr_write_native_address(s, w, rc->regs.rip);
    vr_w_end(w, 2);
    vr_w_end(w, 3);
    vr_w_leaf_bool(w, "LastValueInCurrentContext", 1);
}

// IDkmReturnValuesNotification after a Step Out: RAX and XMM0 at the return
// address, the function returned from and where it returned to.
static void cb_return_values(vr_session *s, const vr_step *st, const vr_uuid *thread) {
    retval_ctx rc;
    memset(&rc, 0, sizeof(rc));
    rc.st = st;
    rc.thread = *thread;
    if (s->target->ops->registers(s->target, s->proc.pid, st->tid, &rc.regs)) return;
    if (!vr_module_for(s, rc.regs.rip, NULL, NULL)) return;
    vr_log("  [STEP] return value from %#llx: rax=%#llx", (unsigned long long)st->return_from,
           (unsigned long long)rc.regs.gp[VR_RAX]);
    vr_callback(s, "IDkmReturnValuesNotification_OnReturnValues", fill_return_values, &rc, 1);
}

// ---- target changes and events -----------------------------------------------------------

// Snapshots of the target's thread and module lists (malloc'd: a callback can
// serve nested VS requests that take their own snapshots meanwhile).
static vr_thread *snapshot_threads(vr_session *s, int *n) {
    vr_thread *t = (vr_thread *)malloc(sizeof(vr_thread) * VR_MAX_THREADS);
    *n = t ? s->target->ops->threads(s->target, s->proc.pid, t, VR_MAX_THREADS) : 0;
    if (*n < 0) *n = 0;
    return t;
}

static vr_module *snapshot_modules(vr_session *s, int *n) {
    vr_module *m = (vr_module *)malloc(sizeof(vr_module) * VR_MAX_MODULES);
    *n = m ? s->target->ops->modules(s->target, s->proc.pid, m, VR_MAX_MODULES) : 0;
    if (*n < 0) *n = 0;
    return m;
}

static int main_thread_uuid(vr_session *s, vr_uuid *out) {
    int n, rc = -1;
    vr_thread *t = snapshot_threads(s, &n);
    for (int i = 0; i < n && rc; i++)
        if (t[i].is_main) rc = vr_thread_uuid(s, t[i].tid, out);
    free(t);
    return rc;
}

// Tell VS about threads and modules that came or went while the target ran.
static void announce_target_changes(vr_session *s) {
    int n;
    vr_thread *live = snapshot_threads(s, &n);
    for (int i = 0; i < s->nthreads;) {
        int alive = 0;
        for (int j = 0; j < n && !alive; j++) alive = live[j].tid == s->threads[i].tid;
        if (!alive) cb_thread_exit(s, i, 0);     // swaps the last entry into i
        else i++;
    }
    for (int j = 0; j < n; j++) {
        vr_uuid tmp;
        if (vr_thread_uuid(s, live[j].tid, &tmp)) cb_thread_create(s, &live[j]);
    }
    free(live);
    if (s->send_modules) {
        int known = s->nmodules, m;
        vr_module *mods = snapshot_modules(s, &m);
        for (int i = 0; i < m; i++)
            if (!known_module(s, mods[i].base)) cb_module_create(s, &mods[i], known++);
        free(mods);
    }
}

// The first VS breakpoint (code or data) a stop with this reason/address hit.
// A stop at one of VS's breakpoints: 1 = report it (*out: the breakpoint),
// -1 = a breakpoint whose condition or hit count says go on, 0 = none.
// Conditions are evaluated here, once per stop.
static int user_breakpoint(vr_session *s, vr_stop_reason reason, uint64_t addr, int tid, vr_uuid *out) {
    vr_uuid owners[16];
    int n = 0, data = reason == VR_STOP_WATCHPOINT, matched = 0;
    if (reason == VR_STOP_BREAKPOINT)
        n = s->target->ops->breakpoint_owners(s->target, addr, owners, 16);
    else if (reason == VR_STOP_WATCHPOINT)
        n = s->target->ops->watchpoint_owners(s->target, addr, owners, 16);
    for (int i = 0; i < n; i++)
        for (int j = 0; j < s->nbps; j++)
            if (s->bps[j].data == data && uuid_eq(&s->bps[j].id, &owners[i])) {
                matched = 1;
                if (vr_breakpoint_should_stop(s, &owners[i], tid)) {
                    *out = owners[i];
                    return 1;
                }
            }
    return matched ? -1 : 0;
}

static void cb_breakpoint_hit(vr_session *s, const vr_uuid *bp, const vr_uuid *thread) {
    bp_hit_ctx bc = {*bp, *thread};
    for (int j = 0; j < s->nbps; j++)
        if (uuid_eq(&s->bps[j].id, bp))
            vr_log("  [STATE] %s %06x hit at %#llx", s->bps[j].data ? "data breakpoint" : "breakpoint",
                   uuid_tail(bp), (unsigned long long)s->bps[j].addr);
    cb_stopping_event(s, "XapiRuntimeBreakpointEvent", fill_breakpoint_hit, &bc);
}

static void cb_async_break_complete(vr_session *s, vr_uuid *thread) {
    s->break_pending = 0;
    cb_stopping_event(s, "XapiAsyncBreakCompleteEvent", fill_async_break, thread);
    // A Break All that reached us while VS was still busy with another
    // stopping event (a tracepoint's message): VS refuses this one, goes on
    // with the other and continues, and then waits for the break.
    if (s->cb_status && !s->closed) {
        if (s->break_tries++ == 0) {
            vr_log("  [STATE] VS is not ready for the break yet; breaking after its next continue");
            s->break_pending = 1;
        } else {                                 // stale: VS is not waiting for one; do not hang it
            vr_log("  [STATE] VS does not want this break; resuming");
            s->target->ops->resume(s->target, s->proc.pid);
        }
    }
}

// ---- crashes as Win32 exceptions ---------------------------------------------------------
//
// A fault signal is reported as the Win32 exception VS knows for it, as
// VS's Exception Settings (its triggers) ask: "thrown" if set to break when
// thrown; else, since the PS5 cannot tell whether the game handles the
// signal, "unhandled" at once, as Windows would after finding no handler.
// Neither: the signal is passed on without stopping.  Resuming delivers it.

enum { STAGE_THROWN = 0x41, STAGE_UNHANDLED = 0x60 };

typedef struct {
    const vr_event *ev;
    vr_uuid  thread;
    uint32_t code;
    int      stage, has_params;
    char     what[160];
} exc_ctx;

static void exception_code(const vr_event *ev, exc_ctx *x) {
    unsigned long long a = (unsigned long long)ev->fault_addr;
    switch (ev->sig) {
        case 11: x->code = 0xC0000005; x->has_params = 1;
                 snprintf(x->what, sizeof(x->what), "Access violation %s location 0x%016llX (SIGSEGV)",
                          ev->fault_addr == ev->ip ? "executing" : "accessing", a);
                 break;
        case 10: x->code = 0xC0000005; x->has_params = 1;
                 if (ev->sig_code == 3 && ev->fault_addr == ev->ip)    // BUS_OBJERR at rip: a #GP
                     snprintf(x->what, sizeof(x->what), "Access violation: general protection fault (SIGBUS)");
                 else
                     snprintf(x->what, sizeof(x->what), "Access violation (SIGBUS, address 0x%016llX)", a);
                 break;
        case 4:  x->code = 0xC000001D; snprintf(x->what, sizeof(x->what), "Illegal Instruction (SIGILL)"); break;
        case 6:  x->code = 0x40000015; snprintf(x->what, sizeof(x->what), "Fatal application exit (SIGABRT: abort called)"); break;
        case 12: x->code = 0xC000001C; snprintf(x->what, sizeof(x->what), "Invalid system service (SIGSYS)"); break;
        default: {                                                   // SIGFPE, by si_code
            static const struct { int code; uint32_t status; const char *text; } k[] = {
                {1, 0xC0000095, "Integer overflow"}, {2, 0xC0000094, "Integer division by zero"},
                {3, 0xC000008E, "Floating-point division by zero"}, {4, 0xC0000091, "Floating-point overflow"},
                {5, 0xC0000093, "Floating-point underflow"}, {6, 0xC000008F, "Floating-point inexact result"},
                {7, 0xC0000090, "Floating-point invalid operation"},
            };
            x->code = 0xC0000090;
            const char *text = "Floating-point exception";
            for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++)
                if (k[i].code == ev->sig_code) { x->code = k[i].status; text = k[i].text; }
            snprintf(x->what, sizeof(x->what), "%s (SIGFPE)", text);
        }
    }
}

static void fill_exception(vr_session *s, vr_writer *w, void *ctx) {
    exc_ctx *x = (exc_ctx *)ctx;
    const vr_event *ev = x->ev;
    vr_w_start(w, "Hit");
    vr_w_start(w, "Exception");
    vr_w_start(w, "DkmWin32ExceptionInformation");
    vr_w_start(w, "RuntimeInstance"); vr_write_runtime_ref(s, w); vr_w_end(w, 1);
    vr_write_thread_ref(s, w, &x->thread);
    vr_w_start(w, "InstructionAddress");
    vr_write_instruction_address(s, w, ev->ip);
    vr_w_end(w, 1);
    vr_w_leaf_int(w, "Code", x->code);
    vr_w_leaf_int(w, "ProcessingStage", x->stage);
    vr_w_leaf_int(w, "ExceptionFlags", 0);
    vr_w_leaf_int(w, "ParentExceptionRecordAddress", 0);
    vr_w_leaf_u64(w, "Address", ev->ip);
    if (x->has_params) {                         // access violation: (access kind, address)
        uint8_t p[16] = {0};
        p[0] = ev->fault_addr == ev->ip ? 8 : 0;   // 8: execute (DEP); read/write unknown -> 0
        for (int i = 0; i < 8; i++) p[8 + i] = (uint8_t)(ev->fault_addr >> (8 * i));
        vr_w_leaf_bytes(w, "ExceptionParameters", p, 16);
    } else {
        vr_w_empty(w, "ExceptionParameters");
    }
    vr_w_end(w, 2);                              // DkmWin32ExceptionInformation, Exception
    vr_module *m = NULL;
    vr_module_for(s, ev->ip, &m, NULL);
    char desc[1024], where[300] = "";
    if (m) snprintf(where, sizeof(where), " (%s)", m->name);     // msvsmon omits it outside modules
    snprintf(desc, sizeof(desc), "%s at 0x%016llX%s in %s: 0x%08X: %s.",
             x->stage == STAGE_THROWN ? "Exception thrown" : "Unhandled exception",
             (unsigned long long)ev->ip, where, s->proc.name, (unsigned)x->code, x->what);
    vr_w_leaf_str(w, "Description", desc);
    vr_w_null(w, "RestrictedErrorDescription");
    vr_w_null(w, "CapabilitySid");
    vr_w_null(w, "RestrictedReference");
    vr_w_empty(w, "AdditionalInformation");
    vr_w_leaf_uuid(w, "SourceId", s->exc_source.b);
    vr_w_null(w, "StackTrace");
    vr_w_null(w, "ExceptionConditionInfo");
    vr_w_end(w, 1);                              // Hit
}

// Exception Settings for a Win32 code: its code trigger, else the Win32
// category's, else the global one, else "break when unhandled".
static int exception_stage(vr_session *s, uint32_t code) {
    for (int i = 0; i < s->nexc_codes; i++)
        if (s->exc_codes[i].code == code) return s->exc_codes[i].stage;
    if (s->exc_win32_stage >= 0) return s->exc_win32_stage;
    if (s->exc_global_stage >= 0) return s->exc_global_stage;
    return 0x20;
}

static void cb_exception(vr_session *s, const vr_event *ev, const vr_uuid *thread) {
    exc_ctx x;
    memset(&x, 0, sizeof(x));
    x.ev = ev;
    x.thread = *thread;
    exception_code(ev, &x);
    int settings = exception_stage(s, x.code);
    vr_log("  [EXC] signal %d (code %d, address %#llx) on thread %#x at %#llx -> 0x%08X (settings %#x)",
           ev->sig, ev->sig_code, (unsigned long long)ev->fault_addr, ev->tid,
           (unsigned long long)ev->ip, (unsigned)x.code, settings);
    if (settings & 0x01) {                       // break when thrown
        x.stage = STAGE_THROWN;
        cb_stopping_event(s, "XapiExceptionTriggerHitEvent", fill_exception, &x);
        if (s->cb_stop || s->closed) return;
    }
    if (!(settings & 0x20)) {                    // not even when unhandled
        vr_log("  [EXC] Exception Settings do not break on it; passing the signal on");
        s->target->ops->resume(s->target, s->proc.pid);
        return;
    }
    x.stage = STAGE_UNHANDLED;
    cb_stopping_event(s, "XapiExceptionTriggerHitEvent", fill_exception, &x);
    if (s->cb_stop || s->closed) return;
    vr_log("  [EXC] VS does not stop for it; passing the signal on");
    s->target->ops->resume(s->target, s->proc.pid);
}

static int step_event(vr_session *s, int tid, vr_stop_reason reason, uint64_t addr, int ub);

static void on_target_event(vr_session *s, const vr_event *ev) {
    if (!s->attached) return;
    if (ev->kind != VR_EV_STOPPED) {
        s->step.active = 0;
        // As msvsmon when a process ends on its own: every thread's exit,
        // then the process's, with the exit code (a crash's: its Win32 code).
        int code = ev->code;
        if (ev->kind == VR_EV_KILLED) {
            static const struct { int sig; uint32_t status; } k[] = {
                {11, 0xC0000005}, {10, 0xC0000005}, {4, 0xC000001D}, {8, 0xC0000090},
                {6, 0x40000015}, {12, 0xC000001C},
            };
            code = 128 + ev->code;
            for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++)
                if (k[i].sig == ev->code) code = (int)k[i].status;
        }
        vr_uuid main_id;
        int has_main = main_thread_uuid(s, &main_id) == 0;
        for (int pass = 0; pass < 2 && !s->closed; pass++)          // the main thread last
            for (int i = s->nthreads - 1; i >= 0 && !s->closed; i--) {
                int is_main = has_main && uuid_eq(&s->threads[i].id, &main_id);
                if (is_main == (pass == 1)) cb_thread_exit(s, i, code);
            }
        vr_job_process_gone(s, code);
        return;
    }
    vr_uuid thread, bp;
    int ub = user_breakpoint(s, ev->reason, ev->addr, ev->tid, &bp);
    if (ub < 0 && ev->requested) ub = 0;         // a Break All waits for this stop: report it as one
    if (s->break_pending && ev->requested) ub = 0;   // VS refused it once already: no more tracepoint hits first
    if (s->step.active && step_event(s, ev->tid, ev->reason, ev->addr, ub))
        return;                                  // the step continues; nothing to report yet
    if (ub < 0) {                                // condition / hit count not met
        s->target->ops->resume(s->target, s->proc.pid);
        return;
    }
    announce_target_changes(s);
    if (vr_thread_uuid(s, ev->tid, &thread) && main_thread_uuid(s, &thread))
        memset(&thread, 0, sizeof(thread));
    if (ub > 0) {
        cb_breakpoint_hit(s, &bp, &thread);
        // The Break All's stop was a breakpoint hit.  VS may only log it (a
        // tracepoint) and continue: the break is still owed, as on Windows,
        // where the break-in is an event of its own that follows.
        if (ev->requested && !s->closed) s->break_pending = 1;
        if (!s->cb_stop && !s->closed) {         // VS logged it (tracepoint) and wants to go on
            vr_log("  [STATE] VS does not stop for the breakpoint; resuming");
            s->target->ops->resume(s->target, s->proc.pid);
        }
    } else if (ev->reason == VR_STOP_SIGNAL) {
        cb_exception(s, ev, &thread);
    } else {
        if (!ev->requested && ev->reason != VR_STOP_INTERRUPT)
            vr_log("  [TODO] stop reason %d (signal %d) on thread %#x at %#llx reported as a break",
                   ev->reason, ev->sig, ev->tid, (unsigned long long)ev->addr);
        cb_async_break_complete(s, &thread);
    }
}

// ---- stepping (monitor-side, as in real msvsmon) -------------------------------------------
//
// StepKind 0 = Into: one instruction.  1 = Over: one instruction, but a call
// runs to its return address.  2 = Out: run to the caller's return address.
// A user breakpoint or Break All during a step ends it with that event.

void vr_cancel_step(vr_session *s) {
    vr_step *st = &s->step;
    int had_temp = st->active && st->has_temp;
    uint64_t temp = st->temp;
    st->active = 0;
    if (had_temp) s->target->ops->remove_breakpoint(s->target, temp, &VR_STEP_OWNER);
}

static void finish_step(vr_session *s, intptr_t unused) {
    (void)unused;
    if (!s->step.active) return;
    vr_step st = s->step;
    vr_cancel_step(s);
    announce_target_changes(s);
    vr_uuid thread;
    if (vr_thread_uuid(s, st.tid, &thread) && main_thread_uuid(s, &thread)) memset(&thread, 0, sizeof(thread));
    if (st.returned && st.has_return_from)
        cb_return_values(s, &st, &thread);       // before the step event, as msvsmon
    step_ctx sc = {st.stepper, thread};
    cb_stopping_event(s, "XapiStepCompleteEvent", fill_step_complete, &sc);
}

// Resume until the step's thread reaches addr at the right stack depth.
static void run_to(vr_session *s, uint64_t addr) {
    const char *kind = NULL;
    if (s->target->ops->add_breakpoint(s->target, addr, &VR_STEP_OWNER, &kind)) {
        vr_log("  [STEP] cannot break at %#llx; completing the step here", (unsigned long long)addr);
        vr_add_job(s, finish_step, 0);
        return;
    }
    s->step.has_temp = 1;
    s->step.temp = addr;
    s->target->ops->resume(s->target, s->proc.pid);
}

// Entry of the function a Step Out leaves: the unwind table's function start,
// else the target of the call that returns to ret (E8 rel32), else ip.
static uint64_t function_entry(vr_session *s, uint64_t ip, uint64_t ret) {
    uint64_t entry = 0;
    int known = s->target->ops->function_start &&
                s->target->ops->function_start(s->target, s->proc.pid, ip, &entry);
    if (!known) {
        uint8_t code[5];
        if (s->target->ops->read_memory(s->target, s->proc.pid, ret - 5, code, 5) == 0 && code[0] == 0xE8) {
            int32_t rel = (int32_t)(code[1] | code[2] << 8 | code[3] << 16 | (uint32_t)code[4] << 24);
            entry = ret + (uint64_t)(int64_t)rel;
            known = 1;
        }
    }
    return known && vr_module_for(s, entry, NULL, NULL) ? entry : ip;
}

void vr_start_step(vr_session *s, const vr_vsobj *stepper, int tid) {
    int pid = s->proc.pid;
    vr_regs regs;
    vr_step *st = &s->step;
    if (s->target->ops->registers(s->target, pid, tid, &regs)) {
        vr_log("  [STEP] no registers for thread %#x", tid);
        return;
    }
    memset(st, 0, sizeof(*st));
    st->active = 1;
    st->stepper = stepper->id;
    st->tid = tid;
    st->kind = stepper->step_kind == 1 ? VR_STEP_OVER : stepper->step_kind == 2 ? VR_STEP_OUT : VR_STEP_INTO;
    st->start_ip = regs.rip;
    st->start_rsp = regs.gp[VR_RSP];
    static const char *const names[] = {"into", "over", "out"};
    vr_log("  [STEP] %s on thread %#x from %#llx", names[st->kind], tid, (unsigned long long)regs.rip);
    if (st->kind == VR_STEP_OUT) {
        vr_frame frames[2];
        int n = s->target->ops->stack(s->target, pid, tid, frames, 2);
        if (n < 2) {
            vr_log("  [STEP] no caller frame; stepping one instruction instead");
            st->kind = VR_STEP_INTO;
            s->target->ops->step(s->target, pid, tid);
            return;
        }
        st->target_rsp = frames[0].rsp + frames[0].size;
        if (stepper->capture_return) {
            st->return_from = function_entry(s, regs.rip, frames[1].ip);
            st->has_return_from = 1;
        }
        run_to(s, frames[1].ip);
        return;
    }
    uint8_t code[2];
    if (s->target->ops->read_memory(s->target, pid, regs.rip, code, 2) == 0 && code[0] == 0x0F && code[1] == 0x05) {
        // A system call can block until another thread acts, and a single step
        // keeps every other thread stopped: run the whole process to the next
        // instruction instead, as Step Over does for a call.
        vr_log("  [STEP] syscall: running the process to the next instruction");
        st->target_rsp = st->start_rsp;
        run_to(s, regs.rip + 2);
        return;
    }
    s->target->ops->step(s->target, pid, tid);
}

// Feed a stop into the active step.  1 if absorbed (the step goes on), 0 to
// report the stop normally (the step is cancelled unless it completed).
// ub: user_breakpoint's verdict for this stop (1 report, -1 condition not
// met, 0 none).
static int step_event(vr_session *s, int tid, vr_stop_reason reason, uint64_t addr, int ub) {
    vr_step *st = &s->step;
    int pid = s->proc.pid;
    if (ub > 0) {
        vr_cancel_step(s);                       // a user breakpoint (code or data) wins
        return 0;
    }
    if (tid == st->tid && reason == VR_STOP_STEP && st->kind != VR_STEP_OUT && !st->has_temp) {
        vr_regs regs;
        if (st->kind == VR_STEP_OVER && s->target->ops->registers(s->target, pid, tid, &regs) == 0
            && regs.gp[VR_RSP] == st->start_rsp - 8) {
            uint8_t b[8];
            uint64_t ret = 0;
            if (s->target->ops->read_memory(s->target, pid, regs.gp[VR_RSP], b, 8) == 0)
                for (int i = 7; i >= 0; i--) ret = ret << 8 | b[i];
            if (st->start_ip < ret && ret <= st->start_ip + 15) {   // it was a call: run to return
                st->target_rsp = st->start_rsp;
                run_to(s, ret);
                return 1;
            }
        }
        finish_step(s, 0);
        return 1;
    }
    if (reason == VR_STOP_BREAKPOINT && st->has_temp && addr == st->temp) {
        vr_regs regs;
        if (tid == st->tid && s->target->ops->registers(s->target, pid, tid, &regs) == 0
            && regs.gp[VR_RSP] >= st->target_rsp) {
            st->returned = 1;
            finish_step(s, 0);
        } else {                                 // other thread or recursion: keep going
            s->target->ops->resume(s->target, pid);
        }
        return 1;
    }
    if (ub < 0) {                                // a conditional breakpoint not met: step on
        s->target->ops->resume(s->target, pid);
        return 1;
    }
    vr_cancel_step(s);                           // interrupt, signal, trap: report it
    return 0;
}

// ---- attach --------------------------------------------------------------------------------

// The event sequence real msvsmon sends after replying to AttachToProcess.
void vr_job_post_attach(vr_session *s, intptr_t unused) {
    (void)unused;
    int pid = s->proc.pid, nm = 0, nt;
    vr_module *mods = snapshot_modules(s, &nm);
    vr_thread *threads = snapshot_threads(s, &nt);
    if (!s->send_modules) nm = 0;
    int main_i = 0;
    for (int i = 0; i < nt; i++) if (threads[i].is_main) { main_i = i; break; }

    vr_callback(s, "DkmNativeRuntimeInstance_Create", fill_runtime_create, NULL, 1);
    if (nm) cb_module_create(s, &mods[0], 0);
    if (nt) cb_thread_create(s, &threads[main_i]);
    for (int i = 1; i < nm; i++) cb_module_create(s, &mods[i], i);
    for (int i = 0; i < nt; i++) if (i != main_i) cb_thread_create(s, &threads[i]);
    vr_callback(s, "IDkmLoadCompleteNotification_OnLoadComplete", fill_load_complete, NULL, 1);
    vr_callback(s, "IDkmDebuggeeStabilizationNotification_OnModuleInstancesStabilized",
                fill_modules_stabilized, &nm, 1);
    free(mods);
    free(threads);
    s->target->ops->resume(s->target, pid);     // attach stops the target; VS expects it running
    vr_log("  [STATE] attach sequence complete, target running");
}

// ---- lifecycle -----------------------------------------------------------------------------

void vr_session_init(vr_session *s, vr_io *io, vr_target *t, int conn_id) {
    memset(s, 0, sizeof(*s));
    s->exc_win32_stage = s->exc_global_stage = -1;
    s->io = io;
    s->nmf.io = io;
    s->target = t;
    s->conn_id = conn_id;
    s->send_modules = 1;
    s->client_version = 0x120D0000;
    s->event_id = 300;
    vr_wsession_init(&s->wsess);
    uuid_rand(&s->event_ltid);
}

int vr_session_run(vr_session *s) {
    if (vr_nmf_accept_preamble(&s->nmf)) {
        vr_log("  [NMF] bad preamble");
        return -1;
    }
    vr_log("  [NMF] preamble ok, via %s", s->nmf.via);
    while (!s->closed) {
        if (s->njobs) {
            vr_job fn = s->jobs[0].fn;
            intptr_t arg = s->jobs[0].arg;
            memmove(s->jobs, s->jobs + 1, sizeof(s->jobs[0]) * (size_t)(--s->njobs));
            fn(s, arg);
            continue;
        }
        // Target events are handled only here, never inside a callback pump.
        vr_event ev;
        if (s->target->ops->poll_event(s->target, &ev)) {
            on_target_event(s, &ev);
            continue;
        }
        if (s->io->wait && !s->io->wait(s->io->ctx, 1000)) continue;
        vr_msg *m = recv_msg(s);
        if (!m) {
            vr_log("  [NMF] end of session");
            return 0;
        }
        dispatch(s, m);
    }
    return 0;
}

void vr_session_close(vr_session *s) {
    // Session over (any reason): never leave a console process stopped.
    if (s->attached) {
        s->target->ops->detach(s->target, s->proc.pid);
        vr_log("  [STATE] detached from pid %d at session end", s->proc.pid);
        s->attached = 0;
    }
    for (int i = 0; i < s->ndeferred; i++) msg_free(s->deferred[i]);
    s->ndeferred = 0;
    free_walks(s);
    vr_rsession_free(&s->rsess);
    vr_wsession_free(&s->wsess);
    s->target->on_event = NULL;
}
