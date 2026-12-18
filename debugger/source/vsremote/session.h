// SPDX-License-Identifier: GPL-3.0-only
//
// One Visual Studio connection: the msvsmon DuplexRequest/Reply protocol.
//
// Protocol model (from real msvsmon captures):
//   * VS -> server: DuplexRequest.  Its <Request> holds a batch of operations;
//     the DuplexReply holds one result per operation, in order: <StatusCode>
//     for void operations, <OpName>...out params...</OpName> otherwise.
//   * server -> VS: DuplexCallbackRequest (debug events), all on one logical
//     thread.  While VS handles a callback it may send nested DuplexRequests;
//     they are served before VS's DuplexCallbackReply arrives (callback pumps).
//   * Objects the server creates are announced in the reply header's
//     <NewObjects>; objects VS creates arrive in the request header's.

#ifndef VSREMOTE_SESSION_H
#define VSREMOTE_SESSION_H

#include "nbfx.h"
#include "nmf.h"
#include "target.h"
#include "vr_sys.h"

#define VR_MAX_THREADS   1024
#define VR_MAX_MODULES   512
#define VR_MAX_WALKS     64
#define VR_MAX_VSOBJS    256
#define VR_MAX_BPS       256
#define VR_MAX_FRAMES    256
#define VR_MAX_JOBS      16
#define VR_MAX_DEFERRED  8

// Limits on what one VS message may cost.  VS's largest recorded message has
// 713 operations (its Exception Settings batch), parses into 832 KB and reads
// at most 2.7 KB of memory; these leave several times that.
#define VR_MAX_OPS        4096          // operations in one message
#define VR_MAX_MSG_ARENA  (4u << 20)    // its parse tree plus everything its replies hold
#define VR_MAX_READ       (1u << 20)    // one ReadMemory
#define VR_MAX_CB_DEPTH   8             // callbacks nested inside callbacks' pumps

// A decoded message from VS.  Owns its arena (tree) and payload.
typedef struct vr_msg {
    vr_arena  arena;
    uint8_t  *payload;
    size_t    len;
    vr_node  *root, *header, *body;
    const char *kind;           // body element name, "?" if none
    int       has_ltid;
    vr_uuid   ltid;
    vr_node **ops;              // children of <Request> / <Reply> (VS batches 700+)
    int       nops;
} vr_msg;

typedef struct vr_session vr_session;

// Result of one operation.
typedef struct {
    enum { VR_RES_STATUS, VR_RES_OUT, VR_RES_DEFER } kind;
    int32_t status;
    void  (*fill)(vr_session *s, vr_writer *w, void *ctx);      // VR_RES_OUT body
    void  (*new_object)(vr_session *s, vr_writer *w, void *ctx); // header NewObjects entry
    void   *ctx;
} vr_result;

typedef vr_result (*vr_handler)(vr_session *s, vr_node *op, vr_msg *msg);

// VS objects the handlers need later (copied out of the message tree).
typedef struct {
    vr_uuid id;
    enum { VR_OBJ_INSTR_BP, VR_OBJ_DATA_BP, VR_OBJ_STEPPER } type;
    uint64_t address;           // breakpoints
    int      size, access;      // data breakpoints (Access: 1 write, 2 read, 3 any)
    int      step_kind;         // steppers: 0 into, 1 over, 2 out
    int      capture_return;    // steppers: ShouldCaptureReturnValue
} vr_vsobj;

typedef struct {
    vr_uuid   ctx_id, thread;
    int       tid;
    vr_frame *frames;
    int       nframes, pos;
    uint64_t  stack_base, stack_limit;                 // the stack hash VS sends back
    uint8_t   reg_hash[64], mem_hash[64];
    int       used;
} vr_walk;

typedef struct {
    int      active;
    vr_uuid  stepper;
    int      tid;
    enum { VR_STEP_INTO, VR_STEP_OVER, VR_STEP_OUT } kind;
    int      has_temp;
    uint64_t temp, start_ip, start_rsp, target_rsp;
    int      returned, has_return_from;
    uint64_t return_from;
} vr_step;

typedef void (*vr_job)(vr_session *s, intptr_t arg);

// A compiled IL instruction (handlers.c).
#define VR_MAX_IL    64
typedef struct {
    uint8_t  op, type, type2, n;
    uint8_t  bytes[16];          // PushConstant
    int64_t  arg;                // register id, memory size, jump target, local index
    vr_uuid  id;                 // the instruction's UniqueId (a result's SourceId)
} il_ins;

// A breakpoint's condition and hit count, evaluated monitor-side.
#define VR_MAX_CONDS 32
typedef struct {
    vr_uuid  bp;
    int      has_expr, when_changed, nprog, has_last;
    il_ins   prog[VR_MAX_IL];
    struct { vr_uuid source; uint8_t bytes[16]; size_t n; } last;   // when changed: previous value
    int      has_hc, hc_op;
    uint32_t hc_operand, count;
} vr_bp_cond;

struct vr_session {
    vr_io      *io;
    vr_nmf      nmf;
    vr_target  *target;
    vr_rsession rsess;
    vr_wsession wsess;
    vr_uuid     event_ltid;     // logical thread of debug-event callbacks
    int         conn_id;
    int         send_modules;
    int         log_hex;        // log every envelope as HEX</HEX>
    int         closed;

    struct { vr_job fn; intptr_t arg; } jobs[VR_MAX_JOBS];
    int         njobs;
    int         complete_deferred_after_reply;
    vr_msg     *deferred[VR_MAX_DEFERRED];
    vr_result  *deferred_results[VR_MAX_DEFERRED];
    int         deferred_index[VR_MAX_DEFERRED];
    int         ndeferred;
    int         debugger_initialized;
    int64_t     client_version;

    // Attached process.
    int         attached;
    vr_process  proc;
    vr_uuid     proc_uuid;
    struct { vr_module m; vr_uuid id; } modules[VR_MAX_MODULES];
    int         nmodules;
    // top_ip / top_base: the top frame of the thread's last stack walk, which
    // VS sends back with register writes and Set Next Statement.
    struct { int tid; vr_uuid id; uint64_t top_ip, top_base; } threads[VR_MAX_THREADS];
    int         nthreads;
    vr_walk     walks[VR_MAX_WALKS];
    int         next_walk_slot; // ring position for the next new walk
    vr_vsobj    vsobjs[VR_MAX_VSOBJS];
    int         nvsobjs;
    struct { vr_uuid id; uint64_t addr; int size, access, data; } bps[VR_MAX_BPS];
    int         nbps;
    vr_step     step;
    int64_t     event_id;
    int         cb_stop;        // <Stop> of the last SendStoppingEventsToIDE reply
    int64_t     cb_status;      // its StatusCode (0 = accepted)
    int         cb_depth;       // vr_callback calls in progress (nested via the pump)
    int         break_pending;  // a Break All still owed to VS: break after the next continue
    int         break_tries;    // AsyncBreakComplete events VS refused for this Break All
    vr_uuid     exc_source;     // SourceId of VS's Win32 exception triggers
    // Exception Settings, as VS's triggers (stage bits: 0x01 break when
    // thrown, 0x20 when unhandled).  Later triggers for the same code win.
    struct { uint32_t code; uint8_t stage; } exc_codes[512];
    int         nexc_codes;
    int         exc_win32_stage, exc_global_stage;   // -1: none
    vr_bp_cond  conds[VR_MAX_CONDS];
    int         nconds;
};

// Lifecycle.  run() returns when VS closes the session; close() detaches.
void vr_session_init(vr_session *s, vr_io *io, vr_target *t, int conn_id);
int  vr_session_run(vr_session *s);
void vr_session_close(vr_session *s);

// Used by the handlers.
const vr_vsobj *vr_find_vsobj(vr_session *s, const vr_uuid *id);
int   vr_thread_tid(vr_session *s, const vr_uuid *thread_uuid);    // -1 if unknown
int   vr_thread_uuid(vr_session *s, int tid, vr_uuid *out);         // 0 = found
int   vr_module_for(vr_session *s, uint64_t ip, vr_module **m, vr_uuid **id);
void  vr_add_job(vr_session *s, vr_job fn, intptr_t arg);
int   vr_callback(vr_session *s, const char *op_name,
                  void (*fill)(vr_session *, vr_writer *, void *), void *ctx, int timestamp);
void  vr_cb_process_create(vr_session *s);
void  vr_job_post_attach(vr_session *s, intptr_t arg);
void  vr_job_process_gone(vr_session *s, intptr_t exit_code);
void  vr_start_step(vr_session *s, const vr_vsobj *stepper, int tid);
void  vr_cancel_step(vr_session *s);
void  vr_reply(vr_session *s, vr_msg *msg, vr_result *results);

// Shared serializers.
void  vr_write_runtime_ref(vr_session *s, vr_writer *w);
void  vr_write_thread_ref(vr_session *s, vr_writer *w, const vr_uuid *thread);
void  vr_write_native_address(vr_session *s, vr_writer *w, uint64_t ip);
void  vr_write_instruction_address(vr_session *s, vr_writer *w, uint64_t ip);
void  vr_write_system_information(vr_writer *w);

// Values from decoded nodes.
int     vr_get_uuid(const vr_node *n, vr_uuid *out);           // 0 = present
int64_t vr_get_int(const vr_node *n, int64_t def);
uint64_t vr_get_u64(const vr_node *n, uint64_t def);
int     vr_get_bool(const vr_node *n, int def);

// Handler table (handlers.c).
vr_handler vr_find_handler(const char *op_name);
int        vr_breakpoint_should_stop(vr_session *s, const vr_uuid *bp, int tid);

#define VR_ACTION "http://schemas.microsoft.com/vstudio/msvsmon/2009/"
#define VR_NS     "http://schemas.microsoft.com/vstudio/msvsmon/2009"

#define VR_S_OK                     0
#define VR_E_FAIL                   ((int32_t)0x80004005)
#define VR_E_NOTIMPL                ((int32_t)0x80004001)
#define VR_E_PARTIAL_COPY           ((int32_t)0x8007012B)
#define VR_E_NOT_MANAGED_THREAD     ((int32_t)0x8EDE0018)
#define VR_E_NO_DISPLAY_PROPERTIES  ((int32_t)0x9233009C)

extern const uint8_t VR_NATIVE_ENGINE_ID[16], VR_BASE_DEBUG_MONITOR_ID[16],
                     VR_NATIVE_RUNTIME_TYPE[16], VR_PDB_SYMBOL_PROVIDER[16], VR_ZERO_GUID[16];

static inline vr_result vr_status(int32_t s) { vr_result r = {VR_RES_STATUS, s, 0, 0, 0}; return r; }

#endif
