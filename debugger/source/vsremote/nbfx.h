// SPDX-License-Identifier: GPL-3.0-only
//
// NBFX / NBFSE codec for the msvsmon (WCF net.tcp) transport.
//
//   [MC-NBFX]  .NET Binary XML              reader (node tree) and writer
//   [MC-NBFSE] .NET Binary XML + session    per-direction string dictionaries
//
// The reader turns one envelope into a tree of vr_node in an arena that is
// released after the message is handled.  The writer interns element names in
// the session dictionary itself and picks the same value records as WCF's
// XmlBinaryWriter (and so real msvsmon): smallest integer record, Chars8..32
// strings, byte arrays in base64-aligned chunks.

#ifndef VSREMOTE_NBFX_H
#define VSREMOTE_NBFX_H

#include <stddef.h>
#include <stdint.h>

// ---- arena -------------------------------------------------------------------

typedef struct vr_arena_chunk vr_arena_chunk;
typedef struct {
    vr_arena_chunk *head;
    size_t          reserved;  // bytes taken from malloc so far
    size_t          limit;     // 0: unlimited; else allocations past it fail
} vr_arena;

void *vr_arena_alloc(vr_arena *a, size_t n);
char *vr_arena_strndup(vr_arena *a, const char *s, size_t n);
void  vr_arena_free(vr_arena *a);
size_t vr_arena_size(const vr_arena *a);   // bytes reserved so far

// ---- decoded tree ------------------------------------------------------------

typedef enum {
    VR_V_NONE = 0,
    VR_V_INT,        // zero/one/i8/i16/i32/i64 -> i
    VR_V_U64,        // UInt64Text -> u
    VR_V_BOOL,       // i = 0/1
    VR_V_STR,        // UTF-8 in data/len (Chars8..32 and UTF-16 converted)
    VR_V_DICT,       // DictionaryText, resolved string in data/len
    VR_V_BYTES,      // Bytes8..32 (chunked records concatenated)
    VR_V_UUID,       // 16 bytes
    VR_V_UNIQUEID,   // 16 bytes
    VR_V_OTHER,      // float/double/decimal/datetime/timespan/qname/lists/arrays: raw
} vr_vkind;

typedef struct {
    vr_vkind       kind;
    int64_t        i;
    uint64_t       u;
    const uint8_t *data;
    size_t         len;
} vr_value;

typedef struct vr_attr {
    const char     *name;      // "xmlns", "xmlns:a", "s:mustUnderstand", "IsNull"...
    vr_value        value;
    struct vr_attr *next;
} vr_attr;

typedef struct vr_node {
    const char     *name;      // "s:Envelope", "Request", ...
    vr_attr        *attrs;
    struct vr_node *child, *last_child, *next;
    vr_value        value;     // kind VR_V_NONE when the element has no text
    size_t          bytes_cap; // while chunked bytes are joined: capacity of value.data
} vr_node;

// Navigation helpers (NULL-safe).
vr_node        *vr_find(const vr_node *n, const char *name);
vr_node        *vr_path(const vr_node *n, ...);          // names..., NULL
const vr_value *vr_attr_value(const vr_node *n, const char *name);
int             vr_is_null(const vr_node *n);            // IsNull="true"

// ---- reader --------------------------------------------------------------------

// The session dictionary lives as long as the connection.  VS stays within
// WCF's 2048-byte session quota (about 90 strings); these limits leave room
// for that and refuse anything far beyond it.
#define VR_MAX_SESSION_STRINGS 1024
#define VR_MAX_SESSION_BYTES   8192

typedef struct {
    char  **strings;           // session dictionary, wire id = index * 2 + 1
    size_t  count, cap;
    size_t  bytes;             // total length of the strings
} vr_rsession;

void vr_rsession_free(vr_rsession *s);

// Parse one envelope payload into a tree allocated in `arena`.  New session
// strings are added to `s` first, so the dictionary stays right even if the
// body fails to decode.  Returns the #document node, or NULL with *err set.
vr_node *vr_parse(vr_rsession *s, vr_arena *arena, const uint8_t *data, size_t len,
                  const char **err);

const char *vr_static_string(uint32_t wire_id);           // NULL if out of range

// ---- writer --------------------------------------------------------------------

typedef struct {
    char    **keys;            // open-addressed table of interned strings
    uint32_t *ids;
    size_t    cap, count;
    size_t    remaining;       // WCF session quota left; 0 = dictionary closed
} vr_wsession;

void vr_wsession_init(vr_wsession *s);   // quota 2048, like WCF's default
void vr_wsession_free(vr_wsession *s);

typedef struct {
    vr_wsession *s;
    uint8_t     *buf;
    size_t       len, cap;
    const char **pending;      // strings first used in this message (table order)
    size_t       npending, cappending;
    int          depth;
    int          oom;          // allocation failed; finish() then fails
} vr_writer;

void vr_w_init(vr_writer *w, vr_wsession *s);
void vr_w_free(vr_writer *w);

void vr_w_start(vr_writer *w, const char *name);
void vr_w_end(vr_writer *w, int n);
void vr_w_xmlns(vr_writer *w, const char *ns);
void vr_w_empty(vr_writer *w, const char *name);
void vr_w_null(vr_writer *w, const char *name);          // <name IsNull="true"/>

void vr_w_leaf_int(vr_writer *w, const char *name, int64_t v);
void vr_w_leaf_u64(vr_writer *w, const char *name, uint64_t v);  // UInt64Text if >= 2^63
void vr_w_leaf_bool(vr_writer *w, const char *name, int v);
void vr_w_leaf_str(vr_writer *w, const char *name, const char *v);   // "" -> empty element
void vr_w_leaf_strn(vr_writer *w, const char *name, const char *v, size_t n);  // may hold NULs
void vr_w_leaf_dict(vr_writer *w, const char *name, const char *v);  // DictionaryText
void vr_w_leaf_bytes(vr_writer *w, const char *name, const void *v, size_t n);
void vr_w_leaf_uuid(vr_writer *w, const char *name, const uint8_t v[16]);
void vr_w_leaf_uniqueid(vr_writer *w, const char *name, const uint8_t v[16]);

// s:Envelope / s:Header (a:Action [a:RelatesTo]) / s:Body, left open (depth 2).
void vr_w_envelope_start(vr_writer *w, const char *action, const uint8_t *relates_to);

// Prefix the session string table; returns a malloc'd payload, or NULL.
uint8_t *vr_w_finish(vr_writer *w, size_t *out_len);

#endif
