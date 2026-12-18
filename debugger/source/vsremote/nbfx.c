// SPDX-License-Identifier: GPL-3.0-only
//
// NBFX / NBFSE codec (see nbfx.h).  The writer must produce byte-identical
// output to real msvsmon for the same content (host test: test/roundtrip.c).

#include "nbfx.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

// ---- static dictionary (WCF ServiceModel, wire id = index * 2) ----------------

static const char *const k_static_dict[] = {
    "mustUnderstand", "Envelope", "http://www.w3.org/2003/05/soap-envelope",
    "http://www.w3.org/2005/08/addressing", "Header", "Action", "To", "Body",
    "Algorithm", "RelatesTo", "http://www.w3.org/2005/08/addressing/anonymous",
    "URI", "Reference", "MessageID", "Id", "Identifier",
    "http://schemas.xmlsoap.org/ws/2005/02/rm", "Transforms", "Transform",
    "DigestMethod", "DigestValue", "Address", "ReplyTo",
    "SequenceAcknowledgement", "AcknowledgementRange", "Upper", "Lower",
    "BufferRemaining", "http://schemas.microsoft.com/ws/2006/05/rm",
    "http://schemas.xmlsoap.org/ws/2005/02/rm/SequenceAcknowledgement",
    "SecurityTokenReference", "Sequence", "MessageNumber",
};
#define STATIC_COUNT (sizeof(k_static_dict) / sizeof(k_static_dict[0]))

enum {
    S_MUSTUNDERSTAND = 0, S_ENVELOPE = 2, S_NS_SOAP = 4, S_NS_ADDR = 6,
    S_HEADER = 8, S_ACTION = 10, S_BODY = 14, S_RELATESTO = 18,
};

const char *vr_static_string(uint32_t wire_id) {
    return (wire_id / 2 < STATIC_COUNT) ? k_static_dict[wire_id / 2] : NULL;
}

// ---- arena ------------------------------------------------------------------------

struct vr_arena_chunk {
    vr_arena_chunk *next;
    size_t used, cap;
    unsigned char data[];
};

size_t vr_arena_size(const vr_arena *a) { return a->reserved; }

void *vr_arena_alloc(vr_arena *a, size_t n) {
    n = (n + 15) & ~(size_t)15;
    vr_arena_chunk *c = a->head;
    if (!c || c->used + n > c->cap) {
        size_t cap = n > 0xFF00 ? n : 0x10000 - sizeof(vr_arena_chunk);
        if (a->limit && sizeof(vr_arena_chunk) + cap > a->limit - (a->reserved < a->limit ? a->reserved : a->limit))
            return NULL;
        c = (vr_arena_chunk *)malloc(sizeof(vr_arena_chunk) + cap);
        if (!c) return NULL;
        a->reserved += sizeof(vr_arena_chunk) + cap;
        c->next = a->head;
        c->used = 0;
        c->cap = cap;
        a->head = c;
    }
    void *p = c->data + c->used;
    c->used += n;
    return p;
}

char *vr_arena_strndup(vr_arena *a, const char *s, size_t n) {
    char *d = (char *)vr_arena_alloc(a, n + 1);
    if (!d) return NULL;
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

void vr_arena_free(vr_arena *a) {
    vr_arena_chunk *c = a->head;
    while (c) {
        vr_arena_chunk *n = c->next;
        free(c);
        c = n;
    }
    a->head = NULL;
    a->reserved = 0;
}

// ---- tree navigation --------------------------------------------------------------

vr_node *vr_find(const vr_node *n, const char *name) {
    for (vr_node *c = n ? n->child : NULL; c; c = c->next)
        if (strcmp(c->name, name) == 0) return c;
    return NULL;
}

vr_node *vr_path(const vr_node *n, ...) {
    va_list ap;
    va_start(ap, n);
    const vr_node *cur = n;
    const char *name;
    while (cur && (name = va_arg(ap, const char *)) != NULL)
        cur = vr_find(cur, name);
    va_end(ap);
    return (vr_node *)cur;
}

const vr_value *vr_attr_value(const vr_node *n, const char *name) {
    for (vr_attr *a = n ? n->attrs : NULL; a; a = a->next)
        if (strcmp(a->name, name) == 0) return &a->value;
    return NULL;
}

int vr_is_null(const vr_node *n) {
    const vr_value *v = vr_attr_value(n, "IsNull");
    return v && v->kind == VR_V_BOOL && v->i;
}

// ---- reader -----------------------------------------------------------------------

typedef struct {
    vr_rsession *s;
    vr_arena    *a;
    const uint8_t *d;
    size_t p, n;
    const char *err;
} rd;

#define RFAIL(r, msg) do { (r)->err = (msg); return 0; } while (0)

static int rd_u8(rd *r, uint8_t *out) {
    if (r->p >= r->n) RFAIL(r, "truncated");
    *out = r->d[r->p++];
    return 1;
}

static int rd_mb32(rd *r, uint32_t *out) {
    uint32_t v = 0;
    for (int shift = 0; shift < 35; shift += 7) {
        uint8_t b;
        if (!rd_u8(r, &b)) return 0;
        v |= (uint32_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = v; return 1; }
    }
    RFAIL(r, "bad mb32");
}

static int rd_take(rd *r, size_t n, const uint8_t **out) {
    if (n > r->n - r->p) RFAIL(r, "truncated");
    *out = r->d + r->p;
    r->p += n;
    return 1;
}

static int rd_le(rd *r, int bytes, uint64_t *out) {
    const uint8_t *b;
    if (!rd_take(r, (size_t)bytes, &b)) return 0;
    uint64_t v = 0;
    for (int i = bytes - 1; i >= 0; i--) v = (v << 8) | b[i];
    *out = v;
    return 1;
}

// Length-prefixed UTF-8 string -> arena copy.
static const char *rd_string(rd *r) {
    uint32_t n;
    const uint8_t *b;
    if (!rd_mb32(r, &n) || !rd_take(r, n, &b)) return NULL;
    const char *s = vr_arena_strndup(r->a, (const char *)b, n);
    if (!s) r->err = "out of memory";
    return s;
}

static const char *dict_string(rd *r, uint32_t wid) {
    if (wid & 1) {
        size_t i = (wid - 1) / 2;
        if (i < r->s->count) return r->s->strings[i];
        r->err = "unknown session string";
        return NULL;
    }
    const char *s = vr_static_string(wid);
    if (!s) r->err = "unknown static string";
    return s;
}

static const char *rd_dict(rd *r) {
    uint32_t wid;
    return rd_mb32(r, &wid) ? dict_string(r, wid) : NULL;
}

static const char *join_prefix(rd *r, const char *prefix, const char *name) {
    if (!prefix || !name) return NULL;
    size_t a = strlen(prefix), b = strlen(name);
    char *s = (char *)vr_arena_alloc(r->a, a + b + 2);
    if (!s) { r->err = "out of memory"; return NULL; }
    memcpy(s, prefix, a);
    s[a] = ':';
    memcpy(s + a + 1, name, b + 1);
    return s;
}

static const char *letter_prefix(rd *r, int letter) {
    char p[2] = {(char)('a' + letter), 0};
    return vr_arena_strndup(r->a, p, 1);
}

static const char *rd_element_name(rd *r, uint8_t rt) {
    if (rt == 0x40) return rd_string(r);
    if (rt == 0x41) { const char *p = rd_string(r); return join_prefix(r, p, rd_string(r)); }
    if (rt == 0x42) return rd_dict(r);
    if (rt == 0x43) { const char *p = rd_string(r); return join_prefix(r, p, rd_dict(r)); }
    if (rt <= 0x5D) return join_prefix(r, letter_prefix(r, rt - 0x44), rd_dict(r));
    return join_prefix(r, letter_prefix(r, rt - 0x5E), rd_string(r));
}

// UTF-16LE -> UTF-8 into the arena.
static int utf16_to_utf8(rd *r, const uint8_t *b, size_t bytes, vr_value *v) {
    size_t units = bytes / 2;
    char *out = (char *)vr_arena_alloc(r->a, units * 3 + 1);
    if (!out) RFAIL(r, "out of memory");
    size_t o = 0;
    for (size_t i = 0; i < units; i++) {
        uint32_t c = b[2 * i] | (uint32_t)b[2 * i + 1] << 8;
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < units) {
            uint32_t lo = b[2 * i + 2] | (uint32_t)b[2 * i + 3] << 8;
            if (lo >= 0xDC00 && lo < 0xE000) {
                c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
                i++;
            }
        }
        if (c < 0x80) out[o++] = (char)c;
        else if (c < 0x800) { out[o++] = (char)(0xC0 | c >> 6); out[o++] = (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) {
            out[o++] = (char)(0xE0 | c >> 12); out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | c >> 18); out[o++] = (char)(0x80 | ((c >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3F)); out[o++] = (char)(0x80 | (c & 0x3F));
        }
    }
    out[o] = '\0';
    v->kind = VR_V_STR;
    v->data = (const uint8_t *)out;
    v->len = o;
    return 1;
}

// One text record (rt with the end-element bit cleared).
static int rd_text(rd *r, uint8_t rt, vr_value *v) {
    memset(v, 0, sizeof(*v));
    uint64_t x;
    const uint8_t *b;
    switch (rt) {
        case 0x80: v->kind = VR_V_INT; v->i = 0; return 1;
        case 0x82: v->kind = VR_V_INT; v->i = 1; return 1;
        case 0x84: v->kind = VR_V_BOOL; v->i = 0; return 1;
        case 0x86: v->kind = VR_V_BOOL; v->i = 1; return 1;
        case 0x88: if (!rd_le(r, 1, &x)) return 0; v->kind = VR_V_INT; v->i = (int8_t)x; return 1;
        case 0x8A: if (!rd_le(r, 2, &x)) return 0; v->kind = VR_V_INT; v->i = (int16_t)x; return 1;
        case 0x8C: if (!rd_le(r, 4, &x)) return 0; v->kind = VR_V_INT; v->i = (int32_t)x; return 1;
        case 0x8E: if (!rd_le(r, 8, &x)) return 0; v->kind = VR_V_INT; v->i = (int64_t)x; return 1;
        case 0xB2: if (!rd_le(r, 8, &x)) return 0; v->kind = VR_V_U64; v->u = x; return 1;
        case 0xB4: if (!rd_le(r, 1, &x)) return 0; v->kind = VR_V_BOOL; v->i = x != 0; return 1;
        case 0x90: case 0x92: case 0x94: case 0x96: case 0xAE: {
            size_t n = rt == 0x90 ? 4 : rt == 0x94 ? 16 : 8;
            if (!rd_take(r, n, &b)) return 0;
            v->kind = VR_V_OTHER; v->data = b; v->len = n; return 1;
        }
        case 0x98: case 0x9A: case 0x9C: case 0x9E: case 0xA0: case 0xA2: {
            int lb = (rt == 0x98 || rt == 0x9E) ? 1 : (rt == 0x9A || rt == 0xA0) ? 2 : 4;
            if (!rd_le(r, lb, &x)) return 0;
            if (lb == 4 && (int32_t)x < 0) RFAIL(r, "negative length");
            if (!rd_take(r, (size_t)x, &b)) return 0;
            v->kind = rt <= 0x9C ? VR_V_STR : VR_V_BYTES;
            v->len = (size_t)x;
            if (v->kind == VR_V_STR) {                 // strings are NUL-terminated copies
                v->data = (const uint8_t *)vr_arena_strndup(r->a, (const char *)b, (size_t)x);
                if (!v->data) RFAIL(r, "out of memory");
            } else {
                v->data = b;
            }
            return 1;
        }
        case 0xB6: case 0xB8: case 0xBA: {
            int lb = rt == 0xB6 ? 1 : rt == 0xB8 ? 2 : 4;
            if (!rd_le(r, lb, &x) || !rd_take(r, (size_t)x, &b)) return 0;
            return utf16_to_utf8(r, b, (size_t)x, v);
        }
        case 0xA4: case 0xA6: v->kind = VR_V_OTHER; return 1;      // start/end list
        case 0xA8: v->kind = VR_V_STR; v->data = (const uint8_t *)""; v->len = 0; return 1;
        case 0xAA: {
            const char *s = rd_dict(r);
            if (!s) return 0;
            v->kind = VR_V_DICT; v->data = (const uint8_t *)s; v->len = strlen(s);
            return 1;
        }
        case 0xAC: case 0xB0:
            if (!rd_take(r, 16, &b)) return 0;
            v->kind = rt == 0xAC ? VR_V_UNIQUEID : VR_V_UUID; v->data = b; v->len = 16;
            return 1;
        case 0xBC: {                                   // QNameDictionaryText
            uint8_t pfx;
            if (!rd_u8(r, &pfx)) return 0;
            const char *s = rd_dict(r);
            if (!s) return 0;
            v->kind = VR_V_OTHER; v->data = (const uint8_t *)s; v->len = strlen(s);
            return 1;
        }
    }
    RFAIL(r, "unknown text record");
}

static int rd_attribute(rd *r, uint8_t rt, vr_attr *at) {
    const char *name;
    memset(at, 0, sizeof(*at));
    if (rt >= 0x08 && rt <= 0x0B) {                    // xmlns declarations
        const char *prefix = (rt == 0x09 || rt == 0x0B) ? rd_string(r) : NULL;
        const char *ns = (rt == 0x0A || rt == 0x0B) ? rd_dict(r) : rd_string(r);
        if (!ns || ((rt == 0x09 || rt == 0x0B) && !prefix)) return 0;
        at->name = prefix ? join_prefix(r, "xmlns", prefix) : "xmlns";
        at->value.kind = (rt == 0x0A || rt == 0x0B) ? VR_V_DICT : VR_V_STR;
        at->value.data = (const uint8_t *)ns;
        at->value.len = strlen(ns);
        return at->name != NULL;
    }
    if (rt == 0x04) name = rd_string(r);
    else if (rt == 0x05) { const char *p = rd_string(r); name = join_prefix(r, p, rd_string(r)); }
    else if (rt == 0x06) name = rd_dict(r);
    else if (rt == 0x07) { const char *p = rd_string(r); name = join_prefix(r, p, rd_dict(r)); }
    else if (rt <= 0x25) name = join_prefix(r, letter_prefix(r, rt - 0x0C), rd_dict(r));
    else name = join_prefix(r, letter_prefix(r, rt - 0x26), rd_string(r));
    uint8_t vt;
    if (!name || !rd_u8(r, &vt)) return 0;
    at->name = name;
    return rd_text(r, vt & 0xFE, &at->value);
}

static void add_child(vr_node *parent, vr_node *c) {
    if (parent->last_child) parent->last_child->next = c;
    else parent->child = c;
    parent->last_child = c;
}

static vr_node *new_node(rd *r, const char *name) {
    vr_node *n = (vr_node *)vr_arena_alloc(r->a, sizeof(vr_node));
    if (!n) { r->err = "out of memory"; return NULL; }
    memset(n, 0, sizeof(*n));
    n->name = name;
    return n;
}

static int push_attr(rd *r, vr_node *n, uint8_t rt) {
    vr_attr *at = (vr_attr *)vr_arena_alloc(r->a, sizeof(vr_attr));
    if (!at) RFAIL(r, "out of memory");
    if (!rd_attribute(r, rt, at)) return 0;
    at->next = n->attrs;
    n->attrs = at;
    return 1;
}

static int rd_array(rd *r, vr_node *parent) {
    static const uint8_t sizes[256] = {
        [0xB5] = 1, [0x8B] = 2, [0x8D] = 4, [0x8F] = 8, [0x91] = 4, [0x93] = 8,
        [0x95] = 16, [0x97] = 8, [0xAF] = 8, [0xB1] = 16,
    };
    uint8_t rt;
    if (!rd_u8(r, &rt) || rt < 0x40 || rt > 0x77) RFAIL(r, "bad array element");
    vr_node *n = new_node(r, rd_element_name(r, rt));
    if (!n || !n->name) return 0;
    for (;;) {
        if (!rd_u8(r, &rt)) return 0;
        if (rt == 0x01) break;
        if (rt < 0x04 || rt > 0x3F || !push_attr(r, n, rt)) RFAIL(r, "bad array attribute");
    }
    uint8_t vt;
    uint32_t cnt;
    const uint8_t *b;
    if (!rd_u8(r, &vt) || !rd_mb32(r, &cnt)) return 0;
    size_t each = sizes[vt] ? sizes[vt] : 1;
    if (!rd_take(r, (size_t)cnt * each, &b)) return 0;
    n->value.kind = VR_V_OTHER;
    n->value.data = b;
    n->value.len = (size_t)cnt * each;
    add_child(parent, n);
    return 1;
}

static int set_value(rd *r, vr_node *cur, const vr_value *v) {
    if (cur->value.kind == VR_V_BYTES && v->kind == VR_V_BYTES) {   // chunked byte arrays
        // Join into an arena buffer that doubles when full, so N chunks cost
        // O(total) memory and copying, not O(N^2).  The total is bounded by
        // the envelope: every byte comes from the input.
        size_t need = cur->value.len + v->len;
        uint8_t *m = (uint8_t *)cur->value.data;
        if (need > cur->bytes_cap) {
            size_t cap = cur->bytes_cap ? cur->bytes_cap * 2 : 64;
            while (cap < need) cap *= 2;
            m = (uint8_t *)vr_arena_alloc(r->a, cap);
            if (!m) RFAIL(r, "out of memory");
            memcpy(m, cur->value.data, cur->value.len);
            cur->bytes_cap = cap;
        }
        memcpy(m + cur->value.len, v->data, v->len);
        cur->value.data = m;
        cur->value.len = need;
    } else {
        cur->value = *v;
        cur->bytes_cap = 0;          // value.data points into the input
    }
    return 1;
}

static int add_session_string(vr_rsession *s, const char *b, size_t n) {
    if (s->count >= VR_MAX_SESSION_STRINGS || n > VR_MAX_SESSION_BYTES - s->bytes) return 0;
    if (s->count == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 64;
        char **ns = (char **)realloc(s->strings, cap * sizeof(char *));
        if (!ns) return 0;
        s->strings = ns;
        s->cap = cap;
    }
    char *c = (char *)malloc(n + 1);
    if (!c) return 0;
    memcpy(c, b, n);
    c[n] = '\0';
    s->strings[s->count++] = c;
    s->bytes += n;
    return 1;
}

void vr_rsession_free(vr_rsession *s) {
    for (size_t i = 0; i < s->count; i++) free(s->strings[i]);
    free(s->strings);
    memset(s, 0, sizeof(*s));
}

#define MAX_DEPTH 256

vr_node *vr_parse(vr_rsession *s, vr_arena *arena, const uint8_t *data, size_t len,
                  const char **err) {
    rd r = {.s = s, .a = arena, .d = data, .p = 0, .n = len, .err = NULL};
    vr_node *stack[MAX_DEPTH];
    int sp = 0;

    // Session string table first.
    uint32_t table;
    if (!rd_mb32(&r, &table) || table > len - r.p) { *err = r.err ? r.err : "bad string table"; return NULL; }
    size_t end = r.p + table;
    while (r.p < end) {
        uint32_t n;
        const uint8_t *b;
        if (!rd_mb32(&r, &n) || n > end - r.p || !rd_take(&r, n, &b)
            || !add_session_string(s, (const char *)b, n)) {
            *err = r.err ? r.err : "bad session string";
            return NULL;
        }
    }

    vr_node *root = new_node(&r, "#document");
    if (!root) { *err = r.err; return NULL; }
    stack[sp++] = root;
    while (r.p < r.n) {
        uint8_t rt = r.d[r.p++];
        if (rt == 0x01) {
            if (sp == 1) { r.err = "unbalanced EndElement"; break; }
            sp--;
        } else if (rt == 0x02) {
            if (!rd_string(&r)) break;                 // comment
        } else if (rt == 0x03) {
            if (!rd_array(&r, stack[sp - 1])) break;
        } else if (rt >= 0x04 && rt <= 0x3F) {
            if (!push_attr(&r, stack[sp - 1], rt)) break;
        } else if (rt >= 0x40 && rt <= 0x77) {
            vr_node *n = new_node(&r, rd_element_name(&r, rt));
            if (!n || !n->name) break;
            if (sp == MAX_DEPTH) { r.err = "too deep"; break; }
            add_child(stack[sp - 1], n);
            stack[sp++] = n;
        } else if (rt >= 0x80 && rt <= 0xBD) {
            vr_value v;
            if (!rd_text(&r, rt & 0xFE, &v) || !set_value(&r, stack[sp - 1], &v)) break;
            if (rt & 1) {
                if (sp == 1) { r.err = "unbalanced EndElement"; break; }
                sp--;
            }
        } else {
            r.err = "unknown record";
            break;
        }
    }
    if (!r.err && sp != 1) r.err = "unclosed elements";
    if (r.err) { *err = r.err; return NULL; }
    return root;
}

// ---- writer ------------------------------------------------------------------------

static size_t mb32_len(uint32_t v) {
    size_t n = 1;
    while (v >= 0x80) { v >>= 7; n++; }
    return n;
}

void vr_wsession_init(vr_wsession *s) {
    memset(s, 0, sizeof(*s));
    s->remaining = 2048;
}

void vr_wsession_free(vr_wsession *s) {
    for (size_t i = 0; i < s->cap; i++) free(s->keys[i]);
    free(s->keys);
    free(s->ids);
    memset(s, 0, sizeof(*s));
}

static uint64_t fnv1a(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ULL;
    return h;
}

static long ws_lookup(const vr_wsession *s, const char *k) {
    if (!s->cap) return -1;
    for (size_t i = fnv1a(k) & (s->cap - 1);; i = (i + 1) & (s->cap - 1)) {
        if (!s->keys[i]) return -1;
        if (strcmp(s->keys[i], k) == 0) return (long)i;
    }
}

static int ws_grow(vr_wsession *s) {
    size_t cap = s->cap ? s->cap * 2 : 128;
    char **keys = (char **)calloc(cap, sizeof(char *));
    uint32_t *ids = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (!keys || !ids) { free(keys); free(ids); return 0; }
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->keys[i]) continue;
        size_t j = fnv1a(s->keys[i]) & (cap - 1);
        while (keys[j]) j = (j + 1) & (cap - 1);
        keys[j] = s->keys[i];
        ids[j] = s->ids[i];
    }
    free(s->keys);
    free(s->ids);
    s->keys = keys;
    s->ids = ids;
    s->cap = cap;
    return 1;
}

static void w_need(vr_writer *w, size_t n) {
    if (w->oom || w->len + n <= w->cap) return;
    size_t cap = w->cap ? w->cap : 1024;
    while (cap < w->len + n) cap *= 2;
    uint8_t *b = (uint8_t *)realloc(w->buf, cap);
    if (!b) { w->oom = 1; return; }
    w->buf = b;
    w->cap = cap;
}

static void w_bytes(vr_writer *w, const void *p, size_t n) {
    w_need(w, n);
    if (w->oom) return;
    memcpy(w->buf + w->len, p, n);
    w->len += n;
}

static void w_u8(vr_writer *w, uint8_t b) { w_bytes(w, &b, 1); }

static void w_mb32(vr_writer *w, uint32_t v) {
    do {
        uint8_t b = v & 0x7F;
        v >>= 7;
        w_u8(w, b | (v ? 0x80 : 0));
    } while (v);
}

static void w_le(vr_writer *w, uint64_t v, int bytes) {
    for (int i = 0; i < bytes; i++) w_u8(w, (uint8_t)(v >> (8 * i)));
}

static void w_str(vr_writer *w, const char *s) {           // mb32 length + UTF-8
    size_t n = strlen(s);
    w_mb32(w, (uint32_t)n);
    w_bytes(w, s, n);
}

// Session wire id for s (odd), or -1 once the dictionary quota is closed.
static long w_wid(vr_writer *w, const char *str) {
    vr_wsession *s = w->s;
    long i = ws_lookup(s, str);
    if (i >= 0) return s->ids[i];
    if (s->remaining == 0) return -1;
    size_t n = strlen(str);
    n += mb32_len((uint32_t)n);
    if (n > s->remaining) { s->remaining = 0; return -1; }
    if ((s->count + 1) * 2 > s->cap && !ws_grow(s)) { w->oom = 1; return -1; }
    size_t klen = strlen(str);
    char *k = (char *)malloc(klen + 1);
    if (!k) { w->oom = 1; return -1; }
    memcpy(k, str, klen + 1);
    size_t j = fnv1a(k) & (s->cap - 1);
    while (s->keys[j]) j = (j + 1) & (s->cap - 1);
    s->keys[j] = k;
    s->ids[j] = (uint32_t)(s->count * 2 + 1);
    s->count++;
    s->remaining -= n;
    if (w->npending == w->cappending) {
        size_t cap = w->cappending ? w->cappending * 2 : 16;
        const char **p = (const char **)realloc(w->pending, cap * sizeof(char *));
        if (!p) { w->oom = 1; return -1; }
        w->pending = p;
        w->cappending = cap;
    }
    w->pending[w->npending++] = k;
    return s->ids[j];
}

void vr_w_init(vr_writer *w, vr_wsession *s) {
    memset(w, 0, sizeof(*w));
    w->s = s;
}

void vr_w_free(vr_writer *w) {
    free(w->buf);
    free(w->pending);
    memset(w, 0, sizeof(*w));
}

void vr_w_start(vr_writer *w, const char *name) {
    long id = w_wid(w, name);
    if (id < 0) { w_u8(w, 0x40); w_str(w, name); }        // ShortElement, inline name
    else { w_u8(w, 0x42); w_mb32(w, (uint32_t)id); }      // ShortDictionaryElement
    w->depth++;
}

void vr_w_end(vr_writer *w, int n) {
    for (int i = 0; i < n; i++) {
        w_u8(w, 0x01);
        w->depth--;
    }
}

void vr_w_xmlns(vr_writer *w, const char *ns) {
    long id = w_wid(w, ns);
    if (id < 0) { w_u8(w, 0x08); w_str(w, ns); }
    else { w_u8(w, 0x0A); w_mb32(w, (uint32_t)id); }
}

void vr_w_empty(vr_writer *w, const char *name) {
    vr_w_start(w, name);
    vr_w_end(w, 1);
}

void vr_w_null(vr_writer *w, const char *name) {
    vr_w_start(w, name);
    long id = w_wid(w, "IsNull");
    if (id < 0) { w_u8(w, 0x04); w_str(w, "IsNull"); }
    else { w_u8(w, 0x06); w_mb32(w, (uint32_t)id); }
    w_u8(w, 0x86);                                        // TrueText
    vr_w_end(w, 1);
}

// Values, always in the *WithEndElement form: they close the leaf.
static void w_int_value(vr_writer *w, int64_t v) {
    if (v == 0) w_u8(w, 0x81);
    else if (v == 1) w_u8(w, 0x83);
    else if (v >= -0x80 && v < 0x80) { w_u8(w, 0x89); w_le(w, (uint64_t)v, 1); }
    else if (v >= -0x8000 && v < 0x8000) { w_u8(w, 0x8B); w_le(w, (uint64_t)v, 2); }
    else if (v >= -0x80000000LL && v < 0x80000000LL) { w_u8(w, 0x8D); w_le(w, (uint64_t)v, 4); }
    else { w_u8(w, 0x8F); w_le(w, (uint64_t)v, 8); }
}

static void w_chars_value_n(vr_writer *w, const char *s, size_t n) {
    if (n < 0x100) { w_u8(w, 0x99); w_le(w, n, 1); }
    else if (n < 0x10000) { w_u8(w, 0x9B); w_le(w, n, 2); }
    else { w_u8(w, 0x9D); w_le(w, n, 4); }
    w_bytes(w, s, n);
}

static void w_chars_value(vr_writer *w, const char *s) {
    w_chars_value_n(w, s, strlen(s));
}

static void w_bytes_rec(vr_writer *w, const uint8_t *v, size_t n, int end) {
    if (n < 0x100) { w_u8(w, (uint8_t)(0x9E | end)); w_le(w, n, 1); }
    else if (n < 0x10000) { w_u8(w, (uint8_t)(0xA0 | end)); w_le(w, n, 2); }
    else { w_u8(w, (uint8_t)(0xA2 | end)); w_le(w, n, 4); }
    w_bytes(w, v, n);
}

static void leaf_open(vr_writer *w, const char *name) {
    vr_w_start(w, name);
    w->depth--;                                           // the value record closes it
}

void vr_w_leaf_int(vr_writer *w, const char *name, int64_t v) {
    leaf_open(w, name);
    w_int_value(w, v);
}

void vr_w_leaf_u64(vr_writer *w, const char *name, uint64_t v) {
    leaf_open(w, name);
    if (v >> 63) { w_u8(w, 0xB3); w_le(w, v, 8); }
    else w_int_value(w, (int64_t)v);
}

void vr_w_leaf_bool(vr_writer *w, const char *name, int v) {
    leaf_open(w, name);
    w_u8(w, v ? 0x87 : 0x85);
}

void vr_w_leaf_str(vr_writer *w, const char *name, const char *v) {
    if (!v) { vr_w_null(w, name); return; }
    vr_w_leaf_strn(w, name, v, strlen(v));
}

void vr_w_leaf_strn(vr_writer *w, const char *name, const char *v, size_t n) {
    if (!n) { vr_w_empty(w, name); return; }
    leaf_open(w, name);
    w_chars_value_n(w, v, n);
}

static void w_dict_value(vr_writer *w, const char *v) {
    long id = w_wid(w, v);
    if (id >= 0) { w_u8(w, 0xAB); w_mb32(w, (uint32_t)id); }
    else w_chars_value(w, v);
}

void vr_w_leaf_dict(vr_writer *w, const char *name, const char *v) {
    if (!v) { vr_w_null(w, name); return; }
    leaf_open(w, name);
    w_dict_value(w, v);
}

void vr_w_leaf_bytes(vr_writer *w, const char *name, const void *v, size_t n) {
    // WCF writes byte[] in base64-aligned chunks: n - n%3 first, then the rest.
    const uint8_t *b = (const uint8_t *)v;
    leaf_open(w, name);
    size_t head = n > 3 ? n - n % 3 : 0;
    if (head && head < n) {
        w_bytes_rec(w, b, head, 0);
        w_bytes_rec(w, b + head, n - head, 1);
    } else {
        w_bytes_rec(w, b, n, 1);
    }
}

void vr_w_leaf_uuid(vr_writer *w, const char *name, const uint8_t v[16]) {
    leaf_open(w, name);
    w_u8(w, 0xB1);
    w_bytes(w, v, 16);
}

void vr_w_leaf_uniqueid(vr_writer *w, const char *name, const uint8_t v[16]) {
    leaf_open(w, name);
    w_u8(w, 0xAD);
    w_bytes(w, v, 16);
}

void vr_w_envelope_start(vr_writer *w, const char *action, const uint8_t *relates_to) {
    w_u8(w, 0x56); w_mb32(w, S_ENVELOPE);
    w_bytes(w, "\x0B\x01" "a", 3); w_mb32(w, S_NS_ADDR);
    w_bytes(w, "\x0B\x01" "s", 3); w_mb32(w, S_NS_SOAP);
    w_u8(w, 0x56); w_mb32(w, S_HEADER);
    w_u8(w, 0x44); w_mb32(w, S_ACTION);
    w_u8(w, 0x1E); w_mb32(w, S_MUSTUNDERSTAND); w_u8(w, 0x82);
    w_dict_value(w, action);
    if (relates_to) {
        w_u8(w, 0x44); w_mb32(w, S_RELATESTO);
        w_u8(w, 0xAD); w_bytes(w, relates_to, 16);
    }
    w_u8(w, 0x01);
    w_u8(w, 0x56); w_mb32(w, S_BODY);
    w->depth += 2;
}

uint8_t *vr_w_finish(vr_writer *w, size_t *out_len) {
    if (w->oom || w->depth != 0) return NULL;
    size_t table = 0;
    for (size_t i = 0; i < w->npending; i++) {
        size_t n = strlen(w->pending[i]);
        table += mb32_len((uint32_t)n) + n;
    }
    size_t total = mb32_len((uint32_t)table) + table + w->len;
    uint8_t *out = (uint8_t *)malloc(total ? total : 1);
    if (!out) return NULL;
    size_t o = 0;
    uint32_t t = (uint32_t)table;
    do { uint8_t b = t & 0x7F; t >>= 7; out[o++] = b | (t ? 0x80 : 0); } while (t);
    for (size_t i = 0; i < w->npending; i++) {
        uint32_t n = (uint32_t)strlen(w->pending[i]);
        uint32_t m = n;
        do { uint8_t b = m & 0x7F; m >>= 7; out[o++] = b | (m ? 0x80 : 0); } while (m);
        memcpy(out + o, w->pending[i], n);
        o += n;
    }
    memcpy(out + o, w->buf, w->len);
    o += w->len;
    w->npending = 0;
    *out_len = o;
    return out;
}
