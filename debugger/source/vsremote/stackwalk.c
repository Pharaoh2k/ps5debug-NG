// SPDX-License-Identifier: GPL-3.0-only
//
// Call stacks and function names (see stackwalk.h).

#include "stackwalk.h"
#include "syscall_names.h"
#include "vr_sys.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_STACK_FRAME 0x100000
#define MAX_CFI_LOGS    16

// DWARF register number of each VR general register (target.h order).
static const int k_vr_to_dw[VR_NGP] = {0, 3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

const sw_module *sw_module_at(const sw_ctx *c, uint64_t addr) {
    for (int i = 0; i < c->nmods; i++)
        if (addr - c->mods[i].base < c->mods[i].size) return &c->mods[i];
    return NULL;
}

static int rd(sw_ctx *c, uint64_t addr, void *buf, size_t n) {
    return c->read(c->read_ctx, addr, buf, n);
}

static int rd_u64(sw_ctx *c, uint64_t addr, uint64_t *v) { return rd(c, addr, v, 8); }

static void cfi_log(sw_ctx *c, const sw_module *m, uint64_t pc, const char *err) {
    if (c->nerrors++ < MAX_CFI_LOGS)
        vr_log("  [unwind] %s+%#llx: %s; frame-pointer fallback", m->name,
               (unsigned long long)(pc - m->base), err);
}

// ---- one frame ------------------------------------------------------------------

// Caller from the module's CFI: 1 = *caller, 0 = outermost, -1 = no usable CFI.
static int unwind_cfi(sw_ctx *c, const dw_regs *cur, int top, dw_regs *caller) {
    uint64_t pc = cur->r[DW_RA];
    const sw_module *m = sw_module_at(c, pc);
    if (!m || !m->eh_frame_hdr) return -1;
    const char *err = NULL;
    dw_index ix;
    if (dw_index_init(&ix, c->read, c->read_ctx, m->eh_frame_hdr, &err)) {
        cfi_log(c, m, pc, err);
        return -1;
    }
    uint64_t lookup = top ? pc : pc - 1;
    dw_fde fde;
    int rc = dw_find(&ix, lookup, &fde, &err);
    if (rc <= 0) {
        if (rc < 0) cfi_log(c, m, pc, err);
        return -1;
    }
    rc = dw_step(&fde, cur, lookup, c->read, c->read_ctx, caller, &err);
    dw_fde_free(&fde);
    if (rc < 0) {
        cfi_log(c, m, pc, err);
        return -1;
    }
    return rc;
}

// Target of the call instruction that ends at ret, if recognisable: E8 rel32
// (direct) or FF 15 disp32 (call [rip+disp32]).  0 if not.
static uint64_t call_target(sw_ctx *c, uint64_t ret) {
    uint8_t code[6];
    if (rd(c, ret - 6, code, 6)) return 0;
    int32_t d;
    memcpy(&d, code + 2, 4);
    if (code[1] == 0xE8) return ret + (uint64_t)(int64_t)d;
    if (code[0] == 0xFF && code[1] == 0x15) {
        uint64_t v;
        return rd_u64(c, ret + (uint64_t)(int64_t)d, &v) ? 0 : v;
    }
    return 0;
}

// Caller by frame-pointer heuristics: 1 = *caller, 0 = none.
//
// A top frame stopped on the 'ret' of a leaf (e.g. a syscall wrapper) has its
// return address at [rsp] and the caller's rbp still live; one at a
// function's first instruction (e.g. right after Step Into) has it at [rsp],
// or at [rsp+8] after 'push rbp'.  Otherwise follow the rbp chain.
static int unwind_fp(sw_ctx *c, const dw_regs *cur, int top, dw_regs *caller) {
    uint64_t ip = cur->r[DW_RA], sp = cur->r[DW_RSP], bp = cur->r[DW_RBP], ret;
    *caller = *cur;
    if (top) {
        uint8_t op;
        if (!rd(c, ip, &op, 1) && op == 0xC3) {
            if (!rd_u64(c, sp, &ret) && sw_module_at(c, ret)) {
                caller->r[DW_RA] = ret;
                caller->r[DW_RSP] = sp + 8;
                return 1;
            }
        } else {
            for (int off = 0; off <= 8; off += 8) {
                uint64_t entry = off ? ip - 1 : ip;
                if (off && (rd(c, entry, &op, 1) || op != 0x55)) continue;
                if (!rd_u64(c, sp + (uint64_t)off, &ret) && sw_module_at(c, ret)
                    && call_target(c, ret) == entry) {
                    caller->r[DW_RA] = ret;
                    caller->r[DW_RSP] = sp + (uint64_t)off + 8;
                    if (off) {
                        uint64_t saved;
                        if (!rd_u64(c, sp, &saved)) caller->r[DW_RBP] = saved;
                        else caller->valid &= ~(1u << DW_RBP);
                    }
                    return 1;
                }
            }
        }
    }
    uint64_t next_bp;
    if (sp <= bp && bp - sp < MAX_STACK_FRAME && bp % 8 == 0
        && !rd_u64(c, bp + 8, &ret) && !rd_u64(c, bp, &next_bp)) {
        caller->r[DW_RA] = ret;
        caller->r[DW_RSP] = bp + 16;
        caller->r[DW_RBP] = next_bp;
        caller->valid |= (1u << DW_RA) | (1u << DW_RSP) | (1u << DW_RBP);
        return 1;
    }
    return 0;
}

int sw_walk(sw_ctx *c, const uint64_t gp[VR_NGP], uint64_t rip, vr_frame *out, int max) {
    dw_regs cur, caller;
    memset(&cur, 0, sizeof(cur));
    for (int i = 0; i < VR_NGP; i++) cur.r[k_vr_to_dw[i]] = gp[i];
    cur.r[DW_RA] = rip;
    cur.valid = (1u << DW_NREGS) - 1;
    int n = 0;
    while (n < max) {
        vr_frame *f = &out[n];
        f->ip = cur.r[DW_RA];
        f->rsp = cur.r[DW_RSP];
        f->has_gp = 1;
        for (int i = 0; i < VR_NGP; i++) {
            int d = k_vr_to_dw[i];
            f->gp[i] = (cur.valid & (1u << d)) ? cur.r[d] : 0;
        }
        int top = n == 0;
        int got = -1;
        uint64_t ret;
        if (top && !sw_module_at(c, cur.r[DW_RA])
            && c->read(c->read_ctx, cur.r[DW_RSP], &ret, 8) == 0 && sw_module_at(c, ret)) {
            // Stopped outside every module (a call through a bad pointer, as
            // msvsmon shows it): the return address is on top of the stack.
            caller = cur;
            caller.r[DW_RA] = ret;
            caller.r[DW_RSP] = cur.r[DW_RSP] + 8;
            got = 1;
        }
        if (got < 0) got = unwind_cfi(c, &cur, top, &caller);
        if (got < 0) got = unwind_fp(c, &cur, top, &caller);
        uint64_t size = got > 0 ? caller.r[DW_RSP] - cur.r[DW_RSP] : 0;
        n++;
        if (got <= 0 || size == 0 || size >= MAX_STACK_FRAME) {
            f->size = 8;                         // outermost / unknown
            break;
        }
        f->size = size;
        uint64_t ra = (caller.valid & (1u << DW_RA)) ? caller.r[DW_RA] : 0;
        if (!ra || !sw_module_at(c, ra)) break;
        cur = caller;
    }
    return n;
}

int sw_function_start(sw_ctx *c, uint64_t ip, uint64_t *start) {
    const sw_module *m = sw_module_at(c, ip);
    if (!m || !m->eh_frame_hdr) return 0;
    const char *err;
    dw_index ix;
    dw_fde fde;
    if (dw_index_init(&ix, c->read, c->read_ctx, m->eh_frame_hdr, &err)) return 0;
    if (dw_find(&ix, ip, &fde, &err) != 1) return 0;
    *start = fde.pc_begin;
    dw_fde_free(&fde);
    return 1;
}

// ---- names ------------------------------------------------------------------------

typedef struct {
    uint64_t   base, handle;
    sw_export *by_off;          // sorted by offset, first export of each offset
    int        nby_off;
    sw_export *ranges;          // size > 0, sorted by (offset, size, nid)
    int        nranges;
} mod_exports;

typedef struct {
    char  nid[12];
    char *name;
} nid_name;

struct sw_names {
    mod_exports *mods;
    int          nmods, capmods;
    nid_name    *nids;          // sorted by nid: the NIDs the process exports
    int          nnids;
    char       **syscalls;      // number -> name of an exported libkernel wrapper
    int          nsyscalls, syscalls_built;
};

static sw_names *names_of(sw_ctx *c) {
    if (!c->names) c->names = (sw_names *)calloc(1, sizeof(sw_names));
    return c->names;
}

void sw_init(sw_ctx *c) { memset(c, 0, sizeof(*c)); }

void sw_free(sw_ctx *c) {
    sw_names *s = c->names;
    if (s) {
        for (int i = 0; i < s->nmods; i++) { free(s->mods[i].by_off); free(s->mods[i].ranges); }
        free(s->mods);
        for (int i = 0; i < s->nnids; i++) free(s->nids[i].name);
        free(s->nids);
        for (int i = 0; i < s->nsyscalls; i++) free(s->syscalls[i]);
        free(s->syscalls);
        free(s);
    }
    c->names = NULL;
}

typedef struct { sw_export e; int order; } ordered_export;

static int cmp_off_order(const void *a, const void *b) {
    const ordered_export *x = (const ordered_export *)a, *y = (const ordered_export *)b;
    if (x->e.value != y->e.value) return x->e.value < y->e.value ? -1 : 1;
    return x->order - y->order;
}

static int cmp_range(const void *a, const void *b) {
    const sw_export *x = (const sw_export *)a, *y = (const sw_export *)b;
    if (x->value != y->value) return x->value < y->value ? -1 : 1;
    if (x->size != y->size) return x->size < y->size ? -1 : 1;
    return strcmp(x->nid, y->nid);
}

// The module's exports, fetched once while attached.
static const mod_exports *module_exports(sw_ctx *c, const sw_module *m) {
    sw_names *s = names_of(c);
    if (!s) return NULL;
    for (int i = 0; i < s->nmods; i++)
        if (s->mods[i].base == m->base && s->mods[i].handle == m->handle) return &s->mods[i];
    if (s->nmods == s->capmods) {
        int cap = s->capmods ? s->capmods * 2 : 32;
        mod_exports *nm = (mod_exports *)realloc(s->mods, (size_t)cap * sizeof(*nm));
        if (!nm) return NULL;
        s->mods = nm;
        s->capmods = cap;
    }
    mod_exports *me = &s->mods[s->nmods++];
    memset(me, 0, sizeof(*me));
    me->base = m->base;
    me->handle = m->handle;
    sw_export *ex = NULL;
    int n = c->exports ? c->exports(c->exports_ctx, m->handle, &ex) : -1;
    if (n <= 0) { free(ex); return me; }

    ordered_export *o = (ordered_export *)malloc((size_t)n * sizeof(*o));
    me->by_off = (sw_export *)malloc((size_t)n * sizeof(sw_export));
    me->ranges = (sw_export *)malloc((size_t)n * sizeof(sw_export));
    if (!o || !me->by_off || !me->ranges) {
        free(o); free(ex);
        free(me->by_off); free(me->ranges);
        me->by_off = me->ranges = NULL;
        return me;
    }
    for (int i = 0; i < n; i++) { o[i].e = ex[i]; o[i].order = i; }
    qsort(o, (size_t)n, sizeof(*o), cmp_off_order);
    for (int i = 0; i < n; i++)
        if (!me->nby_off || me->by_off[me->nby_off - 1].value != o[i].e.value)
            me->by_off[me->nby_off++] = o[i].e;
    for (int i = 0; i < n; i++)
        if (ex[i].size) me->ranges[me->nranges++] = ex[i];
    qsort(me->ranges, (size_t)me->nranges, sizeof(sw_export), cmp_range);
    free(o);
    free(ex);
    return me;
}

static const sw_export *export_at(const mod_exports *me, uint64_t off) {
    int lo = 0, hi = me->nby_off - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (me->by_off[mid].value == off) return &me->by_off[mid];
        if (me->by_off[mid].value < off) lo = mid + 1; else hi = mid - 1;
    }
    return NULL;
}

// The last range starting at or before off, if it covers off.
static const sw_export *export_covering(const mod_exports *me, uint64_t off) {
    int lo = 0, hi = me->nranges - 1, best = -1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (me->ranges[mid].value <= off) { best = mid; lo = mid + 1; } else hi = mid - 1;
    }
    if (best < 0) return NULL;
    const sw_export *e = &me->ranges[best];
    return off - e->value < e->size ? e : NULL;
}

static int cmp_nid(const void *a, const void *b) {
    return strcmp(((const nid_name *)a)->nid, ((const nid_name *)b)->nid);
}

static nid_name *nid_find(sw_names *s, const char *nid) {
    if (!s || !s->nnids) return NULL;
    nid_name key;
    memcpy(key.nid, nid, 12);
    return (nid_name *)bsearch(&key, s->nids, (size_t)s->nnids, sizeof(nid_name), cmp_nid);
}

int sw_names_needed(sw_ctx *c) {
    sw_names *s = names_of(c);
    if (!s) return -1;
    int total = 0;
    for (int i = 0; i < c->nmods; i++) {
        const mod_exports *me = module_exports(c, &c->mods[i]);
        if (me) total += me->nby_off + me->nranges;
    }
    nid_name *v = (nid_name *)calloc((size_t)(total ? total : 1), sizeof(nid_name));
    if (!v) return -1;
    // Copy from the same modules that were counted: the cache (s->mods) also
    // holds modules that have since unloaded.
    int n = 0;
    for (int i = 0; i < c->nmods; i++) {
        const mod_exports *me = module_exports(c, &c->mods[i]);
        if (!me) continue;
        for (int j = 0; j < me->nby_off && n < total; j++) memcpy(v[n++].nid, me->by_off[j].nid, 12);
        for (int j = 0; j < me->nranges && n < total; j++) memcpy(v[n++].nid, me->ranges[j].nid, 12);
    }
    qsort(v, (size_t)n, sizeof(nid_name), cmp_nid);
    int u = 0;
    for (int i = 0; i < n; i++)
        if (!u || strcmp(v[u - 1].nid, v[i].nid)) v[u++] = v[i];
    for (int i = 0; i < s->nnids; i++) free(s->nids[i].name);
    free(s->nids);
    s->nids = v;
    s->nnids = u;
    return u;
}

// Field col (0-based) of a comma-separated line, into out.
static int csv_field(const char *line, size_t len, int col, const char **start, size_t *flen) {
    size_t i = 0;
    for (int k = 0; k < col; k++) {
        while (i < len && line[i] != ',') i++;
        if (i == len) return 0;
        i++;
    }
    size_t j = i;
    while (j < len && line[j] != ',') j++;
    *start = line + i;
    *flen = j - i;
    return 1;
}

static int header_column(const char *line, size_t len, const char *name) {
    const char *f;
    size_t fl;
    for (int col = 0; csv_field(line, len, col, &f, &fl); col++)
        if (fl == strlen(name) && !memcmp(f, name, fl)) return col;
    return -1;
}

// One pass over the file, a large chunk at a time: complete lines are taken
// in place and only the partial last line of a chunk is moved.
int sw_names_load(sw_ctx *c, const char *path) {
    sw_names *s = names_of(c);
    if (!s || !s->nnids) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    const size_t cap = 1 << 20;
    size_t have = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); return -1; }
    int nid_col = -1, name_col = -1, header = 1, found = 0, eof = 0;
    while (!eof) {
        long r = read(fd, buf + have, cap - have);
        if (r <= 0) eof = 1;
        else have += (size_t)r;
        size_t pos = 0;
        for (;;) {
            char *nl = (char *)memchr(buf + pos, '\n', have - pos);
            if (!nl && !(eof && pos < have)) break;     // a partial line: wait for more
            size_t len = nl ? (size_t)(nl - (buf + pos)) : have - pos;
            const char *line = buf + pos;
            pos += nl ? len + 1 : len;
            if (len && line[len - 1] == '\r') len--;
            if (header) {
                nid_col = header_column(line, len, "nid");
                name_col = header_column(line, len, "name");
                header = 0;
                if (nid_col < 0 || name_col < 0) { eof = 1; break; }
                continue;
            }
            const char *nid, *name;
            size_t nl_, ml;
            if (!csv_field(line, len, nid_col, &nid, &nl_) || nl_ != 11) continue;
            char key[12];
            memcpy(key, nid, 11);
            key[11] = 0;
            nid_name *e = nid_find(s, key);
            if (!e || !csv_field(line, len, name_col, &name, &ml) || !ml) continue;
            char *copy = (char *)malloc(ml + 1);
            if (!copy) continue;
            memcpy(copy, name, ml);
            copy[ml] = 0;
            if (!e->name) found++;
            free(e->name);                                // the last non-empty name wins
            e->name = copy;
        }
        if (pos == 0 && have == cap) have = 0;            // an absurd line: drop it
        else {
            memmove(buf, buf + pos, have - pos);
            have -= pos;
        }
    }
    free(buf);
    close(fd);
    return (nid_col < 0 || name_col < 0) ? -1 : found;
}

static const char *nid_display(sw_names *s, const char *nid) {
    nid_name *e = nid_find(s, nid);
    return e && e->name ? e->name : nid;
}

// N if addr starts a system call wrapper: mov rax|eax, N; mov r10, rcx; syscall.
static int syscall_number(sw_ctx *c, uint64_t addr, uint32_t *n) {
    uint8_t code[12];
    if (rd(c, addr, code, sizeof(code))) return 0;
    const uint8_t *rest;
    if (code[0] == 0x48 && code[1] == 0xC7 && code[2] == 0xC0) {
        memcpy(n, code + 3, 4);
        rest = code + 7;
    } else if (code[0] == 0xB8) {
        memcpy(n, code + 1, 4);
        rest = code + 5;
    } else {
        return 0;
    }
    static const uint8_t tail[5] = {0x49, 0x89, 0xCA, 0x0F, 0x05};
    return !memcmp(rest, tail, 5);
}

// (number, wrapper start) if ip is inside a system call wrapper.  Without
// unwind data, try the starts that put ip on or just after its syscall.
static int syscall_wrapper(sw_ctx *c, uint64_t ip, int have_start, uint64_t start,
                           uint32_t *n, uint64_t *wstart) {
    uint64_t list[3];
    int k = 0;
    if (have_start) list[k++] = start;
    else { list[k++] = ip - 12; list[k++] = ip - 10; list[k++] = ip - 8; }
    for (int i = 0; i < k; i++)
        if (syscall_number(c, list[i], n) && list[i] <= ip && ip <= list[i] + 12) {
            *wstart = list[i];
            return 1;
        }
    return 0;
}

// Syscall number -> name of an exported libkernel wrapper making it (PS5
// calls included); needs the NID database for names.
static const char *syscall_name(sw_ctx *c, uint32_t num) {
    sw_names *s = names_of(c);
    if (!s) return NULL;
    if (!s->syscalls_built) {
        s->syscalls_built = 1;
        for (int i = 0; i < c->nmods; i++) {
            const sw_module *m = &c->mods[i];
            if (strncmp(m->name, "libkernel", 9)) continue;
            const mod_exports *me = module_exports(c, m);
            for (int j = 0; me && j < me->nby_off; j++) {
                nid_name *e = nid_find(s, me->by_off[j].nid);
                uint32_t n;
                if (!e || !e->name || !syscall_number(c, m->base + me->by_off[j].value, &n)) continue;
                if (n >= 0x10000) continue;
                if ((int)n >= s->nsyscalls) {
                    char **ns = (char **)realloc(s->syscalls, (n + 1) * sizeof(char *));
                    if (!ns) continue;
                    memset(ns + s->nsyscalls, 0, (n + 1 - (size_t)s->nsyscalls) * sizeof(char *));
                    s->syscalls = ns;
                    s->nsyscalls = (int)n + 1;
                }
                if (!s->syscalls[n] || strlen(e->name) < strlen(s->syscalls[n])) {
                    free(s->syscalls[n]);
                    size_t l = strlen(e->name);
                    s->syscalls[n] = (char *)malloc(l + 1);
                    if (s->syscalls[n]) memcpy(s->syscalls[n], e->name, l + 1);
                }
            }
        }
    }
    // num comes from the target's code: any 32-bit value, so compare unsigned.
    if (num < (uint32_t)s->nsyscalls && s->syscalls[num]) return s->syscalls[num];
    if (num < (uint32_t)FREEBSD_SYSCALL_COUNT && k_freebsd_syscalls[num]) return k_freebsd_syscalls[num];
    return NULL;
}

int sw_describe(sw_ctx *c, uint64_t ip, char *out, size_t max) {
    const sw_module *m = sw_module_at(c, ip);
    if (!m) return 0;
    uint64_t start = 0, base = 0;
    int have_start = sw_function_start(c, ip, &start);
    const mod_exports *me = module_exports(c, m);
    const char *nid = NULL;
    const sw_export *e;
    if (me && have_start && (e = export_at(me, start - m->base))) {
        nid = e->nid;
        base = start;
    } else if (me && (e = export_covering(me, ip - m->base))) {
        nid = e->nid;
        base = m->base + e->value;
    }
    char name[256];
    uint32_t num;
    if (nid) {
        snprintf(name, sizeof(name), "%s", nid_display(c->names, nid));
    } else if (syscall_wrapper(c, ip, have_start, start, &num, &base)) {
        const char *sn = syscall_name(c, num);
        if (sn) snprintf(name, sizeof(name), "syscall:%s", sn);
        else    snprintf(name, sizeof(name), "syscall:%u", num);
    } else if (have_start) {
        snprintf(name, sizeof(name), "sub_%llx", (unsigned long long)(start - m->base));
        base = start;
    } else {
        return 0;
    }
    if (ip == base) snprintf(out, max, "%s", name);
    else            snprintf(out, max, "%s+%#llx", name, (unsigned long long)(ip - base));
    return 1;
}
