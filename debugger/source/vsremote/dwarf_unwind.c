// SPDX-License-Identifier: GPL-3.0-only
//
// DWARF call-frame unwinding (see dwarf_unwind.h).

#include "dwarf_unwind.h"

#include <stdlib.h>
#include <string.h>

#define MAX_ENTRY      0x100000          // a sane CIE/FDE length
#define MAX_STATES     8                 // remember_state depth (real code: 1-2)
#define MAX_EXPR_STACK 64

// ---- byte cursor -------------------------------------------------------------

typedef struct {
    const uint8_t *d;
    size_t         n, pos;
    uint64_t       base;                 // target address of d[0]
    const char    *err;
} cur;

static int take(cur *c, size_t k, const uint8_t **p) {
    if (c->err) return 0;
    if (k > c->n - c->pos) { c->err = "truncated"; return 0; }
    *p = c->d + c->pos;
    c->pos += k;
    return 1;
}

static uint64_t u_n(cur *c, size_t k) {
    const uint8_t *p;
    if (!take(c, k, &p)) return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < k; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static int64_t s_n(cur *c, size_t k) {
    uint64_t v = u_n(c, k);
    if (k < 8 && (v >> (8 * k - 1)) & 1) v |= ~(uint64_t)0 << (8 * k);
    return (int64_t)v;
}

static uint64_t uleb(cur *c) {
    uint64_t v = 0;
    unsigned shift = 0;
    for (;;) {
        uint8_t b = (uint8_t)u_n(c, 1);
        if (c->err) return 0;
        if (shift < 64) v |= (uint64_t)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) return v;
    }
}

static int64_t sleb(cur *c) {
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b;
    do {
        b = (uint8_t)u_n(c, 1);
        if (c->err) return 0;
        if (shift < 64) v |= (uint64_t)(b & 0x7F) << shift;
        shift += 7;
    } while (b & 0x80);
    if ((b & 0x40) && shift < 64) v |= ~(uint64_t)0 << shift;
    return (int64_t)v;
}

// factor * data_align, wrapping: both come from the target's .eh_frame, so
// the product may not fit (signed overflow is undefined; unsigned wraps).
static int64_t scaled(uint64_t factor, int64_t align) {
    return (int64_t)(factor * (uint64_t)align);
}

// A DW_EH_PE-encoded pointer; *none set for DW_EH_PE_omit.
static uint64_t encoded(cur *c, uint8_t enc, uint64_t datarel, int *none) {
    if (none) *none = 0;
    if (enc == 0xFF) { if (none) *none = 1; return 0; }
    uint64_t here = c->base + c->pos, v;
    switch (enc & 0x0F) {
        case 0x00: case 0x04: v = u_n(c, 8); break;
        case 0x01: v = uleb(c); break;
        case 0x02: v = u_n(c, 2); break;
        case 0x03: v = u_n(c, 4); break;
        case 0x09: v = (uint64_t)sleb(c); break;
        case 0x0A: v = (uint64_t)s_n(c, 2); break;
        case 0x0B: v = (uint64_t)s_n(c, 4); break;
        case 0x0C: v = (uint64_t)s_n(c, 8); break;
        default: c->err = "pointer encoding"; return 0;
    }
    switch (enc & 0x70) {
        case 0x00: break;
        case 0x10: v += here; break;      // pcrel
        case 0x30: v += datarel; break;   // datarel (.eh_frame_hdr start)
        default: c->err = "pointer application"; return 0;
    }
    if (enc & 0x80) { c->err = "indirect pointer"; return 0; }
    return v;
}

// ---- CIE / FDE -----------------------------------------------------------------

// The body of the CIE/FDE at addr (after its length), malloc'd.
static uint8_t *read_entry(dw_read_fn read, void *ctx, uint64_t addr, size_t *len,
                           uint64_t *body_addr, const char **err) {
    uint8_t head[12];
    if (read(ctx, addr, head, 4)) { *err = "unreadable entry"; return NULL; }
    uint64_t length;
    uint32_t l32;
    memcpy(&l32, head, 4);
    size_t hdr = 4;
    length = l32;
    if (l32 == 0xFFFFFFFFu) {
        if (read(ctx, addr + 4, head + 4, 8)) { *err = "unreadable entry"; return NULL; }
        memcpy(&length, head + 4, 8);
        hdr = 12;
    }
    if (length == 0 || length > MAX_ENTRY) { *err = "bad entry length"; return NULL; }
    uint8_t *body = (uint8_t *)malloc((size_t)length);
    if (!body) { *err = "out of memory"; return NULL; }
    if (read(ctx, addr + hdr, body, (size_t)length)) {
        free(body);
        *err = "unreadable entry body";
        return NULL;
    }
    *len = (size_t)length;
    *body_addr = addr + hdr;
    return body;
}

typedef struct {
    uint64_t code_align;
    int64_t  data_align;
    unsigned ra_reg;
    uint8_t  fde_enc;
    int      has_z;
} cie_info;

static int parse_cie(dw_read_fn read, void *ctx, uint64_t addr, cie_info *ci,
                     uint8_t **body_out, size_t *len_out, size_t *insn_out, const char **err) {
    size_t len;
    uint64_t body_addr;
    uint8_t *body = read_entry(read, ctx, addr, &len, &body_addr, err);
    if (!body) return -1;
    cur c = {body, len, 0, body_addr, NULL};
    if (u_n(&c, 4) != 0) { free(body); *err = "not a CIE"; return -1; }
    uint8_t version = (uint8_t)u_n(&c, 1);
    const char *aug = (const char *)(c.d + c.pos);
    const uint8_t *nul = (const uint8_t *)memchr(aug, 0, c.n - c.pos);
    if (!nul) { free(body); *err = "truncated"; return -1; }
    c.pos = (size_t)(nul - c.d) + 1;
    if (strstr(aug, "eh")) u_n(&c, 8);
    memset(ci, 0, sizeof(*ci));
    ci->code_align = uleb(&c);
    ci->data_align = sleb(&c);
    ci->ra_reg = version == 1 ? (unsigned)u_n(&c, 1) : (unsigned)uleb(&c);
    if (aug[0] == 'z') {
        ci->has_z = 1;
        uint64_t zlen = uleb(&c);
        if (zlen > c.n - c.pos) { free(body); *err = "truncated"; return -1; }
        size_t zend = c.pos + (size_t)zlen;
        for (const char *a = aug + 1; *a && !c.err; a++) {
            if (*a == 'R') ci->fde_enc = (uint8_t)u_n(&c, 1);
            else if (*a == 'P') { uint8_t e = (uint8_t)u_n(&c, 1); encoded(&c, e, 0, NULL); }
            else if (*a == 'L') u_n(&c, 1);
            else if (*a == 'S') { /* signal frame */ }
            else break;                   // unknown: the length lets us skip the rest
        }
        if (zend > c.n) c.err = "truncated";
        c.pos = zend;
    } else if (aug[0]) {
        c.err = "CIE augmentation";
    }
    if (c.err) { free(body); *err = c.err; return -1; }
    *body_out = body;
    *len_out = len;
    *insn_out = c.pos;
    return 0;
}

static int parse_fde(dw_read_fn read, void *ctx, uint64_t addr, dw_fde *f, const char **err) {
    memset(f, 0, sizeof(*f));
    size_t len;
    uint64_t body_addr;
    uint8_t *body = read_entry(read, ctx, addr, &len, &body_addr, err);
    if (!body) return -1;
    cur c = {body, len, 0, body_addr, NULL};
    uint64_t id_addr = body_addr;
    uint32_t cie_ptr = (uint32_t)u_n(&c, 4);
    if (cie_ptr == 0) { free(body); *err = "CIE where an FDE was expected"; return -1; }
    cie_info ci;
    if (parse_cie(read, ctx, id_addr - cie_ptr, &ci, &f->cie_body, &f->cie_len, &f->cie_insn, err)) {
        free(body);
        return -1;
    }
    f->pc_begin = encoded(&c, ci.fde_enc, 0, NULL);
    uint64_t range = encoded(&c, ci.fde_enc & 0x0F, 0, NULL);
    f->pc_end = f->pc_begin + range;
    if (ci.has_z) {
        uint64_t zlen = uleb(&c);
        if (zlen > c.n - c.pos) c.err = "truncated";
        else c.pos += (size_t)zlen;
    }
    if (c.err) {
        free(body);
        free(f->cie_body);
        f->cie_body = NULL;
        *err = c.err;
        return -1;
    }
    f->code_align = ci.code_align;
    f->data_align = ci.data_align;
    f->ra_reg = ci.ra_reg;
    f->fde_enc = ci.fde_enc;
    f->fde_body = body;
    f->fde_len = len;
    f->fde_insn = c.pos;
    return 0;
}

void dw_fde_free(dw_fde *f) {
    free(f->cie_body);
    free(f->fde_body);
    f->cie_body = f->fde_body = NULL;
}

// ---- CFA program ----------------------------------------------------------------

enum { R_UNSET, R_OFFSET, R_VAL_OFFSET, R_REGISTER, R_EXPR, R_VAL_EXPR, R_UNDEFINED, R_SAME };

typedef struct {
    uint8_t        kind;
    int64_t        n;                    // offset, or register
    const uint8_t *expr;
    size_t         expr_len;
} rule;

typedef struct {
    int            cfa_kind;             // 0 none, 1 register + offset, 2 expression
    unsigned       cfa_reg;
    int64_t        cfa_off;
    const uint8_t *cfa_expr;
    size_t         cfa_expr_len;
    rule           rules[DW_NREGS];
} row;

static void set_rule(row *r, uint64_t reg, rule x) {
    if (reg < DW_NREGS) r->rules[reg] = x;   // vector registers: not tracked
}

static void restore_rule(row *r, const row *initial, uint64_t reg) {
    if (reg < DW_NREGS) r->rules[reg] = initial->rules[reg];
}

// Run a CFA program, stopping once the location passes target_pc.
static int execute(const uint8_t *prog, size_t len, const dw_fde *f, row *r, const row *initial,
                   uint64_t target_pc, uint64_t loc, const char **err) {
    cur c = {prog, len, 0, 0, NULL};
    row stack[MAX_STATES];
    int sp = 0;
    while (c.pos < c.n && !c.err) {
        uint8_t op = (uint8_t)u_n(&c, 1);
        uint8_t hi = op & 0xC0, low = op & 0x3F;
        rule x = {0, 0, NULL, 0};
        if (hi == 0x40) {                                     // advance_loc
            loc += low * f->code_align;
            if (loc > target_pc) return 0;
        } else if (hi == 0x80) {                              // offset
            x.kind = R_OFFSET; x.n = scaled(uleb(&c), f->data_align);
            set_rule(r, low, x);
        } else if (hi == 0xC0) {                              // restore
            restore_rule(r, initial, low);
        } else switch (op) {
            case 0x00: break;                                 // nop
            case 0x01: case 0x02: case 0x03: case 0x04:       // set_loc, advance_loc1/2/4
                if (op == 0x01) loc = encoded(&c, f->fde_enc, 0, NULL);
                else loc += u_n(&c, op == 0x02 ? 1 : op == 0x03 ? 2 : 4) * f->code_align;
                if (loc > target_pc && !c.err) return 0;
                break;
            case 0x05: { uint64_t reg = uleb(&c);              // offset_extended
                x.kind = R_OFFSET; x.n = scaled(uleb(&c), f->data_align); set_rule(r, reg, x); break; }
            case 0x06: restore_rule(r, initial, uleb(&c)); break;     // restore_extended
            case 0x07: x.kind = R_UNDEFINED; set_rule(r, uleb(&c), x); break;
            case 0x08: x.kind = R_SAME; set_rule(r, uleb(&c), x); break;
            case 0x09: { uint64_t reg = uleb(&c);              // register
                x.kind = R_REGISTER; x.n = (int64_t)uleb(&c); set_rule(r, reg, x); break; }
            case 0x0A:                                        // remember_state
                if (sp == MAX_STATES) { *err = "remember_state too deep"; return -1; }
                stack[sp++] = *r;
                break;
            case 0x0B:                                        // restore_state
                if (!sp) { *err = "restore_state with empty stack"; return -1; }
                *r = stack[--sp];
                break;
            case 0x0C:                                        // def_cfa
                r->cfa_kind = 1; r->cfa_reg = (unsigned)uleb(&c); r->cfa_off = (int64_t)uleb(&c);
                break;
            case 0x0D: {                                      // def_cfa_register
                unsigned reg = (unsigned)uleb(&c);
                if (r->cfa_kind != 1) r->cfa_off = 0;
                r->cfa_kind = 1; r->cfa_reg = reg;
                break; }
            case 0x0E:                                        // def_cfa_offset
                if (r->cfa_kind != 1) { *err = "def_cfa_offset without a register CFA"; return -1; }
                r->cfa_off = (int64_t)uleb(&c);
                break;
            case 0x0F: {                                      // def_cfa_expression
                uint64_t n = uleb(&c);
                const uint8_t *p;
                if (take(&c, (size_t)n, &p)) { r->cfa_kind = 2; r->cfa_expr = p; r->cfa_expr_len = (size_t)n; }
                break; }
            case 0x10: case 0x16: {                           // expression, val_expression
                uint64_t reg = uleb(&c), n = uleb(&c);
                const uint8_t *p;
                if (take(&c, (size_t)n, &p)) {
                    x.kind = op == 0x10 ? R_EXPR : R_VAL_EXPR; x.expr = p; x.expr_len = (size_t)n;
                    set_rule(r, reg, x);
                }
                break; }
            case 0x11: { uint64_t reg = uleb(&c);              // offset_extended_sf
                x.kind = R_OFFSET; x.n = scaled((uint64_t)sleb(&c), f->data_align); set_rule(r, reg, x); break; }
            case 0x12:                                        // def_cfa_sf
                r->cfa_kind = 1; r->cfa_reg = (unsigned)uleb(&c); r->cfa_off = scaled((uint64_t)sleb(&c), f->data_align);
                break;
            case 0x13:                                        // def_cfa_offset_sf
                if (r->cfa_kind != 1) { *err = "def_cfa_offset_sf without a register CFA"; return -1; }
                r->cfa_off = scaled((uint64_t)sleb(&c), f->data_align);
                break;
            case 0x14: { uint64_t reg = uleb(&c);              // val_offset
                x.kind = R_VAL_OFFSET; x.n = scaled(uleb(&c), f->data_align); set_rule(r, reg, x); break; }
            case 0x15: { uint64_t reg = uleb(&c);              // val_offset_sf
                x.kind = R_VAL_OFFSET; x.n = scaled((uint64_t)sleb(&c), f->data_align); set_rule(r, reg, x); break; }
            case 0x2E: uleb(&c); break;                       // GNU_args_size
            case 0x2F: { uint64_t reg = uleb(&c);              // GNU_negative_offset_extended
                x.kind = R_OFFSET; x.n = scaled(0 - uleb(&c), f->data_align); set_rule(r, reg, x); break; }
            default:
                *err = "unknown CFA opcode";
                return -1;
        }
    }
    if (c.err) { *err = c.err; return -1; }
    return 0;
}

// ---- DWARF expressions --------------------------------------------------------------

static int reg_value(const dw_regs *regs, uint64_t r, uint64_t *v, const char **err) {
    if (r >= DW_NREGS || !(regs->valid & (1u << r))) { *err = "register unknown"; return -1; }
    *v = regs->r[r];
    return 0;
}

static int read_u64(dw_read_fn read, void *ctx, uint64_t addr, uint64_t *v) {
    return read(ctx, addr, v, 8);
}

// Evaluate a DWARF location expression; *out = the top of the stack.
static int eval_expr(const uint8_t *expr, size_t len, const dw_regs *regs, dw_read_fn read,
                     void *ctx, const uint64_t *push_cfa, uint64_t *out, const char **err) {
    cur c = {expr, len, 0, 0, NULL};
    uint64_t st[MAX_EXPR_STACK];
    int sp = 0;
#define PUSH(x) do { uint64_t v_ = (x); \
        if (sp == MAX_EXPR_STACK) { *err = "expression stack overflow"; return -1; } \
        st[sp++] = v_; } while (0)
#define NEED(k) do { if (sp < (k)) { *err = "expression stack underflow"; return -1; } } while (0)
    if (push_cfa) PUSH(*push_cfa);
    while (c.pos < c.n && !c.err) {
        uint8_t op = (uint8_t)u_n(&c, 1);
        uint64_t a, b, v;
        if (op >= 0x30 && op <= 0x4F) { PUSH((uint64_t)(op - 0x30)); continue; }       // lit
        if (op >= 0x50 && op <= 0x6F) {                                                // reg
            if (reg_value(regs, op - 0x50, &v, err)) return -1;
            PUSH(v); continue;
        }
        if (op >= 0x70 && op <= 0x8F) {                                                // breg
            if (reg_value(regs, op - 0x70, &v, err)) return -1;
            PUSH(v + (uint64_t)sleb(&c)); continue;
        }
        switch (op) {
            case 0x92: { uint64_t r = uleb(&c);                                       // bregx
                if (reg_value(regs, r, &v, err)) return -1;
                PUSH(v + (uint64_t)sleb(&c)); break; }
            case 0x08: PUSH(u_n(&c, 1)); break;
            case 0x09: PUSH((uint64_t)s_n(&c, 1)); break;
            case 0x0A: PUSH(u_n(&c, 2)); break;
            case 0x0B: PUSH((uint64_t)s_n(&c, 2)); break;
            case 0x0C: PUSH(u_n(&c, 4)); break;
            case 0x0D: PUSH((uint64_t)s_n(&c, 4)); break;
            case 0x0E: PUSH(u_n(&c, 8)); break;
            case 0x0F: PUSH((uint64_t)s_n(&c, 8)); break;
            case 0x10: PUSH(uleb(&c)); break;                                       // constu
            case 0x11: PUSH((uint64_t)sleb(&c)); break;                             // consts
            case 0x12: NEED(1); PUSH(st[sp - 1]); break;                            // dup
            case 0x13: NEED(1); sp--; break;                                        // drop
            case 0x14: NEED(2); PUSH(st[sp - 2]); break;                            // over
            case 0x15: { uint8_t i = (uint8_t)u_n(&c, 1); NEED(i + 1); PUSH(st[sp - 1 - i]); break; }  // pick
            case 0x16: NEED(2); a = st[sp - 1]; st[sp - 1] = st[sp - 2]; st[sp - 2] = a; break;  // swap
            case 0x06:                                                              // deref
                NEED(1);
                if (read_u64(read, ctx, st[sp - 1], &v)) { *err = "unreadable memory in expression"; return -1; }
                st[sp - 1] = v;
                break;
            case 0x23: NEED(1); st[sp - 1] += uleb(&c); break;                      // plus_uconst
            case 0x1F: NEED(1); st[sp - 1] = 0 - st[sp - 1]; break;                 // neg (wraps)
            case 0x20: NEED(1); st[sp - 1] = ~st[sp - 1]; break;                    // not
            case 0x19: NEED(1);                                                     // abs
                if ((int64_t)st[sp - 1] < 0) st[sp - 1] = 0 - st[sp - 1];
                break;
            case 0x1A: case 0x1C: case 0x1E: case 0x21: case 0x22: case 0x24: case 0x25:
            case 0x26: case 0x27: case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x2D: case 0x2E:
                NEED(2);
                b = st[--sp];
                a = st[--sp];
                switch (op) {
                    case 0x1A: v = a & b; break;
                    case 0x1C: v = a - b; break;
                    case 0x1E: v = a * b; break;
                    case 0x21: v = a | b; break;
                    case 0x22: v = a + b; break;
                    case 0x24: v = b >= 64 ? 0 : a << b; break;
                    case 0x25: v = b >= 64 ? 0 : a >> b; break;
                    case 0x26: v = (uint64_t)((int64_t)a >> (b >= 63 ? 63 : b)); break;
                    case 0x27: v = a ^ b; break;
                    case 0x29: v = a == b; break;
                    case 0x2A: v = (int64_t)a >= (int64_t)b; break;
                    case 0x2B: v = (int64_t)a > (int64_t)b; break;
                    case 0x2C: v = (int64_t)a <= (int64_t)b; break;
                    case 0x2D: v = (int64_t)a < (int64_t)b; break;
                    default:   v = a != b; break;
                }
                PUSH(v);
                break;
            default:
                *err = "unknown expression opcode";
                return -1;
        }
    }
#undef PUSH
#undef NEED
    if (c.err) { *err = c.err; return -1; }
    if (!sp) { *err = "empty expression result"; return -1; }
    *out = st[sp - 1];
    return 0;
}

// ---- index ------------------------------------------------------------------------

int dw_index_init(dw_index *ix, dw_read_fn read, void *ctx, uint64_t hdr, const char **err) {
    uint8_t head[4 + 16];
    memset(ix, 0, sizeof(*ix));
    if (read(ctx, hdr, head, sizeof(head))) { *err = "unreadable .eh_frame_hdr"; return -1; }
    cur c = {head, sizeof(head), 0, hdr, NULL};
    uint8_t version = (uint8_t)u_n(&c, 1), ptr_enc = (uint8_t)u_n(&c, 1);
    uint8_t count_enc = (uint8_t)u_n(&c, 1), table_enc = (uint8_t)u_n(&c, 1);
    if (version != 1) { *err = ".eh_frame_hdr version"; return -1; }
    encoded(&c, ptr_enc, hdr, NULL);                       // .eh_frame start (unused)
    int none = 0;
    uint64_t count = encoded(&c, count_enc, hdr, &none);
    if (c.err) { *err = c.err; return -1; }
    if (table_enc != 0x3B) { *err = "search table encoding"; return -1; }   // datarel | sdata4
    ix->read = read;
    ix->ctx = ctx;
    ix->hdr = hdr;
    ix->table = hdr + c.pos;
    ix->count = none ? 0 : count;
    return 0;
}

int dw_find(const dw_index *ix, uint64_t pc, dw_fde *out, const char **err) {
    uint64_t lo = 0, hi = ix->count;           // search [lo, hi); count comes from the target
    uint64_t best = 0;
    int have = 0;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        int32_t e[2];
        if (ix->read(ix->ctx, ix->table + 8 * mid, e, 8)) { *err = "unreadable search table"; return -1; }
        uint64_t loc = ix->hdr + (uint64_t)(int64_t)e[0];
        if (loc <= pc) {
            best = ix->hdr + (uint64_t)(int64_t)e[1];
            have = 1;
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (!have) return 0;
    if (parse_fde(ix->read, ix->ctx, best, out, err)) return -1;
    if (out->pc_begin <= pc && pc < out->pc_end) return 1;
    dw_fde_free(out);
    return 0;
}

// ---- one unwind step ------------------------------------------------------------------

int dw_step(const dw_fde *f, const dw_regs *in, uint64_t lookup_pc,
            dw_read_fn read, void *ctx, dw_regs *out, const char **err) {
    row initial, r, empty;
    memset(&initial, 0, sizeof(initial));
    memset(&empty, 0, sizeof(empty));
    if (execute(f->cie_body + f->cie_insn, f->cie_len - f->cie_insn, f, &initial, &empty,
                UINT64_MAX, 0, err))
        return -1;
    r = initial;
    if (execute(f->fde_body + f->fde_insn, f->fde_len - f->fde_insn, f, &r, &initial,
                lookup_pc, f->pc_begin, err))
        return -1;

    uint64_t cfa;
    if (r.cfa_kind == 1) {
        if (reg_value(in, r.cfa_reg, &cfa, err)) return -1;
        cfa += (uint64_t)r.cfa_off;
    } else if (r.cfa_kind == 2) {
        if (eval_expr(r.cfa_expr, r.cfa_expr_len, in, read, ctx, NULL, &cfa, err)) return -1;
    } else {
        *err = "no CFA rule";
        return -1;
    }

    *out = *in;
    out->valid &= ~(1u << DW_RA);
    out->r[DW_RSP] = cfa;
    out->valid |= 1u << DW_RSP;
    unsigned ra = f->ra_reg;
    for (unsigned reg = 0; reg < DW_NREGS; reg++) {
        const rule *x = &r.rules[reg];
        uint64_t v;
        switch (x->kind) {
            case R_UNSET:
                continue;
            case R_SAME:
                if (reg == DW_RA && (in->valid & (1u << DW_RA))) out->valid |= 1u << DW_RA;
                continue;
            case R_OFFSET:
                if (read_u64(read, ctx, cfa + (uint64_t)x->n, &v)) { *err = "unreadable saved register"; return -1; }
                break;
            case R_VAL_OFFSET:
                v = cfa + (uint64_t)x->n;
                break;
            case R_REGISTER:
                if (reg_value(in, (uint64_t)x->n, &v, err)) return -1;
                break;
            case R_EXPR: {
                uint64_t a;
                if (eval_expr(x->expr, x->expr_len, in, read, ctx, &cfa, &a, err)) return -1;
                if (read_u64(read, ctx, a, &v)) { *err = "unreadable saved register"; return -1; }
                break; }
            case R_VAL_EXPR:
                if (eval_expr(x->expr, x->expr_len, in, read, ctx, &cfa, &v, err)) return -1;
                break;
            default:                                          // undefined
                if (reg == ra) return 0;
                out->valid &= ~(1u << reg);
                continue;
        }
        out->r[reg] = v;
        out->valid |= 1u << reg;
    }
    if (ra >= DW_NREGS || r.rules[ra].kind == R_UNSET) return 0;   // nothing to return to
    if (ra != DW_RA) {
        out->r[DW_RA] = out->r[ra];
        out->valid |= 1u << DW_RA;
    }
    return 1;
}
