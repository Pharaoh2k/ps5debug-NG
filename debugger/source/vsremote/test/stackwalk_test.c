// SPDX-License-Identifier: GPL-3.0-only
//
// Synthetic tests for stackwalk.c: a module built in memory, no captures or
// console needed.  Exit status 0 only if every check passed.
//
//   ./stackwalk_test

#include "../stackwalk.h"
#include "../dwarf_unwind.h"
#include "host_sys.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- a fake target: one module, its code in a buffer ----------------------

#define MOD_BASE 0x10000u
#define MOD_SIZE 0x1000u

static uint8_t g_mem[MOD_SIZE];

static int fake_read(void *ctx, uint64_t addr, void *buf, size_t n) {
    (void)ctx;
    if (addr < MOD_BASE || addr - MOD_BASE > MOD_SIZE || n > MOD_SIZE - (addr - MOD_BASE)) return -1;
    memcpy(buf, g_mem + (addr - MOD_BASE), n);
    return 0;
}

static sw_module g_mod = { MOD_BASE, MOD_SIZE, 0, 0, "libtest.sprx" };

static void ctx_init(sw_ctx *c) {
    sw_init(c);
    c->read = fake_read;
    c->mods = &g_mod;
    c->nmods = 1;
}

// mov eax, num; mov r10, rcx; syscall; ret   at module offset off
static void put_wrapper(uint32_t off, uint32_t num) {
    uint8_t *p = g_mem + off;
    p[0] = 0xB8;
    memcpy(p + 1, &num, 4);
    static const uint8_t tail[6] = {0x49, 0x89, 0xCA, 0x0F, 0x05, 0xC3};
    memcpy(p + 5, tail, sizeof(tail));
}

static int g_fail;

static void check(const char *what, int ok, const char *got) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", what, got ? "  -- got " : "", got ? got : "");
    if (!ok) g_fail = 1;
}

// ---- tests ------------------------------------------------------------------

// The system call number comes from the target's code: any 32-bit value must
// be handled, including ones that are negative as an int.
static void test_syscall_numbers(void) {
    static const struct { uint32_t num; const char *want; } cases[] = {
        { 20,          "syscall:getpid+0xa" },     // in FreeBSD's table
        { 0xFFFF,      "syscall:65535+0xa" },      // past the table
        { 0x7FFFFFFF,  "syscall:2147483647+0xa" },
        { 0x80000000u, "syscall:2147483648+0xa" }, // negative as an int
        { 0xFFFFFFFFu, "syscall:4294967295+0xa" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(g_mem, 0xCC, sizeof(g_mem));
        put_wrapper(0x100, cases[i].num);
        sw_ctx c;
        ctx_init(&c);
        char out[128] = "";
        int ok = sw_describe(&c, MOD_BASE + 0x100 + 10, out, sizeof(out));   // just after the syscall
        char what[96];
        snprintf(what, sizeof(what), "syscall wrapper with number %#x is named", cases[i].num);
        check(what, ok && strcmp(out, cases[i].want) == 0, out);
        sw_free(&c);
    }
}

// Exports for module handles 1 and 2: three NIDs each.
static int fake_exports(void *ctx, uint64_t handle, sw_export **out) {
    (void)ctx;
    sw_export *e = (sw_export *)calloc(3, sizeof(sw_export));
    if (!e) return -1;
    for (int i = 0; i < 3; i++) {
        snprintf(e[i].nid, sizeof(e[i].nid), "nid%c000000%c", (char)('A' + (int)handle), (char)('0' + i));
        e[i].value = 0x100u * (uint64_t)(i + 1);
        e[i].size = 0x10;
    }
    *out = e;
    return 3;
}

// sw_names_needed counts the NIDs of the current modules; after a module
// unloads, the cache still holds its exports, which must not be copied too.
static void test_names_needed_after_unload(void) {
    sw_module mods[2] = {
        { MOD_BASE,  MOD_SIZE, 0, 1, "liba.sprx" },
        { 0x20000u,  MOD_SIZE, 0, 2, "libb.sprx" },
    };
    sw_ctx c;
    sw_init(&c);
    c.read = fake_read;
    c.exports = fake_exports;
    c.mods = mods;
    c.nmods = 2;
    int n2 = sw_names_needed(&c);
    char got[32];
    snprintf(got, sizeof(got), "%d", n2);
    check("names needed for two modules: 6 NIDs", n2 == 6, got);
    c.nmods = 1;                                   // libb.sprx unloaded
    int n1 = sw_names_needed(&c);
    snprintf(got, sizeof(got), "%d", n1);
    check("names needed after one module unloads: 3 NIDs", n1 == 3, got);
    sw_free(&c);
}

// ---- DWARF: .eh_frame_hdr + CIE + FDE built in g_mem -----------------------
//
//   H = +0x800  .eh_frame_hdr: version 1, eh_frame_ptr pcrel|sdata4,
//               fde_count udata4 = 1, table datarel|sdata4: (FUNC, FDE)
//   C = +0x900  CIE "zR", code_align 1, data_align -8, RA 16, FDE pointers
//               pcrel|sdata4; def_cfa rsp+8, offset r16 at cfa-8
//   F = +0x980  FDE for FUNC..FUNC+0x40, then `fde_insns`
//   FUNC = +0x200

#define H_OFF    0x800u
#define C_OFF    0x900u
#define F_OFF    0x980u
#define FUNC_OFF 0x200u

static void put32(uint32_t off, uint32_t v) { memcpy(g_mem + off, &v, 4); }

static size_t uleb_enc(uint8_t *p, uint64_t v) {
    size_t n = 0;
    do { uint8_t b = v & 0x7F; v >>= 7; p[n++] = (uint8_t)(b | (v ? 0x80 : 0)); } while (v);
    return n;
}

// zlen: the CIE's augmentation data length (normally 1).
static void build_dwarf(const uint8_t *fde_insns, size_t n_insns, uint64_t zlen) {
    memset(g_mem, 0xCC, sizeof(g_mem));
    uint8_t *h = g_mem + H_OFF;
    h[0] = 1; h[1] = 0x1B; h[2] = 0x03; h[3] = 0x3B;
    put32(H_OFF + 4, 0);                               // eh_frame_ptr (unused)
    put32(H_OFF + 8, 1);                               // one FDE
    put32(H_OFF + 12, (uint32_t)(int32_t)(FUNC_OFF - H_OFF));
    put32(H_OFF + 16, (uint32_t)(int32_t)(F_OFF - H_OFF));

    uint8_t cie[64];
    size_t k = 0;
    put32(0, 0);
    memset(cie, 0, sizeof(cie));
    k = 4;                                             // CIE id 0
    cie[k++] = 1;                                      // version
    cie[k++] = 'z'; cie[k++] = 'R'; cie[k++] = 0;
    cie[k++] = 1;                                      // code_align
    cie[k++] = 0x78;                                   // data_align -8
    cie[k++] = 16;                                     // RA register
    k += uleb_enc(cie + k, zlen);
    cie[k++] = 0x1B;                                   // R: pcrel | sdata4
    cie[k++] = 0x0C; cie[k++] = 7; cie[k++] = 8;       // def_cfa rsp+8
    cie[k++] = 0x90; cie[k++] = 1;                     // offset r16 at cfa-8
    while (k % 4) cie[k++] = 0;                        // DW_CFA_nop padding
    put32(C_OFF, (uint32_t)k);
    memcpy(g_mem + C_OFF + 4, cie, k);

    uint8_t fde[128];
    k = 0;
    uint32_t cie_ptr = (F_OFF + 4) - C_OFF;
    memcpy(fde + k, &cie_ptr, 4); k += 4;
    int32_t pc = (int32_t)FUNC_OFF - (int32_t)(F_OFF + 4 + k);
    memcpy(fde + k, &pc, 4); k += 4;
    uint32_t range = 0x40;
    memcpy(fde + k, &range, 4); k += 4;
    fde[k++] = 0;                                      // augmentation data length
    if (n_insns) memcpy(fde + k, fde_insns, n_insns);
    k += n_insns;
    while (k % 4) fde[k++] = 0;
    put32(F_OFF, (uint32_t)k);
    memcpy(g_mem + F_OFF + 4, fde, k);
}

// Find the FDE for FUNC and step out of FUNC+0x10.  The result of the step
// does not matter here: its arithmetic must stay defined (UBSan aborts).
static int dwarf_step(const char **err) {
    dw_index ix;
    dw_fde f;
    *err = "";
    if (dw_index_init(&ix, fake_read, NULL, MOD_BASE + H_OFF, err)) return -1;
    int r = dw_find(&ix, MOD_BASE + FUNC_OFF + 0x10, &f, err);
    if (r != 1) return r;
    dw_regs in, out;
    memset(&in, 0, sizeof(in));
    in.r[DW_RSP] = MOD_BASE + 0x100;
    in.valid = 1u << DW_RSP;
    r = dw_step(&f, &in, MOD_BASE + FUNC_OFF + 0x10, fake_read, NULL, &out, err);
    dw_fde_free(&f);
    return r;
}

static void test_dwarf_values(void) {
    const char *err;
    // a well-formed FDE: the caller's pc is read from cfa-8 = rsp
    build_dwarf(NULL, 0, 1);
    put32(0x100, MOD_BASE + 0x123); put32(0x104, 0);
    check("DWARF: a well-formed FDE steps", dwarf_step(&err) == 1, err);

    // offset_extended r6, n: n * data_align overflows int64
    uint8_t big[16] = {0x05, 6};
    size_t n = 2 + uleb_enc(big + 2, 0x2000000000000000ull);
    build_dwarf(big, n, 1);
    int r = dwarf_step(&err);
    check("DWARF: a CFA offset that overflows when scaled is computed without UB", r >= -1, err);

    // def_cfa_expression: const8u 0x8000000000000000; neg
    uint8_t expr[16] = {0x0F, 10, 0x0E, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x1F};
    build_dwarf(expr, 12, 1);
    r = dwarf_step(&err);
    check("DWARF: neg of the most negative value is computed without UB", r >= -1, err);

    // CIE augmentation length close to 2^64: must not wrap the cursor
    build_dwarf(NULL, 0, 0xFFFFFFFFFFFFFFF0ull);
    r = dwarf_step(&err);
    check("DWARF: a CIE augmentation length past the entry is 'truncated'",
          r == -1 && strcmp(err, "truncated") == 0, err);
}

// Every table entry says "at or before pc": the search keeps moving up.
static int always_low(void *ctx, uint64_t addr, void *buf, size_t n) {
    (void)ctx; (void)addr;
    memset(buf, 0, n);
    return 0;
}

static void test_dwarf_search_bounds(void) {
    dw_index ix = { always_low, NULL, MOD_BASE, MOD_BASE + 16, 0x7FFFFFFFFFFFFFFFull };
    dw_fde f;
    const char *err = "";
    int r = dw_find(&ix, ~0ull, &f, &err);         // UBSan aborts on an overflowing midpoint
    if (r == 1) dw_fde_free(&f);
    check("DWARF: binary search over a huge table count stays defined", 1, err);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);      // keep the results if a sanitizer aborts
    test_dwarf_values();
    test_dwarf_search_bounds();
    test_syscall_numbers();
    test_names_needed_after_unload();
    printf(g_fail ? "FAIL\n" : "PASS\n");
    return g_fail;
}
