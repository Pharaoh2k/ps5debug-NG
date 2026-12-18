// SPDX-License-Identifier: GPL-3.0-only
//
// Host test of the call-stack walk and the frame names against a case
// recorded on a console: the memory, registers, modules and exports one
// reference walk used, and the frames and names it produced.  The C code
// must reproduce them from the recording alone.
//
//   unwind_test <case.txt> <nids.csv>
//
// case.txt lines (hex numbers):
//   MOD <base> <size> <eh_frame_hdr> <handle> <name>
//   MEM <addr> <bytes>
//   EXP <handle> <nid> <offset> <size>
//   THR <tid> <rip> <16 general registers, rax rbx rcx rdx rsi rdi rbp rsp r8-r15>
//   FRM <tid> <ip> <rsp> <size> <rbx> <rbp> <r12> <r13> <r14> <r15>
//   DSC <ip> <name, or - for none>

#define _POSIX_C_SOURCE 200809L

#include "../stackwalk.h"
#include "host_sys.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t addr; uint8_t *data; size_t len; } block;
typedef struct { uint64_t handle; sw_export e; } export_line;
typedef struct { int tid; uint64_t rip, gp[VR_NGP]; } thread_case;
typedef struct { int tid; uint64_t ip, rsp, size, saved[6]; } frame_case;
typedef struct { uint64_t ip; char name[256]; } name_case;

#define GROW(arr, n, cap) do { if ((n) == (cap)) { (cap) = (cap) ? (cap) * 2 : 64; \
    (arr) = realloc((arr), (size_t)(cap) * sizeof(*(arr))); if (!(arr)) { perror("realloc"); exit(2); } } } while (0)

static block *blocks;          static int nblocks, capblocks;
static export_line *exports;   static int nexports, capexports;
static sw_module *mods;        static int nmods, capmods;
static thread_case *threads;   static int nthreads, capthreads;
static frame_case *frames;     static int nframes, capframes;
static name_case *names;       static int nnames, capnames;

static int mem_read(void *ctx, uint64_t addr, void *buf, size_t n) {
    (void)ctx;
    uint8_t *out = (uint8_t *)buf;
    while (n) {
        int found = 0;
        for (int i = 0; i < nblocks; i++) {
            block *b = &blocks[i];
            if (addr - b->addr < b->len) {
                size_t k = b->len - (size_t)(addr - b->addr);
                if (k > n) k = n;
                memcpy(out, b->data + (addr - b->addr), k);
                out += k;
                addr += k;
                n -= k;
                found = 1;
                break;
            }
        }
        if (!found) return -1;
    }
    return 0;
}

static int exports_of(void *ctx, uint64_t handle, sw_export **out) {
    (void)ctx;
    int n = 0;
    *out = (sw_export *)malloc((size_t)(nexports ? nexports : 1) * sizeof(sw_export));
    for (int i = 0; i < nexports; i++)
        if (exports[i].handle == handle) (*out)[n++] = exports[i].e;
    return n;
}

static uint8_t *unhex(const char *s, size_t *len) {
    size_t n = strlen(s) / 2;
    uint8_t *b = (uint8_t *)malloc(n ? n : 1);
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        b[i] = (uint8_t)v;
    }
    *len = n;
    return b;
}

static void load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); exit(2); }
    size_t cap = 1 << 16;
    char *line = (char *)malloc(cap);
    while (1) {
        size_t len = 0;
        int c;
        while ((c = fgetc(f)) != EOF && c != '\n') {
            if (len + 1 >= cap) line = (char *)realloc(line, cap *= 2);
            line[len++] = (char)c;
        }
        if (c == EOF && !len) break;
        line[len] = 0;
        if (!strncmp(line, "MOD ", 4)) {
            GROW(mods, nmods, capmods);
            sw_module *m = &mods[nmods++];
            char name[256];
            sscanf(line + 4, "%" SCNx64 " %" SCNx64 " %" SCNx64 " %" SCNx64 " %255s",
                   &m->base, &m->size, &m->eh_frame_hdr, &m->handle, name);
            m->name = strdup(name);
        } else if (!strncmp(line, "MEM ", 4)) {
            GROW(blocks, nblocks, capblocks);
            block *b = &blocks[nblocks++];
            char *sp = strchr(line + 4, ' ');
            b->addr = strtoull(line + 4, NULL, 16);
            b->data = unhex(sp + 1, &b->len);
        } else if (!strncmp(line, "EXP ", 4)) {
            GROW(exports, nexports, capexports);
            export_line *e = &exports[nexports++];
            memset(e, 0, sizeof(*e));
            sscanf(line + 4, "%" SCNx64 " %11s %" SCNx64 " %" SCNx64, &e->handle, e->e.nid,
                   &e->e.value, &e->e.size);
        } else if (!strncmp(line, "THR ", 4)) {
            GROW(threads, nthreads, capthreads);
            thread_case *t = &threads[nthreads++];
            char *p = line + 4;
            t->tid = (int)strtol(p, &p, 16);
            t->rip = strtoull(p, &p, 16);
            for (int i = 0; i < VR_NGP; i++) t->gp[i] = strtoull(p, &p, 16);
        } else if (!strncmp(line, "FRM ", 4)) {
            GROW(frames, nframes, capframes);
            frame_case *fr = &frames[nframes++];
            char *p = line + 4;
            fr->tid = (int)strtol(p, &p, 16);
            fr->ip = strtoull(p, &p, 16);
            fr->rsp = strtoull(p, &p, 16);
            fr->size = strtoull(p, &p, 16);
            for (int i = 0; i < 6; i++) fr->saved[i] = strtoull(p, &p, 16);
        } else if (!strncmp(line, "DSC ", 4)) {
            GROW(names, nnames, capnames);
            name_case *nc = &names[nnames++];
            char *p = line + 4;
            nc->ip = strtoull(p, &p, 16);
            snprintf(nc->name, sizeof(nc->name), "%s", p + 1);
        }
        if (c == EOF) break;
    }
    free(line);
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <case.txt> <nids.csv>\n", argv[0]); return 2; }
    load(argv[1]);
    printf("case: %d modules, %d threads, %d frames, %d names, %d memory blocks, %d exports\n",
           nmods, nthreads, nframes, nnames, nblocks, nexports);

    sw_ctx c;
    sw_init(&c);
    c.read = mem_read;
    c.mods = mods;
    c.nmods = nmods;
    c.exports = exports_of;
    int need = sw_names_needed(&c);
    int got = sw_names_load(&c, argv[2]);
    printf("names: %d exported NIDs, %d named from %s\n", need, got, argv[2]);

    static const int saved_idx[6] = {VR_RBX, VR_RBP, VR_R12, VR_R13, VR_R14, VR_R15};
    int frame_errors = 0, threads_ok = 0;
    for (int t = 0; t < nthreads; t++) {
        vr_frame out[256];
        int n = sw_walk(&c, threads[t].gp, threads[t].rip, out, 256);
        int k = 0, bad = 0;
        for (int i = 0; i < nframes; i++) {
            if (frames[i].tid != threads[t].tid) continue;
            const frame_case *e = &frames[i];
            if (k >= n) { bad = 1; printf("  thread %#x: missing frame %d (%#" PRIx64 ")\n", e->tid, k, e->ip); k++; continue; }
            const vr_frame *g = &out[k];
            int regs_ok = 1;
            for (int r = 0; r < 6; r++) regs_ok &= g->gp[saved_idx[r]] == e->saved[r];
            if (g->ip != e->ip || g->rsp != e->rsp || g->size != e->size || !regs_ok) {
                bad = 1;
                printf("  thread %#x frame %d: got ip %#" PRIx64 " rsp %#" PRIx64 " size %#" PRIx64
                       ", want ip %#" PRIx64 " rsp %#" PRIx64 " size %#" PRIx64 "%s\n",
                       e->tid, k, g->ip, g->rsp, g->size, e->ip, e->rsp, e->size,
                       regs_ok ? "" : " (saved registers differ)");
            }
            k++;
        }
        if (n > k) { bad = 1; printf("  thread %#x: %d extra frames\n", threads[t].tid, n - k); }
        frame_errors += bad;
        threads_ok += !bad;
    }
    printf("[1] stacks: %d/%d threads identical\n", threads_ok, nthreads);

    int name_errors = 0;
    for (int i = 0; i < nnames; i++) {
        char got_name[256];
        if (!sw_describe(&c, names[i].ip, got_name, sizeof(got_name))) strcpy(got_name, "-");
        if (strcmp(got_name, names[i].name)) {
            if (name_errors++ < 20)
                printf("  name at %#" PRIx64 ": got %s, want %s\n", names[i].ip, got_name, names[i].name);
        }
    }
    printf("[2] names: %d/%d identical\n", nnames - name_errors, nnames);
    sw_free(&c);
    int ok = !frame_errors && !name_errors && nthreads && nnames;
    printf("%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
