// SPDX-License-Identifier: GPL-3.0-only
//
// Host test: decode every server->VS envelope of a capture and re-encode it with
// the C writer; the result must be byte-identical.
//
//   roundtrip <capture.hexlog> [...]
//
// A hexlog has one envelope payload per line, "HEX<N <hex>" (VS -> server) or
// "HEX>N <hex>" (server -> VS), N the connection number (see README.md).
// Untagged lines are split on "[CONN] New connection" markers.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../nbfx.h"

typedef struct {
    char        key[32];
    vr_rsession rs;          // server->VS reader dictionary
    vr_rsession rs_in;       // VS->server reader dictionary
    int         requests, request_errors;
    vr_wsession ws;          // our writer dictionary for the same direction
    int         total, bad;
} conn_t;

static void write_node(vr_writer *w, const vr_node *n) {
    if (vr_is_null(n) && !n->child) { vr_w_null(w, n->name); return; }
    if (!n->child && n->value.kind != VR_V_NONE) {
        const vr_value *v = &n->value;
        switch (v->kind) {
            case VR_V_INT:      vr_w_leaf_int(w, n->name, v->i); return;
            case VR_V_U64:      vr_w_leaf_u64(w, n->name, v->u); return;
            case VR_V_BOOL:     vr_w_leaf_bool(w, n->name, (int)v->i); return;
            case VR_V_STR:      vr_w_leaf_strn(w, n->name, (const char *)v->data, v->len); return;
            case VR_V_DICT:     vr_w_leaf_dict(w, n->name, (const char *)v->data); return;
            case VR_V_BYTES:    vr_w_leaf_bytes(w, n->name, v->data, v->len); return;
            case VR_V_UUID:     vr_w_leaf_uuid(w, n->name, v->data); return;
            case VR_V_UNIQUEID: vr_w_leaf_uniqueid(w, n->name, v->data); return;
            default:
                fprintf(stderr, "    unsupported value kind %d in <%s>\n", v->kind, n->name);
                w->oom = 1;
                return;
        }
    }
    vr_w_start(w, n->name);
    const vr_value *x = vr_attr_value(n, "xmlns");
    if (x) vr_w_xmlns(w, (const char *)x->data);
    for (const vr_node *c = n->child; c; c = c->next) write_node(w, c);
    vr_w_end(w, 1);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void check_envelope(conn_t *c, const uint8_t *payload, size_t len) {
    vr_arena arena = {0};
    const char *err = NULL;
    c->total++;
    vr_node *root = vr_parse(&c->rs, &arena, payload, len, &err);
    vr_node *env = vr_find(root, "s:Envelope");
    vr_node *hdr = vr_find(env, "s:Header"), *body = vr_find(env, "s:Body");
    vr_node *action = vr_find(hdr, "a:Action"), *rel = vr_find(hdr, "a:RelatesTo");
    if (!root || !body || !action) {
        if (c->bad++ < 3) printf("  [FAIL] conn %s env %d: decode (%s)\n", c->key, c->total, err ? err : "no body");
        vr_arena_free(&arena);
        return;
    }
    vr_writer w;
    vr_w_init(&w, &c->ws);
    vr_w_envelope_start(&w, (const char *)action->value.data,
                        rel && rel->value.kind == VR_V_UNIQUEID ? rel->value.data : NULL);
    for (const vr_node *n = body->child; n; n = n->next) write_node(&w, n);
    vr_w_end(&w, 2);
    size_t out_len = 0;
    uint8_t *out = vr_w_finish(&w, &out_len);
    if (!out || out_len != len || memcmp(out, payload, len) != 0) {
        if (c->bad++ < 3) {
            size_t i = 0;
            while (out && i < out_len && i < len && out[i] == payload[i]) i++;
            printf("  [FAIL] conn %s env %d differs (len %zu vs %zu, first diff at %zu)\n",
                   c->key, c->total, out ? out_len : 0, len, i);
        }
    }
    free(out);
    vr_w_free(&w);
    vr_arena_free(&arena);
}

int main(int argc, char **argv) {
    int failed = 0;
    for (int a = 1; a < argc; a++) {
        FILE *f = fopen(argv[a], "r");
        if (!f) { perror(argv[a]); return 2; }
        conn_t conns[64];
        int nconn = 0, untagged = 0;
        memset(conns, 0, sizeof(conns));
        size_t cap = 1 << 20;
        char *line = (char *)malloc(cap);
        uint8_t *bin = (uint8_t *)malloc(cap / 2);
        while (fgets(line, (int)cap, f)) {
            size_t ll = strlen(line);
            while (ll == cap - 1 && line[ll - 1] != '\n') {            // grow for long lines
                cap *= 2;
                line = (char *)realloc(line, cap);
                bin = (uint8_t *)realloc(bin, cap / 2);
                if (!fgets(line + ll, (int)(cap - ll), f)) break;
                ll = strlen(line);
            }
            if (strncmp(line, "[CONN] New connection", 21) == 0) { untagged++; continue; }
            if (strncmp(line, "HEX", 3) != 0 || (line[3] != '<' && line[3] != '>')) continue;
            char dir = line[3];
            char *p = line + 4, key[32];
            int kn = 0;
            while (*p >= '0' && *p <= '9' && kn < 30) key[kn++] = *p++;
            if (*p != ' ') continue;
            if (kn == 0) kn = snprintf(key, sizeof(key), "u%d", untagged);
            key[kn] = '\0';
            p++;
            size_t n = 0;
            for (; hexval(p[0]) >= 0 && hexval(p[1]) >= 0; p += 2) bin[n++] = (uint8_t)(hexval(p[0]) << 4 | hexval(p[1]));
            conn_t *c = NULL;
            for (int i = 0; i < nconn; i++) if (strcmp(conns[i].key, key) == 0) c = &conns[i];
            if (!c) {
                if (nconn == 64) continue;
                c = &conns[nconn++];
                strcpy(c->key, key);
                vr_wsession_init(&c->ws);
            }
            if (dir == '>') {
                check_envelope(c, bin, n);
            } else {                                                // VS -> server: must decode
                vr_arena arena = {0};
                const char *err = NULL;
                c->requests++;
                if (!vr_parse(&c->rs_in, &arena, bin, n, &err) && c->request_errors++ < 3)
                    printf("  [FAIL] conn %s request %d: %s\n", c->key, c->requests, err);
                vr_arena_free(&arena);
            }
        }
        fclose(f);
        free(line);
        free(bin);
        for (int i = 0; i < nconn; i++) {
            printf("[1] C writer round trip (%s #%s): %d/%d byte-identical\n",
                   strrchr(argv[a], '/') ? strrchr(argv[a], '/') + 1 : argv[a],
                   conns[i].key, conns[i].total - conns[i].bad, conns[i].total);
            printf("    VS->server messages decoded: %d/%d\n",
                   conns[i].requests - conns[i].request_errors, conns[i].requests);
            failed |= conns[i].bad != 0 || conns[i].request_errors != 0;
            vr_rsession_free(&conns[i].rs);
            vr_rsession_free(&conns[i].rs_in);
            vr_wsession_free(&conns[i].ws);
        }
    }
    printf(failed ? "FAIL\n" : "PASS\n");
    return failed;
}
