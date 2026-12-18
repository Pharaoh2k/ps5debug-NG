// SPDX-License-Identifier: GPL-3.0-only
//
// Host test: decode every server->VS envelope of a capture and re-encode it with
// the C writer; the result must be byte-identical.
//
//   roundtrip <capture.hexlog> [...]
//   roundtrip                      synthetic envelopes only (no captures needed)
//
// A hexlog has one envelope payload per line, "HEX<N <hex>" (VS -> server) or
// "HEX>N <hex>" (server -> VS), N the connection number (see README.md).
// Untagged lines are split on "[CONN] New connection" markers.

#include <stdint.h>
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

// Synthetic envelopes written with the C writer: every value kind, byte
// arrays across the length encodings, nesting and nulls.  Each must decode
// and re-encode byte-identically.
static int synthetic(void) {
    conn_t c;
    memset(&c, 0, sizeof(c));
    strcpy(c.key, "synthetic");
    vr_wsession_init(&c.ws);
    vr_wsession src;
    vr_wsession_init(&src);
    static const size_t byte_lens[] = {0, 1, 255, 256, 65535, 65536, 300000};
    uint8_t *bytes = (uint8_t *)malloc(300000);
    for (size_t i = 0; i < 300000; i++) bytes[i] = (uint8_t)(i * 7 + 3);
    static const uint8_t uuid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    for (size_t k = 0; k < sizeof(byte_lens) / sizeof(byte_lens[0]); k++) {
        vr_writer w;
        vr_w_init(&w, &src);
        vr_w_envelope_start(&w, "http://schemas.microsoft.com/vstudio/msvsmon/2009/DuplexReply",
                            k % 2 ? uuid : NULL);
        vr_w_start(&w, "DuplexReplyType");
        vr_w_xmlns(&w, "http://schemas.microsoft.com/vstudio/msvsmon/2009");
        vr_w_start(&w, "Values");
        static const int64_t ints[] = {0, 1, -1, 127, -128, 128, 32767, -32768, 65536,
                                       2147483647, -2147483647 - 1, 4294967296LL, INT64_MAX, INT64_MIN};
        for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); i++) vr_w_leaf_int(&w, "Int", ints[i]);
        vr_w_leaf_u64(&w, "U64", 0x8000000000000000ULL);
        vr_w_leaf_u64(&w, "U64", UINT64_MAX);
        vr_w_leaf_bool(&w, "Bool", 0);
        vr_w_leaf_bool(&w, "Bool", 1);
        vr_w_leaf_str(&w, "Str", "");
        vr_w_leaf_str(&w, "Str", "plain ASCII");
        vr_w_leaf_str(&w, "Str", "UTF-8: \xc3\xa9\xe2\x82\xac\xf0\x9f\x8e\xae");
        vr_w_leaf_strn(&w, "Str", "a\0b", 3);
        vr_w_leaf_dict(&w, "Dict", "http://www.w3.org/2005/08/addressing");
        vr_w_leaf_bytes(&w, "Bytes", bytes, byte_lens[k]);
        vr_w_leaf_uuid(&w, "Uuid", uuid);
        vr_w_leaf_uniqueid(&w, "UniqueId", uuid);
        vr_w_null(&w, "Null");
        vr_w_empty(&w, "Empty");
        vr_w_start(&w, "Nested");
        vr_w_start(&w, "Deeper");
        vr_w_leaf_int(&w, "Leaf", (int64_t)k);
        vr_w_end(&w, 2);
        vr_w_end(&w, 4);                     // Values, DuplexReplyType, s:Body, s:Envelope
        size_t n = 0;
        uint8_t *p = vr_w_finish(&w, &n);
        vr_w_free(&w);
        if (p) check_envelope(&c, p, n);
        else c.total++, c.bad++;
        free(p);
    }
    printf("[1] C writer round trip (synthetic): %d/%d byte-identical\n", c.total - c.bad, c.total);
    int failed = c.bad != 0 || c.total == 0;
    vr_rsession_free(&c.rs);
    vr_wsession_free(&c.ws);
    vr_wsession_free(&src);
    free(bytes);
    return failed;
}

int main(int argc, char **argv) {
    int failed = 0;
    if (argc < 2) {
        printf("no captures given: synthetic envelopes only\n");
        failed = synthetic();
        printf(failed ? "FAIL\n" : "PASS\n");
        return failed;
    }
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
        if (nconn == 0) {                    // a file with nothing to check is a failure, not a pass
            printf("[FAIL] %s: no envelopes\n", argv[a]);
            failed = 1;
        }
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
