// SPDX-License-Identifier: GPL-3.0-only

#include "nmf.h"

#include <stdlib.h>
#include <string.h>

// Largest envelope accepted.  VS's largest in the recorded sessions is about
// 260 KB (its Exception Settings batch); this leaves four times that.
#define NMF_MAX_ENVELOPE (1u << 20)
#define NMF_FIRST_CHUNK  (64u << 10)     // envelope buffer grows from here as bytes arrive
#define NMF_MAX_UPGRADE  1024            // upgrade request content type (VS without auth sends none)

static int recv_all(vr_nmf *c, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n) {
        long r = c->io->recv(c->io->ctx, p, n);
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int recv_u8(vr_nmf *c, uint8_t *b) { return recv_all(c, b, 1); }

static int recv_mb32(vr_nmf *c, uint32_t *out) {
    uint32_t v = 0;
    for (int shift = 0; shift < 35; shift += 7) {
        uint8_t b;
        if (recv_u8(c, &b)) return -1;
        v |= (uint32_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = v; return 0; }
    }
    return -1;
}

static int send_all(vr_nmf *c, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n) {
        long r = c->io->send(c->io->ctx, p, n);
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

int vr_nmf_accept_preamble(vr_nmf *c) {
    for (;;) {
        uint8_t rt, tmp[2];
        uint32_t n;
        if (recv_u8(c, &rt)) return -1;
        switch (rt) {
            case 0x00: if (recv_all(c, tmp, 2)) return -1; break;          // Version
            case 0x01: case 0x03: if (recv_u8(c, tmp)) return -1; break;   // Mode, Known encoding
            case 0x02:                                                     // Via
                if (recv_mb32(c, &n) || n >= sizeof(c->via)) return -1;
                if (recv_all(c, c->via, n)) return -1;
                c->via[n] = '\0';
                break;
            case 0x04: {                                                   // Upgrade request
                if (recv_mb32(c, &n) || n > NMF_MAX_UPGRADE) return -1;
                while (n--) if (recv_u8(c, tmp)) return -1;
                break;
            }
            case 0x0C: {                                                   // Preamble end
                uint8_t ack = 0x0B;
                return send_all(c, &ack, 1);
            }
            default:
                return -1;
        }
    }
}

uint8_t *vr_nmf_recv_envelope(vr_nmf *c, size_t *len) {
    uint8_t rt;
    uint32_t n;
    if (recv_u8(c, &rt) || rt != 0x06 || recv_mb32(c, &n) || n > NMF_MAX_ENVELOPE) return NULL;
    // Grow the buffer as the payload arrives, so the size a client announces
    // costs memory only once it has sent that much.
    size_t cap = n < NMF_FIRST_CHUNK ? (n ? n : 1) : NMF_FIRST_CHUNK, got = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return NULL;
    while (got < n) {
        if (got == cap) {
            size_t ncap = cap * 2 < n ? cap * 2 : n;
            uint8_t *nb = (uint8_t *)realloc(buf, ncap);
            if (!nb) { free(buf); return NULL; }
            buf = nb;
            cap = ncap;
        }
        if (recv_all(c, buf + got, cap - got)) { free(buf); return NULL; }
        got = cap;
    }
    *len = n;
    return buf;
}

int vr_nmf_send_envelope(vr_nmf *c, const uint8_t *payload, size_t len) {
    uint8_t hdr[6];
    size_t h = 0;
    hdr[h++] = 0x06;
    uint32_t v = (uint32_t)len;
    do { uint8_t b = v & 0x7F; v >>= 7; hdr[h++] = b | (v ? 0x80 : 0); } while (v);
    if (send_all(c, hdr, h)) return -1;
    return send_all(c, payload, len);
}

void vr_nmf_send_end(vr_nmf *c) {
    uint8_t e = 0x07;
    send_all(c, &e, 1);
}
