// SPDX-License-Identifier: GPL-3.0-only
//
// [MC-NMF] .NET Message Framing, server side of a duplex session: preamble,
// sized envelopes, end record.

#ifndef VSREMOTE_NMF_H
#define VSREMOTE_NMF_H

#include <stddef.h>
#include <stdint.h>

#include "vr_sys.h"

typedef struct {
    vr_io *io;
    char   via[256];
} vr_nmf;

int  vr_nmf_accept_preamble(vr_nmf *c);                       // 0 = ok
// Next envelope payload (malloc'd, caller frees), or NULL on End/close/error.
uint8_t *vr_nmf_recv_envelope(vr_nmf *c, size_t *len);
int  vr_nmf_send_envelope(vr_nmf *c, const uint8_t *payload, size_t len);   // 0 = ok
void vr_nmf_send_end(vr_nmf *c);

#endif
