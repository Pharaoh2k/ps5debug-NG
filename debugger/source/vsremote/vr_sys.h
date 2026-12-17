// SPDX-License-Identifier: GPL-3.0-only
//
// Platform hooks for the VS session: byte stream, clock, random ids, logging.
// The host build (tests, live runs from WSL) and the PS5 payload provide them.

#ifndef VSREMOTE_VR_SYS_H
#define VSREMOTE_VR_SYS_H

#include <stddef.h>
#include <stdint.h>

// A connected byte stream (TCP socket, or an in-memory replay in tests).
typedef struct {
    void *ctx;
    long (*recv)(void *ctx, void *buf, size_t n);        // >0 bytes, 0 = closed, <0 = error
    long (*send)(void *ctx, const void *buf, size_t n);  // bytes sent, <0 = error
    // Wait until the stream is readable or `wake` fires: 1 = stream readable,
    // 0 = woken or timed out.  NULL: the stream is always "readable" (replay).
    int  (*wait)(void *ctx, int timeout_ms);
} vr_io;

uint64_t vr_time_100ns(void);                 // monotonic, 100 ns units
void     vr_random_bytes(void *out, size_t n);
void     vr_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
