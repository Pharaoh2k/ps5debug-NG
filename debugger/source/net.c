// SPDX-License-Identifier: GPL-3.0-only

#include "protocol.h"
#include "sdk_shim.h"
#include "net.h"

#include <pthread.h>

int net_send_all(int fd, const void *buf, int len) {
    const char *p = (const char *)buf;
    int left = len;
    while (left > 0) {
        int chunk = (left > NET_MAX_LENGTH) ? NET_MAX_LENGTH : left;

        ssize_t n = send(fd, p, chunk, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        p += n;
        left -= (int)n;
    }
    return 0;
}

int net_recv_all(int fd, void *buf, int len, int force) {
    char *p = (char *)buf;
    int left = len;
    while (left > 0) {
        int chunk = (left > NET_MAX_LENGTH) ? NET_MAX_LENGTH : left;
        int flags = force ? MSG_WAITALL : 0;
        ssize_t n = recv(fd, p, chunk, flags);
        if (n <= 0) return -1;
        p += n;
        left -= (int)n;
    }
    return 0;
}

static inline uint32_t bitswap32(uint32_t x) {
    return ((x >> 1) & 0x55555555u) | ((x << 1) & 0xAAAAAAAAu);
}

int net_send_int32(int fd, uint32_t value) {
    uint32_t wire = bitswap32(value);
    return net_send_all(fd, &wire, sizeof(wire));
}

extern long __crt_syscall(long sysno, ...);
int net_select(int fd, void *readfds, void *writefds, void *exceptfds, void *timeout) {
    // ps5debug_syscall (typed long params) promotes every arg before the varargs hop,
    // so int/pointer args can't arrive with garbage upper bits. Behavior-identical to
    // the prior __crt_syscall(93, ...) for these already-clean values.
    return (int)ps5debug_syscall(93 /*select*/, (long)fd, (long)readfds, (long)writefds,
                                 (long)exceptfds, (long)timeout, 0L);
}

// sceNetCtlInit/Term bracket every query, from several threads (the server
// loop, the VS name responders): serialized, so one thread's Term cannot end
// another's session mid-query.  A failed query terminates too.
static pthread_mutex_t g_netctl_lock = PTHREAD_MUTEX_INITIALIZER;

static int netctl_text(int code, char *out) {
    pthread_mutex_lock(&g_netctl_lock);
    int rc = -1;
    if (sceNetCtlInit() >= 0) {
        uint8_t info[0x100];
        rc = sceNetCtlGetInfo(code, info);
        if (rc >= 0) memcpy(out, info, 0x10);
        sceNetCtlTerm();
    }
    pthread_mutex_unlock(&g_netctl_lock);
    return rc < 0 ? -1 : rc;
}

int net_get_ip_address(char *out)   { return netctl_text(0xE, out); }   // IP_ADDRESS
int net_get_ipv4_netmask(char *out) { return netctl_text(0xF, out); }   // NETMASK

#if PS5DEBUG_GDBSTUB || PS5DEBUG_VSREMOTE
void net_set_debug_conn_options(int fd, int send_timeout_s) {
    int32_t v = 1;
    setsockopt(fd, 0xFFFF, 0x0800, &v, 4);          // SO_NOSIGPIPE
    setsockopt(fd, 6, 1, &v, 4);                    // TCP_NODELAY
    setsockopt(fd, 0xFFFF, 0x0008, &v, 4);          // SO_KEEPALIVE
    v = 30; setsockopt(fd, 6, 0x100, &v, 4);        // TCP_KEEPIDLE: probe after 30 s idle
    v = 5;  setsockopt(fd, 6, 0x200, &v, 4);        // TCP_KEEPINTVL: every 5 s
    v = 6;  setsockopt(fd, 6, 0x400, &v, 4);        // TCP_KEEPCNT: gone after 6 unanswered
    if (send_timeout_s > 0) {
        struct timeval tv = {send_timeout_s, 0};
        setsockopt(fd, 0xFFFF, 0x1005, &tv, sizeof(tv));   // SO_SNDTIMEO
    }
}
#endif

void *net_alloc_buffer(uint32_t size) {
    if (size == 0) return NULL;
    void *p = malloc(size);
    if (!p) return NULL;

    volatile char *cp = (volatile char *)p;
    for (uint32_t i = 0; i < size; i += 0x1000) cp[i] = 0;
    if (size > 0) cp[size - 1] = 0;
    return p;
}
