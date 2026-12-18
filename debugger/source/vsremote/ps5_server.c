// SPDX-License-Identifier: GPL-3.0-only
//
// The VS remote debugger inside the payload: the PS5 side of vr_sys.h and the
// listener on VSREMOTE_PORT.  Each connection gets its own thread and session
// (VS opens short extra connections, e.g. to refresh the process list); only
// one of them can hold the debug session (dbgcore's owner rule).
//
// Built with VSREMOTE_LOG=1 (make VSREMOTE_LOG=1), the server logs to
// /data/ps5debug-ng/vsremote.log, truncated when the payload starts; create
// /data/ps5debug-ng/vsremote-hexlog (any content) to also log every envelope
// as a hexlog line (see README.md), for decoding a failing session.  Without
// it, nothing is written.

#include <pthread.h>
#include <stdarg.h>
#include <poll.h>
#include <sys/stat.h>

#include "sdk_shim.h"
#include "vsremote.h"
#include "session.h"
#include "ps5_target.h"
#include "net.h"

#define LOG_DIR        "/data/ps5debug-ng"
#define LOG_PATH       LOG_DIR "/vsremote.log"
#define HEXLOG_SWITCH  LOG_DIR "/vsremote-hexlog"
#define LOG_MAX_BYTES  (64u << 20)
#define MAX_CONNS      8
#define CONN_STACK     (1u << 20)

// ---- vr_sys.h ----

uint64_t vr_time_100ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)ts.tv_nsec / 100;
}

void vr_random_bytes(void *out, size_t n) {
    arc4random_buf(out, n);
}

#ifndef VSREMOTE_LOG
#define VSREMOTE_LOG 0
#endif

#if VSREMOTE_LOG
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static int      g_log_fd = -1;
static uint64_t g_log_bytes;

static void log_open(void) {
    mkdir(LOG_DIR, 0777);
    g_log_fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    g_log_bytes = 0;
}

void vr_log(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    char *line = (char *)malloc((size_t)n + 2);
    if (!line) return;
    va_start(ap, fmt);
    vsnprintf(line, (size_t)n + 1, fmt, ap);
    va_end(ap);
    line[n] = '\n';
    pthread_mutex_lock(&g_log_lock);
    if (g_log_fd >= 0 && g_log_bytes + (uint64_t)n + 1 <= LOG_MAX_BYTES) {
        if (write(g_log_fd, line, (size_t)n + 1) > 0) g_log_bytes += (uint64_t)n + 1;
    }
    pthread_mutex_unlock(&g_log_lock);
    free(line);
}

static int hexlog_enabled(void) {
    struct stat st;
    return stat(HEXLOG_SWITCH, &st) == 0;
}
#else
static void log_open(void) {}
void vr_log(const char *fmt, ...) { (void)fmt; }
static int hexlog_enabled(void) { return 0; }
#endif

// ---- one connection ----

typedef struct {
    int fd;
    int id;
    int port;
    char peer[64];                  // the client's address, for the log
    vr_target *target;
    int (*busy)(vr_target *t);      // the target is running: poll it often
} conn;

// A signal interrupts a blocked socket call: e.g. SIGCHLD when the debugged
// process ends (the payload's process is its tracer).  Retry those.
static long c_recv(void *ctx, void *buf, size_t n) {
    for (;;) {
        int r = sceNetRecv(((conn *)ctx)->fd, buf, n, 0);
        if (r >= 0) return r;
        int err = *sceNetErrnoLoc();
        if (err == EINTR) continue;
        vr_log("  [CONN] recv failed (errno %d)", err);
        return r;
    }
}

static long c_send(void *ctx, const void *buf, size_t n) {
    for (;;) {
        int r = sceNetSend(((conn *)ctx)->fd, buf, n, 0);
        if (r >= 0) return r;
        int err = *sceNetErrnoLoc();
        if (err == EINTR) continue;
        vr_log("  [CONN] send failed (errno %d)", err);
        return r;
    }
}

// Readable socket, or a timeout so the session polls the target: every
// millisecond while it runs (stops and steps are reported promptly).  poll,
// not select: the descriptor may be above FD_SETSIZE.  A failed poll counts
// as readable, so the receive that follows reports the broken connection
// instead of the session waiting on it forever.
static int c_wait(void *ctx, int timeout_ms) {
    conn *c = (conn *)ctx;
    int ms = (c->busy && c->busy(c->target)) ? 1 : 50;
    if (ms > timeout_ms) ms = timeout_ms;
    struct pollfd pfd = {c->fd, POLLIN, 0};
    int ready = poll(&pfd, 1, ms);
    if (ready < 0) return errno != EINTR;
    return ready > 0;
}

static pthread_mutex_t g_conns_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_conns;

static void *conn_thread(void *arg) {
    conn *c = (conn *)arg;
    vr_log("[CONN] New connection from %s on port %d (#%d)", c->peer, c->port, c->id);

    c->target = ps5_target_new();
    c->busy = ps5_target_busy;
    if (!c->target) {
        sceNetSocketClose(c->fd);
        free(c);
        pthread_mutex_lock(&g_conns_lock);
        g_conns--;
        pthread_mutex_unlock(&g_conns_lock);
        return NULL;
    }

    vr_io io = {c, c_recv, c_send, c_wait};
    vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
    if (s) {
        vr_session_init(s, &io, c->target, c->id);
        s->log_hex = hexlog_enabled();
        vr_session_run(s);
        vr_session_close(s);
        free(s);
    }
    ps5_target_free(c->target);
    sceNetSocketClose(c->fd);
    vr_log("[CONN] #%d closed", c->id);
    free(c);
    pthread_mutex_lock(&g_conns_lock);
    g_conns--;
    pthread_mutex_unlock(&g_conns_lock);
    return NULL;
}

// ---- listeners ----
//
// Port 4026 is msvsmon's; 4025 is where an x64 msvsmon's 32-bit helper
// listens, and VS connects there too.  A refused connection costs Windows
// about two seconds of retries each time, so both ports are served: the PS5
// has no 32-bit processes, and the same session answers whatever VS asks.

#define VSREMOTE_PORT_X86 (VSREMOTE_PORT - 1)

static int g_next_id;

static void accept_loop(int srv, int port, int v6);

// A listening socket on port, or -1.  IPv6 too: the name lookups answer
// with the console's IPv6 link-local address as well (a complete answer
// Windows caches), so VS may connect over IPv6.
static int listen_socket(int port, int v6) {
    int srv = sceNetSocket((const char *)0, v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return -1;
    int32_t one = 1;
    sceNetSetsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    int bound;
    if (v6) {
        sceNetSetsockopt(srv, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        struct sockaddr_in6 sa6;
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_len = sizeof(sa6);
        sa6.sin6_family = AF_INET6;
        sa6.sin6_port = sceNetHtons((uint16_t)port);
        bound = sceNetBind(srv, (void *)&sa6, sizeof(sa6)) == 0;
    } else {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_len = sizeof(sa);
        sa.sin_family = AF_INET;
        sa.sin_port = sceNetHtons((uint16_t)port);
        bound = sceNetBind(srv, (void *)&sa, sizeof(sa)) == 0;
    }
    if (!bound || sceNetListen(srv, 4) != 0) {
        sceNetSocketClose(srv);
        return -1;
    }
    return srv;
}

// Runs for the payload's lifetime.  When the network goes away (accept
// fails with 0xA3 or EBADF) or the port cannot be bound, it listens again
// two seconds later; other accept errors back off up to a second, so a
// persistent one does not spin.
static void listen_loop(int port, int v6) {
    int reported = 0;
    for (;;) {
        int srv = listen_socket(port, v6);
        if (srv < 0) {
            if (!reported++) vr_log("[ERR] cannot listen on port %d (%s); retrying", port, v6 ? "IPv6" : "IPv4");
            sceKernelSleep(2);
            continue;
        }
        reported = 0;
        vr_log("vsremote listening on port %d (%s)", port, v6 ? "IPv6" : "IPv4");
        accept_loop(srv, port, v6);
        sceNetSocketClose(srv);
        vr_log("vsremote stopped listening on port %d (%s)", port, v6 ? "IPv6" : "IPv4");
        sceKernelSleep(2);
    }
}

static void accept_loop(int srv, int port, int v6) {
    unsigned backoff_ms = 0;
    for (;;) {
        struct sockaddr_in6 peer;               // large enough for either family
        uint32_t plen = sizeof(peer);
        int fd = sceNetAccept(srv, (void *)&peer, &plen);
        if (fd < 0) {
            int err = *sceNetErrnoLoc();
            if (err == 0xA3 || err == EBADF) return;
            if (err == EINTR) continue;
            backoff_ms = backoff_ms ? (backoff_ms * 2 > 1000 ? 1000 : backoff_ms * 2) : 10;
            sceKernelUsleep(backoff_ms * 1000);
            continue;
        }
        backoff_ms = 0;
        // A peer that is gone is found by keepalive, one that stops reading
        // by the send timeout: either way the session ends and detaches, so a
        // dead client does not keep a game (and the debug claim) forever.
        net_set_debug_conn_options(fd, 30);

        pthread_mutex_lock(&g_conns_lock);
        int full = g_conns >= MAX_CONNS;
        if (!full) g_conns++;
        int id = ++g_next_id;
        pthread_mutex_unlock(&g_conns_lock);
        conn *c = full ? NULL : (conn *)calloc(1, sizeof(conn));
        if (!c) {
            if (!full) {
                pthread_mutex_lock(&g_conns_lock);
                g_conns--;
                pthread_mutex_unlock(&g_conns_lock);
            }
            vr_log("[CONN] refused a connection on port %d (%s)", port, full ? "too many" : "out of memory");
            sceNetSocketClose(fd);
            continue;
        }
        c->fd = fd;
        c->id = id;
        c->port = port;
        if (v6) sceNetInetNtop(AF_INET6, &peer.sin6_addr, c->peer, sizeof(c->peer));
        else    sceNetInetNtop(AF_INET, &((struct sockaddr_in *)&peer)->sin_addr, c->peer, sizeof(c->peer));

        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, CONN_STACK);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_t tid;
        int rc = pthread_create(&tid, &attr, conn_thread, c);
        pthread_attr_destroy(&attr);
        if (rc != 0) {
            vr_log("[CONN] no thread for connection #%d", id);
            sceNetSocketClose(fd);
            free(c);
            pthread_mutex_lock(&g_conns_lock);
            g_conns--;
            pthread_mutex_unlock(&g_conns_lock);
        }
    }
}

// arg: port * 2 + (IPv6 ? 1 : 0)
static void *listener(void *arg) {
    intptr_t v = (intptr_t)arg;
    listen_loop((int)(v / 2), (int)(v % 2));
    return NULL;
}

void *vsremote_server_thread(void *arg) {
    (void)arg;
    log_open();

    pthread_t t;
    if (pthread_create(&t, NULL, vsremote_discovery_thread, NULL) == 0) pthread_detach(t);
    vsremote_start_name_responders();
    static const intptr_t others[] = {VSREMOTE_PORT_X86 * 2, VSREMOTE_PORT * 2 + 1,
                                      VSREMOTE_PORT_X86 * 2 + 1};
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++)
        if (pthread_create(&t, NULL, listener, (void *)others[i]) == 0) pthread_detach(t);
    listen_loop(VSREMOTE_PORT, 0);
    return NULL;
}
