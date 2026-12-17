// SPDX-License-Identifier: GPL-3.0-only
//
// The C VS server on the host, against the fake target: live protocol runs
// without a console.  VS (on Windows) attaches to localhost:<port> through
// WSL's localhost forwarding.
//
//   vsremote_host [port] [--log FILE]
//     port        default 4128
//     --log FILE  log file, every envelope as a hexlog line (see README.md);
//                 default vsremote_c.log

#define _POSIX_C_SOURCE 200809L

#include "../session.h"
#include "fake_target.h"
#include "host_sys.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct { int fd, wake_r, wake_w; } sock_io;

static long s_recv(void *ctx, void *buf, size_t n) {
    long r;
    do r = recv(((sock_io *)ctx)->fd, buf, n, 0); while (r < 0 && errno == EINTR);
    return r;
}

static long s_send(void *ctx, const void *buf, size_t n) {
    long r;
    do r = send(((sock_io *)ctx)->fd, buf, n, MSG_NOSIGNAL); while (r < 0 && errno == EINTR);
    return r;
}

static int s_wait(void *ctx, int timeout_ms) {
    sock_io *io = (sock_io *)ctx;
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(io->fd, &rf);
    FD_SET(io->wake_r, &rf);
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    int maxfd = io->fd > io->wake_r ? io->fd : io->wake_r;
    if (select(maxfd + 1, &rf, NULL, NULL, &tv) <= 0) return 0;
    if (FD_ISSET(io->wake_r, &rf)) {
        char tmp[64];
        if (read(io->wake_r, tmp, sizeof(tmp)) < 0) { /* drained */ }
    }
    return FD_ISSET(io->fd, &rf);
}

static void wake(void *ctx) {
    char b = '!';
    if (write(((sock_io *)ctx)->wake_w, &b, 1) < 0) { /* the loop polls anyway */ }
}

int main(int argc, char **argv) {
    int port = 4128;
    const char *logpath = "vsremote_c.log";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--log") && i + 1 < argc) logpath = argv[++i];
        else port = atoi(argv[i]);
    }
    signal(SIGPIPE, SIG_IGN);
    FILE *logf = fopen(logpath, "w");
    if (!logf) { perror(logpath); return 1; }
    vr_log_file = logf;

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) || listen(srv, 2)) { perror("bind/listen"); return 1; }
    printf("vsremote (C, fake target) listening on port %d; log: %s\n", port, logpath);
    fflush(stdout);

    for (int conn_id = 1;; conn_id++) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(srv, (struct sockaddr *)&peer, &plen);
        if (fd < 0) continue;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int pipefd[2];
        if (pipe(pipefd)) { close(fd); continue; }
        printf("[CONN] %d from %s\n", conn_id, inet_ntoa(peer.sin_addr));
        fflush(stdout);
        vr_log("[CONN] New connection from %s:%d", inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));

        sock_io sio = {fd, pipefd[0], pipefd[1]};
        vr_io io = {&sio, s_recv, s_send, s_wait};
        fake_target ft;
        fake_target_init(&ft);
        ft.base.on_event = wake;
        ft.base.on_event_ctx = &sio;
        vr_session *s = (vr_session *)calloc(1, sizeof(vr_session));
        vr_session_init(s, &io, &ft.base, conn_id);
        s->log_hex = 1;
        vr_session_run(s);
        vr_session_close(s);
        free(s);
        close(fd);
        close(pipefd[0]);
        close(pipefd[1]);
        printf("[CONN] %d closed\n", conn_id);
        fflush(stdout);
    }
}
