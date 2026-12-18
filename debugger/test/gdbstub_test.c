// SPDX-License-Identifier: GPL-3.0-only
//
// The real gdbstub.c (with the real dbgcore.c and the fake kernel) driven
// over a host socketpair: packet parsing edge cases and socket I/O.  Each
// check prints PASS or FAIL; the exit status is the number of failures.
// Packets are handed to the dispatcher in buffers of their exact size, so
// AddressSanitizer reports any read past them.

#include "../source/gdbstub.c"
#include "fake_kernel.h"

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static int sv[2];               // sv[0]: the stub's end, sv[1]: "GDB"

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) failures++;
}

// Everything the stub sent so far (non-blocking), NUL-terminated.
static int drain(char *out, int max) {
    int n = 0;
    for (;;) {
        int r = (int)recv(sv[1], out + n, (size_t)(max - 1 - n), MSG_DONTWAIT);
        if (r <= 0) break;
        n += r;
    }
    out[n] = '\0';
    return n;
}

static int dispatch(const char *text) {
    size_t n = strlen(text);
    char *pkt = (char *)malloc(n + 1);      // exact size
    memcpy(pkt, text, n + 1);
    int rc = gdb_dispatch(sv[0], pkt, (int)n);
    free(pkt);
    return rc;
}

static void fresh_attached(void) {
    dbg_reset();
    fk_reset(3);
    gdb_noack_mode = 1;
    gdb_cur_thread = 0;
    dbg_attach(DBG_OWNER_GDB, FK_PID);
    gdb_cur_thread = dbg_first_thread();
    char junk[256];
    drain(junk, sizeof(junk));
}

static void t_short_packets(void) {
    fresh_attached();
    char out[256];
    dispatch("H");
    drain(out, sizeof(out));
    check(1, "short H: no read past the packet");
    dispatch("vCont;");
    drain(out, sizeof(out));
    check(1, "short vCont;: no read past the packet");
    dispatch("vCont");
    drain(out, sizeof(out));
    check(1, "short vCont: no read past the packet");
    dbg_detach();
}

static void t_thread_minus_one(void) {
    fresh_attached();
    char out[256];
    dispatch("Hg65");                       // select thread 0x65 (101)
    dispatch("Hc-1");                       // continue: all threads
    drain(out, sizeof(out));
    check(gdb_cur_thread == 0x65, "Hc-1 keeps the selected thread");
    dispatch("Hg-1");
    check(gdb_cur_thread == 0x65, "Hg-1 keeps the selected thread");
    dbg_detach();
}

static void t_vcont_others(void) {
    fresh_attached();
    char out[512];
    int before = fk.n_suspend;
    dispatch("vCont;s:65;c:-1");            // step 0x65, the others continue
    drain(out, sizeof(out));
    check(fk.n_suspend == before && fk_rip(0x65) != 0,
          "vCont;s:tid;c:-1: the other threads run during the step");
    before = fk.n_suspend;
    dispatch("vCont;s:65");                 // step 0x65 alone
    drain(out, sizeof(out));
    check(fk.n_suspend > before, "vCont;s:tid: the other threads stay stopped");

    // The thread id is the step action's own, not one from a later action.
    uint64_t r65 = fk_rip(0x65), r66 = fk_rip(0x66);
    dispatch("vCont;s:65;c:p4d.66");
    drain(out, sizeof(out));
    check(fk_rip(0x65) == r65 + 1 && fk_rip(0x66) == r66,
          "vCont: a later action's p<pid>.<tid> does not pick the stepped thread");
    dbg_detach();
}

static void t_stray_interrupt(void) {
    fresh_attached();
    char out[256];
    dispatch("\x03");                       // ^C arriving after the stop was reported
    int n = drain(out, sizeof(out));
    check(n == 0, "^C while stopped: no extra stop reply");
    dbg_detach();
}

static void t_eintr(void) {
    fresh_attached();
    char buf[64];
    send(sv[1], "$?#3f", 5, 0);
    fk.eintr_recv = 1;
    int len = gdb_recv_packet(sv[0], buf, sizeof(buf));
    check(len == 1 && buf[0] == '?', "recv: EINTR is retried, not a disconnect");
    fk.eintr_send = 1;
    int rc = gdb_send_packet(sv[0], "OK");
    char out[64];
    drain(out, sizeof(out));
    check(rc == 0 && !strcmp(out, "$OK#9a"), "send: EINTR is retried, not a disconnect");
    dbg_detach();
}

// A vAttach that fails leaves no session behind for GDB; the next vAttach
// finishes the backed-out attach first.
static void t_failed_attach(void) {
    dbg_reset();
    fk_reset(3);
    gdb_noack_mode = 1;
    fk.attach_stop_sig = 0;
    fk.ignore_sigstop = 1;             // never stops
    char out[256];
    dispatch("vAttach;4d");
    drain(out, sizeof(out));
    check(strstr(out, "$E02") != NULL && !gdb_attached(), "vAttach that fails: E02, not attached");
    dispatch("?");
    drain(out, sizeof(out));
    check(strstr(out, "$W00") != NULL, "... ? then reports no process");
    fk.ignore_sigstop = 0;
    fk.attach_stop_sig = FK_SIGSTOP;
    dispatch("vAttach;4d");
    drain(out, sizeof(out));
    check(out[0] == '$' && out[1] == 'T' && gdb_attached() && fk.n_detach == 1,
          "... a second vAttach detaches the first attempt, then attaches");
    dbg_detach();
}

// A connection that ends while its detach fails gives the session up; a
// new connection starts unattached and its vAttach retries the detach.
static void t_teardown_failed_detach(void) {
    fresh_attached();
    fk.detach_fail = 1;
    int pair[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    close(pair[1]);                    // GDB went away
    gdb_handle_connection(pair[0]);
    close(pair[0]);
    check(fk.traced && dbg_attached() && dbg_owner() == DBG_OWNER_NONE,
          "teardown, detach fails: still claimed, no owner");
    fk.detach_fail = 0;
    char out[256];
    gdb_noack_mode = 1;
    dispatch("?");
    drain(out, sizeof(out));
    check(strstr(out, "$W00") != NULL, "... a new connection is not attached");
    dispatch("vAttach;4d");
    drain(out, sizeof(out));
    check(out[0] == '$' && out[1] == 'T' && gdb_attached() && fk.n_detach == 1,
          "... and its vAttach finishes the detach, then attaches");
    dbg_detach();
}

// Replies are sent after dbg_lock is released: a stalled client must not
// hold it.
static void t_send_unlocked(void) {
    fresh_attached();
    fk.sends_locked = 0;
    char pkt1[] = "?", pkt2[] = "m400100,40", pkt3[] = "qfThreadInfo";
    gdb_handle_packet(sv[0], pkt1, 1);
    gdb_handle_packet(sv[0], pkt2, (int)strlen(pkt2));
    gdb_handle_packet(sv[0], pkt3, (int)strlen(pkt3));
    char out[1024];
    int n = drain(out, sizeof(out));
    check(n > 0 && fk.sends_locked == 0 && fk.lock_depth == 0,
          "replies are sent with dbg_lock released");
    char pkt4[] = "vCont;c";
    struct fk_event e = {FK_EV_STOP, FK_SIGTRAP, 100, 1, FK_TRAP_BRKPT, 0, 0, fk.now + 20000};
    fk.ev[fk.nev++] = e;
    gdb_handle_packet(sv[0], pkt4, (int)strlen(pkt4));
    n = drain(out, sizeof(out));
    check(n > 0 && out[0] == '$' && fk.sends_locked == 0,
          "the stop reply after a continue too");
    dbg_detach();
}

// The connection's descriptor can be above FD_SETSIZE: the wait for a
// running target must still watch it.
static void t_high_fd(void) {
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    if (rl.rlim_cur < 1600 && rl.rlim_max >= 1600) {
        rl.rlim_cur = 1600;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    int hi = dup2(sv[0], 1500);
    if (hi != 1500) { check(0, "high fd: could not get descriptor 1500"); return; }
    fresh_attached();
    struct fk_event e = {FK_EV_STOP, FK_SIGTRAP, 100, 1, FK_TRAP_BRKPT, 0, 0, fk.now + 20000};
    fk.ev[fk.nev++] = e;                    // a stop 20 ms in
    int rc = gdb_resume_and_wait(hi, 0, 0, 0, 0);
    char out[256];
    drain(out, sizeof(out));
    check(rc == 0 && out[0] == '$', "high fd: the wait for a stop works above FD_SETSIZE");
    close(hi);
    dbg_detach();
}

static const struct { const char *name; void (*fn)(void); } tests[] = {
    {"short", t_short_packets}, {"minus1", t_thread_minus_one}, {"vcont", t_vcont_others},
    {"interrupt", t_stray_interrupt}, {"eintr", t_eintr}, {"highfd", t_high_fd},
    {"failedattach", t_failed_attach}, {"teardown", t_teardown_failed_detach},
    {"unlocked", t_send_unlocked},
};

// No arguments: every test; else the named ones.
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 2;
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int run = argc < 2;
        for (int a = 1; a < argc; a++) run |= !strcmp(argv[a], tests[i].name);
        if (run) tests[i].fn();
    }
    printf("%s (%d failed)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
