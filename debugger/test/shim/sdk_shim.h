// Host test shim for the payload's sdk_shim.h: the system headers dbgcore.c
// and gdbstub.c use, FreeBSD ptrace request numbers, and the PS5 calls they
// make, routed to the fake kernel in ../fake_kernel.c.
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <errno.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/select.h>
#include <sys/socket.h>

// FreeBSD sys/ptrace.h
#define PT_CONTINUE     7
#define PT_KILL         8
#define PT_STEP         9
#define PT_ATTACH       10
#define PT_DETACH       11
#define PT_LWPINFO      13
#define PT_GETNUMLWPS   14
#define PT_GETLWPLIST   15
#define PT_CLEARSTEP    16
#define PT_SUSPEND      18
#define PT_RESUME       19
#define PT_GETREGS      33
#define PT_SETREGS      34
#define PT_GETFPREGS    35
#define PT_GETDBREGS    37
#define PT_SETDBREGS    38

#define KERNEL_ADDRESS_ALLPROC     0
#define KERNEL_OFFSET_PROC_P_PID   0xBC

// The process calls the payload makes, faked.
#define wait4        fake_wait4
#define kill         fake_kill
#define getpid       fake_getpid
#define gettimeofday fake_gettimeofday
int fake_wait4(int pid, int *status, int options, void *rusage);
int fake_kill(int pid, int sig);
int fake_getpid(void);
int fake_gettimeofday(struct timeval *tv, void *tz);

int  sceKernelUsleep(unsigned int usec);
unsigned int sceKernelSleep(unsigned int sec);
int  scePthreadMutexLock(void **mtx);
int  scePthreadMutexUnlock(void **mtx);

// Sockets: real host file descriptors (tests use a socketpair).
int  sceNetSocket(const char *name, int family, int type, int protocol);
int  sceNetSocketClose(int fd);
int  sceNetBind(int fd, void *addr, int addrlen);
int  sceNetListen(int fd, int backlog);
int  sceNetAccept(int fd, void *addr, void *addrlen);
int  sceNetSend(int fd, const void *buf, size_t len, int flags);
int  sceNetRecv(int fd, void *buf, size_t len, int flags);
int  sceNetSetsockopt(int fd, int level, int optname, const void *optval, int optlen);
unsigned short sceNetHtons(unsigned short v);
int *sceNetErrnoLoc(void);
