#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
struct elev_state {
    unsigned long saved_authid;
    uint8_t       saved_caps[16];
    int           valid;
    int           locked;
};
long ptrace_raw (int op, int pid, void *addr, int data);
long ptrace_elev(int op, int pid, void *addr, int data);
int  elev_save_and_set(struct elev_state *st);
void elev_restore     (struct elev_state *st);
int  proc_read_mem_status(uint32_t pid, uint64_t addr, uint64_t len, void *buf);
int  proc_write_mem(uint32_t pid, uint64_t addr, uint64_t len, const void *buf);
