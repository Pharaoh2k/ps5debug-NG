#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
int32_t  kernel_copyout_fast(intptr_t kaddr, void *udaddr, size_t len);
intptr_t kernel_get_proc_fast(pid_t pid);
