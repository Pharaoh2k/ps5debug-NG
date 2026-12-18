#pragma once
#include <stdint.h>
enum { DEBUG_PHASE_DETACHED = 0 };
extern volatile uint32_t g_debug_phase;
extern volatile int32_t  g_gdbstub_pid;
