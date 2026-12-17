// SPDX-License-Identifier: GPL-3.0-only

#pragma once

#define GDBSTUB_PORT 9256

void *gdbstub_server_thread(void *arg);
