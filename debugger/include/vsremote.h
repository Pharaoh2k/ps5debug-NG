// SPDX-License-Identifier: GPL-3.0-only
//
// VS remote debugger (msvsmon protocol) server; see source/vsremote/README.md.

#pragma once

#define VSREMOTE_PORT 4026          // VS 2022/2026 remote debugger default

void *vsremote_server_thread(void *arg);
void *vsremote_discovery_thread(void *arg);   // answers VS's WS-Discovery probes
void  vsremote_start_name_responders(void);   // mDNS/LLMNR for the advertised name
