<p align="center">
  <img src=".github/assets/ps5debug-ng.svg" alt="ps5debug-NG - PlayStation 5 Debugger Payload" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Pharaoh2k/ps5debug-NG/releases/latest"><img src="https://img.shields.io/github/v/release/Pharaoh2k/ps5debug-NG?style=for-the-badge&color=38bdf8&labelColor=0b1529" alt="Latest release"></a>
  <a href="#supported-firmwares"><img src="https://img.shields.io/badge/PS5_FW-3.00_to_14.42-60a5fa?style=for-the-badge&labelColor=0b1529" alt="Supported PS5 firmware 3.00 to 14.42"></a>
  <a href="PROTOCOL.md"><img src="https://img.shields.io/badge/Protocol-69_Commands-818cf8?style=for-the-badge&labelColor=0b1529" alt="69 wire protocol commands"></a>
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/License-GPL--3.0-34d399?style=for-the-badge&labelColor=0b1529" alt="GPL-3.0 license"></a>
  <a href="https://discord.gg/7bjtgZf4PY"><img src="https://img.shields.io/badge/Discord-Team_Reaper-5865F2?style=for-the-badge&logo=discord&logoColor=white&labelColor=0b1529" alt="Team Reaper Discord"></a>
</p>

<p align="center">
  <strong>In-SceShellCore debugger payload for jailbroken PlayStation 5 consoles.</strong><br>
  Wire-compatible with <code>ps5debug 1.0b5</code>, extended with AVX2 Turbo Scan, on-console Zydis &amp; Keystone, Rest Mode survival, and offline support.
</p>

<p align="center">
  <a href="https://github.com/Pharaoh2k/ps5debug-NG/releases/latest"><strong>Download</strong></a> &nbsp;/&nbsp;
  <a href="#quick-start">Quick Start</a> &nbsp;/&nbsp;
  <a href="#supported-firmwares">Firmwares</a> &nbsp;/&nbsp;
  <a href="#features">Features</a> &nbsp;/&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;/&nbsp;
  <a href="#network-protocol">Protocol</a> &nbsp;/&nbsp;
  <a href="#building-from-source">Build</a> &nbsp;/&nbsp;
  <a href="https://github.com/Pharaoh2k/ps4debug-NG">PS4 Version</a> &nbsp;/&nbsp;
  <a href="https://github.com/Pharaoh2k/ps5debug-NG/issues/new/choose">Report an Issue</a>
</p>

---

**ps5debug-NG** is a high-performance debugger payload for jailbroken PlayStation 5 consoles. It injects a resident TCP wire-protocol command server inside `SceShellCore`, enabling remote and on-console clients to inspect and modify running processes, debug live threads, scan memory at DRAM bandwidth, disassemble or assemble x86-64 code on-console, and access kernel memory.

Inspired by Ctn's `ps5debug 1.0b5` and fully wire-compatible with existing clients. Looking for the PlayStation 4 edition? See **[ps4debug-NG](https://github.com/Pharaoh2k/ps4debug-NG)**.

## At a Glance

| Capability | Summary |
| :--- | :--- |
| **Firmware Coverage** | Dedicated kernel patches across **3.00 to 14.42** (`3.xx` through `14.xx`), with automatic FW 14.xx retail NPT XO protection guards. |
| **Memory & Process Control** | Streamed R/W with readback-verified writes, VM map listing, foreground app resolution (`0xBDDD0006`), server-side RBP stack walk, and 16 MB per-PID allocation arena. |
| **Userland Debugger** | `SceShellCore`-origin `PT_ATTACH`, 30 software breakpoints, 4 hardware / page-guard watchpoints, thread stepping, GPR/FPU/YMM/FS/GS registers, and dedicated async interrupt channel (`:755`). |
| **AVX2 Turbo Scan** | Opt-in capability-gated scanning engine (`0xBDAACC10`-`0xBDAACC17`) with 256-bit SIMD compare, server-resident survivors, unknown-value snapshots, multi-segment support, and page-table aliasing. |
| **On-Console Reversing** | Built-in **Zydis** x86-64 disassembler + RIP-relative xref extraction and built-in **Keystone** LLVM-MC assembler (`0xBDAA0024`), plus RPC calls and ELF injection. |
| **Offline & Rest Mode Ready** | Listens immediately on `127.0.0.1:744` without waiting for LAN, survives Rest Mode (S3 suspend/resume) without reloading, and streams kernel logs on TCP `:3232`. |

---

## Quick Start

1. **Download** `ps5debug-NG.elf` from the [latest release](https://github.com/Pharaoh2k/ps5debug-NG/releases/latest).
2. **Send the payload** using a compatible `umtx`-based ELF loader (such as `elfldr`).
3. **Wait for the system notification** confirming TCP port `744` is listening:

```text
ps5debug-NG v1.3.5 [<build fingerprint>] loaded!
Firmware: 9.00
By Pharaoh2k
```

4. **Connect your client** to `<PS5_IP>:744` (or `127.0.0.1:744` for on-console clients), or auto-discover the console via UDP broadcast on port `1010` (`0xFFFFAAAA`).

> [!TIP]
> **Offline & Rest Mode behavior:** The server starts without waiting for a LAN IP and **survives Rest Mode (suspend/resume)** without needing to be reloaded. Connected clients see a clean disconnect on port `744` when entering Rest Mode and can simply reconnect after wake. On a failed startup or wake transition, the server retries automatically after two seconds.

---

## Supported Firmwares

The kernel `kpatch` routine in [installer/source/main.c](installer/source/main.c) recognizes every point release below. Unsupported firmwares log `port_outer: kpatch SKIP - unsupported FW magic 0x...` to `klog` and abort cleanly. Clients can query the running firmware via `CMD_FW_VERSION`, which returns a decimal `uint16_t` (for example, `900` for `9.00` or `1240` for `12.40`).

| Family | Point Releases Recognized | Status |
| :--- | :--- | :--- |
| **3.xx** | `3.00`, `3.10`, `3.20`, `3.21` | Fully Verified |
| **4.xx** | `4.00`, `4.02`, `4.03`, `4.50`, `4.51` | Fully Verified |
| **5.xx** | `5.00`, `5.02`, `5.10`, `5.50` | Fully Verified |
| **6.xx** | `6.00`, `6.02`, `6.50` | Fully Verified |
| **7.xx** | `7.00`, `7.01`, `7.01.01`, `7.20`, `7.40`, `7.60`, `7.61` | Fully Verified |
| **8.xx** | `8.00`, `8.20`, `8.40`, `8.60` | Fully Verified |
| **9.xx** | `9.00`, `9.05`, `9.20`, `9.40`, `9.60` | Fully Verified |
| **10.xx** | `10.00`, `10.01`, `10.20`, `10.40`, `10.60` | Fully Verified |
| **11.xx** | `11.00`, `11.20`, `11.40`, `11.60` | Fully Verified |
| **12.xx** | `12.00`, `12.02`, `12.20`, `12.40`, `12.60`, `12.70` | Fully Verified |
| **13.xx** | `13.00`, `13.20`, `13.40`, `13.42`, `13.60` | Fully Verified |
| **14.xx** | `14.00`, `14.10`, `14.20`, `14.22`, `14.23`, `14.40`, `14.42` | Verified on `14.40` (SW BPs + SW/page-guard WPs) |

> [!NOTE]
> **FW 14.xx retail PS5 games (NPT XO):** On FW 14.xx (and expanded to all eligible retail PS5 titles on FW 14.42), Sony's hypervisor enforces execute-only (NPT XO) protection on retail PS5 `.text`. `ps5debug-NG` automatically detects locked `.text`, keeps it at `prot = 4`, and guards scans, DMAP reads/writes, and `int3` breakpoints so the console will not reboot. Data scanning and `WRONLY`/`RDWR` data watchpoints work normally; for live disassembly, `int3` breakpoints, and `.text` patching on FW 14.xx, run a PS5 FSELF backup with `kstuff-ng` (`NOXO=1`) or a PS4 title.

---

## Features

### Core Subsystems

| Subsystem | Highlights |
| :--- | :--- |
| **Process & Memory** | Process enumeration, streamed R/W, readback-verified writes (DMAP & mdbg, plus FW 10.01 low-byte `0xFF` preserve-and-shift), VM maps, metadata, foreground app (`0xBDDD0006` via `sceKernelGetAppInfo()` + `param.json`/`param.sfo`), server-side RBP stack walk (`CMD_PROC_READ_STACK`, up to 64 frames + 200 B code windows), `mprotect`, and a server-side 16 MB per-PID allocation arena (toggleable via `0xBDAACC24`). |
| **Live Debugger** | Single-target `CMD_DEBUG_ATTACH` with async interrupt channel (`:755`), 30 transparent `0xCC` software breakpoints, 4 hardware watchpoints (DR0-DR3, R/W/RW, 1/2/4/8 B), thread list/suspend/resume/single-step, full GPR + FPU/YMM (AVX) + debug registers + FS/GS TLS base pointers, and whole-process continue/stop/halt. |
| **Code Execution & Kernel** | `CMD_PROC_CALL` (up to 6 SysV ABI args + `rax` return via `sys_proc_cmd`), ELF loading (`CMD_PROC_ELF`, `CMD_PROC_ELF_RPC`), kernel base lookup, and arbitrary kernel read/write. (`CMD_PROC_INTALL` / `0xBDAA0005` is currently a stub returning handle `0`.) |
| **Zydis & Keystone** | Built-in `-O3 -DNDEBUG` Zydis disassembler (`CMD_PROC_DISASM_REGION`, `CMD_PROC_EXTRACT_CODE_XREFS`, `CMD_PROC_FIND_XREFS_TO`) and embedded ~4 MB static x86-64 Keystone LLVM-MC assembler (`0xBDAA0024`, Intel/AT&T/NASM/MASM/GAS syntax, pure userspace with no attach or auth required). |
| **Memory Scanning** | Single-pass value scan (`CMD_PROC_SCAN`, 12 types x 13 compare modes), iterative scan trio (`SCAN_START`/`SCAN_COUNT`/`SCAN_GET`, auth-gated), single/multi-pattern wildcard AOB scans (`CMD_PROC_SCAN_AOB`, `CMD_PROC_SCAN_AOB_MULTI`), and the additive **Turbo Scan** family (`0xBDAACC10`-`0xBDAACC17`). |
| **System & Diagnostics** | UTF-8 on-screen notifications, kernel console print, console reboot, TCP `:3232` klog forwarder (survives Rest Mode), UDP `:1010` LAN discovery (`0xFFFFAAAA`), and non-blocking `TCP_NODELAY`/`SO_KEEPALIVE` socket loop. |

<details>
<summary><strong>Deep Dive: Turbo Scan Engine (v1.3+, capability-gated)</strong></summary>

The Turbo Scan family (`CMD_PROC_TURBOSCAN_*`, `0xBDAACC10`-`0xBDAACC17`) runs alongside the unchanged legacy and iterative scanners. Clients probe `CMD_PROC_TURBOSCAN_CAPS` (no auth required) and fall back cleanly when absent. All other `TURBOSCAN_*` commands require a prior `CMD_PROC_AUTH` handshake.

- **AVX2 SIMD Comparator (`TSE_SIMD_COMPARE`):** Typed 256-bit exact-match inner loop delivering ~25-32x the per-element throughput of the legacy scanner.
- **Server-Resident Survivors (`TSE_SERVER_RESIDENT`):** Keeps the survivor set in a per-connection server buffer across rescans, refreshing baselines for "since last scan" deltas and serving values on demand via `CMD_PROC_TURBOSCAN_GET`.
- **Unknown-Initial-Value Snapshots (`TSE_SNAPSHOT`):** Server-side snapshots in RAM or spilled to NVMe/USB in 16 MiB chunks drive increased/decreased/changed narrowing. Drops all-zero slots by default (`TS_SNAPSHOT_INCLUDE_ZEROS` keeps them).
- **Multi-Segment Scans (`TSE_SNAPSHOT_SEGMENTS`):** Covers disjoint module/section selections in one session without reading unmapped gaps (supported for both `TSE_SNAPSHOT` and `TSE_SERVER_RESIDENT`).
- **Snapshot Storage Tuning (`TSE_SNAPSHOT_CONFIG`, `CMD_PROC_TURBOSCAN_CONFIG`):** Configurable RAM spill threshold (default 512 MiB) and spill directory (default `/data`, or faster external mounts such as `/mnt/ext1` or `/mnt/usb0`).
- **Page-Table Aliasing (`TSE_ALIASING`, opt-in):** Maps target physical pages (4K / 2MB / 1GB) into server VA space via guarded PTE writes to scan at DRAM bandwidth (`TS_USE_ALIASING`), automatically falling back to `mdbg` on any guard miss.
- **Parallel Compare (`TSE_PARALLEL_COMPARE`, opt-in):** Splits aliased exact-match streaming scans across worker threads for single-connection clients (`TS_PARALLEL_COMPARE`). Multi-connection clients should parallelize via connections instead of setting this flag.
- **Rescan Aliasing (`TSE_RESCAN_ALIASING`, opt-in):** Uses aliasing for contiguous/gap-bridged `COUNT` rescan windows (~2-3x speedup on dense rescans; single-connection only).
- **Float Policy Offload (`TSE_FLOAT_POLICY`, `TSE_COMPACT_SIMPLE_SNAPSHOT`):** Enforces `TS_FLOAT_SIMPLE` (exponent-distance filtering) and `TS_FLOAT_EXACT` (IEEE equality) server-side across streaming starts, snapshots, and rescans. Simple snapshots store compact survivor records with optional First/Previous values instead of allocating a raw-slot bitmap.
- **Region Classify (`0xBDAACC16`):** Reports every readable region's cache attribute (uncached `PCD` leaf-PTE bit) and measured read throughput so clients can optionally skip slow uncached regions (such as GPU/Garlic).
- **Mid-Flight Cancel (`0xBDAACC17`, v1.3.1+):** Aborts long scans or snapshot builds from a second TCP connection (`snapshot_ok=0`).

</details>

<details>
<summary><strong>Deep Dive: Built-in Keystone Assembler (<code>0xBDAA0024</code>) &amp; Zydis Decoder</strong></summary>

- **Keystone x86-64 (`0xBDAA0024`):** Pure userspace, requires no attached process and no `CMD_PROC_AUTH`.
  - **Request:** `u64 base_addr; u32 ks_opt_syntax;` followed by assembly text (NUL not required). `ks_opt_syntax` defaults to Intel (`1`=Intel, `2`=AT&T, `4`=NASM, `8`=MASM, `0x10`=GAS).
  - **Response:** `CMD_SUCCESS` + `u32 byte_len; u32 insn_count;` + machine bytes, or `CMD_ERROR` + `u32 ks_errno; u32 msg_len;` + human-readable error.
- **Zydis Disassembler:** Compiled in decoder-only amalgamation mode (`ZYAN_NO_LIBC`, `-O3 -DNDEBUG`) exposing:
  - `CMD_PROC_DISASM_REGION` - packed 32-byte-per-instruction stream with control-flow, memory-operand, and RIP-relative metadata.
  - `CMD_PROC_EXTRACT_CODE_XREFS` - streams all resolved RIP-relative operand targets in a region.
  - `CMD_PROC_FIND_XREFS_TO` - filters instructions referencing a specific target address.

</details>

---

## Architecture

<p align="center">
  <img src=".github/assets/ps5debug-ng-arch.svg" alt="ps5debug-NG Two-Component Runtime Architecture" width="100%">
</p>

`ps5debug-NG.elf` is a two-component build:

1. **Installer ELF (`installer/`):** `umtx`-loaded SDK PIE. Locates `SceShellCore`, applies firmware-specific kernel patches (`kpatch`) and syscall-origin setup, and invokes `inject_remote_thread_create` to launch the embedded debugger inside `SceShellCore`.
2. **Debugger ELF (`debugger/`):** Built into `debugger/build/debugger.elf`, embedded as a `.rodata` blob into the installer via `.incbin`, and executed as a resident thread inside `SceShellCore`.

Running inside `SceShellCore` ensures that `PT_ATTACH` on game PIDs appears kernel-side as an SCE-originated debug attach accepted by PS5's AppContext gating (whereas attaching from a standalone process flags and stalls the target game).

---

## Network Protocol

### Ports

| Port | Protocol | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| **`744`** | TCP | Client -> PS5 | Main wire-protocol command server |
| **`755`** | TCP | PS5 -> Client | Asynchronous debug interrupt stream |
| **`3232`** | TCP | PS5 -> Client | Live kernel log (`klog`) forwarder |
| **`1010`** | UDP | Bidirectional | LAN discovery beacon (`0xFFFFAAAA`) |

### Packet Format & Command Coverage

Every command starts with a 12-byte little-endian header:

```c
struct cmd_packet {
    uint32_t magic;      // 0xFFAABBCC
    uint32_t cmd;        // 0xBDAA..., 0xBDBB..., 0xBDCC..., 0xBDDD...
    uint32_t datalen;    // length of request body that follows
};
```

> [!IMPORTANT]
> **Status word bit-pair swap:** On PS5, status `uint32_t` values are transmitted with adjacent even/odd bit pairs swapped (`net_send_int32`). Clients must either un-swap incoming status words before comparing against server constants (`CMD_SUCCESS = 0x40000000`) or compare raw words against pre-swapped values (`CMD_SUCCESS = 0x80000000`). Subsequent payload bytes are raw. Info/version commands reply directly without a leading status word.

| Namespace | Count | Representative Commands |
| :--- | :---: | :--- |
| **Info / Ping** | 5 | `VERSION`, `FW_VERSION`, `BRANDING`, `PLATFORM_ID`, `NOP` |
| **Process** | 35 | `READ`, `WRITE`, `MAPS`, `CALL`, `SCAN_*`, `TURBOSCAN_*`, `DISASM_*`, `0xBDAA0024` |
| **Debug** | 20 | `ATTACH`, `SET_BREAKPOINT`, `GETREGS`, `GET_FSGS_BASE`, `STEP`, `CONTINUE` |
| **Kernel R/W** | 3 | `KERN_BASE`, `KERN_READ`, `KERN_WRITE` |
| **Console** | 6 | `NOTIFY`, `PRINT`, `REBOOT`, `INFO`, `END`, `FOREGROUND_APP` |
| **Total** | **69** | Full spec with packet layouts & `file:line` citations in **[PROTOCOL.md](PROTOCOL.md)** |

<details>
<summary><strong>Minimal Python Client Example (<code>CMD_BRANDING</code>)</strong></summary>

```python
import socket, struct

PACKET_MAGIC = 0xFFAABBCC
CMD_BRANDING = 0xBD000501

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf.extend(chunk)
    return bytes(buf)

s = socket.create_connection(("<PS5_IP>", 744))
s.sendall(struct.pack("<III", PACKET_MAGIC, CMD_BRANDING, 0))
(length,) = struct.unpack("<I", recv_exact(s, 4))
brand, _, cap = recv_exact(s, length).partition(b"\x00")
print("server branding:", brand.decode(), "capability:", cap.decode())
```

</details>

---

## Building from Source

Release builds require **Ubuntu 22.04** and **Clang/LLD 18.1.8** (verified automatically by `build.sh`):

```sh
sudo apt install bash clang-18 lld-18
./build.sh
```

`./build.sh` compiles the vendored SDK on first run (cached), rebuilds both `debugger/` and `installer/` with dead-code stripping (`-ffunction-sections -fdata-sections -Wl,--gc-sections`), embeds a 16-hex source/config fingerprint in the branding string, and outputs **`ps5debug-NG.elf`** in the repository root.

<details>
<summary><strong>Diagnostic Write Builds, Source Layout &amp; SDK Pin</strong></summary>

### Forced-Path Diagnostic Builds

Isolate a specific write engine when debugging write failures (`WRITE_PATH=0` is the default automatic policy; stock builds log failures only):

```sh
WRITE_DIAG=1 WRITE_PATH=1 ./build.sh  # DMAP only
WRITE_DIAG=1 WRITE_PATH=2 ./build.sh  # mdbg only
```

`./build.sh clean` is disabled; run `make -C debugger clean` or `make -C installer clean` directly when needed.

### Source Layout

```text
.
├── build.sh                 # one-command full build
├── common/                  # headers + sources shared by both components
│   ├── include/             # protocol.h, sdk_shim.h, net.h, proc.h, ...
│   └── source/
├── debugger/                # in-SceShellCore wire-protocol debugger
│   ├── Makefile  source/  include/
│   └── third_party/         # Zydis (decoder) + Keystone (assembler)
├── installer/               # umtx-loaded SceShellCore installer
│   ├── Makefile  source/
│   └── source/embedded_inner.S   # embeds debugger.elf via .incbin
├── ps5-payload-sdk/         # vendored John Törnblom SDK
└── third_party/             # keystone-0.9.2 full source (for rebuilds)
```

Three source files (`kern_rw_fast.c`, `proc_elf.c`, `proc_remote.c`) and `main.c` intentionally exist in both `debugger/source/` and `installer/source/` to specialize behavior for each component's role.

### SDK Pin

Vendored **[ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) v0.38** (commit `6ae1470fd50c5791e8a8bb728627e657e36eb55a`, dated 2026-04-02). To upgrade, replace the vendored source while preserving symlinks, clean generated products, and rebuild:

```sh
make -C debugger clean
make -C installer clean
rm -rf ps5-payload-sdk/install
./build.sh
```

</details>

---

## Credits

| Contributor / Project | Contribution |
| :--- | :--- |
| **Pharaoh2k** | Author and maintainer |
| **OSR** (OpenSourcereR) | Original author |
| **jogolden** | Original public `ps4debug` and wire-protocol foundation |
| **Ctn & SiSTRo** | `ps5debug` authors (wire-compatibility target) |
| **DeathRGH** | Frame4 author and inspiration |
| **John Törnblom** | `ps5-payload-sdk` vendored SDK and toolchain |
| **EchoStretch, Sonic-Iso** | Contributions and testing |
| **Zydis & Keystone** | Unmodified MIT-licensed x86-64 disassembler and LLVM-MC assembler |

---

## License

Licensed under the **GNU General Public License v3.0** - see [LICENSE.txt](LICENSE.txt) for full terms. You may use, study, modify, and redistribute this software freely; if you distribute a modified binary, you must make the complete corresponding source code available under GPL-3.0. Provided without warranty of any kind.
