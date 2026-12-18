# vsremote: Visual Studio remote debugging for PS5 processes

vsremote implements the wire protocol of Microsoft's remote debugger
(`msvsmon.exe`) inside the ps5debug-NG payload. Visual Studio can then attach
to a process on the console with its ordinary **Attach to Process** dialog,
just as it attaches to a remote Windows machine. No bridge, proxy or
Windows-side component is needed.

Debugging is at the instruction level: PS5 modules ship without symbols, so
VS shows disassembly, registers, memory and call stacks, not source code.

## Status

Working on a PS5 (FW 13.20) with Visual Studio 2026: everything listed under
Features was tested against a running game (Astro's Playroom).

| Part | Tests |
|---|---|
| Protocol engine: framing, binary XML codec, session, ~70 operations | Host: five real msvsmon sessions re-encode byte-identically and replay without errors. |
| Shared debug core (`../dbgcore.c`), also used by the GDB stub | Console: breakpoints, watchpoints, stepping, interrupt races, detach. |
| PS5 backend and server thread | Console, with VS 2026. |
| DWARF call stacks and function names | Host: all 48 threads of a running game, recorded on the console, give the same frames, frame registers and names as the reference walk. |

## Using it

1. vsremote is off by default. Build ps5debug-NG with it enabled
   (`VSREMOTE=1 ./build.sh`, or `make -C debugger VSREMOTE=1`) and load it on
   the console as usual. The VS server listens on **port 4026**, the default
   port of VS 2026's remote debugger.
2. In Visual Studio: **Debug > Attach to Process**.
   - Connection type: **Remote (Windows - No Authentication)**.
   - Connection target: `<ps5-ip>:4026`, or click **Find…**: the console is
     listed under **Auto Detected** as **PS5-ps5debug-NG**.
3. Pick a process and click **Attach**. SceShellCore is not listed: the
   payload runs inside it, so stopping it would stop the debugger too.
4. Recommended: **Tools > Options > Debugging > General > Show disassembly if
   source is not available**. Otherwise VS asks for a missing PDB on every
   frame.

**Function names (optional).** PS5 libraries export functions by NID, an
11-character hash of the name. Copy a `nids.csv` (a CSV with a header line
and at least `nid` and `name` columns) to `/data/ps5debug-ng/nids.csv` on the
console, and call stacks show `libkernel.sprx!sceKernelUsleep+0x4b`. Without
the file, exports show their raw NID instead. vsremote does not ship a NID
database. The file is read once per attach, when VS first asks for a name,
keeping only the NIDs the process exports: a 26 MB database (200,000 names)
takes about 60 ms on the console.

**Network.** What the payload listens on for VS:

| Port | What |
|---|---|
| TCP 4026 | the debugger (msvsmon's port), IPv4 and IPv6 |
| TCP 4025 | the same, on msvsmon's 32-bit helper port, which VS also contacts |
| UDP 3702 | WS-Discovery: answers VS's probes, so **Find…** lists the console |
| UDP 5353, 5355 | mDNS and LLMNR (IPv4 and IPv6): answers lookups of the name `PS5-ps5debug-NG` with the console's IPv4 and IPv6 link-local addresses |

VS looks the name up again every few seconds while the process list is
open, so the answers must be complete (A and AAAA): with only an IPv4 answer,
Windows waits about three seconds for IPv6 every time. Once the name
resolves to both, VS usually connects over IPv6 link-local.

**Security.** Like msvsmon in No Authentication mode, the server accepts any
client that can reach these ports. Only run it on a network you trust.

## Features

### Processes and attach
- Process list with names; attach and detach.
- Detach leaves nothing behind that could crash the target. Breakpoint bytes
  are restored, debug registers and single-step flags are cleared, and traps
  already queued on other threads are drained before `PT_DETACH`. The app is
  then resumed so the system doesn't leave it suspended.
- **Terminate** detaches instead of killing the process: a stray click must
  not end a game.
- If VS disconnects, the target is detached, never left stopped.
- One debug session at a time, payload-wide. The native debugger (port 744),
  the GDB stub (port 9256) and vsremote refuse to attach while another of
  them holds a process.

### Inspecting a stopped process
- **Modules:** every loaded module (`eboot.bin`, the `.sprx` libraries) with
  base and size, from the kernel's dynlib list.
- **Threads:** all threads with their kernel names (e.g. "Draw Geometry",
  "SceSndzRenderThread").
- **Call stacks:** Call Stack and Parallel Stacks for every thread.
  - Unwinding uses the modules' DWARF CFI (`.eh_frame`), so it works through
    functions without frame pointers.
  - It falls back to frame-pointer walking where no unwind data covers an
    address.
- **Frame names:**
  - exported functions by name (with `nids.csv`) or raw NID;
  - other functions as `sub_<offset>+0x..`, from the unwind tables' function
    starts;
  - system-call wrappers as `syscall:<name>`, e.g. `syscall:_umtx_op`.
- **Registers:** general purpose, segments, RFLAGS, x87 (ST0-7, control,
  status, tag), MMX, SSE (XMM0-15, MXCSR) and AVX (YMM0-15), plus fs/gs base.
  Caller frames get their unwound RIP, RSP, RBP, RBX and R12-R15.
- **Memory and disassembly:** Memory, Disassembly and Watch windows read the
  target. Our own software breakpoints are invisible in reads.
- **Watch expressions on registers:** VS's expression bytecode
  (`ExecuteQuery`), covering register reads, constants and conversions.

### Changing a stopped process
- **Memory:** edits in the Memory window are written to the target. Writing
  over one of our software breakpoints changes the byte it restores.
- **Registers:** general purpose registers (and their 8/16/32-bit parts), RIP
  and RFLAGS, for the top frame of a thread: in the Registers or Autos window
  (type hex digits, without `0x`), or as an assignment in Watch, e.g.
  `rip = 0x...`.
- **Set Next Statement:** click the target instruction in the Disassembly
  window, then press **Ctrl+Shift+F10**. The Disassembly window's context
  menu item often does nothing, on Windows targets too: it is a VS quirk,
  the request never leaves VS. Editing RIP works as well.
- **Freeze / Thaw** in the Threads window: a frozen thread stays suspended
  through Continue and stepping until thawed; detaching thaws it.

On a thread stopped inside a system call, RAX still holds the call number and
the kernel restarts the call on resume, moving RIP back to the syscall
instruction: changing RAX would make a different call (in testing, the game
hit its own assertion), and a new RIP would be moved too. Such writes are
refused (msvsmon allows them: Windows does not restart the call). To edit
that thread's registers, Step Over (F10) first: the call completes, RAX holds
its result, and the writes are allowed.

### Run control
- **Break All** and **Continue**.
- **Breakpoints** set in the Disassembly window or by address.
  - Hardware execution breakpoints by default: 4 debug registers, no code
    patching, and they work in shared system libraries.
  - Software (int3) breakpoints only inside the game's own code, and only
    once the hardware slots are used up. System library pages are shared
    between processes, so patching them would affect every process.
- **Stepping:** Step Into, Step Over and Step Out, done on the console as
  msvsmon does.
  - Step Over runs a `call` to its return address.
  - Step Out runs to the caller's return address at the right stack depth.
  - A `syscall` instruction is stepped by letting the process run until the
    call returns, so a blocking system call doesn't hang the step.
  - Other threads are held during a single step.
- **Conditions and hit counts** on breakpoints (right-click > Conditions),
  evaluated on the console as msvsmon does: hit count =, >= or a multiple of
  N; conditional expressions "is true" or "when changed" over registers,
  memory reads, comparisons, arithmetic and bit operations (e.g.
  `rax == 0`, `*(int *)rbx > 5`). A breakpoint whose condition is false still
  stops the game briefly at every hit.
- **Tracepoints** (right-click > Actions): a message in the Output window,
  e.g. `{$TID} r13={r13} value={*(int *)(r13 + 0x168)}`, and the game goes
  on. VS formats the message itself; the game stops briefly at every hit, so
  a tracepoint on hot code slows it down. Break All works while they print.
- **Data breakpoints** (Debug > New Breakpoint > Data Breakpoint): hardware
  watchpoints of 1, 2, 4 or 8 bytes, naturally aligned. The target stops on
  the thread that wrote the value, right after the writing instruction.
- **Return values** after Step Out are sent to VS. VS only displays them when
  it has symbols for the function, so with PS5 modules they stay hidden.

### Crashes as exceptions
A crash signal stops VS with its usual "Exception thrown" dialog, under the
Win32 exception VS knows for it, so Exception Settings applies:

| Signal | Shown as |
|---|---|
| SIGSEGV, SIGBUS | 0xC0000005 Access violation, with the faulting address |
| SIGILL | 0xC000001D Illegal instruction |
| SIGFPE | 0xC0000094 Integer division by zero, 0xC0000095 overflow, or the floating-point codes (0xC000008E-0xC0000093) |
| SIGABRT | 0x40000015 Fatal application exit |
| SIGSYS | 0xC000001C Invalid system service |

- Exception Settings apply: "Exception thrown" when the code is set to break
  when thrown (by default only access violations), else "Unhandled
  exception" straight away, since the PS5 cannot tell whether the game
  handles the signal. With neither, the signal goes to the game without
  stopping.
- **Continue** passes the signal to the game, as if no debugger were attached:
  its own handler runs, or the game ends, and VS ends the session with the
  crash's code (e.g. 0xC0000005). After moving RIP the signal is not passed
  on.
- Other signals (SIGUSR1, SIGALRM, SIGPIPE...) are passed to the game
  without stopping. Stop signals (SIGSTOP, SIGTSTP...) are not passed on:
  the stopped game would hang the session.

## Not supported yet

These are things VS offers that vsremote does not implement yet, roughly in
order of usefulness:

| Feature | What it needs |
|---|---|
| **Modules and threads appearing while the target runs.** Today the lists are refreshed at each stop. | Report load/unload and thread create/exit while running, e.g. by polling the kernel lists. |
| **"Unhandled" only when it is.** A crash VS is not set to break on when thrown is reported as unhandled without checking whether the game handles the signal. | Read the game's signal handlers (the kernel's per-process signal actions). |
| **Editing x87, SSE and AVX registers.** | dbgcore can read the FPU state but not write it. |
| **More than 4 breakpoints in system libraries.** | A safe way to patch a single process's view of a shared page. |
| **Saving a dump** (Debug > Save Dump As). | A minidump writer over dbgcore's memory and register access. |
| **Launching a process** (F5 instead of attach). | Starting a title from the payload; out of scope for now. |
| **Symbols and source-level debugging**, and return values after Step Out (VS shows them only with symbols). | VS needs PDBs. PS5 modules carry no debug info, so names come from exports only. |
| **Diagnostic Tools window** (CPU and memory graphs). | Refused on purpose: VS tries to deploy a Windows collector DLL. |
| **Authentication / encryption.** | Only "No Authentication" is supported. |
| **Several processes at once.** | One debug session payload-wide today. |

## How it works

```
Visual Studio ──TCP 4026──> nmf.c        net.tcp framing (preamble, sized envelopes)
                            nbfx.c       binary XML + per-session string dictionaries
                            session.c    requests, callbacks, events, step engine
                            handlers.c   one handler per msvsmon operation
                            target.h     the debug target interface
                              ├─ test/fake_target.c   host tests
                              └─ PS5 backend     dbgcore (../dbgcore.c): ptrace,
                                                 debug registers, kernel walks
```

- **Transport.** WCF `net.tcp`: a short preamble, then sized envelopes.
  Envelopes are SOAP in .NET's binary XML (NBFX). Each direction keeps a
  session dictionary of strings sent once, capped at 2048 bytes of strings.
- **Requests.** VS sends a request holding a *batch* of operations. The reply
  carries one result per operation, either an HRESULT or the operation's
  output.
- **Objects.** Objects VS creates (breakpoints, steppers) arrive in the
  request header's `NewObjects`. Objects the server creates, such as stack
  walk contexts, must be announced in the reply header, or VS ignores them.
- **Events.** Debug events (module loaded, breakpoint hit, step complete) are
  *callbacks*: requests from the server to VS. While waiting for VS's reply,
  the server keeps serving the nested requests VS makes in the meantime.

The writer reproduces msvsmon's encoding choices (dictionary order, value
record types, chunking) byte for byte. `test/roundtrip` checks that against
real captures.

## Development

### Host tests

```
cd test && make check                   # every test that needs no captures
./roundtrip   <capture.hexlog> ...      # decode + re-encode every server message
./replay      <capture.hexlog> ...      # replay VS's side of a session
./unwind_test <case.txt> <nids.csv>     # stacks and names vs a recorded case
```

`make check` runs `stackwalk_test`, `limits_test`, and `roundtrip` and
`replay` without captures (their synthetic parts). Exit status 0 means
every check passed.

- **stackwalk_test:** a module and its `.eh_frame_hdr`, CIE and FDE built in
  memory: system call names for any 32-bit number, NID bookkeeping after a
  module unloads, and DWARF arithmetic on hostile values.
- **limits_test:** hostile protocol input, each refused or handled within a
  bound: chunked byte arrays, session string floods, NMF upgrade and envelope
  sizes, messages with too many operations or too large a parse tree, batches
  of reads, nested attach callbacks, more stack walks in one batch than the
  session keeps.
- **roundtrip:** decodes and re-encodes every server-to-VS message of a real
  msvsmon session, which must come out byte-identical. It also decodes every
  VS-to-server message. Without captures it round-trips synthetic envelopes
  covering every value kind; a capture file with no envelopes fails.
- **replay:** feeds VS's recorded half of a session to the session engine on
  the fake target. It checks that:
  - every message decodes;
  - each callback matches one real msvsmon sent;
  - the stack walk conversation, the frames' register layout, and the
    breakpoint, step, async break and return value events all match;
  - memory and register writes, Set Next Statement and Freeze/Thaw reach the
    target, and the exception events match real msvsmon's.

  It always also runs a synthetic session (attach with VS's callback replies
  scripted, a stack walk, a memory read, detach) and the breakpoint condition
  checks; a capture file with no session fails.
- **unwind_test:** replays a case recorded on a console (the memory,
  registers, modules and exports one reference walk read, and the frames and
  names it produced) and must reproduce the frames, frame registers and names.
  Cases contain the game's code pages, so they stay out of the repository.

All tests build with AddressSanitizer and UBSan; any finding, including a
leak, fails the test.

### On the console

Build with `make VSREMOTE=1 VSREMOTE_LOG=1` for a log at
`/data/ps5debug-ng/vsremote.log` (fetch it over FTP); then create the file
`/data/ps5debug-ng/vsremote-hexlog` to also log every envelope as a hexlog
line, so a failing session can be decoded. By default nothing is logged.

### Without a console

`test/vsremote_host [port] [--log FILE]` runs the server on the host against the
fake target (default port 4128). VS on Windows can attach to it through WSL's
localhost forwarding, which makes protocol work possible without a console.

### Captures

The tests take **hexlogs**: one envelope payload per line, `HEX<N <hex>`
(VS to server) or `HEX>N <hex>` (server to VS), where N is the connection
number. `vsremote_host --log` writes this format.

To capture real msvsmon:
1. Run it on Windows with No Authentication on one port.
2. Put a TCP proxy in front of it that strips the NMF framing and logs each
   envelope in this format.
3. Attach VS through the proxy.

Captures contain the capturing user's machine, user and process names, so
keep them out of the repository.

### Platform layer

`vr_sys.h` is the only platform interface: socket I/O through `vr_io`, the
clock, random bytes and logging. `test/host_sys.c` implements it for the
host; the payload implements it with `sceNet` and the kernel clock.
