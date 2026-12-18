# Host tests: debug core and GDB stub

The real `dbgcore.c` and `gdbstub.c`, built for the host with
AddressSanitizer and UndefinedBehaviorSanitizer, against a scripted
stand-in for the PS5 kernel (`fake_kernel.c`).

```
make check      # builds and runs dbgcore_test and gdbstub_test
```

Each check prints `PASS` or `FAIL`; a test exits non-zero if any check
fails or a sanitizer reports anything. `gdbstub_test` takes test names
(`short`, `minus1`, `vcont`, `interrupt`, `eintr`, `highfd`,
`failedattach`, `teardown`, `unlocked`) to run a subset.

- **`dbgcore_test`:**
  - attach outcomes: a stop, no stop, a late stop, an exit, another signal first;
  - detach outcomes: normal, no elevation, PT_DETACH refused, the process exiting meanwhile, kill, a target that never stops, an int3 that cannot be restored, threads one past a just-removed int3 with every slot in use. The invariant checked throughout is that the claim on a process is held exactly while it is traced;
  - a disowned session: retried by the next attach (which cannot be re-entered while it waits) and by the janitor;
  - the waits for the target releasing `dbg_lock`;
  - breakpoint and watchpoint bookkeeping: an unmapped breakpoint page, holders per watch register (`Z`/`z` idempotent), refused lengths and alignment;
  - telling a step from an int3 hit;
  - the firmware gate on reading DR6;
  - the export walk's bounds.
- **`gdbstub_test`:** drives the dispatcher over a socketpair:
  - packets in exact-size buffers, so reads past them are caught;
  - `H`/`vCont` thread ids, including `-1` and `p<pid>.<tid>`;
  - a stray `^C` while stopped;
  - `EINTR` on receive and send;
  - a connection descriptor above `FD_SETSIZE`;
  - what GDB sees after a failed `vAttach`, and after a connection ends while its detach fails;
  - replies sent with `dbg_lock` released.

`shim/` replaces the payload headers with host ones. Calls such as
`wait4`, `kill` and `gettimeofday` are redirected to the fake, whose
clock only moves when the code sleeps, so multi-second timeouts run
instantly.

## What the fake assumes about the kernel

These are the assumptions the tests rest on, and what a console run
has to confirm:

- A traced process is running or stopped. `wait4(WNOHANG)` reports each stop or exit once, then the process stays stopped until continued.
- `PT_CONTINUE`/`PT_STEP` fail with `EBUSY` on a running process. `PT_DETACH` needs it stopped.
- `PT_ATTACH` queues a SIGSTOP. Another signal already pending can be reported first, with the SIGSTOP following at the next resume.
- Signals of one kind do not queue twice. A SIGSTOP sent to a process that cannot stop yet stays pending. SIGKILL ends even a stopped process, and its exit status must be collected with `wait4`.
- `PT_LWPINFO` reports the siginfo of a thread's pending stop. `si_code` is `TRAP_BRKPT` (1) for an int3 and `TRAP_TRACE` (2) for any debug exception (single step, debug register). This is what FreeBSD's amd64 `trap()` does. On the PS5, `debug.c`'s `int3_scan_stuck` already relies on it for int3; for steps and debug registers the console run confirms it.
- `g_proc_rw_mutex` is error-checking: a relock by its holder fails with `EDEADLK` (on the console, `0x8002000b`, seen on FW 13.20). Credential elevation takes it unless the caller holds it already.
- On firmware that uses the kernel debug-register path, `kern_get_dbregs` reads the pcb. Elsewhere `PT_GETDBREGS` is used, as `debug.c` does. Firmware outside the path (7.00/7.01) is not available to test.
