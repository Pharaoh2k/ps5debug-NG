# SPDX-License-Identifier: GPL-3.0-only
# Host tests for the vsremote C code (plain cc, no PS5 SDK).
#   make -C debugger/source/vsremote/test
#   ./roundtrip <capture.hexlog>...   codec: byte-identical re-encoding
#   ./replay <capture.hexlog>...      session: replay, stack walk, event shapes
#   ./unwind_test <case.txt> <nids.csv> stacks and names vs a case recorded on a console
#   ./stackwalk_test                  stackwalk on a synthetic module (no inputs)
#   ./limits_test                     hostile protocol inputs (no inputs)
#   ./vsremote_host [port]            live server on the fake target (VS: localhost:4128)
#   make check                        every test that needs no captures (exit 0 = all passed)

CC     ?= cc
CFLAGS := -std=c11 -O1 -g -Wall -Wextra -Wno-unused-parameter -fsanitize=address,undefined -fno-sanitize-recover=all -DVSREMOTE_HOST

CORE := ../nbfx.c ../nmf.c fake_target.c host_sys.c
HDRS := ../nbfx.h ../nmf.h ../session.h ../target.h ../vr_sys.h fake_target.h host_sys.h

all: roundtrip replay unwind_test stackwalk_test limits_test vsremote_host

roundtrip: roundtrip.c ../nbfx.c ../nbfx.h
	$(CC) $(CFLAGS) -o $@ roundtrip.c ../nbfx.c

replay: replay.c ../session.c ../handlers.c $(CORE) $(HDRS)
	$(CC) $(CFLAGS) -o $@ replay.c $(CORE)

unwind_test: unwind_test.c ../stackwalk.c ../dwarf_unwind.c ../stackwalk.h ../dwarf_unwind.h ../syscall_names.h host_sys.c
	$(CC) $(CFLAGS) -o $@ unwind_test.c ../stackwalk.c ../dwarf_unwind.c host_sys.c

stackwalk_test: stackwalk_test.c ../stackwalk.c ../dwarf_unwind.c ../stackwalk.h ../dwarf_unwind.h ../syscall_names.h host_sys.c
	$(CC) $(CFLAGS) -o $@ stackwalk_test.c ../stackwalk.c ../dwarf_unwind.c host_sys.c

limits_test: limits_test.c ../session.c ../handlers.c $(CORE) $(HDRS)
	$(CC) $(CFLAGS) -o $@ limits_test.c $(CORE)

vsremote_host: vsremote_host.c ../session.c ../handlers.c $(CORE) $(HDRS)
	$(CC) $(CFLAGS) -o $@ vsremote_host.c ../session.c ../handlers.c $(CORE)

check: stackwalk_test limits_test roundtrip replay
	./stackwalk_test
	./limits_test
	./roundtrip
	./replay

clean:
	rm -f roundtrip replay unwind_test stackwalk_test limits_test vsremote_host

.PHONY: all check clean
