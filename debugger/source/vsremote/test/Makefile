# SPDX-License-Identifier: GPL-3.0-only
# Host tests for the vsremote C code (plain cc, no PS5 SDK).
#   make -C debugger/source/vsremote/test
#   ./roundtrip <capture.hexlog>...   codec: byte-identical re-encoding
#   ./replay <capture.hexlog>...      session: replay, stack walk, event shapes
#   ./unwind_test <case.txt> <nids.csv> stacks and names vs a case recorded on a console
#   ./vsremote_host [port]            live server on the fake target (VS: localhost:4128)

CC     ?= cc
CFLAGS := -std=c11 -O1 -g -Wall -Wextra -Wno-unused-parameter -fsanitize=address,undefined -DVSREMOTE_HOST

CORE := ../nbfx.c ../nmf.c fake_target.c host_sys.c
HDRS := ../nbfx.h ../nmf.h ../session.h ../target.h ../vr_sys.h fake_target.h host_sys.h

all: roundtrip replay unwind_test vsremote_host

roundtrip: roundtrip.c ../nbfx.c ../nbfx.h
	$(CC) $(CFLAGS) -o $@ roundtrip.c ../nbfx.c

replay: replay.c ../session.c ../handlers.c $(CORE) $(HDRS)
	$(CC) $(CFLAGS) -o $@ replay.c $(CORE)

unwind_test: unwind_test.c ../stackwalk.c ../dwarf_unwind.c ../stackwalk.h ../dwarf_unwind.h ../syscall_names.h host_sys.c
	$(CC) $(CFLAGS) -o $@ unwind_test.c ../stackwalk.c ../dwarf_unwind.c host_sys.c

vsremote_host: vsremote_host.c ../session.c ../handlers.c $(CORE) $(HDRS)
	$(CC) $(CFLAGS) -o $@ vsremote_host.c ../session.c ../handlers.c $(CORE)

clean:
	rm -f roundtrip replay unwind_test vsremote_host

.PHONY: all clean
