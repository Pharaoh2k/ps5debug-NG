# Host tests for the debug core and the GDB stub: the real dbgcore.c and
# gdbstub.c against fake_kernel.c.  `make check` builds and runs them.
CC      ?= clang
CFLAGS  := -std=gnu11 -g -O1 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function \
           -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
           -Ishim -I../include -D_GNU_SOURCE
TESTS   := dbgcore_test gdbstub_test

all: $(TESTS)

dbgcore_test: dbgcore_test.c fake_kernel.c fake_kernel.h ../source/dbgcore.c ../source/dbreg.c ../include/dbgcore.h $(wildcard shim/*.h)
	$(CC) $(CFLAGS) -o $@ dbgcore_test.c ../source/dbreg.c fake_kernel.c

gdbstub_test: gdbstub_test.c fake_kernel.c fake_kernel.h ../source/gdbstub.c ../source/dbgcore.c ../source/dbreg.c ../include/dbgcore.h $(wildcard shim/*.h)
	$(CC) $(CFLAGS) -o $@ gdbstub_test.c ../source/dbgcore.c ../source/dbreg.c fake_kernel.c

check: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -f $(TESTS)

.PHONY: all check clean
