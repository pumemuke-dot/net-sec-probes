CC      := gcc
CFLAGS  := -O3 -Wall -Wextra -Wpedantic -std=c11

TARGETS := syn_fp syn_scan_guard

all: $(TARGETS)

syn_fp: syn_fp.c
	$(CC) $(CFLAGS) $< -o $@

syn_scan_guard: syn_scan_guard.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(TARGETS)

.PHONY: all clean
