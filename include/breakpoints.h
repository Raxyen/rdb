#pragma once
/**
 * Hardware debug registers (DR0-DR7) and software breakpoints (int3).
 */
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include "inferior.h"

long peek_dr(pid_t tid, int i);
bool poke_dr(pid_t tid, int i, unsigned long v);
bool hw_apply(pid_t tid);
bool hw_apply_all(void);
void prep_rf(struct thread *t);

int bp_alloc(bool temp);
struct bp *bp_find_sw(uint64_t addr);
void insert_bps(void);
void remove_bps(void);
void detach_child(pid_t child);
