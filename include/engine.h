#pragma once
/**
 * Resume/wait engine: runs the inferior and turns kernel events into
 * struct stop_info.
 */
#include <stdint.h>
#include <sys/types.h>
#include "inferior.h"

/** Resumes threads (PTRACE_CONT / PTRACE_SINGLESTEP) and waits for the next reportable event. */
struct stop_info resume_wait(int req, bool all);

/** Runs to a temporary breakpoint at `addr` (mechanism behind next / finish / start). */
struct stop_info run_to_temp(uint64_t addr, uint64_t rsp_floor, pid_t tid);
