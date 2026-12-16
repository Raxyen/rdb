#pragma once
/**
 * Terminal user interface: panels, stop reports and value annotations.
 */
#include <stdint.h>
#include <stddef.h>
#include <sys/user.h>
#include "inferior.h"
#include "state.h"

/** Heuristic annotation of a 64-bit value ("-> stos", "(42)", "'abc'", ...). */
void value_hint(uint64_t v, char *buf, size_t sz);

void printThreads(void);
void printRegs(struct user_regs_struct *r, struct user_regs_struct *prev);
void printStack(struct stack_val *stack, struct user_regs_struct *r, size_t size);
void printBacktrace(void);
void printAssemblyHistory(void);

/** Draws all panels (optionally clearing the screen first) and flushes g_msg. */
void draw(bool clear);

/** Common post-processing of every resume: report, refresh state, redraw. */
void handle_stop(const struct stop_info *si, bool clear);
