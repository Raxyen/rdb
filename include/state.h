#pragma once
/**
 * Debugger state shown in the panels (registers, stack, frame, instruction
 * history) and its refresh from the inferior.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/user.h>
#include "disasm.h"
#include "analysis.h"

/* Number of most recent instructions kept for the Assembly panel. */
#define HISTORY_SIZE 8

#define MAX_STACK 16

/**
 * One stack slot: address, value and whether it could be read.
 */
struct stack_val {
    long val;
    long addr;
    bool ok;
};

/**
 * One row of the Assembly panel: address, formatted instruction and its raw bytes.
 */
struct HistoryEntry {
    uint64_t rip;
    struct instruction_entry instruction;
    uint8_t bytes[16];
    size_t instr_len;
};

extern struct user_regs_struct regs, prev_regs;
extern struct stack_val stack_arr[MAX_STACK];
extern size_t stack_n;
extern struct HistoryEntry history[HISTORY_SIZE];
extern struct instruction_entry disasm;
extern size_t last_instr_len;
extern struct frame_ctx g_frame;

struct instruction_entry *disassemble(uint8_t *bytes);
void addHistory(uint64_t rip, const struct instruction_entry *instruction, uint8_t *bytes, size_t instr_len);
void fetch_child_memory(uint64_t addr, uint8_t *out_bytes16);
void fetch_child_stack(uint64_t rsp, struct stack_val *stack, size_t count);
/** Re-reads everything shown in the panels for the current thread. */
void refresh_state(void);
