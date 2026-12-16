#include "state.h"
#include "inferior.h"
#include "procmaps.h"

#include <string.h>

struct user_regs_struct regs, prev_regs;
struct stack_val stack_arr[MAX_STACK];
size_t stack_n;
struct HistoryEntry history[HISTORY_SIZE];
struct instruction_entry disasm;
size_t last_instr_len;
struct frame_ctx g_frame;
static pid_t g_prev_tid;

/**
 * Facade over decoder + formatter: decodes the instruction at `bytes` (located at regs.rip), formats it into the global `disasm` buffer and stores its length in last_instr_len.
 */
struct instruction_entry *disassemble(uint8_t *bytes) {
    struct decoded_instr dec = decode_instruction(bytes, regs.rip);
    format_instruction(&dec, &disasm);
    last_instr_len = dec.length;
    return &disasm;
}

/**
 * Pushes an instruction into the fixed-size history (oldest entry drops out).
 */
void addHistory(uint64_t rip, const struct instruction_entry *instruction, uint8_t *bytes, size_t instr_len) {
    for (int i = 0; i < HISTORY_SIZE - 1; i++)
        history[i] = history[i + 1];

    history[HISTORY_SIZE - 1].rip         = rip;
    history[HISTORY_SIZE - 1].instruction = *instruction;
    history[HISTORY_SIZE - 1].instr_len   = instr_len;
    memcpy(history[HISTORY_SIZE - 1].bytes, bytes, 16);
}

/**
 * Reads 16 bytes of code at `addr` for the decoder; tolerates the end of a mapping (partial read, rest zeroed).
 */
void fetch_child_memory(uint64_t addr, uint8_t *out_bytes16) {
    memset(out_bytes16, 0, 16);
    if (mem_read(addr, out_bytes16, 16)) return;
    if (!mem_read(addr, out_bytes16, 8))  return;
    mem_read(addr + 8, out_bytes16 + 8, 8);   // possible end of mapping
}

/**
 * Reads `count` consecutive 8-byte slots starting at rsp.
 */
void fetch_child_stack(uint64_t rsp, struct stack_val *stack, size_t count) {
    for (size_t j = 0; j < count; j++) {
        uint64_t v = 0;
        stack[j].addr = (long)(rsp + j * 8);
        stack[j].ok   = mem_read(rsp + j * 8, &v, 8);
        stack[j].val  = (long)v;
    }
}

/**
 * Re-reads everything shown in the panels for the current thread: memory map,
 * registers, frame analysis, stack slots (the whole frame up to the return
 * address plus one word when the frame is known, otherwise 8 words) and the
 * instruction at rip (appended to the history).
 */
void refresh_state(void) {
    refresh_maps(g_pid);
    if (!get_regs(g_cur, &regs)) return;
    if (g_prev_tid != g_cur) { prev_regs = regs; g_prev_tid = g_cur; }

    frame_info(&regs, &g_frame);

    // show the whole frame (up to the return address + 1 word); if the frame is unknown, 8 words from rsp
    size_t count = 8;
    if (g_frame.valid && g_frame.ret_slot >= regs.rsp && g_frame.ret_slot - regs.rsp <= (MAX_STACK - 2) * 8)
        count = (g_frame.ret_slot - regs.rsp) / 8 + 2;
    if (count > MAX_STACK) count = MAX_STACK;
    stack_n = count;
    fetch_child_stack(regs.rsp, stack_arr, stack_n);

    uint8_t bytes[16];
    fetch_child_memory(regs.rip, bytes);
    struct instruction_entry *instr = disassemble(bytes);
    addHistory(regs.rip, instr, bytes, last_instr_len);
}
