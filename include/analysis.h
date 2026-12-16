#pragma once
/**
 * Static instruction/frame analysis used by step-over, step-out and the
 * Stack/Backtrace panels.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/user.h>

/**
 * Result of frame analysis: where the return address of the current function is stored and what the caller's rbp is. in_body tells whether the standard `push rbp; mov rbp,rsp` prologue has completed.
 */
struct frame_ctx {
    bool valid;
    bool in_body;          // prologue finished: rbp points at the current function's frame
    uint64_t ret_slot;     // stack address that holds the return address
    uint64_t caller_rbp;   // caller's rbp
};

/** Length of ModR/M + optional SIB + displacement starting at b[0]. */
size_t modrm_extra(const uint8_t *b);
/** Length of the call instruction at `b`, or 0 if it is not a call. */
size_t call_length(const uint8_t *b);
/** Locates the return-address slot of the current function; false if unknown. */
bool frame_info(const struct user_regs_struct *r, struct frame_ctx *fc);
