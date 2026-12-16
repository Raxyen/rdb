#include "analysis.h"
#include "inferior.h"
#include "symbols.h"

#include <string.h>
#include <elf.h>

/**
 * Length of ModR/M + optional SIB + displacement for the encoding starting at b[0] (the ModR/M byte). Used to measure `call r/m` instructions.
 */
size_t modrm_extra(const uint8_t *b) {
    uint8_t mod = b[0] >> 6, rm = b[0] & 7;
    size_t n = 1;
    if (mod != 3 && rm == 4) {
        n++;
        if (mod == 0 && (b[1] & 7) == 5) n += 4;
    }
    if (mod == 1) n += 1;
    else if (mod == 2) n += 4;
    else if (mod == 0 && rm == 5) n += 4;
    return n;
}

/**
 * If the instruction at `b` is a call (E8 rel32 or FF /2, with optional REX/BND prefix) returns its length, otherwise 0. cmd_next() uses this to decide whether to step over.
 */
size_t call_length(const uint8_t *b) {
    size_t p = 0;
    if (b[p] == 0xF2) p++;                       // bnd
    if ((b[p] & 0xF0) == 0x40) p++;              // REX
    if (b[p] == 0xE8) return p + 5;
    if (b[p] == 0xFF && ((b[p + 1] >> 3) & 7) == 2) return p + 1 + modrm_extra(&b[p + 1]);
    return 0;
}

/**
 * Locates the current function's return-address slot. The frame-pointer chain
 * is not valid everywhere, so three situations are distinguished:
 *   * rip on `ret`                         -> return address at [rsp]
 *   * rip at function entry (incl. endbr64) -> at [rsp]
 *   * rip right after `push rbp`           -> at [rsp+8]
 *   * otherwise (function body)            -> at [rbp+8], caller rbp = [rbp]
 * Function boundaries come from the ELF symbols. Returns false if unknown.
 */
bool frame_info(const struct user_regs_struct *r, struct frame_ctx *fc) {
    memset(fc, 0, sizeof(*fc));

    uint8_t cur = 0;
    if (!mem_read(r->rip, &cur, 1)) return false;

    if (cur == 0xC3) {                                   // right before ret
        fc->valid = true; fc->ret_slot = r->rsp; fc->caller_rbp = r->rbp;
        return true;
    }

    uint64_t off;
    const struct sym *s = sym_lookup(r->rip, &off);
    if (s && s->type == STT_FUNC) {
        uint64_t start = s->addr + g_bias, p = start;
        uint8_t pro[5] = {0};
        if (mem_read(start, pro, sizeof(pro))) {
            if (pro[0] == 0xF3 && pro[1] == 0x0F && pro[2] == 0x1E && pro[3] == 0xFA) p += 4;   // endbr64
            uint8_t first = (p == start) ? pro[0] : pro[4];
            if (r->rip <= p) {                           // function entry
                fc->valid = true; fc->ret_slot = r->rsp; fc->caller_rbp = r->rbp;
                return true;
            }
            if (r->rip == p + 1 && first == 0x55) {      // after push rbp, before mov rbp,rsp
                fc->valid = true; fc->ret_slot = r->rsp + 8; fc->caller_rbp = r->rbp;
                return true;
            }
        }
    }

    if (r->rbp == 0 || (r->rbp & 7)) return false;
    uint64_t saved = 0;
    if (!mem_read(r->rbp, &saved, 8)) return false;
    fc->valid = true;
    fc->in_body = true;
    fc->ret_slot = r->rbp + 8;
    fc->caller_rbp = saved;
    return true;
}
