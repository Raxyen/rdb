#include "breakpoints.h"
#include "ansi.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <sys/ptrace.h>
#include <sys/user.h>

// --- debug registers DR0-DR7 ------------------------------------------

/**
 * Reads debug register DRi of a thread through PTRACE_PEEKUSER (offsetof(struct user, u_debugreg)).
 */
long peek_dr(pid_t tid, int i) {
    errno = 0;
    return ptrace(PTRACE_PEEKUSER, tid, (void *)(offsetof(struct user, u_debugreg) + i * sizeof(long)), NULL);
}

/**
 * Writes debug register DRi through PTRACE_POKEUSER.
 */
bool poke_dr(pid_t tid, int i, unsigned long v) {
    return ptrace(PTRACE_POKEUSER, tid, (void *)(offsetof(struct user, u_debugreg) + i * sizeof(long)), (void *)v) == 0;
}

/**
 * Programs the CPU debug registers of one thread from g_slot_bp:
 *   DR0-DR3  = addresses;  DR7 = control word:
 *     bit 2*i        local enable for slot i
 *     bits 16+4*i    R/W type (0 = execute, 1 = write, 3 = read/write)
 *     bits 18+4*i    length (0 = 1 B, 1 = 2 B, 3 = 4 B, 2 = 8 B)
 * DR7 is cleared first so a half-configured state is never active.
 */
bool hw_apply(pid_t tid) {
    unsigned long dr7 = 0;
    bool ok = poke_dr(tid, 7, 0);
    for (int i = 0; i < 4; i++) {
        int idx = g_slot_bp[i];
        if (idx < 0) continue;
        const struct bp *b = &g_bp[idx];
        ok &= poke_dr(tid, i, b->addr);

        unsigned long rw  = (b->kind == BP_HW_EXEC) ? 0UL : (unsigned long)b->rw;
        unsigned long len = 0;
        if (b->kind != BP_HW_EXEC)
            len = (b->len == 1) ? 0 : (b->len == 2) ? 1 : (b->len == 4) ? 3 : 2;   // 8 -> 0b10

        dr7 |= 1UL << (i * 2);
        dr7 |= rw  << (16 + i * 4);
        dr7 |= len << (18 + i * 4);
    }
    ok &= poke_dr(tid, 7, dr7);
    return ok;
}

/**
 * Applies hw_apply() to every tracked thread (debug registers are per thread).
 */
bool hw_apply_all(void) {
    bool ok = true;
    for (int i = 0; i < MAX_THREADS; i++)
        if (g_threads[i].used && !g_threads[i].held) ok &= hw_apply(g_threads[i].tid);
    return ok;
}

/**
 * An execute breakpoint in DR0-DR3 fires BEFORE the instruction runs, so
 * resuming at that address would trap again forever. The RF flag (resume
 * flag, bit 16 of EFLAGS) makes the CPU skip the instruction-breakpoint check
 * for exactly one instruction.
 *
 * RF is set ONLY when all of these hold, otherwise a legitimate debug
 * exception could be swallowed:
 *   - the previous stop of this thread was reported as a hit of that very
 *     breakpoint (t->rf_valid / t->rf_addr, recorded in process_status);
 *   - rip still equals that address (nothing moved the thread);
 *   - that hardware execute breakpoint still exists in a DR slot;
 *   - RF is not already set.
 * The request is consumed by the first resume, whatever happens next. A thread
 * that merely single-stepped onto a breakpoint address therefore still hits
 * the breakpoint when it is resumed.
 */
void prep_rf(struct thread *t) {
    if (!t->rf_valid) return;
    t->rf_valid = false;                         // one-shot: consumed by this resume

    struct user_regs_struct r;
    if (!get_regs(t->tid, &r)) return;
    if (r.rip != t->rf_addr || (r.eflags & 0x10000)) return;

    for (int i = 0; i < 4; i++) {
        int idx = g_slot_bp[i];
        if (idx >= 0 && g_bp[idx].kind == BP_HW_EXEC && g_bp[idx].addr == r.rip) {
            r.eflags |= 0x10000;
            set_regs(t->tid, &r);
            break;
        }
    }
}

// --- software breakpoints (0xCC) -----------------------------------------

/**
 * Finds a free slot in g_bp: user breakpoints from the start (low numbers), temporary ones from the end. Returns -1 if full.
 */
int bp_alloc(bool temp) {
    if (!temp) {
        for (int i = 0; i < MAX_BP; i++) if (!g_bp[i].used) return i;
    } else {
        for (int i = MAX_BP - 1; i >= 0; i--) if (!g_bp[i].used) return i;
    }
    return -1;
}

/**
 * Finds the software breakpoint at `addr`. A user breakpoint wins over a temporary one at the same address.
 */
struct bp *bp_find_sw(uint64_t addr) {
    struct bp *tmp = NULL;
    for (int i = 0; i < MAX_BP; i++) {
        if (g_bp[i].used && g_bp[i].kind == BP_SW && g_bp[i].addr == addr) {
            if (!g_bp[i].temp) return &g_bp[i];
            tmp = &g_bp[i];
        }
    }
    return tmp;
}

/**
 * Plants 0xCC at every enabled software breakpoint just before the inferior
 * runs, remembering the original byte. Breakpoints at the same address share
 * one saved byte. Together with remove_bps() this keeps memory clean while
 * stopped, so disassembly and memory dumps never show 0xCC.
 */
void insert_bps(void) {
    for (int i = 0; i < MAX_BP; i++) {
        struct bp *b = &g_bp[i];
        if (!b->used || b->kind != BP_SW || b->inserted) continue;

        bool shared = false;
        for (int j = 0; j < MAX_BP; j++) {
            if (j != i && g_bp[j].used && g_bp[j].kind == BP_SW && g_bp[j].inserted && g_bp[j].addr == b->addr) {
                b->orig = g_bp[j].orig;
                shared = true;
                break;
            }
        }
        if (!shared) {
            uint8_t c = 0xCC, check = 0;
            const char *why = NULL;
            int err = 0;
            if (!mem_read(b->addr, &b->orig, 1))                 { why = "odczyt"; err = errno; }
            else if (!mem_write(mem_tid(), b->addr, &c, 1))      { why = "zapis";  err = errno; }
            else if (!mem_read(b->addr, &check, 1) || check != 0xCC) { why = "weryfikacja zapisu"; err = 0; }

            if (why) {                                           // breakpoint stays disarmed - tell the user (once)
                if (!b->warned) {
                    b->warned = true;
                    msg_add(RED "Breakpoint %d (0x%llx): nie udało się go wstawić (%s%s%s) - nie zadziała. Spróbuj: hb" WHITE "\n",
                            i + 1, (unsigned long long)b->addr, why, err ? ": " : "", err ? strerror(err) : "");
                }
                continue;
            }
        }
        b->inserted = true;
    }
}

/**
 * Restores the original bytes of all inserted software breakpoints (called whenever the inferior stops).
 */
void remove_bps(void) {
    for (int i = 0; i < MAX_BP; i++) {
        struct bp *b = &g_bp[i];
        if (!b->used || b->kind != BP_SW || !b->inserted) continue;

        if (!mem_write(mem_tid(), b->addr, &b->orig, 1)) {
            if (!b->warned) {                     // keep `inserted` so the next stop retries the restore
                b->warned = true;
                msg_add(RED "Uwaga: nie udało się przywrócić bajtu pod 0x%llx (%s) - w pamięci programu może zostać 0xCC." WHITE "\n",
                        (unsigned long long)b->addr, strerror(errno));
            }
            continue;
        }
        b->inserted = false;
    }
}

/**
 * A forked child inherits the parent's memory including our 0xCC bytes and would die with SIGTRAP. Restore the bytes in the child and PTRACE_DETACH it; the debugger keeps following only the parent.
 */
void detach_child(pid_t child) {
    for (int i = 0; i < MAX_BP; i++) {
        if (g_bp[i].used && g_bp[i].kind == BP_SW && g_bp[i].inserted &&
            !mem_write(child, g_bp[i].addr, &g_bp[i].orig, 1))
            msg_add(RED "Uwaga: nie udało się oczyścić breakpointu 0x%llx w procesie potomnym %d (%s)." WHITE "\n",
                    (unsigned long long)g_bp[i].addr, child, strerror(errno));
    }
    ptrace(PTRACE_DETACH, child, NULL, NULL);
}
