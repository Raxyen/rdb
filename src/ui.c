#include "ui.h"
#include "ansi.h"
#include "breakpoints.h"
#include "procmaps.h"
#include "symbols.h"

#include <stdio.h>
#include <string.h>
#include <signal.h>

/**
 * Heuristic annotation of a 64-bit value: "-> stos" (stack), "-> sterta" (heap),
 * "-> kod: sym" / "-> dane: sym" (executable / non-executable mapping),
 * a small signed number "(n)", or a short printable ASCII string "'abc'".
 */
void value_hint(uint64_t v, char *buf, size_t sz) {
    buf[0] = '\0';
    const struct region *r = region_of(v);
    char d[200];

    if (r) {
        bool is_stack = !strcmp(r->name, "[stack]") || (regs.rsp >= r->start && regs.rsp < r->end);
        if (is_stack)                         snprintf(buf, sz, "-> stos");
        else if (!strcmp(r->name, "[heap]"))  snprintf(buf, sz, "-> sterta");
        else {
            d[0] = '\0';
            describe_addr(v, d, sizeof(d));
            snprintf(buf, sz, "%s %s", r->perms[2] == 'x' ? "-> kod:" : "-> dane:", d);
        }
        return;
    }

    if (v <= 0xFFFF || v >= (uint64_t)-0xFFFF) {
        snprintf(buf, sz, "(%lld)", (long long)v);
        return;
    }

    char s[9] = {0};
    int n = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t c = (v >> (8 * i)) & 0xFF;
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) { n = -1; break; }
        s[n++] = (char)c;
    }
    if (n >= 3) {
        bool rest_zero = true;
        for (int i = n; i < 8; i++) if ((v >> (8 * i)) & 0xFF) rest_zero = false;
        if (rest_zero) snprintf(buf, sz, "'%s'", s);
    }
}

/**
 * Prints one register; highlighted when its value changed since the previous stop.
 */
static void print_reg_cell(const char *label, unsigned long long val, unsigned long long prev_val, const char *end) {
    if (val != prev_val) printf(LIME);
    printf("  %3s 0x%016llx" WHITE "%s", label, val, end);
}

/**
 * Threads panel: all tracked tids, the current one in brackets.
 */
void printThreads(void) {
    printf(CYAN " ──────" YELLOW " Threads " CYAN "─────────────────────────────────────────────────────────────────────────\n" WHITE);
    printf("  ");
    for (int i = 0; i < MAX_THREADS; i++) {
        if (!g_threads[i].used || g_threads[i].held) continue;
        if (g_threads[i].tid == g_cur) printf(LIME "[%d]" WHITE " ", g_threads[i].tid);
        else                           printf("%d ", g_threads[i].tid);
    }
    printf("\n");
}

/**
 * Registers panel (general registers, rip, decoded EFLAGS); changed values are highlighted.
 */
void printRegs(struct user_regs_struct *r, struct user_regs_struct *prev) {
    printf(CYAN " ──────" YELLOW " Registers " CYAN "───────────────────────────────────────────────────────────────────────\n" WHITE);
    print_reg_cell("rax", r->rax, prev->rax, "");
    print_reg_cell("rbx", r->rbx, prev->rbx, "");
    print_reg_cell("rcx", r->rcx, prev->rcx, "\n");

    print_reg_cell("rdx", r->rdx, prev->rdx, "");
    print_reg_cell("rsi", r->rsi, prev->rsi, "");
    print_reg_cell("rdi", r->rdi, prev->rdi, "\n");

    print_reg_cell("rbp", r->rbp, prev->rbp, "");
    print_reg_cell("rsp", r->rsp, prev->rsp, "");
    print_reg_cell("r8",  r->r8,  prev->r8,  "\n");

    print_reg_cell("r9",  r->r9,  prev->r9,  "");
    print_reg_cell("r10", r->r10, prev->r10, "");
    print_reg_cell("r11", r->r11, prev->r11, "\n");

    print_reg_cell("r12", r->r12, prev->r12, "");
    print_reg_cell("r13", r->r13, prev->r13, "");
    print_reg_cell("r14", r->r14, prev->r14, "\n");

    print_reg_cell("r15", r->r15, prev->r15, "");
    print_reg_cell("rip", r->rip, prev->rip, "");

    char fl[64] = "";
    static const struct { int bit; const char *name; } flags[] = {
        {0, "CF"}, {2, "PF"}, {4, "AF"}, {6, "ZF"}, {7, "SF"}, {8, "TF"}, {9, "IF"}, {10, "DF"}, {11, "OF"}
    };
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        if (r->eflags & (1ULL << flags[i].bit)) {
            strncat(fl, flags[i].name, sizeof(fl) - strlen(fl) - 1);
            strncat(fl, " ", sizeof(fl) - strlen(fl) - 1);
        }
    }
    if (r->eflags != prev->eflags) printf(LIME);
    printf("  efl 0x%016llx" WHITE " " GRAY "[%s]" WHITE "\n", (unsigned long long)r->eflags, fl);
}

/**
 * Stack panel. For every slot shows address, offset from rsp, value, a role
 * derived from frame_info() (locals / saved rbp / return address / caller's
 * frame), value_hint(), a "~rdi?" mark when a local equals an argument register
 * (register spill heuristic) and RSP/RBP markers.
 */
void printStack(struct stack_val *stack, struct user_regs_struct *r, size_t size) {
    printf(CYAN " ──────" YELLOW " Stack " CYAN "───────────────────────────────────────────────────────────────────────────\n" WHITE);

    const struct { const char *name; uint64_t val; } argregs[] = {
        {"rdi", r->rdi}, {"rsi", r->rsi}, {"rdx", r->rdx}, {"rcx", r->rcx}, {"r8", r->r8}, {"r9", r->r9}
    };

    for (size_t i = 0; i < size; i++) {
        uint64_t addr = (uint64_t)stack[i].addr, val = (uint64_t)stack[i].val;
        const char *role = "";
        bool local = false;

        if (g_frame.valid) {
            if (addr == g_frame.ret_slot)                        role = "adres powrotu";
            else if (g_frame.in_body && addr == r->rbp)          role = "zapisany rbp";
            else if (addr < g_frame.ret_slot)                  { role = "lokalne";  local = true; }
            else                                                 role = "ramka wywołującego";
        }

        printf("  0x%016llx " GRAY "rsp+%-3zu" WHITE " ", (unsigned long long)addr, i * 8);
        if (!stack[i].ok) { printf(RED "<nieczytelne>" WHITE "\n"); continue; }
        printf("0x%016llx ", (unsigned long long)val);

        if (role[0]) printf(GRAY "%-18s " WHITE, role);
        else         printf("%-18s ", "");

        char hint[256];
        value_hint(val, hint, sizeof(hint));
        if (hint[0]) printf(CYAN "%s" WHITE, hint);

        if (local && val) {                      // possible spill of an argument register
            for (size_t k = 0; k < sizeof(argregs) / sizeof(argregs[0]); k++) {
                if (argregs[k].val == val) { printf(YELLOW " ~%s?" WHITE, argregs[k].name); break; }
            }
        }
        if (addr == r->rsp) printf(BLUE " <- RSP" WHITE);
        if (addr == r->rbp) printf(BLUE " <- RBP" WHITE);
        printf("\n");
    }
}

/**
 * Prints one backtrace line: frame number, pc and symbolic description.
 */
static void print_frame_line(int n, uint64_t pc) {
    char d[200] = "";
    describe_addr(pc, d, sizeof(d));
    printf("  " GRAY "#%-2d" WHITE " 0x%016llx  " GOLD "%s" WHITE "\n", n, (unsigned long long)pc, d);
}

/**
 * Backtrace panel: frame #0 is rip; following frames are obtained by walking the saved-rbp chain starting from frame_info(). A return address must point into executable memory; the walk stops on any inconsistency (needs frame pointers).
 */
void printBacktrace(void) {
    printf(CYAN " ──────" YELLOW " Backtrace " CYAN "───────────────────────────────────────────────────────────────────────\n" WHITE);
    print_frame_line(0, regs.rip);
    if (!g_frame.valid) return;

    uint64_t slot = g_frame.ret_slot, fp = g_frame.caller_rbp, ret;
    for (int n = 1; n < 16; n++) {
        if (!mem_read(slot, &ret, 8) || !is_code(ret)) break;
        print_frame_line(n, ret);
        if (fp == 0 || (fp & 7) || fp <= slot || fp - slot > (8u << 20)) break;
        slot = fp + 8;
        if (!mem_read(fp, &fp, 8)) break;
    }
}

/**
 * Assembly panel: the last HISTORY_SIZE executed/visited instructions with address, bytes, colored disassembly and symbol; the newest is marked with =>.
 */
void printAssemblyHistory(void) {
    printf(CYAN " ──────" YELLOW " Assembly " CYAN "────────────────────────────────────────────────────────────────────────\n" WHITE);
    printf(CYAN "  %-19s %-24s %s\n" WHITE, "ADDRESS", "BYTES", "INSTRUCTION");

    for (int j = 0; j < HISTORY_SIZE; j++) {
        if (history[j].rip == 0) {
            printf("\n");
            continue;
        }

        char bytes_buf[64] = {0};
        for (size_t k = 0; k < history[j].instr_len && k < 16; k++) {
            char tmp[8];
            snprintf(tmp, sizeof(tmp), "%02x ", history[j].bytes[k]);
            strncat(bytes_buf, tmp, sizeof(bytes_buf) - strlen(bytes_buf) - 1);
        }

        char sym[160] = "";
        describe_addr(history[j].rip, sym, sizeof(sym));

        printf("%s" GRAY "0x%016llx  " WHITE "%-24s %s",
               j == HISTORY_SIZE - 1 ? LIME "=>" WHITE : "  ",
               (unsigned long long)history[j].rip,
               bytes_buf,
               history[j].instruction.disasm_buf);
        if (sym[0]) printf(GRAY "   ; %s" WHITE, sym);
        printf("\n");
    }
    printf(CYAN " ────────────────────────────────────────────────────────────────────────────────────────\n" WHITE);
}

/**
 * Draws all panels (optionally clearing the screen first), prints and clears g_msg, and remembers the registers for change highlighting.
 */
void draw(bool clear) {
    if (clear) printf("\033[2J\033[H");
    else       printf("\n");
    printThreads();
    printRegs(&regs, &prev_regs);
    printStack(stack_arr, &regs, stack_n);
    printBacktrace();
    printAssemblyHistory();
    if (g_msg[0]) { printf("%s", g_msg); g_msg[0] = '\0'; }
    prev_regs = regs;
    fflush(stdout);
}

// --- stop reporting ---------------------------------------------------

/**
 * Signal number -> name for the most common signals.
 */
static const char *sig_name(int s) {
    switch (s) {
        case SIGSEGV: return "SIGSEGV"; case SIGFPE:  return "SIGFPE";
        case SIGILL:  return "SIGILL";  case SIGBUS:  return "SIGBUS";
        case SIGABRT: return "SIGABRT"; case SIGTRAP: return "SIGTRAP";
        case SIGKILL: return "SIGKILL"; case SIGTERM: return "SIGTERM";
        case SIGINT:  return "SIGINT";  case SIGSTOP: return "SIGSTOP";
        case SIGPIPE: return "SIGPIPE"; case SIGUSR1: return "SIGUSR1";
        case SIGUSR2: return "SIGUSR2";
        default:      return "SIG?";
    }
}

/**
 * Human-readable cause from siginfo si_code (SEGV_MAPERR, FPE_INTDIV, ...).
 */
static const char *fault_reason(int sig, int code) {
    switch (sig) {
        case SIGSEGV: return code == SEGV_MAPERR ? "adres niezmapowany" :
                             code == SEGV_ACCERR ? "naruszenie uprawnień do strony" : "";
        case SIGBUS:  return code == BUS_ADRALN  ? "niewyrównany dostęp" : "";
        case SIGFPE:  return code == FPE_INTDIV  ? "dzielenie całkowite przez zero" :
                             code == FPE_INTOVF  ? "przepełnienie całkowite" :
                             code == FPE_FLTDIV  ? "dzielenie zmiennoprzecinkowe przez zero" : "";
        case SIGILL:  return code == ILL_ILLOPC  ? "niepoprawna instrukcja" : "";
        default:      return "";
    }
}

/**
 * Appends a message for the stop to g_msg: breakpoint/watchpoint info (with hit counts and old->new values) or the signal report (signal, fault address, reason).
 */
static void describe_stop(const struct stop_info *si) {
    char d[200] = "";
    switch (si->kind) {
        case STOP_BREAKPOINT:
            if (si->bp_no) {
                describe_addr(si->addr, d, sizeof(d));
                msg_add(YELLOW "Breakpoint %d" WHITE " trafiony: 0x%llx <%s> (trafień: %d)\n",
                        si->bp_no, (unsigned long long)si->addr, d, g_bp[si->bp_no - 1].hits);
            }
            break;
        case STOP_HWBP:
            describe_addr(si->addr, d, sizeof(d));
            msg_add(YELLOW "Hardware breakpoint %d" WHITE " trafiony: 0x%llx <%s>\n",
                    si->bp_no, (unsigned long long)si->addr, d);
            break;
        case STOP_WATCH:
            describe_addr(si->addr, d, sizeof(d));
            msg_add(YELLOW "Watchpoint %d" WHITE " [0x%llx <%s>]: 0x%llx -> 0x%llx\n",
                    si->bp_no, (unsigned long long)si->addr, d,
                    (unsigned long long)si->old_val, (unsigned long long)si->new_val);
            break;
        case STOP_SIGNAL: {
            msg_add(RED "Wątek %d otrzymał sygnał %s (%s)" WHITE "\n", si->tid, sig_name(si->sig), strsignal(si->sig));
            if (si->sig == SIGSEGV || si->sig == SIGBUS)
                msg_add(RED "  adres błędu: 0x%llx %s%s%s" WHITE "\n", (unsigned long long)si->addr,
                        fault_reason(si->sig, si->code)[0] ? "(" : "", fault_reason(si->sig, si->code),
                        fault_reason(si->sig, si->code)[0] ? ")" : "");
            else if (fault_reason(si->sig, si->code)[0])
                msg_add(RED "  przyczyna: %s" WHITE "\n", fault_reason(si->sig, si->code));
            if (si->sig != SIGTRAP)
                msg_add(GRAY "  stan z momentu błędu widoczny powyżej; c/s/n dostarczy sygnał do programu" WHITE "\n");
            break;
        }
        default:
            break;
    }
}

/**
 * Common post-processing of every resume: on exit/kill prints the final message; otherwise makes the stopping thread current, refreshes the state and redraws.
 */
void handle_stop(const struct stop_info *si, bool clear) {
    if (si->kind == STOP_EXITED || si->kind == STOP_KILLED) {
        if (g_msg[0]) { printf("%s", g_msg); g_msg[0] = '\0'; }
        if (si->kind == STOP_EXITED)
            printf("\n" YELLOW "Proces zakończył działanie (kod wyjścia: %d)." WHITE "\n", si->code);
        else
            printf("\n" RED "Proces zabity sygnałem %s (%d)." WHITE "\n", sig_name(si->sig), si->sig);
        g_alive = false;
        return;
    }
    describe_stop(si);
    if (si->tid) g_cur = si->tid;
    refresh_state();
    draw(clear);
}
