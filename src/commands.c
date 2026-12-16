#include "commands.h"
#include "ansi.h"
#include "analysis.h"
#include "breakpoints.h"
#include "engine.h"
#include "inferior.h"
#include "procmaps.h"
#include "state.h"
#include "symbols.h"
#include "ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <sys/ptrace.h>

/**
 * Looks up a register of the current thread by name (for $rsp-style locations).
 */
static bool reg_by_name(const char *n, uint64_t *out) {
    static const struct { const char *name; unsigned long long *p; } t[] = {
        {"rip", &regs.rip}, {"rsp", &regs.rsp}, {"rbp", &regs.rbp}, {"rax", &regs.rax},
        {"rbx", &regs.rbx}, {"rcx", &regs.rcx}, {"rdx", &regs.rdx}, {"rsi", &regs.rsi},
        {"rdi", &regs.rdi}
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (!strcmp(n, t[i].name)) { *out = *t[i].p; return true; }
    return false;
}

/**
 * Parses a location argument: number (0x.. / decimal), `$reg`, `symbol`,
 * `symbol+off`, optionally prefixed with `*`. Symbols are shifted by g_bias.
 */
static bool parse_loc(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    if (*s == '*') s++;

    if (isdigit((unsigned char)*s)) {
        char *end;
        unsigned long long v = strtoull(s, &end, 0);
        if (*end) return false;
        *out = v;
        return true;
    }
    if (*s == '$') return reg_by_name(s + 1, out);

    char name[128];
    const char *plus = strchr(s, '+');
    size_t n = plus ? (size_t)(plus - s) : strlen(s);
    if (n == 0 || n >= sizeof(name)) return false;
    memcpy(name, s, n);
    name[n] = '\0';

    const struct sym *sy = sym_by_name(name);
    if (!sy) return false;
    uint64_t v = sy->addr + g_bias;
    if (plus) v += strtoull(plus + 1, NULL, 0);
    *out = v;
    return true;
}

/**
 * Guard for commands that need a live inferior; prints a message otherwise.
 */
static bool need_alive(void) {
    if (!g_alive) printf("Proces już nie działa (dostępne: info b, help, q).\n");
    return g_alive;
}

/**
 * `s [n]`: n single-steps. Intermediate steps only update the history; the panels are drawn after the last one or when something other than a step happens.
 */
static void cmd_step(int n) {
    if (n < 1) n = 1;
    for (int i = 0; i < n; i++) {
        struct stop_info si = resume_wait(PTRACE_SINGLESTEP, false);
        if (si.kind != STOP_STEP || i == n - 1) { handle_stop(&si, true); return; }
        g_cur = si.tid;
        refresh_state();               // no drawing - only the history is updated
    }
}

/**
 * `n`: step over. If the current instruction is a call, run to the instruction after it (run_to_temp with rsp_floor = rsp-1, i.e. stop when rsp is back at its old value); otherwise a normal single-step.
 */
static void cmd_next(void) {
    uint8_t bytes[16];
    fetch_child_memory(regs.rip, bytes);
    size_t len = call_length(bytes);

    struct stop_info si;
    if (len) si = run_to_temp(regs.rip + len, regs.rsp - 1, g_cur);   // after returning from the call rsp == old rsp
    else     si = resume_wait(PTRACE_SINGLESTEP, false);
    handle_stop(&si, true);
}

/**
 * `finish`: step out. Reads the return address from the frame (g_frame.ret_slot) and runs to it; rsp must be above ret_slot, which skips recursive returns.
 */
static void cmd_finish(void) {
    if (!g_frame.valid) { printf("Nie umiem wyznaczyć ramki (brak frame pointera / symboli).\n"); return; }
    uint64_t ret;
    if (!mem_read(g_frame.ret_slot, &ret, 8)) { printf("Nie można odczytać adresu powrotu.\n"); return; }
    struct stop_info si = run_to_temp(ret, g_frame.ret_slot, g_cur);   // after ret: rsp = ret_slot + 8
    handle_stop(&si, true);
}

/**
 * `c`: resume all threads until the next event.
 */
static void cmd_continue(void) {
    struct stop_info si = resume_wait(PTRACE_CONT, true);
    handle_stop(&si, false);
}

/**
 * `start`: run to main using a temporary breakpoint (needs the symbol `main`).
 */
static void cmd_start(void) {
    const struct sym *m = sym_by_name("main");
    if (!m) { printf("Brak symbolu main (binarka zstripowana?). Użyj: b <adres>, c\n"); return; }
    struct stop_info si = run_to_temp(m->addr + g_bias, 0, g_cur);
    handle_stop(&si, true);
}

/**
 * `b <loc>`: creates a software breakpoint (applied only while running).
 */
static void cmd_break(const char *arg) {
    uint64_t a;
    if (!parse_loc(arg, &a)) { printf("Użycie: b <adres|symbol[+off]> - nieznany adres/symbol%s%s\n", arg ? ": " : "", arg ? arg : ""); return; }
    int idx = bp_alloc(false);
    if (idx < 0) { printf("Za dużo breakpointów.\n"); return; }
    memset(&g_bp[idx], 0, sizeof(g_bp[idx]));
    g_bp[idx].used = true;
    g_bp[idx].kind = BP_SW;
    g_bp[idx].addr = a;
    char d[200] = "";
    describe_addr(a, d, sizeof(d));
    printf("Breakpoint %d: 0x%llx <%s>\n", idx + 1, (unsigned long long)a, d);

    uint8_t probe;                                // early warning; the real check happens in insert_bps()
    if (g_alive && !mem_read(a, &probe, 1))
        printf(YELLOW "Uwaga: adres 0x%llx jest teraz nieczytelny (niezmapowany?) - breakpoint może nie zadziałać." WHITE "\n",
               (unsigned long long)a);
}

/**
 * Common part of `hb` and `watch`: picks a free debug-register slot (max 4),
 * validates length/alignment for watchpoints, records the initial value, and
 * programs DR0-DR7 in all threads. On failure (e.g. VM without debug registers)
 * the slot is released and an error is printed.
 */
static void add_hw(enum bp_kind kind, uint64_t addr, int len, int rw) {
    int slot = -1;
    for (int i = 0; i < 4; i++) if (g_slot_bp[i] < 0) { slot = i; break; }
    if (slot < 0) { printf("Brak wolnych rejestrów DR0-DR3 (maks. 4).\n"); return; }
    if (kind == BP_WATCH) {
        if (len != 1 && len != 2 && len != 4 && len != 8) { printf("Długość musi wynosić 1, 2, 4 lub 8.\n"); return; }
        if (addr % (uint64_t)len) { printf("Adres musi być wyrównany do długości (%d).\n", len); return; }
    }
    int idx = bp_alloc(false);
    if (idx < 0) { printf("Za dużo breakpointów.\n"); return; }

    memset(&g_bp[idx], 0, sizeof(g_bp[idx]));
    g_bp[idx].used = true;
    g_bp[idx].kind = kind;
    g_bp[idx].addr = addr;
    g_bp[idx].len  = len;
    g_bp[idx].rw   = rw;
    g_bp[idx].slot = slot;
    if (kind == BP_WATCH) mem_read(addr, &g_bp[idx].old, (size_t)len);
    g_slot_bp[slot] = idx;

    if (!hw_apply_all()) {
        printf(RED "Nie udało się ustawić DR%d (%s) - środowisko może nie wspierać hw debug registers." WHITE "\n",
               slot, strerror(errno));
        g_slot_bp[slot] = -1;
        g_bp[idx].used = false;
        hw_apply_all();
        return;
    }
    char d[200] = "";
    describe_addr(addr, d, sizeof(d));
    if (kind == BP_WATCH)
        printf("Watchpoint %d (DR%d): 0x%llx <%s>, %d B, %s\n", idx + 1, slot, (unsigned long long)addr, d, len, rw == 3 ? "odczyt/zapis" : "zapis");
    else
        printf("Hardware breakpoint %d (DR%d): 0x%llx <%s>\n", idx + 1, slot, (unsigned long long)addr, d);
}

/**
 * `hb <loc>`: hardware execute breakpoint.
 */
static void cmd_hbreak(const char *arg) {
    uint64_t a;
    if (!parse_loc(arg, &a)) { printf("Użycie: hb <adres|symbol[+off]>\n"); return; }
    add_hw(BP_HW_EXEC, a, 1, 0);
}

/**
 * `watch <loc> [1|2|4|8] [w|rw]`: hardware watchpoint. Length defaults to the ELF symbol size (if 1/2/4/8) else 4; `w` = on write (default), `rw` = on read or write.
 */
static void cmd_watch(char **tok, int ac) {
    uint64_t a;
    if (ac < 2 || !parse_loc(tok[1], &a)) { printf("Użycie: watch <adres|symbol> [1|2|4|8] [w|rw]\n"); return; }

    int len = 4, rw = 1;
    const struct sym *sy = NULL;
    if (!isdigit((unsigned char)tok[1][0]) && tok[1][0] != '$' && tok[1][0] != '*') {
        char nm[128];
        strncpy(nm, tok[1], sizeof(nm) - 1);
        nm[sizeof(nm) - 1] = '\0';
        char *p = strchr(nm, '+');
        if (p) *p = '\0';
        sy = sym_by_name(nm);
    }
    if (sy && (sy->size == 1 || sy->size == 2 || sy->size == 4 || sy->size == 8)) len = (int)sy->size;

    for (int i = 2; i < ac; i++) {
        if (!strcmp(tok[i], "rw")) rw = 3;
        else if (!strcmp(tok[i], "w")) rw = 1;
        else len = atoi(tok[i]);
    }
    add_hw(BP_WATCH, a, len, rw);
}

/**
 * `d <n>`: removes breakpoint n and frees its debug register if it had one.
 */
static void cmd_delete(const char *arg) {
    int n = arg ? atoi(arg) : 0;
    if (n < 1 || n > MAX_BP || !g_bp[n - 1].used || g_bp[n - 1].temp) { printf("Nie ma takiego breakpointu.\n"); return; }
    struct bp *b = &g_bp[n - 1];
    if (b->kind != BP_SW) g_slot_bp[b->slot] = -1;
    b->used = false;
    if (g_alive) hw_apply_all();
    printf("Usunięto %d.\n", n);
}

/**
 * `info b`: table of user breakpoints/watchpoints with type, address, hit count and DR slot.
 */
static void cmd_info_breakpoints(void) {
    printf(CYAN "  %-4s %-10s %-18s %-8s %s\n" WHITE, "NUM", "TYP", "ADRES", "TRAFIEŃ", "OPIS");
    bool any = false;
    for (int i = 0; i < MAX_BP; i++) {
        const struct bp *b = &g_bp[i];
        if (!b->used || b->temp) continue;
        any = true;
        char d[200] = "";
        describe_addr(b->addr, d, sizeof(d));
        const char *typ = b->kind == BP_SW ? "break" : b->kind == BP_HW_EXEC ? "hw-break" : (b->rw == 3 ? "rwatch" : "watch");
        printf("  %-4d %-10s 0x%016llx %-8d %s", i + 1, typ, (unsigned long long)b->addr, b->hits, d);
        if (b->kind != BP_SW) printf("  (DR%d)", b->slot);
        printf("\n");
    }
    if (!any) printf("  (brak)\n");
}

/**
 * `info t`: lists threads with their current location; * marks the current one.
 */
static void cmd_info_threads(void) {
    for (int i = 0; i < MAX_THREADS; i++) {
        if (!g_threads[i].used || g_threads[i].held) continue;
        struct user_regs_struct r;
        char d[200] = "?";
        if (get_regs(g_threads[i].tid, &r)) describe_addr(r.rip, d, sizeof(d));
        printf("  %s %d  %s\n", g_threads[i].tid == g_cur ? "*" : " ", g_threads[i].tid, d);
    }
}

/**
 * `thread <tid>`: switches the current thread and redraws.
 */
static void cmd_thread(const char *arg) {
    pid_t tid = arg ? (pid_t)atoi(arg) : 0;
    struct thread *t = thread_find(tid);
    if (!t || t->held) { printf("Nie ma takiego wątku. Zobacz: info t\n"); return; }
    g_cur = tid;
    refresh_state();
    draw(false);
}

/**
 * `x <loc> [n]`: dumps n 8-byte words (max 64) with value_hint() annotations.
 */
static void cmd_examine(char **tok, int ac) {
    uint64_t a;
    if (ac < 2 || !parse_loc(tok[1], &a)) { printf("Użycie: x <adres|symbol|$reg> [liczba słów]\n"); return; }
    int n = ac > 2 ? atoi(tok[2]) : 4;
    if (n < 1) n = 1;
    if (n > 64) n = 64;
    for (int i = 0; i < n; i++) {
        uint64_t v;
        if (!mem_read(a + (uint64_t)i * 8, &v, 8)) { printf("  0x%016llx  <nieczytelne>\n", (unsigned long long)(a + (uint64_t)i * 8)); break; }
        char hint[256];
        value_hint(v, hint, sizeof(hint));
        printf("  0x%016llx  0x%016llx  " CYAN "%s" WHITE "\n", (unsigned long long)(a + (uint64_t)i * 8), (unsigned long long)v, hint);
    }
}

/**
 * `sym <loc>`: address <-> symbol conversion.
 */
static void cmd_sym(const char *arg) {
    uint64_t a;
    char d[200] = "";
    if (!parse_loc(arg, &a)) { printf("Użycie: sym <adres|nazwa>\n"); return; }
    if (describe_addr(a, d, sizeof(d))) printf("  0x%llx = %s\n", (unsigned long long)a, d);
    else printf("  0x%llx - poza mapowaniami\n", (unsigned long long)a);
}

/**
 * Prints the command summary.
 */
static void print_help(void) {
    printf(
        "  s [n]            krok instrukcji (wchodzi w call)      c            kontynuuj\n"
        "  n                krok z pominięciem call (step over)   start        biegnij do main\n"
        "  finish           wyjdź z funkcji (step out)            q            zakończ\n"
        "  b <loc>          breakpoint programowy (int3)          hb <loc>     breakpoint sprzętowy (DR)\n"
        "  watch <loc> [len] [w|rw]   watchpoint sprzętowy        d <n>        usuń breakpoint\n"
        "  info b | info t  lista breakpointów | wątków           thread <tid> przełącz wątek\n"
        "  x <loc> [n]      zrzut n słów z podpowiedziami         sym <loc>    adres <-> symbol\n"
        "  bt               pokaż panele ponownie                 help         ta pomoc\n"
        "  <loc> = 0xADRES | symbol | symbol+0xOFF | $rsp ...  ; pusta linia powtarza poprzednie polecenie\n");
}

/**
 * Interactive REPL. Reads a line (empty line repeats the previous command),
 * splits it into up to 8 tokens and dispatches by command name. Commands that
 * work without a live process (b, hb, watch, d, info, sym, help, q) are
 * dispatched before the need_alive() check; execution commands after it.
 */
void command_loop(void) {
    char line[256], last[256] = "";

    for (;;) {
        printf(GREEN "(rdb)" WHITE " ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;

        line[strcspn(line, "\r\n")] = '\0';
        if (!line[0]) {
            if (!last[0]) continue;
            strcpy(line, last);
        } else {
            strcpy(last, line);
        }

        char *tok[8];
        int ac = 0;
        char *save = NULL;
        for (char *p = strtok_r(line, " \t", &save); p && ac < 8; p = strtok_r(NULL, " \t", &save))
            tok[ac++] = p;
        if (!ac) continue;

        const char *c = tok[0];
        #define IS(a, b) (!strcmp(c, a) || !strcmp(c, b))

        if (IS("q", "quit")) break;
        else if (IS("h", "help")) print_help();
        else if (IS("b", "break")) cmd_break(ac > 1 ? tok[1] : NULL);
        else if (IS("hb", "hbreak")) cmd_hbreak(ac > 1 ? tok[1] : NULL);
        else if (IS("w", "watch")) cmd_watch(tok, ac);
        else if (IS("d", "delete")) cmd_delete(ac > 1 ? tok[1] : NULL);
        else if (!strcmp(c, "info")) {
            if (ac > 1 && tok[1][0] == 't') cmd_info_threads();
            else cmd_info_breakpoints();
        }
        else if (IS("sym", "symbol")) cmd_sym(ac > 1 ? tok[1] : NULL);
        else if (!need_alive()) { /* message already printed */ }
        else if (IS("s", "step")) cmd_step(ac > 1 ? atoi(tok[1]) : 1);
        else if (IS("n", "next")) cmd_next();
        else if (IS("f", "finish")) cmd_finish();
        else if (IS("c", "continue")) cmd_continue();
        else if (!strcmp(c, "start")) cmd_start();
        else if (IS("t", "thread")) cmd_thread(ac > 1 ? tok[1] : NULL);
        else if (IS("x", "examine")) cmd_examine(tok, ac);
        else if (IS("bt", "where")) draw(false);
        else printf("Nieznane polecenie '%s' (help)\n", c);
        #undef IS
    }
}
