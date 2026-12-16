#include "engine.h"
#include "breakpoints.h"
#include "ansi.h"

#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>

/**
 * Resumes one thread (PTRACE_CONT or SINGLESTEP), delivering any pending signal, and marks it running. Calls prep_rf() first so a hardware execute breakpoint that was just reported does not re-trigger.
 */
static void resume_thread(struct thread *t, int req) {
    int sig = t->pending_sig;
    t->pending_sig = 0;
    prep_rf(t);
    t->last_req = req;
    if (ptrace(req, t->tid, NULL, (void *)(long)sig) == 0)
        t->running = true;
}

/**
 * Signals that are forwarded to the program without bothering the user (SIGCHLD, SIGWINCH, SIGALRM, ...).
 */
static bool is_ignored_signal(int sig) {
    return sig == SIGCHLD || sig == SIGWINCH || sig == SIGALRM || sig == SIGURG ||
           sig == SIGPROF || sig == SIGVTALRM || sig == SIGIO;
}

/**
 * Core event interpreter: turns one waitpid() status into a decision.
 * Returns true if the user must be told (si is filled), false if the event was
 * handled silently and the thread was already resumed. Handles, in order:
 *   1. exit/kill of a thread or of the whole process;
 *   2. a thread we have never seen (reports before its parent's clone event);
 *   3. PTRACE_EVENT_CLONE   -> adopt the new thread, copy DR0-DR7 into it;
 *      PTRACE_EVENT_FORK/VFORK -> detach_child();
 *   4. our own SIGSTOP (from stop_all_others) -> swallow;
 *   5. SIGTRAP: DR6 says hardware breakpoint/watchpoint -> STOP_HWBP/STOP_WATCH
 *      (with old/new value); single-step -> STOP_STEP; rip-1 is a software
 *      breakpoint -> rewind rip, STOP_BREAKPOINT; otherwise a foreign SIGTRAP;
 *   6. harmless signals -> re-inject and continue;
 *   7. every other signal (SIGSEGV, SIGFPE, ...) -> STOP_SIGNAL with
 *      siginfo (fault address, si_code); the signal is kept in pending_sig and
 *      delivered on the next resume.
 */
static bool process_status(pid_t tid, int status, struct stop_info *si) {
    struct thread *t = thread_find(tid);

    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        if (t) thread_remove(t);
        if (tid == g_pid) {
            g_alive = false;
            si->tid = tid;
            if (WIFEXITED(status)) { si->kind = STOP_EXITED; si->code = WEXITSTATUS(status); }
            else                   { si->kind = STOP_KILLED; si->sig  = WTERMSIG(status); }
            return true;
        }
        msg_add("[wątek %d zakończył działanie]\n", tid);
        return false;
    }
    if (!WIFSTOPPED(status)) return false;

    if (!t) {                          // a new thread reported in before the parent's clone event
        t = thread_add(tid);
        if (t) t->held = true;
        return false;
    }
    t->running = false;

    int sig = WSTOPSIG(status);
    int ev  = (status >> 16) & 0xff;

    if (sig == SIGTRAP && ev) {
        unsigned long m = 0;
        if (ev == PTRACE_EVENT_CLONE) {
            ptrace(PTRACE_GETEVENTMSG, tid, NULL, &m);
            pid_t ntid = (pid_t)m;
            struct thread *nt = thread_find(ntid);
            if (!nt) {
                int st;
                if (waitpid(ntid, &st, __WALL) == ntid && WIFSTOPPED(st))
                    nt = thread_add(ntid);
            }
            if (nt) {
                nt->held = false;
                nt->running = false;
                hw_apply(ntid);        // a new thread does not inherit DR0-DR7
                msg_add("[nowy wątek %d]\n", ntid);
                if (g_all_mode) resume_thread(nt, PTRACE_CONT);
            }
        } else if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK) {
            ptrace(PTRACE_GETEVENTMSG, tid, NULL, &m);
            pid_t child = (pid_t)m;
            int st;
            if (waitpid(child, &st, __WALL) == child) detach_child(child);
            msg_add("[fork: proces potomny %d odłączony, śledzę rodzica]\n", child);
        }
        resume_thread(t, t->last_req);
        return false;
    }

    if (sig == SIGSTOP && t->expect_sigstop) {   // our own SIGSTOP from stop_all_others
        t->expect_sigstop = false;
        resume_thread(t, t->last_req);
        return false;
    }

    si->tid = tid;

    if (sig == SIGTRAP) {
        long dr6 = peek_dr(tid, 6);
        if (dr6 != -1 && (dr6 & 0xF)) {
            poke_dr(tid, 6, 0);
            int slot = __builtin_ctzl((unsigned long)dr6 & 0xF);
            int idx = g_slot_bp[slot];
            if (idx >= 0) {
                struct bp *b = &g_bp[idx];
                b->hits++;
                si->bp_no = idx + 1;
                si->addr  = b->addr;
                si->kind  = (b->kind == BP_WATCH) ? STOP_WATCH : STOP_HWBP;
                if (b->kind == BP_HW_EXEC) {     // the next resume must get past this breakpoint (see prep_rf)
                    t->rf_valid = true;
                    t->rf_addr  = b->addr;
                }
                if (b->kind == BP_WATCH) {
                    uint64_t nv = 0;
                    mem_read(b->addr, &nv, (size_t)b->len);
                    si->old_val = b->old;
                    si->new_val = nv;
                    b->old = nv;
                }
                return true;
            }
        }
        if (t->last_req == PTRACE_SINGLESTEP) { si->kind = STOP_STEP; return true; }

        struct user_regs_struct r;
        if (get_regs(tid, &r)) {
            struct bp *b = bp_find_sw(r.rip - 1);
            if (b) {
                r.rip -= 1;                      // step back over the 0xCC byte
                set_regs(tid, &r);
                si->kind  = STOP_BREAKPOINT;
                si->addr  = b->addr;
                si->bp_no = b->temp ? 0 : (int)(b - g_bp) + 1;
                if (!b->temp) b->hits++;
                return true;
            }
        }
        si->kind = STOP_SIGNAL;                  // foreign int3 / raise(SIGTRAP)
        si->sig  = SIGTRAP;
        return true;
    }

    if (is_ignored_signal(sig)) {                // transparent: deliver and keep going
        t->pending_sig = sig;
        resume_thread(t, t->last_req);
        return false;
    }

    si->kind = STOP_SIGNAL;
    si->sig  = sig;
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &info) == 0) {
        si->code = info.si_code;
        si->addr = (uint64_t)info.si_addr;
    }
    t->pending_sig = sig;                        // will be delivered on resume
    return true;
}

/**
 * All-stop implementation: after one thread reported an event, stop every
 * other running thread with tgkill(SIGSTOP) + waitpid. If such a thread had
 * meanwhile produced a different event, keep it as pending (and remember that
 * our SIGSTOP is still queued) so resume_wait() processes it next.
 */
static void stop_all_others(pid_t except) {
    for (int i = 0; i < MAX_THREADS; i++) {
        struct thread *t = &g_threads[i];
        if (!t->used || t->tid == except || !t->running) continue;

        syscall(SYS_tgkill, g_pid, t->tid, SIGSTOP);
        int st;
        if (waitpid(t->tid, &st, __WALL) < 0) { thread_remove(t); continue; }
        t->running = false;

        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            msg_add("[wątek %d zakończył działanie]\n", t->tid);
            thread_remove(t);
            continue;
        }
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP && !((st >> 16) & 0xff))
            continue;

        t->has_pending = true;
        t->pending_status = st;
        t->expect_sigstop = true;
    }
}

/**
 * A thread standing exactly on a breakpoint address cannot simply continue
 * (it would execute the original instruction only after removing 0xCC, and
 * the breakpoints are not inserted yet). It single-steps first, before
 * insert_bps(). If the step produced an unusual event it is stored as pending.
 */
static bool step_off_bp(struct thread *t) {
    struct user_regs_struct r;
    if (t->running || t->held || t->has_pending || !get_regs(t->tid, &r)) return false;
    if (!bp_find_sw(r.rip)) return false;

    resume_thread(t, PTRACE_SINGLESTEP);
    int st;
    if (waitpid(t->tid, &st, __WALL) < 0) { thread_remove(t); return false; }
    t->running = false;

    if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP && !((st >> 16) & 0xff)) {
        long dr6 = peek_dr(t->tid, 6);
        if (!(dr6 != -1 && (dr6 & 0xF))) return false;   // plain single-step
    }
    t->has_pending = true;
    t->pending_status = st;
    return true;
}

/**
 * The resume/wait engine used by every execution command.
 *   req = PTRACE_CONT or PTRACE_SINGLESTEP for the current thread,
 *   all = also resume the other threads (with CONT).
 * Algorithm: (1) process deferred events; (2) for CONT, step threads off
 * breakpoints and insert 0xCC; (3) resume threads; (4) waitpid(-1, __WALL) in a
 * loop, feeding process_status() until it reports something to show;
 * (5) stop all other threads and remove the breakpoints.
 * Returns the stop description.
 */
struct stop_info resume_wait(int req, bool all) {
    struct stop_info si;
    g_all_mode = all;
    if (!thread_find(g_cur)) g_cur = thread_first();

retry:
    memset(&si, 0, sizeof(si));

    for (int i = 0; i < MAX_THREADS; i++) {      // deferred events first
        struct thread *t = &g_threads[i];
        if (!t->used || !t->has_pending) continue;
        t->has_pending = false;
        if (process_status(t->tid, t->pending_status, &si)) return si;
    }

    if (req == PTRACE_CONT) {
        bool stashed = false;
        for (int i = 0; i < MAX_THREADS; i++)
            if (g_threads[i].used && step_off_bp(&g_threads[i])) stashed = true;
        if (stashed) goto retry;
        insert_bps();
    }

    int resumed = 0;
    for (int i = 0; i < MAX_THREADS; i++) {
        struct thread *t = &g_threads[i];
        if (!t->used || t->held || t->running) continue;
        if (t->tid == g_cur)  { resume_thread(t, req); resumed++; }
        else if (all)         { resume_thread(t, PTRACE_CONT); resumed++; }
    }
    if (!resumed) {
        remove_bps();
        si.kind = STOP_STEP;
        si.tid = g_cur;
        return si;
    }

    for (;;) {
        int status;
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            g_alive = false;
            si.kind = STOP_EXITED;
            si.tid = g_pid;
            break;
        }
        if (process_status(w, status, &si)) break;
    }

    if (g_alive) {
        stop_all_others(si.tid);
        remove_bps();
    } else {
        for (int i = 0; i < MAX_BP; i++) g_bp[i].inserted = false;
    }
    return si;
}

/**
 * Runs at full speed (PTRACE_CONT, all threads) until a temporary breakpoint at
 * `addr` is reached - the mechanism behind next, finish and start.
 * rsp_floor != 0 means "only stop when rsp > rsp_floor" which filters out
 * deeper recursive activations of the same code. Hits by other threads are
 * ignored. Any other event (user breakpoint, signal, watchpoint, process exit)
 * ends the run early and is returned as is.
 */
struct stop_info run_to_temp(uint64_t addr, uint64_t rsp_floor, pid_t tid) {
    struct stop_info si;
    memset(&si, 0, sizeof(si));

    int idx = bp_alloc(true);
    if (idx < 0) {
        msg_add("Brak wolnych slotów na breakpoint tymczasowy.\n");
        si.kind = STOP_STEP;
        si.tid = tid;
        return si;
    }
    memset(&g_bp[idx], 0, sizeof(g_bp[idx]));
    g_bp[idx].used = true;
    g_bp[idx].temp = true;
    g_bp[idx].kind = BP_SW;
    g_bp[idx].addr = addr;

    for (;;) {
        si = resume_wait(PTRACE_CONT, true);
        if (si.kind == STOP_BREAKPOINT && si.bp_no == 0) {
            if (si.tid != tid) continue;               // a different thread hit it
            struct user_regs_struct r;
            if (!get_regs(si.tid, &r) || rsp_floor == 0 || r.rsp > rsp_floor) {
                si.kind = STOP_STEP;
                break;
            }
            continue;                                  // deeper recursion frame
        }
        break;
    }
    g_bp[idx].used = false;
    return si;
}
