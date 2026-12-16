#pragma once
/**
 * Inferior (debugged process) model: threads, breakpoint table, global
 * inferior state, memory and register access.
 */
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/user.h>

#define MAX_THREADS 64
#define MAX_BP      64

/**
 * Bookkeeping for one traced thread (kernel tid). The flags implement the
 * all-stop model:
 *   running / held / has_pending / expect_sigstop describe where the thread
 *   is in the stop-resume protocol (see resume_wait / process_status), and
 *   last_req / pending_sig remember how to resume it and which signal to
 *   inject when doing so.
 */
struct thread {
    pid_t tid;
    bool used;
    bool running;        // resumed and not yet reported stopped
    bool held;           // thread reported in before its parent's clone event - parked until then
    bool has_pending;    // stopped, but its event has not been processed yet
    bool expect_sigstop; // our own SIGSTOP is still queued and must be swallowed
    int  pending_status;
    int  last_req;       // last resume request (CONT / SINGLESTEP)
    int  pending_sig;    // signal to deliver on the next resume
    bool rf_valid;       // last reported stop was a hardware execute breakpoint hit at rf_addr
    uint64_t rf_addr;    // address of that breakpoint (RF is needed only to get past it)
};

/**
 * Breakpoint flavours: software (int3 patched into memory), hardware execute breakpoint (DR0-DR3), hardware data watchpoint (DR0-DR3).
 */
enum bp_kind { BP_SW, BP_HW_EXEC, BP_WATCH };

/**
 * A breakpoint/watchpoint slot. User breakpoints get numbers idx+1; temporary
 * ones (temp = true) are allocated from the end of the array and are used
 * internally by next / finish / start. `inserted` tells whether the 0xCC byte
 * is currently in the inferior's memory (only while it runs).
 */
struct bp {
    bool used;
    bool temp;           // temporary (next / finish / start) - invisible to the user
    enum bp_kind kind;
    uint64_t addr;
    int len;             // watchpoints: 1/2/4/8
    int rw;              // watchpoint: 1 = write, 3 = read/write
    int slot;            // debug register index DR0-DR3
    uint8_t orig;        // original byte (BP_SW)
    bool inserted;
    bool warned;         // a memory-access problem was already reported for this breakpoint
    int hits;
    uint64_t old;        // previous value (watchpoints)
};

/**
 * Why the inferior stopped (or ended); produced by resume_wait() and consumed by handle_stop()/describe_stop().
 */
enum stop_kind { STOP_STEP, STOP_BREAKPOINT, STOP_HWBP, STOP_WATCH, STOP_SIGNAL, STOP_EXITED, STOP_KILLED };

/**
 * Description of one reportable stop: kind, thread, signal number and si_code, address (breakpoint address / fault address), user breakpoint number, and old/new value for watchpoints.
 */
struct stop_info {
    enum stop_kind kind;
    pid_t tid;
    int sig;
    int code;
    uint64_t addr;
    int bp_no;           // user-visible number (0 = temporary breakpoint)
    uint64_t old_val, new_val;
};

extern struct thread g_threads[MAX_THREADS];
extern struct bp g_bp[MAX_BP];
extern int g_slot_bp[4];
extern pid_t g_pid, g_cur;
extern int g_memfd;
extern bool g_alive, g_all_mode;
extern char g_msg[2048];

/** printf-style append to g_msg. */
void msg_add(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

struct thread *thread_find(pid_t tid);
struct thread *thread_add(pid_t tid);
void thread_remove(struct thread *t);
pid_t thread_first(void);

pid_t mem_tid(void);
bool mem_read(uint64_t addr, void *buf, size_t len);
bool mem_write(pid_t pid, uint64_t addr, const void *buf, size_t len);
bool get_regs(pid_t tid, struct user_regs_struct *r);
bool set_regs(pid_t tid, struct user_regs_struct *r);
