#include "inferior.h"

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <sys/ptrace.h>

struct thread g_threads[MAX_THREADS];
struct bp g_bp[MAX_BP];
int g_slot_bp[4] = {-1, -1, -1, -1};
pid_t g_pid, g_cur;
int g_memfd = -1;
bool g_alive, g_all_mode;
char g_msg[2048];

/**
 * printf-style append to g_msg. Messages (new thread, fork, breakpoint hit...) are collected while the inferior runs and shown after the panels.
 */
void msg_add(const char *fmt, ...) {
    size_t len = strlen(g_msg);
    if (len >= sizeof(g_msg) - 1) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_msg + len, sizeof(g_msg) - len, fmt, ap);
    va_end(ap);
}

// --- threads ------------------------------------------------------------------

/**
 * Looks up a thread by tid; NULL if not tracked.
 */
struct thread *thread_find(pid_t tid) {
    for (int i = 0; i < MAX_THREADS; i++)
        if (g_threads[i].used && g_threads[i].tid == tid) return &g_threads[i];
    return NULL;
}

/**
 * Registers a thread (or returns the existing entry). Returns NULL when the table is full.
 */
struct thread *thread_add(pid_t tid) {
    struct thread *t = thread_find(tid);
    if (t) return t;
    for (int i = 0; i < MAX_THREADS; i++) {
        if (!g_threads[i].used) {
            memset(&g_threads[i], 0, sizeof(g_threads[i]));
            g_threads[i].used = true;
            g_threads[i].tid = tid;
            g_threads[i].last_req = PTRACE_CONT;
            return &g_threads[i];
        }
    }
    return NULL;
}

/**
 * Forgets a thread (zeroes its slot).
 */
void thread_remove(struct thread *t) {
    memset(t, 0, sizeof(*t));
}

/**
 * Returns any tracked, non-parked thread; used to pick a new current thread if g_cur disappeared.
 */
pid_t thread_first(void) {
    for (int i = 0; i < MAX_THREADS; i++)
        if (g_threads[i].used && !g_threads[i].held) return g_threads[i].tid;
    return 0;
}

// --- memory and registers ------------------------------------------------------

/**
 * Thread id used for ptrace memory calls (current thread, or the leader). Memory is shared, so any stopped thread works.
 */
pid_t mem_tid(void) { return g_cur ? g_cur : g_pid; }

/**
 * Reads `len` bytes from the inferior. Fast path: pread() on /proc/<pid>/mem. Fallback: word-wise PTRACE_PEEKDATA with alignment handling. Returns false if any part is unreadable.
 */
bool mem_read(uint64_t addr, void *buf, size_t len) {
    if (g_memfd >= 0) {
        ssize_t n = pread(g_memfd, buf, len, (off_t)addr);
        if (n == (ssize_t)len) return true;
    }
    // fallback path via PTRACE_PEEKDATA
    uint8_t *out = buf;
    for (size_t i = 0; i < len;) {
        uint64_t a = addr + i, base = a & ~7ULL;
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, mem_tid(), (void *)base, NULL);
        if (w == -1 && errno) return false;
        size_t off = a - base, n = 8 - off;
        if (n > len - i) n = len - i;
        memcpy(out + i, (uint8_t *)&w + off, n);
        i += n;
    }
    return true;
}

/**
 * Writes `len` bytes into the inferior (works on read-only code pages, which is how int3 gets planted). Uses /proc/<pid>/mem for the leader, otherwise read-modify-write with PEEKDATA/POKEDATA.
 */
bool mem_write(pid_t pid, uint64_t addr, const void *buf, size_t len) {
    if (pid == g_pid && g_memfd >= 0) {
        if (pwrite(g_memfd, buf, len, (off_t)addr) == (ssize_t)len) return true;
    }
    const uint8_t *in = buf;
    for (size_t i = 0; i < len;) {
        uint64_t a = addr + i, base = a & ~7ULL;
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)base, NULL);
        if (w == -1 && errno) return false;
        size_t off = a - base, n = 8 - off;
        if (n > len - i) n = len - i;
        memcpy((uint8_t *)&w + off, in + i, n);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)base, (void *)w) == -1) return false;
        i += n;
    }
    return true;
}

/**
 * PTRACE_GETREGS wrapper (general-purpose registers of one stopped thread).
 */
bool get_regs(pid_t tid, struct user_regs_struct *r) {
    return ptrace(PTRACE_GETREGS, tid, NULL, r) == 0;
}

/**
 * PTRACE_SETREGS wrapper.
 */
bool set_regs(pid_t tid, struct user_regs_struct *r) {
    return ptrace(PTRACE_SETREGS, tid, NULL, r) == 0;
}
