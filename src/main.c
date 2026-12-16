/**
 * rdb - entry point: launches the target under ptrace and starts the REPL.
 */
#include "ansi.h"
#include "commands.h"
#include "inferior.h"
#include "state.h"
#include "symbols.h"
#include "ui.h"

#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/personality.h>

/* Older headers may lack PTRACE_O_EXITKILL (kill the tracee if the tracer dies). */
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL (1 << 20)
#endif

/**
 * Startup sequence:
 *   1. fork(); the child disables ASLR (personality), calls PTRACE_TRACEME and
 *      execvp()s the target, which stops at its first instruction;
 *   2. the parent waits, sets PTRACE_O_TRACECLONE / TRACEFORK / TRACEVFORK /
 *      EXITKILL, registers the main thread and opens /proc/<pid>/mem;
 *   3. loads symbols, reads the first state and draws the panels;
 *   4. runs command_loop();
 *   5. on exit kills the inferior if it is still alive.
 */
int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: ./rdb <executable> [args...]\n");
        return 1;
    }

    pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        personality(ADDR_NO_RANDOMIZE);          // stable addresses across runs
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        if (execvp(argv[1], &argv[1]) == -1) {
            perror("execvp");
            _exit(1);
        }
    }

    int status;
    waitpid(pid, &status, 0);
    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "Nie udało się uruchomić procesu.\n");
        return 1;
    }

    g_pid = g_cur = pid;
    g_alive = true;

    // trace threads and child processes; kill the target if the debugger dies
    long opts = PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, pid, NULL, (void *)opts) == -1)
        perror("PTRACE_SETOPTIONS");
    thread_add(pid);

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    g_memfd = open(path, O_RDWR);

    init_symbols(pid);
    if (!g_nsyms)
        msg_add(GRAY "Brak symboli (binarka zstripowana?) - adresy będą surowe." WHITE "\n");

    refresh_state();
    prev_regs = regs;
    msg_add(GRAY "Zatrzymano na starcie programu. 'start' = do main, 'help' = polecenia." WHITE "\n");
    draw(true);

    command_loop();

    if (g_alive) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, __WALL);
    }
    if (g_memfd >= 0) close(g_memfd);
    free_symbols();                              // explicit munmap + free of the symbol table
    return 0;
}
