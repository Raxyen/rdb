#pragma once
/**
 * ELF symbol table of the debugged executable and address description
 * ("main+0x24", "libc.so.6+0x2a1ca", "[stack]").
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>

/**
 * One ELF symbol (function or object) as stored in g_syms. `addr` is the link-time address; add g_bias to get the runtime address.
 */
struct sym {
    uint64_t addr;
    uint64_t size;
    const char *name;   // points into the mmap'ed ELF file (mapping is kept until exit)
    uint8_t type;
};

extern struct sym *g_syms;      // sorted by address
extern size_t g_nsyms;
extern uint64_t g_bias;         // load bias (non-zero for PIE executables)

/** Loads function/object symbols of `path` into g_syms. */
void load_symbols(const char *path);
/** Releases the symbol table and the ELF mapping. */
void free_symbols(void);
/** Address -> symbol; `*off` receives the offset from the symbol start. */
const struct sym *sym_lookup(uint64_t addr, uint64_t *off);
/** Symbol name -> symbol. */
const struct sym *sym_by_name(const char *name);
/** Formats `addr` as "name" or "name+0xoff"; returns 0 if no symbol covers it. */
int symbolize_addr(uint64_t addr, char *buf, size_t sz);
/** Human-readable description of any address of the inferior; false if unmapped. */
bool describe_addr(uint64_t a, char *buf, size_t sz);
/** Startup helper: loads symbols, reads the memory map and computes g_bias. */
void init_symbols(pid_t pid);
