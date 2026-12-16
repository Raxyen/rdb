#include "symbols.h"
#include "procmaps.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <elf.h>
#include <sys/mman.h>
#include <sys/stat.h>

struct sym *g_syms;
size_t g_nsyms;
uint64_t g_bias;
static const uint8_t *g_elf_map;       // mmap'ed ELF image that the symbol names point into
static size_t g_elf_size;              // its size (both released by free_symbols())
static int g_elf_type;
static char g_exe_path[PATH_MAX];

/**
 * qsort comparator: by address, then functions before objects, then by name (so that the preferred alias sorts first).
 */
static int sym_cmp(const void *a, const void *b) {
    const struct sym *x = a, *y = b;
    if (x->addr != y->addr) return x->addr < y->addr ? -1 : 1;
    if (x->type != y->type) return x->type == STT_FUNC ? -1 : 1;
    return strcmp(x->name, y->name);
}

/**
 * Reads function/object symbols from the executable (.symtab, or .dynsym when
 * the file is stripped) into g_syms. The file is mmap'ed read-only and kept
 * mapped (g_elf_map) because symbol names point into it; free_symbols()
 * unmaps it on shutdown. Every offset and size taken from
 * the ELF headers is validated against the file size, so a malformed file is
 * ignored instead of crashing the debugger. Result: sorted by address with
 * duplicate addresses removed.
 */
void load_symbols(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;

    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) { close(fd); return; }
    size_t size = (size_t)st.st_size;

    const uint8_t *m = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)m;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_X86_64) {
        munmap((void *)m, size);
        return;
    }
    g_elf_type = eh->e_type;

    if (!eh->e_shoff || eh->e_shentsize != sizeof(Elf64_Shdr) || eh->e_shoff > size ||
        (size - eh->e_shoff) / sizeof(Elf64_Shdr) < eh->e_shnum) {
        munmap((void *)m, size);
        return;
    }

    const Elf64_Shdr *sh = (const Elf64_Shdr *)(m + eh->e_shoff);
    const Elf64_Shdr *symtab = NULL;
    for (int i = 0; i < eh->e_shnum && !symtab; i++)
        if (sh[i].sh_type == SHT_SYMTAB) symtab = &sh[i];
    for (int i = 0; i < eh->e_shnum && !symtab; i++)
        if (sh[i].sh_type == SHT_DYNSYM) symtab = &sh[i];

    if (!symtab || symtab->sh_link >= eh->e_shnum) { munmap((void *)m, size); return; }
    const Elf64_Shdr *str = &sh[symtab->sh_link];

    if (symtab->sh_offset > size || symtab->sh_size > size - symtab->sh_offset ||
        str->sh_offset > size || str->sh_size > size - str->sh_offset) {
        munmap((void *)m, size);
        return;
    }

    size_t n = symtab->sh_size / sizeof(Elf64_Sym);
    const Elf64_Sym *es = (const Elf64_Sym *)(m + symtab->sh_offset);
    const char *strs = (const char *)(m + str->sh_offset);

    g_syms = calloc(n ? n : 1, sizeof(struct sym));
    if (!g_syms) { munmap((void *)m, size); return; }

    for (size_t i = 0; i < n; i++) {
        uint8_t type = ELF64_ST_TYPE(es[i].st_info);
        if (type != STT_FUNC && type != STT_OBJECT) continue;
        if (es[i].st_shndx == SHN_UNDEF || es[i].st_value == 0 || es[i].st_name == 0) continue;
        if (es[i].st_name >= str->sh_size) continue;
        if (!memchr(strs + es[i].st_name, 0, str->sh_size - es[i].st_name)) continue;

        g_syms[g_nsyms].addr = es[i].st_value;
        g_syms[g_nsyms].size = es[i].st_size;
        g_syms[g_nsyms].name = strs + es[i].st_name;
        g_syms[g_nsyms].type = type;
        g_nsyms++;
    }

    qsort(g_syms, g_nsyms, sizeof(struct sym), sym_cmp);

    // drop aliases at the same address (the first one after sorting wins)
    size_t w = 0;
    for (size_t i = 0; i < g_nsyms; i++)
        if (w == 0 || g_syms[i].addr != g_syms[w - 1].addr)
            g_syms[w++] = g_syms[i];
    g_nsyms = w;

    g_elf_map  = m;                       // keep the mapping: symbol names point into it
    g_elf_size = size;
}

/**
 * Releases everything load_symbols() acquired: the symbol array and the ELF
 * mapping. After this call no `name` pointer from g_syms may be used, so the
 * table is emptied as well. Called once, on debugger shutdown.
 */
void free_symbols(void) {
    free(g_syms);
    g_syms  = NULL;
    g_nsyms = 0;
    if (g_elf_map) {
        munmap((void *)g_elf_map, g_elf_size);
        g_elf_map  = NULL;
        g_elf_size = 0;
    }
}

/**
 * Address -> symbol. Binary-searches for the last symbol with addr <= address
 * (after removing g_bias). Accepts the match only if the offset lies inside
 * the symbol (or within 0x1000 bytes for size-less symbols). `*off` receives
 * the offset from the symbol start.
 */
const struct sym *sym_lookup(uint64_t addr, uint64_t *off) {
    if (!g_nsyms || addr < g_bias) return NULL;
    uint64_t a = addr - g_bias;

    size_t lo = 0, hi = g_nsyms;           // binary search: find the last symbol with addr <= a
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_syms[mid].addr <= a) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;

    const struct sym *s = &g_syms[lo - 1];
    uint64_t o = a - s->addr;
    if (s->size ? o >= s->size : o >= 0x1000) return NULL;
    *off = o;
    return s;
}

/**
 * Symbol name -> symbol (linear search). Used by parse_loc(), cmd_start() and cmd_watch().
 */
const struct sym *sym_by_name(const char *name) {
    for (size_t i = 0; i < g_nsyms; i++)
        if (!strcmp(g_syms[i].name, name)) return &g_syms[i];
    return NULL;
}

/**
 * Formats `addr` as "name" or "name+0xoff" using the main executable's symbols. Returns 0 if no symbol covers the address. Also used by the disassembler formatter.
 */
int symbolize_addr(uint64_t addr, char *buf, size_t sz) {
    uint64_t off;
    const struct sym *s = sym_lookup(addr, &off);
    if (!s) return 0;
    if (off) snprintf(buf, sz, "%s+0x%llx", s->name, (unsigned long long)off);
    else     snprintf(buf, sz, "%s", s->name);
    return 1;
}

/**
 * Human-readable description of an arbitrary address:
 *   main executable   -> "main+0x24" (via symbols; falls back to file+offset)
 *   [stack]/[heap]    -> the pseudo-name
 *   anonymous mapping -> "anon"
 *   other file        -> "libc.so.6+0x2a1ca" (offset inside the file)
 * Returns false when the address is not mapped.
 */
bool describe_addr(uint64_t a, char *buf, size_t sz) {
    const struct region *r = region_of(a);
    if (!r) return false;

    if (g_exe_path[0] && !strcmp(r->name, g_exe_path)) {
        if (symbolize_addr(a, buf, sz)) return true;
    } else if (r->name[0] == '[') {
        snprintf(buf, sz, "%s", r->name);
        return true;
    } else if (!r->name[0]) {
        snprintf(buf, sz, "anon");
        return true;
    }
    snprintf(buf, sz, "%s+0x%llx", base_name(r->name), (unsigned long long)(a - r->start + r->off));
    return true;
}

/**
 * Startup helper: finds the executable path via /proc/<pid>/exe, loads its symbols, reads the memory map and computes g_bias (start of the executable's first mapping for PIE / ET_DYN, 0 otherwise).
 */
void init_symbols(pid_t pid) {
    char link[64];
    snprintf(link, sizeof(link), "/proc/%d/exe", pid);
    ssize_t n = readlink(link, g_exe_path, sizeof(g_exe_path) - 1);
    if (n < 0) { g_exe_path[0] = '\0'; return; }
    g_exe_path[n] = '\0';

    load_symbols(g_exe_path);
    refresh_maps(pid);

    g_bias = 0;
    if (g_elf_type == ET_DYN) {
        for (int i = 0; i < g_nreg; i++)
            if (!strcmp(g_regions[i].name, g_exe_path)) { g_bias = g_regions[i].start; break; }
    }
}
