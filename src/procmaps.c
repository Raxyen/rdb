#include "procmaps.h"

#include <stdio.h>
#include <string.h>

struct region g_regions[MAX_REGIONS];
int g_nreg;

/**
 * Re-reads /proc/<pid>/maps into g_regions. Called after every stop because the memory map changes while the program runs (heap growth, dlopen, thread stacks).
 */
void refresh_maps(pid_t pid) {
    char path[64], line[1024];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    g_nreg = 0;

    FILE *f = fopen(path, "r");
    if (!f) return;

    while (fgets(line, sizeof(line), f) && g_nreg < MAX_REGIONS) {
        struct region r;
        memset(&r, 0, sizeof(r));
        unsigned long s, e, o;
        int n = sscanf(line, "%lx-%lx %4s %lx %*s %*s %511[^\n]", &s, &e, r.perms, &o, r.name);
        if (n < 4) continue;
        r.start = s; r.end = e; r.off = o;
        g_regions[g_nreg++] = r;
    }
    fclose(f);
}

/**
 * Returns the mapping that contains address `a`, or NULL if the address is unmapped.
 */
const struct region *region_of(uint64_t a) {
    for (int i = 0; i < g_nreg; i++)
        if (a >= g_regions[i].start && a < g_regions[i].end) return &g_regions[i];
    return NULL;
}

/**
 * True if `a` lies in an executable mapping. Used by the backtrace to validate return addresses.
 */
bool is_code(uint64_t a) {
    const struct region *r = region_of(a);
    return r && r->perms[2] == 'x';
}

/**
 * Last path component of a file name ("/lib/x/libc.so.6" -> "libc.so.6").
 */
const char *base_name(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}
