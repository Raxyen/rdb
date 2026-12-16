#pragma once
/**
 * /proc/<pid>/maps: the memory map of the debugged process.
 */
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

#define MAX_REGIONS 1024

/**
 * One line of /proc/<pid>/maps: address range, permissions (rwxp), file offset and mapped file name or pseudo-name such as [stack], [heap].
 */
struct region {
    uint64_t start, end, off;
    char perms[5];
    char name[512];
};

extern struct region g_regions[MAX_REGIONS];
extern int g_nreg;

/** Re-reads /proc/<pid>/maps into g_regions. */
void refresh_maps(pid_t pid);
/** Mapping that contains `a`, or NULL. */
const struct region *region_of(uint64_t a);
/** True if `a` lies in an executable mapping. */
bool is_code(uint64_t a);
/** Last path component of a file name. */
const char *base_name(const char *p);
