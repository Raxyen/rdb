#pragma once

/**
 * ANSI SGR escape sequences used for coloring the UI and the disassembly.
 * Every colored fragment is closed with WHITE (the default foreground).
 */
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[93m"
#define BLUE    "\033[34m"
#define MAGENTA "\033[35m"
#define CYAN    "\033[36m"
#define WHITE   "\033[37m"
#define GRAY    "\033[90m"
#define PURPLE  "\033[38;5;135m"
#define GOLD    "\033[38;5;100m"
#define LIME    "\033[92m"
