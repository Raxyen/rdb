/**
 * x86-64 disassembler: register/opcode tables, decoder and formatter.
 */
#include "disasm.h"
#include "ansi.h"
#include "symbols.h"

#include <stdio.h>
#include <string.h>

/**
 * Register name tables indexed by register number 0..15 (the REX extension bit
 * selects 8..15). regs8_legacy/regs8_rex differ in numbers 4..7 (AH.. vs SPL..).
 */
static const char *regs64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};

static const char *regs32[16] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
};

static const char *regs8_legacy[16] = {
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
};

static const char *regs8_rex[16] = {
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
};

/**
 * Single-byte instructions without operands. Looked up by decode_no_args().
 */
static const struct instruction_desc no_args_opcodes[] = {
    {0x90, "nop",   1},
    {0xC3, "ret",   1},
    {0xCC, "int3",  1},
    {0xC9, "leave", 1},
    {0xF4, "hlt",   1}
};

/**
 * Relative branches: Jcc rel8 (70-7F), JMP rel8 (EB), CALL rel32 (E8), JMP rel32 (E9). `length` is the full instruction length. Looked up by decode_jump().
 */
static const struct instruction_desc jumps_opcodes[] = {
    {0x70, "jo",   2}, {0x71, "jno",  2}, {0x72, "jb",   2}, {0x73, "jae",  2},
    {0x74, "je",   2}, {0x75, "jne",  2}, {0x76, "jbe",  2}, {0x77, "ja",   2},
    {0x78, "js",   2}, {0x79, "jns",  2}, {0x7A, "jp",   2}, {0x7B, "jnp",  2},
    {0x7C, "jl",   2}, {0x7D, "jge",  2}, {0x7E, "jle",  2}, {0x7F, "jg",   2},
    {0xEB, "jmp",  2}, {0xE8, "call", 5}, {0xE9, "jmp",  5}
};

/**
 * 0F-prefixed opcodes (indexed by the second byte): syscall, rdtsc, Jcc rel32 and imul (the only one needing ModR/M).
 */
static const struct instruction_desc two_bytes_opcodes[] = {
    {0x05, "syscall", 2},
    {0x31, "rdtsc",   2},
    {0x84, "je",      6},
    {0x85, "jne",     6},
    {0x86, "jbe",     6},
    {0x87, "ja",      6},
    {0xAF, "imul",   -1, REG_RM, 0, "QWORD"}
};

/**
 * One-byte opcodes that use ModR/M (or a fixed register + immediate), optionally preceded by a REX prefix: mov/lea, ALU ops, test/cmp, opcode groups, xchg, pop r/m, movsxd.
 */
static const struct instruction_desc rex_opcodes[] = {
    // move
    {0x88, "mov",    -1, RM_REG,       0, "BYTE"},
    {0x89, "mov",    -1, RM_REG,       0, "QWORD"},
    {0x8B, "mov",    -1, REG_RM,       0, "QWORD"},
    {0xC7, "mov",    -1, RM_IMM,       4, "QWORD"},
    {0x8D, "lea",    -1, REG_RM,       0, ""},

    // arithmetic
    {0x00, "add",    -1, RM_REG,       0, "BYTE"},
    {0x01, "add",    -1, RM_REG,       0, "QWORD"},
    {0x02, "add",    -1, REG_RM,       0, "BYTE"},
    {0x03, "add",    -1, REG_RM,       0, "QWORD"},
    {0x04, "add",     2, FIXEDREG_IMM, 1, "BYTE"},
    {0x05, "add",     5, FIXEDREG_IMM, 4, "QWORD"},
    {0x11, "adc",    -1, RM_REG,       0, "QWORD"},
    {0x13, "adc",    -1, REG_RM,       0, "QWORD"},
    {0x19, "sbb",    -1, RM_REG,       0, "QWORD"},
    {0x1B, "sbb",    -1, REG_RM,       0, "QWORD"},
    {0x29, "sub",    -1, RM_REG,       0, "QWORD"},
    {0x2B, "sub",    -1, REG_RM,       0, "QWORD"},

    // bitwise
    {0x21, "and",    -1, RM_REG,       0, "QWORD"},
    {0x23, "and",    -1, REG_RM,       0, "QWORD"},
    {0x09, "or",     -1, RM_REG,       0, "QWORD"},
    {0x0B, "or",     -1, REG_RM,       0, "QWORD"},
    {0x31, "xor",    -1, RM_REG,       0, "QWORD"},
    {0x33, "xor",    -1, REG_RM,       0, "QWORD"},
    {0x85, "test",   -1, RM_REG,       0, "QWORD"},

    // compare
    {0x39, "cmp",    -1, RM_REG,       0, "QWORD"},
    {0x3B, "cmp",    -1, REG_RM,       0, "QWORD"},

    // opcode groups
    {0x80, "grp80",  -1, RM_IMM,       1, "BYTE"},
    {0x81, "grp81",  -1, RM_IMM,       4, "QWORD"},
    {0x83, "grp83",  -1, RM_IMM,       1, "QWORD"},
    {0xC1, "grpC1",  -1, RM_IMM,       1, "QWORD"},

    // exchange, stack, sign-extend
    {0x87, "xchg",   -1, RM_REG,       0, "QWORD"},
    {0x8F, "pop",    -1, RM_ONLY,      0, "QWORD"},
    {0x63, "movsxd", -1, REG_RM,       0, "DWORD"}
};

/**
 * Linear search of an opcode table. Returns the matching row or NULL.
 */
static const struct instruction_desc *search_opcode(const struct instruction_desc *set, size_t count, uint16_t opcode) {
    for (size_t i = 0; i < count; i++) {
        if (set[i].opcode == opcode)
            return &set[i];
    }
    return NULL;
}

/**
 * Parses a possible REX prefix byte. Returns .present = false if `byte` is not 0x40-0x4F.
 */
static struct rex_prefix parse_rex(uint8_t byte) {
    struct rex_prefix rex = {0};
    if ((byte & 0xF0) == 0x40) {
        rex.present = true;
        rex.w = (byte >> 3) & 1;
        rex.r = (byte >> 2) & 1;
        rex.x = (byte >> 1) & 1;
        rex.b = byte & 1;
    }
    return rex;
}

/**
 * Decodes a SIB byte at bytes[pos]: scale = 1<<ss; index == 4 (without REX.X)
 * means "no index"; base == 5 with mod == 0 means "no base, disp32 follows".
 * Fills `ea` and returns the number of bytes consumed (SIB + optional disp32).
 */
static size_t decode_sib(const uint8_t *bytes, size_t pos, uint8_t mod, struct rex_prefix rex, struct effective_address *ea) {
    size_t cur = pos;
    uint8_t sib   = bytes[cur++];
    uint8_t ss    = (sib >> 6) & 0x3;
    uint8_t index = (sib >> 3) & 0x7;
    uint8_t base  = sib & 0x7;

    ea->scale = 1 << ss;

    if (!(index == 0x4 && !rex.x)) {
        ea->has_index = true;
        ea->index_reg = index + (rex.x << 3);
    }

    if (mod == 0x0 && base == 0x5) {
        ea->has_base      = false;
        ea->disp          = *(int32_t *)&bytes[cur];
        ea->has_disp      = true;
        ea->disp_hex_only = true;
        cur += 4;
    } else {
        ea->has_base = true;
        ea->base_reg = base + (rex.b << 3);
    }

    return cur - pos;
}

/**
 * Decodes the memory operand that follows a ModR/M byte (mod != 3):
 *   mod=0, rm=5 -> RIP-relative disp32;  rm=4 -> SIB;  mod=1 -> disp8;  mod=2 -> disp32.
 * `pos` points just after the ModR/M byte; returns bytes consumed from there.
 */
static size_t decode_effective_address(const uint8_t *bytes, size_t pos, uint8_t mod, uint8_t rm, struct rex_prefix rex, struct effective_address *ea) {
    size_t cur = pos;
    memset(ea, 0, sizeof(*ea));

    if (mod == 0x0 && rm == 0x5) {
        ea->is_rip_rel    = true;
        ea->disp          = *(int32_t *)&bytes[cur];
        ea->has_disp      = true;
        ea->disp_hex_only = true;
        return 4;
    }

    if (rm == 0x4) {
        cur += decode_sib(bytes, cur, mod, rex, ea);
    } else {
        ea->has_base = true;
        ea->base_reg = rm + (rex.b << 3);
    }

    if (mod == 0x1) {
        ea->disp     = (int8_t)bytes[cur++];
        ea->has_disp = true;
    } else if (mod == 0x2) {
        ea->disp     = *(int32_t *)&bytes[cur];
        ea->has_disp = true;
        cur += 4;
    }

    return cur - pos;
}

/**
 * Maps an opcode-group name plus the ModR/M reg field to a mnemonic (group 1: add/or/adc/sbb/and/sub/xor/cmp, group 2: shifts/rotates). Returns "UNKNOWN" for reserved slots.
 */
static const char *resolve_group_mnemonic(const char *grp_name, uint8_t reg) {
    if (!strcmp(grp_name, "grp80") || !strcmp(grp_name, "grp81") || !strcmp(grp_name, "grp83")) {
        static const char * const grp1[8] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
        return grp1[reg & 0x7];
    }
    if (!strcmp(grp_name, "grpC1")) {
        static const char * const grp2[8] = {"rol", "ror", "rcl", "rcr", "shl", "shr", "UNKNOWN", "sar"};
        return grp2[reg & 0x7];
    }
    return "UNKNOWN";
}

/**
 * Chooses the register view for an instruction: BYTE ops use the 8-bit view (legacy or REX naming), otherwise REX.W selects 64-bit and the default is 32-bit.
 */
static enum reg_width determine_data_width(const struct instruction_desc *desc, struct rex_prefix rex) {
    if (desc->operand_size && !strcmp(desc->operand_size, "BYTE"))
        return rex.present ? WIDTH_8_REX : WIDTH_8_LEGACY;
    return rex.w ? WIDTH_64 : WIDTH_32;
}

/**
 * Decodes relative jumps/calls (table jumps_opcodes). The target is computed as rip + length + signed displacement and stored as an absolute OP_REL operand. Returns false if bytes[0] is not a branch opcode.
 */
static bool decode_jump(const uint8_t *bytes, uint64_t rip, struct decoded_instr *out) {
    const struct instruction_desc *desc = search_opcode(jumps_opcodes, sizeof(jumps_opcodes) / sizeof(jumps_opcodes[0]), bytes[0]);
    if (!desc) return false;

    int64_t rel = (desc->length == 2) ? (int8_t)bytes[1] : *(int32_t *)&bytes[1];
    out->mnemonic = desc->mnemonic;
    out->dst.type = OP_REL;
    out->dst.imm  = rip + desc->length + rel;
    out->length   = desc->length;
    return true;
}

/**
 * Decodes zero-operand one-byte instructions (nop, ret, int3, leave, hlt). Returns false if not matched.
 */
static bool decode_no_args(const uint8_t *bytes, struct decoded_instr *out) {
    const struct instruction_desc *desc = search_opcode(no_args_opcodes, sizeof(no_args_opcodes) / sizeof(no_args_opcodes[0]), bytes[0]);
    if (!desc) return false;

    out->mnemonic = desc->mnemonic;
    out->length   = desc->length;
    return true;
}

/**
 * Handles 0F xx instructions that have no ModR/M: syscall, rdtsc and Jcc rel32.
 * An unknown second byte yields an UNKNOWN instruction of length 2. Returns
 * false for 0F opcodes that need ModR/M (imul) so the generic path continues.
 */
static bool decode_two_byte_no_rex(const uint8_t *bytes, uint64_t rip, struct decoded_instr *out) {
    if (bytes[0] != 0x0F) return false;

    const struct instruction_desc *desc = search_opcode(two_bytes_opcodes, sizeof(two_bytes_opcodes) / sizeof(two_bytes_opcodes[0]), bytes[1]);
    if (!desc) {
        out->is_unknown = true;
        out->length     = 2;
        return true;
    }

    if (desc->length == 2) {
        out->mnemonic = desc->mnemonic;
        out->length   = 2;
        return true;
    }
    if (desc->length == 6) {
        int32_t rel   = *(int32_t *)&bytes[2];
        out->mnemonic = desc->mnemonic;
        out->dst.type = OP_REL;
        out->dst.imm  = rip + 6 + rel;
        out->length   = 6;
        return true;
    }
    return false; // e.g. 0F AF (imul) falls through to the generic ModR/M decoder
}

/**
 * Decodes push/pop r64 (opcodes 50-5F; REX.B selects r8-r15). `pos` is the opcode position after an optional REX prefix; reported length includes the prefix.
 */
static bool decode_push_pop_reg(const uint8_t *bytes, size_t pos, struct rex_prefix rex, struct decoded_instr *out) {
    uint8_t op = bytes[pos];
    if (op < 0x50 || op > 0x5F) return false;

    bool is_pop     = (op >= 0x58);
    uint8_t reg_no  = (op - (is_pop ? 0x58 : 0x50)) + (rex.b ? 8 : 0);

    out->mnemonic    = is_pop ? "pop" : "push";
    out->dst.type    = OP_REG;
    out->dst.reg_idx = reg_no;
    out->dst.width   = WIDTH_64;
    out->length      = pos + 1;
    return true;
}

/**
 * Decodes mov reg, imm: B0-B7 (8-bit, imm8) and B8-BF (imm32, or imm64 when REX.W is set). Returns false for other opcodes.
 */
static bool decode_mov_imm(const uint8_t *bytes, size_t pos, struct rex_prefix rex, struct decoded_instr *out) {
    uint8_t op = bytes[pos];

    if (op >= 0xB0 && op <= 0xB7) {
        uint8_t reg_no    = (op - 0xB0) + ((rex.present && rex.b) ? 8 : 0);
        out->mnemonic     = "mov";
        out->dst.type     = OP_REG;
        out->dst.reg_idx  = reg_no;
        out->dst.width    = rex.present ? WIDTH_8_REX : WIDTH_8_LEGACY;
        out->src.type     = OP_IMM;
        out->src.imm      = bytes[pos + 1];
        out->src.imm_size = 1;
        out->length       = pos + 2;
        return true;
    }

    if (op >= 0xB8 && op <= 0xBF) {
        uint8_t reg_no   = (op - 0xB8) + (rex.b ? 8 : 0);
        out->mnemonic    = "mov";
        out->dst.type    = OP_REG;
        out->dst.reg_idx = reg_no;
        out->src.type    = OP_IMM;

        if (rex.w) {
            out->dst.width    = WIDTH_64;
            out->src.imm      = *(uint64_t *)&bytes[pos + 1];
            out->src.imm_size = 8;
            out->length       = pos + 9;
        } else {
            out->dst.width    = WIDTH_32;
            out->src.imm      = *(uint32_t *)&bytes[pos + 1];
            out->src.imm_size = 4;
            out->length       = pos + 5;
        }
        return true;
    }

    return false;
}

/**
 * Decodes ALU forms with an implicit accumulator (04/05 add AL/EAX/RAX, imm). No ModR/M byte is present.
 */
static void decode_fixed_imm(const uint8_t *bytes, size_t pos, const struct instruction_desc *desc, struct rex_prefix rex, struct decoded_instr *out) {
    out->mnemonic    = desc->mnemonic;
    out->dst.type    = OP_REG;
    out->dst.reg_idx = 0; // AL / EAX / RAX
    out->src.type    = OP_IMM;
    out->src.imm_size = desc->imm_size;

    if (desc->imm_size == 1) {
        out->dst.width = WIDTH_8_LEGACY;
        out->src.imm   = bytes[pos++];
    } else {
        out->dst.width = rex.w ? WIDTH_64 : WIDTH_32;
        out->src.imm   = *(uint32_t *)&bytes[pos];
        pos += 4;
    }
    out->length = pos;
}

/**
 * Generic decoder for ModR/M instructions. Steps:
 *   1. split ModR/M into mod/reg/rm, resolve group mnemonics (80/81/83/C1);
 *   2. pick the "BYTE/DWORD/QWORD PTR" size string (lea has none; QWORD
 *      becomes DWORD without REX.W, except pop);
 *   3. build the r/m operand: a register when mod == 3, otherwise a memory
 *      operand via decode_effective_address();
 *   4. place the operands in dst/src according to desc->order, reading an
 *      immediate when required (sign handling differs for register targets);
 *   5. store the total instruction length.
 */
static void decode_modrm_instr(const uint8_t *bytes, size_t pos, const struct instruction_desc *desc, struct rex_prefix rex, struct decoded_instr *out) {
    uint8_t modrm = bytes[pos++];
    uint8_t mod   = (modrm >> 6) & 0x3;
    uint8_t reg   = (modrm >> 3) & 0x7;
    uint8_t rm    = modrm & 0x7;

    out->mnemonic = (!strncmp(desc->mnemonic, "grp", 3)) ? resolve_group_mnemonic(desc->mnemonic, reg) : desc->mnemonic;
    if (!strcmp(out->mnemonic, "UNKNOWN")) {
        out->is_unknown = true;
        out->length     = pos;
        return;
    }

    if (!strcmp(out->mnemonic, "lea")) {
        out->size_str = "";
        out->ptr_str  = "";
    } else {
        out->size_str = desc->operand_size ? desc->operand_size : "";
        if (!strcmp(out->size_str, "QWORD") && !rex.w && strcmp(out->mnemonic, "pop"))
            out->size_str = "DWORD";
        out->ptr_str = "PTR";
    }

    enum reg_width width = determine_data_width(desc, rex);
    int reg_idx = reg + (rex.r ? 8 : 0);
    int rm_idx  = rm  + (rex.b ? 8 : 0);

    struct decoded_operand rm_op = {0};
    if (mod == 0x3) {
        rm_op.type    = OP_REG;
        rm_op.reg_idx = rm_idx;
        rm_op.width   = (!strcmp(out->mnemonic, "pop")) ? WIDTH_64 : width;
    } else {
        rm_op.type = OP_MEM;
        pos += decode_effective_address(bytes, pos, mod, rm, rex, &rm_op.mem);
    }

    switch (desc->order) {
        case RM_ONLY:
            out->dst = rm_op;
            break;

        case RM_REG:
            out->dst         = rm_op;
            out->src.type    = OP_REG;
            out->src.reg_idx = reg_idx;
            out->src.width   = width;
            break;

        case REG_RM:
            out->dst.type    = OP_REG;
            out->dst.reg_idx = reg_idx;
            out->dst.width   = (!strcmp(out->mnemonic, "movsxd")) ? WIDTH_64 : width;
            if (mod == 0x3 && !strcmp(out->mnemonic, "movsxd"))
                rm_op.width = WIDTH_32;
            out->src = rm_op;
            break;

        case RM_IMM:
            out->dst          = rm_op;
            out->src.type     = OP_IMM;
            out->src.imm_size = desc->imm_size;
            out->src.imm_signed = (mod != 0x3);
            if (desc->imm_size == 1) {
                out->src.imm = (mod == 0x3) ? (int64_t)bytes[pos++] : (int64_t)(int8_t)bytes[pos++];
            } else if (desc->imm_size == 4) {
                out->src.imm = (mod == 0x3) ? (int64_t)*(uint32_t *)&bytes[pos] : (int64_t)*(int32_t *)&bytes[pos];
                pos += 4;
            }
            break;

        default:
            break;
    }

    out->length = pos;
}

/**
 * Decoder entry point: bytes (up to 16 fetched from the inferior) -> decoded
 * instruction. Dispatch order:
 *   endbr64 -> relative branches -> no-operand opcodes -> 0F xx (no REX)
 *   -> [REX] push/pop -> [REX] mov imm -> table lookup (0F-prefixed or
 *   one-byte) -> fixed-register immediate forms -> generic ModR/M decoder.
 * Unknown opcodes produce is_unknown = true (length = bytes examined so far).
 * `rip` is needed to resolve relative branch targets.
 */
struct decoded_instr decode_instruction(const uint8_t *bytes, uint64_t rip) {
    struct decoded_instr out = {0};

    if (bytes[0] == 0xF3 && bytes[1] == 0x0F && bytes[2] == 0x1E && bytes[3] == 0xFA) {
        out.mnemonic = "endbr64";   // function entry marker in CET-enabled binaries
        out.length   = 4;
        return out;
    }

    if (decode_jump(bytes, rip, &out))              return out;
    if (decode_no_args(bytes, &out))                return out;
    if (decode_two_byte_no_rex(bytes, rip, &out))   return out;

    size_t pos = 0;
    struct rex_prefix rex = parse_rex(bytes[pos]);
    if (rex.present) pos++;

    if (decode_push_pop_reg(bytes, pos, rex, &out)) return out;
    if (decode_mov_imm(bytes, pos, rex, &out))      return out;

    const struct instruction_desc *desc = NULL;
    if (bytes[pos] == 0x0F) {
        pos++;
        desc = search_opcode(two_bytes_opcodes, sizeof(two_bytes_opcodes) / sizeof(two_bytes_opcodes[0]), bytes[pos++]);
    } else {
        desc = search_opcode(rex_opcodes, sizeof(rex_opcodes) / sizeof(rex_opcodes[0]), bytes[pos++]);
    }

    if (!desc) {
        out.is_unknown = true;
        out.length     = pos;
        return out;
    }

    if (desc->order == FIXEDREG_IMM) {
        decode_fixed_imm(bytes, pos, desc, rex, &out);
        return out;
    }

    decode_modrm_instr(bytes, pos, desc, rex, &out);
    return out;
}

/**
 * Returns the textual name of register `idx` (0-15) in the requested width.
 */
static const char *get_register_name(int idx, enum reg_width width) {
    switch (width) {
        case WIDTH_8_LEGACY: return regs8_legacy[idx & 0xF];
        case WIDTH_8_REX:    return regs8_rex[idx & 0xF];
        case WIDTH_32:       return regs32[idx & 0xF];
        case WIDTH_64:       return regs64[idx & 0xF];
    }
    return "unk";
}

/**
 * Renders a memory operand as text: [rip+0x..], [base + index * scale +disp], [base+disp], [base] or [0xdisp].
 */
static void format_effective_address(const struct effective_address *ea, char *buf, size_t sz) {
    if (ea->is_rip_rel) {
        snprintf(buf, sz, "[rip+" PURPLE "0x%08x" WHITE "]", (uint32_t)ea->disp);
        return;
    }

    if (ea->has_base && ea->has_index) {
        if (ea->has_disp)
            snprintf(buf, sz, "[%s + %s * %d " PURPLE "%+d" WHITE "]", regs64[ea->base_reg], regs64[ea->index_reg], ea->scale, ea->disp);
        else
            snprintf(buf, sz, "[%s + %s * %d]", regs64[ea->base_reg], regs64[ea->index_reg], ea->scale);
    } else if (!ea->has_base && ea->has_index) {
        snprintf(buf, sz, "[%s * %d + " PURPLE "0x%08x" WHITE "]", regs64[ea->index_reg], ea->scale, (uint32_t)ea->disp);
    } else if (ea->has_base && !ea->has_index) {
        if (ea->has_disp)
            snprintf(buf, sz, "[%s" PURPLE "%+d" WHITE "]", regs64[ea->base_reg], ea->disp);
        else
            snprintf(buf, sz, "[%s]", regs64[ea->base_reg]);
    } else {
        snprintf(buf, sz, "[" PURPLE "0x%08x" WHITE "]", (uint32_t)ea->disp);
    }
}

/**
 * Renders one operand to colored text. Branch targets additionally get a <symbol+off> suffix via symbolize_addr(); memory operands get a "DWORD PTR"-style prefix.
 */
static void format_operand(const struct decoded_operand *op, const struct decoded_instr *instr, char *buf, size_t sz) {
    buf[0] = '\0';
    switch (op->type) {
        case OP_NONE:
            break;

        case OP_REG:
            snprintf(buf, sz, "%s", get_register_name(op->reg_idx, op->width));
            break;

        case OP_REL: {
            char sym[96];
            if (symbolize_addr((uint64_t)op->imm, sym, sizeof(sym)))
                snprintf(buf, sz, PURPLE "0x%llx" WHITE " " GRAY "<%s>" WHITE, (unsigned long long)op->imm, sym);
            else
                snprintf(buf, sz, PURPLE "0x%llx" WHITE, (unsigned long long)op->imm);
            break;
        }

        case OP_IMM:
            if (op->imm_signed)
                snprintf(buf, sz, PURPLE "%+d" WHITE, (int32_t)op->imm);
            else if (op->imm_size == 8)
                snprintf(buf, sz, "0x%016llx", (unsigned long long)op->imm);
            else if (op->imm_size == 4)
                snprintf(buf, sz, PURPLE "0x%08x" WHITE, (uint32_t)op->imm);
            else
                snprintf(buf, sz, PURPLE "0x%02x" WHITE, (uint8_t)op->imm);
            break;

        case OP_MEM: {
            char ea_buf[96];
            format_effective_address(&op->mem, ea_buf, sizeof(ea_buf));
            if (instr->ptr_str && instr->ptr_str[0] != '\0')
                snprintf(buf, sz, BLUE "%s" WHITE " %s %s", instr->size_str, instr->ptr_str, ea_buf);
            else
                snprintf(buf, sz, "%s", ea_buf);
            break;
        }
    }
}

/**
 * Builds the colored line "mnemonic   dst, src" into `out` (mnemonic padded to 10 columns). Undecodable instructions are shown as UNKNOWN.
 */
void format_instruction(const struct decoded_instr *dec, struct instruction_entry *out) {
    out->mnemonic_buf[0] = '\0';
    out->operands_buf[0] = '\0';
    out->disasm_buf[0]   = '\0';

    if (dec->is_unknown || !dec->mnemonic) {
        snprintf(out->mnemonic_buf, sizeof(out->mnemonic_buf), RED "UNKNOWN" WHITE);
        snprintf(out->disasm_buf, sizeof(out->disasm_buf), "%s", out->mnemonic_buf);
        return;
    }

    snprintf(out->mnemonic_buf, sizeof(out->mnemonic_buf), "%s", dec->mnemonic);

    char dst_str[128] = {0};
    char src_str[128] = {0};

    format_operand(&dec->dst, dec, dst_str, sizeof(dst_str));
    format_operand(&dec->src, dec, src_str, sizeof(src_str));

    if (dec->dst.type != OP_NONE && dec->src.type != OP_NONE)
        snprintf(out->operands_buf, sizeof(out->operands_buf), "%s, %s", dst_str, src_str);
    else if (dec->dst.type != OP_NONE)
        snprintf(out->operands_buf, sizeof(out->operands_buf), "%s", dst_str);

    snprintf(out->disasm_buf, sizeof(out->disasm_buf), GOLD "%-10s" WHITE "%s", out->mnemonic_buf, out->operands_buf);
}
