#pragma once
/**
 * x86-64 disassembler: decoder (bytes -> struct decoded_instr) and
 * formatter (struct decoded_instr -> colored text).
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * How the two operands of a ModR/M-encoded instruction map to ModR/M fields:
 *   REG_RM       dst = reg field,  src = r/m   (e.g. 8B  mov r64, r/m64)
 *   RM_REG       dst = r/m,        src = reg   (e.g. 89  mov r/m64, r64)
 *   RM_IMM       dst = r/m,        src = immediate following the displacement
 *   FIXEDREG_IMM dst = AL/EAX/RAX (no ModR/M), src = immediate
 *   RM_ONLY      single r/m operand (e.g. 8F /0 pop r/m64)
 */
enum operand_order {
    REG_RM,
    RM_REG,
    RM_IMM,
    FIXEDREG_IMM,
    RM_ONLY
};

/**
 * Kind of a decoded operand: none, register, memory, immediate, or relative branch target (already resolved to an absolute address).
 */
enum operand_type {
    OP_NONE = 0,
    OP_REG,
    OP_MEM,
    OP_IMM,
    OP_REL
};

/**
 * Register view selector. Both 8-bit variants exist because byte registers
 * 4..7 mean AH/CH/DH/BH without a REX prefix but SPL/BPL/SIL/DIL with one.
 */
enum reg_width {
    WIDTH_8_LEGACY,
    WIDTH_8_REX,
    WIDTH_32,
    WIDTH_64
};

/**
 * One row of an opcode table.
 *   opcode       opcode byte (second byte for 0F-prefixed tables)
 *   mnemonic     text, or a group name ("grp80", "grp81", "grp83", "grpC1") whose
 *                real mnemonic is selected by the ModR/M reg field
 *   length       fixed length in bytes, or -1 when it depends on ModR/M/SIB/disp
 *   order        operand mapping (see enum operand_order)
 *   imm_size     immediate size in bytes (0 = none)
 *   operand_size "BYTE"/"DWORD"/"QWORD"/"" - used for the "DWORD PTR" prefix and
 *                to select the register width
 */
struct instruction_desc {
    uint16_t opcode;
    const char *mnemonic;
    int length;
    enum operand_order order;
    uint8_t imm_size;
    const char *operand_size;
};

/**
 * Decoded REX prefix (0x40-0x4F). W = 64-bit operand, R/X/B = extension bits for ModR/M.reg, SIB.index and ModR/M.rm / SIB.base / opcode-embedded register.
 */
struct rex_prefix {
    bool present;
    int w;
    int r;
    int x;
    int b;
};

/**
 * Decoded memory operand: [base + index*scale + disp] or [rip + disp].
 * The has_* flags say which parts are present; disp_hex_only selects the
 * unsigned hex format (used when there is no base register or for RIP-relative).
 */
struct effective_address {
    bool is_rip_rel;
    bool has_base;
    int base_reg;
    bool has_index;
    int index_reg;
    int scale;
    bool has_disp;
    bool disp_hex_only; // true when there is no base register (e.g. [0x12345678] or [rip+0x...])
    int32_t disp;
};

/**
 * One decoded operand. Which member is valid depends on `type` (reg_idx+width for OP_REG, mem for OP_MEM, imm* for OP_IMM, imm = absolute target for OP_REL).
 */
struct decoded_operand {
    enum operand_type type;
    int reg_idx;
    enum reg_width width;
    struct effective_address mem;
    int64_t imm;
    int imm_size;
    bool imm_signed;
};

/**
 * Full decoder result: mnemonic, total length in bytes, "DWORD"/"PTR" strings
 * for memory operands, destination and source operands (Intel order), and an
 * is_unknown flag set when the bytes could not be decoded.
 */
struct decoded_instr {
    const char *mnemonic;
    size_t length;
    const char *size_str;
    const char *ptr_str;
    struct decoded_operand dst;
    struct decoded_operand src;
    bool is_unknown;
};

/**
 * Formatted instruction: complete colored line (disasm_buf) plus the plain mnemonic and the colored operand string it was built from.
 */
struct instruction_entry {
    char disasm_buf[256];
    char mnemonic_buf[32];
    char operands_buf[128];
};

/**
 * Decoder entry point: decodes one instruction from `bytes` (at least 16
 * readable bytes). `rip` is the instruction address, needed to resolve
 * relative branch targets. Unknown opcodes yield is_unknown = true.
 */
struct decoded_instr decode_instruction(const uint8_t *bytes, uint64_t rip);

/**
 * Builds the colored line "mnemonic   dst, src" from a decoded instruction.
 */
void format_instruction(const struct decoded_instr *dec, struct instruction_entry *out);
