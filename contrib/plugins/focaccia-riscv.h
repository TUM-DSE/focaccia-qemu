/* RISC-V capture extent checks shared by the producer and its regression. */
#ifndef FOCACCIA_RISCV_H
#define FOCACCIA_RISCV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Zero denotes an encoding outside the supported 16/32-bit instruction set. */
static unsigned int riscv_instruction_length(uint8_t low)
{
    if ((low & 3u) != 3u) return 2;
    if ((low & 0x1cu) != 0x1cu) return 4;
    return 0;
}

static void check_riscv_instruction_extent(size_t size, uint8_t low,
                                          bool available, bool online)
{
    unsigned int length = riscv_instruction_length(low);
    /* An online descriptor pauses before execution. Preserve that boundary for
     * unsupported encodings so the source consumer can reject their bytes.
     * This is not permission to execute or validate an unsupported instruction.
     * Per-instruction capture still has no unsupported-extent representation. */
    if (!available || !size || (length ? size != length : !online)) {
        protocol_failure("RISC-V instruction extent differs from its encoding length");
    }
}

#endif
