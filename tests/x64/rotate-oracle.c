/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Real x86-64 hardware oracle for RCL/RCR (8/16/32/64-bit) and CLC/STC/CMC/SAHF/LAHF. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

static void emit(const char *enc, uint64_t rax_in, uint64_t rcx_in, uint64_t fl_in,
                 uint64_t rax_out, uint64_t fl_out, unsigned mask) {
    printf("%s %016" PRIx64 " %016" PRIx64 " %03x %016" PRIx64 " %03x %03x\n",
           enc, rax_in, rcx_in, (unsigned)(fl_in & 0xfff), rax_out, (unsigned)(fl_out & mask), mask);
}

#define RUN(enc, insn, mask_val) do { \
    uint64_t val = a, fl = fin; \
    __asm__ volatile("pushq %[fl]; popfq; " insn "; pushfq; popq %[fl]" \
        : "+a"(val), [fl]"+r"(fl) : "c"(c) : "cc", "memory"); \
    emit(enc, a, c, fin, val, fl, (mask_val)); \
} while (0)

int main(void) {
    const uint64_t vals[] = {
        UINT64_C(0x1122334455667781),
        UINT64_C(0x80000000c0004040),
        UINT64_C(0xfedcba987654aa55)
    };
    const uint64_t counts[] = {0, 1, 2, 8, 9, 17, 31, 63};
    const uint64_t fins[] = {0x246, 0xa87}; /* CF=0 and CF=1 with distinct SF/ZF/PF/OF */

    for (unsigned vi = 0; vi < 3; vi++) {
        uint64_t a = vals[vi];
        for (unsigned fi = 0; fi < 2; fi++) {
            uint64_t fin = fins[fi];
            for (unsigned ci = 0; ci < 8; ci++) {
                uint64_t c = counts[ci];
                unsigned m32 = (c & 31) <= 1 ? 0x8d5 : 0x0d5;
                unsigned m64 = (c & 63) <= 1 ? 0x8d5 : 0x0d5;
                RUN("d2d0",   "rclb %%cl, %%al",  m32);
                RUN("d2d8",   "rcrb %%cl, %%al",  m32);
                RUN("66d3d0", "rclw %%cl, %%ax",  m32);
                RUN("66d3d8", "rcrw %%cl, %%ax",  m32);
                RUN("d3d0",   "rcll %%cl, %%eax", m32);
                RUN("d3d8",   "rcrl %%cl, %%eax", m32);
                RUN("48d3d0", "rclq %%cl, %%rax", m64);
                RUN("48d3d8", "rcrq %%cl, %%rax", m64);
            }
            uint64_t c = 0;
            RUN("d0d0",   "rclb $1, %%al",  0x8d5);
            RUN("d0d8",   "rcrb $1, %%al",  0x8d5);
            RUN("66d1d0", "rclw $1, %%ax",  0x8d5);
            RUN("66d1d8", "rcrw $1, %%ax",  0x8d5);
            RUN("d1d0",   "rcll $1, %%eax", 0x8d5);
            RUN("d1d8",   "rcrl $1, %%eax", 0x8d5);
            RUN("48d1d0", "rclq $1, %%rax", 0x8d5);
            RUN("48d1d8", "rcrq $1, %%rax", 0x8d5);
            if (vi < 2) {
                RUN("c0d007",   "rclb $7, %%al",  0x0d5);
                RUN("c0d807",   "rcrb $7, %%al",  0x0d5);
                RUN("66c1d007", "rclw $7, %%ax",  0x0d5);
                RUN("66c1d807", "rcrw $7, %%ax",  0x0d5);
                RUN("c1d007",   "rcll $7, %%eax", 0x0d5);
                RUN("c1d807",   "rcrl $7, %%eax", 0x0d5);
                RUN("48c1d007", "rclq $7, %%rax", 0x0d5);
                RUN("48c1d807", "rcrq $7, %%rax", 0x0d5);
            }
        }
    }

    const uint64_t flag_cases[][2] = {
        {UINT64_C(0x1122334455660077), 0x202},
        {UINT64_C(0x112233445566ff77), 0xa95},
        {UINT64_C(0xabcdef012345d599), 0x247},
        {UINT64_C(0xabcdef0123454199), 0xa03}
    };
    for (unsigned i = 0; i < 4; i++) {
        uint64_t a = flag_cases[i][0], c = 0, fin = flag_cases[i][1];
        RUN("f8", "clc",  0x8d5);
        RUN("f9", "stc",  0x8d5);
        RUN("f5", "cmc",  0x8d5);
        RUN("9e", "sahf", 0x8d5);
        RUN("9f", "lahf", 0x8d5);
    }
    return 0;
}
