/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Only assembler-built Linux reference instructions. No guest bytes are executed here. */
.text
.macro fixture name, instruction:vararg
    .globl \name, \name\()_begin, \name\()_end
\name:
    endbr64
    lea 16(%rsi),%r10
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        movdqu (16*\i)(%rdi),%xmm\i
    .endr
    pushq %rdx
    popfq
\name\()_begin:
    \instruction
\name\()_end:
    pushfq
    popq 256(%rdi)
    cld
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        movdqu %xmm\i,(16*\i)(%rdi)
    .endr
    ret
.endm
fixture self, pxor %xmm0,%xmm0
fixture different, pxor %xmm1,%xmm0
fixture reverse, pxor %xmm0,%xmm1
fixture highsrc, pxor %xmm11,%xmm0
fixture highdst, pxor %xmm0,%xmm8
fixture bothhigh, pxor %xmm14,%xmm9
fixture frommem, pxor (%rsi),%xmm2
fixture displaced, pxor -16(%r10),%xmm15
fixture loadu, movdqu (%rsi),%xmm6
fixture storeu, movdqu %xmm8,(%rsi)
fixture regload, movdqu %xmm13,%xmm15
fixture regstore, {store} movdqu %xmm9,%xmm12
.section .note.GNU-stack,"",@progbits
