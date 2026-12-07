/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reference instructions are assembled into this native Linux test's .text, never read from guest ELFs. */
.text
.macro fixture name,insn:vararg
    .globl \name, \name\()_begin, \name\()_end
\name:
    endbr64
    push %rbx
    mov %rdi,%r11
    lea 320(%r11),%r8
    mov (%r11),%rax;mov 8(%r11),%rcx;mov 16(%r11),%rdx;mov 24(%r11),%rbx;mov 32(%r11),%r9;mov 40(%r11),%r10
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        movdqu (64+16*\i)(%r11),%xmm\i
    .endr
    pushq 48(%r11);popfq
\name\()_begin:
    \insn
\name\()_end:
    pushfq;popq 48(%r11);cld
    mov %rax,(%r11);mov %rcx,8(%r11);mov %rdx,16(%r11);mov %rbx,24(%r11);mov %r9,32(%r11);mov %r10,40(%r11)
    .irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        movdqu %xmm\i,(64+16*\i)(%r11)
    .endr
    pop %rbx;ret
.endm
#define CASE(n,ignore,...) fixture n, __VA_ARGS__
#include "loader-insns.inc"
.macro access_probe name,insn:vararg
    .globl \name, \name\()_begin, \name\()_end
\name:
    endbr64
    movdqu (%rsi),%xmm3
\name\()_begin:
    \insn
\name\()_end:
    movdqu %xmm3,(%rdx)
    ret
.endm
access_probe aps_read, movaps (%rdi),%xmm3
access_probe aps_write, movaps %xmm3,(%rdi)
.section .note.GNU-stack,"",@progbits
