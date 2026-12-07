/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Controlled assembler fixtures only. Preserve the native caller's FP state around each one. */
.text
.macro row name,insn:vararg
.globl \name,\name\()_begin,\name\()_end
\name:
    endbr64
    push %r13; push %rbp
    fxsave64 (%rcx)
    fxrstor64 (%rdi)
    mov (%rdx),%r8; mov $16,%r9; mov 8(%rdx),%r10
    mov %r8,%rbp; mov %r8,%r13; mov %r10,%rax
    pushq 16(%rdx); popfq
\name\()_begin:
    \insn
\name\()_end:
    pushfq; popq 16(%rdx); pushfq; andq $-262145,(%rsp); popfq; cld
    .ifc \name,sw_ax
    mov %rax,%r10
    .endif
    mov %r10,8(%rdx)
    fxsave64 (%rsi)
    fxrstor64 (%rcx)
    pop %rbp; pop %r13; ret
.endm
#define ONE(n,...) row n, __VA_ARGS__ ;
#define X87(n,...) ONE(n,__VA_ARGS__)
#define EXT(n) ONE(n##_xr,n %xmm13,%xmm9) ONE(n##_xm,n (%r8),%xmm9)
#define BINARY(n) ONE(n##_r,n %mm5,%mm2) ONE(n##_m,n (%r8),%mm2) EXT(n)
#define SHIFT(n) BINARY(n) ONE(n##_i0,n $0,%mm3) ONE(n##_i1,n $1,%mm3) ONE(n##_i15,n $15,%mm3) ONE(n##_i32,n $32,%mm3) ONE(n##_i63,n $63,%mm3) ONE(n##_i255,n $255,%mm3) ONE(n##_xi,n $11,%xmm12)
#include "mmx-ops.inc"
.globl mmx_signal_entry
mmx_signal_entry:
    endbr64
    /* Native signal handlers may inherit AC. Clear it before calling normal C;
       sigreturn restores the original flags for the assembly observer. */
    pushfq; andq $-262145,(%rsp); popfq; jmp mmx_observe
.section .note.GNU-stack,"",@progbits
