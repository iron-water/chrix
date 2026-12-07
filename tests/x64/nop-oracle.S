/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Statically assembled reference code only. Never execute bytes from a guest ELF. */
.text
.macro fixture name, insn:vararg
    .globl \name, \name\()_begin, \name\()_end
\name:
    endbr64
    movabs $0xfeedface00000000,%rax
    .ifc \name,n11
        jmp 1f
        .balign 4096
        .skip 4096-13
    1:
    .endif
    pushq %rdi
    popfq                   /* enable TF; the first trap lands at _begin */
    nop
\name\()_begin:
    \insn
\name\()_end:
    cld
    ret
.endm
.macro padded repeats
    .rept \repeats
        .byte 0x66
    .endr
    .byte 0x2e
    {disp32} nopl (%rax,%rax,1)
.endm
fixture n1, nop
fixture n2, .byte 0x66,0x90
fixture n3, nopl (%rax)
fixture n4, nopl 0x7f(%rax)
fixture n5, nopl 0x7f(%rax,%rcx,2)
fixture n6, nopw 0x7f(%rax,%rcx,2)
fixture n7, nopl 0x12345678(%rax)
fixture n8, nopl 0x12345678(%rax,%rcx,2)
fixture n9, nopw 0x12345678(%rax,%rcx,2)
fixture n10, padded 1
fixture n12, padded 3
fixture n13, padded 4
fixture n14, padded 5
fixture n15, padded 6
fixture nreg, nopl %ecx
fixture nrip, nopl 0x12345678(%rip)
fixture nrex, cs nopq 0x12345678(%r9,%r10,8)
.globl nop_recover
nop_recover: cld; ret
/* Last displacement byte on its own text page; no oracle/handler code shares it. */
fixture n11, padded 2
.balign 4096
.section .note.GNU-stack,"",@progbits
