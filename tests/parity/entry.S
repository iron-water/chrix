/* SPDX-License-Identifier: GPL-2.0-or-later */
.text
.global _start
_start:
#if defined(__x86_64__)
    andq $-16, %rsp
    call run
    movl %eax,%edi
    movl $60,%eax
    syscall
    ud2
#elif defined(__aarch64__)
    bl run
    mov x8,#93
    svc #0
    brk #0
#endif
.section .note.GNU-stack,"",%progbits
