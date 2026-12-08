/* SPDX-License-Identifier: GPL-2.0-or-later */
.text
.global _start
_start:
    andq $-16, %rsp
    call run
    movl %eax, %edi
    movl $60, %eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
