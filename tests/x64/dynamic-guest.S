/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Build two separate ELFs: a static PID 1 checks wait4, the dynamic child must call
   write and _exit from the signed distribution libc. Neither ELF is run on the builder. */
.text
.globl _start
_start:
#ifdef SUPERVISOR
    mov $56,%eax
    mov $17,%edi
    xor %esi,%esi
    xor %edx,%edx
    xor %r10d,%r10d
    xor %r8d,%r8d
    syscall
    test %rax,%rax
    js fail
    jz child
    mov %rax,%rdi
    lea status(%rip),%rsi
    xor %edx,%edx
    xor %r10d,%r10d
    mov $61,%eax
    syscall
    cmp %rax,%rdi
    jne fail
    cmpl $(37<<8),status(%rip)
    je success
    mov status(%rip),%eax
    and $127,%eax
    cmp $4,%eax
    jne fail
    lea ill(%rip),%rsi
    mov $(ill_end-ill),%edx
    call report
    jmp fail
success:
    lea waited(%rip),%rsi
    mov $(waited_end-waited),%edx
    call report
    mov $169,%eax
    mov $0xfee1dead,%edi
    mov $0x28121969,%esi
    mov $0x4321fedc,%edx
    xor %r10d,%r10d
    syscall
fail:
    mov $55,%edi
    jmp exit
child:
    lea name(%rip),%rdi
    lea args(%rip),%rsi
    lea env(%rip),%rdx
    mov $59,%eax
    syscall
    mov $120,%edi              /* execve itself failed */
exit:
    mov $60,%eax
    syscall
    ud2
report:
    mov $1,%edi
    mov $1,%eax
    syscall
    ret
.section .rodata
waited: .ascii "G5-DYNAMIC child_exit=37\n"
waited_end:
ill: .ascii "G5-DYNAMIC FAIL child_signal=4\n"
ill_end:
name: .asciz "/dynamic-hello"
.balign 8
args: .quad name,0
env: .quad 0
.bss
status: .skip 4
#else
    and $-16,%rsp
    mov $1,%edi
    lea message(%rip),%rsi
    mov $(message_end-message),%edx
    call write@PLT
    cmp $(message_end-message),%rax
    mov $55,%edi
    jne 1f
    mov $37,%edi
1:  call _exit@PLT
    ud2
.section .rodata
message: .ascii "G5-DYNAMIC libc write\n"
message_end:
#endif
.section .note.GNU-stack,"",@progbits
