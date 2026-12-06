/* SPDX-License-Identifier: GPL-2.0-or-later
 * Same static ELF on native Linux (argv[1] supplied: never reboot) and as Chrix PID 1.
 */
.global _start
.text
_start:
    endbr64
    mov (%rsp),%r12
    mov $128,%eax
    shl $1,%eax
    movzbl %ah,%edx
    cmp $1,%edx
    jne fail
    mov $0xfffffff8,%ecx
    sar $1,%ecx
    cmp $-4,%ecx
    jne fail
    setne %ah
    test $0xff00,%eax
    jne fail
    mov $7,%ebx
    cmovz %ebx,%edx
    cmp $7,%edx
    jne fail
    rdtsc
    mov $158,%eax
    mov $0x1002,%edi
    lea tls(%rip),%rsi
    syscall
    test %rax,%rax
    jnz fail
    mov %fs:0,%rbx
    cmp $0x12345,%ebx
    jne fail
    mov $13,%eax
    mov $10,%edi
    lea action(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    syscall
    test %rax,%rax
    jnz fail
    mov $39,%eax
    syscall
    mov %rax,%rdi
    mov $10,%esi
    mov $62,%eax
    syscall
    test %rax,%rax
    jnz fail
    cmpl $10,seen(%rip)
    jne fail
    mov $-1,%eax
    syscall
    cmp $-38,%rax
    jne fail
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
    cmp %rdi,%rax
    jne fail
    cmpl $(37<<8),status(%rip)
    jne fail
    cmpl $0x12345,tls(%rip)
    jne fail
    lea success(%rip),%rsi
    mov $(success_end-success),%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    cmp %rdx,%rax
    jne fail
    cmp $1,%r12
    jne ok_exit
    mov $39,%eax
    syscall
    cmp $1,%rax
    jne ok_exit
    mov $169,%eax
    mov $0xfee1dead,%edi
    mov $0x28121969,%esi
    mov $0x4321fedc,%edx
    xor %r10d,%r10d
    syscall
    jmp fail
child:
    movq $9,%fs:0
    mov $37,%edi
    jmp exit
fail:
    mov $55,%edi
    jmp exit
ok_exit:
    xor %edi,%edi
exit:
    mov $60,%eax
    syscall
    ud2
handler:
    cmp $10,%edi
    jne fail
    cmpl $10,(%rsi)
    jne fail
    mov 168(%rdx),%rax  /* offsetof(ucontext_t, uc_mcontext.gregs[REG_RIP]) */
    test %rax,%rax
    jz fail
    mov %edi,seen(%rip)
    ret
restorer:
    mov $15,%eax
    syscall
    ud2
.section .rodata
success: .ascii "G5-X64 PASS scalar=shift,movzx,setcc,cmov arch_prctl=FS signal=rt_sigreturn clone=37 wait4=COW unsupported=ENOSYS\n"
success_end:
.data
.align 8
tls: .quad 0x12345
action: .quad handler,0x04000004,restorer,0
seen: .long 0
status: .long 0
.section .note.GNU-stack,"",@progbits
