/* SPDX-License-Identifier: GPL-2.0-or-later. Trusted static Chrix PID 1, never run on the host. */
.globl _start
.text
_start:
    lea payload(%rip),%rsi
    mov $-100,%edi; mov $0x10000,%edx; mov $257,%eax; syscall  /* O_DIRECTORY on regular file */
    cmp $-20,%rax; jne fail
    lea alias(%rip),%rsi
    mov $0x20000,%edx; mov $257,%eax; syscall                 /* O_NOFOLLOW on symlink */
    cmp $-40,%rax; jne fail
    lea payload(%rip),%rsi
    xor %edx,%edx; mov $257,%eax; syscall
    test %eax,%eax; js fail
    mov %eax,%ebx;mov %eax,%edi;lea statbuf(%rip),%rsi;mov $5,%eax;syscall
    test %eax,%eax;jnz fail
    cmpq $14,statbuf+48(%rip);jne fail
    mov statbuf+24(%rip),%eax;and $0170000,%eax;cmp $0100000,%eax;jne fail
    mov statbuf+8(%rip),%r12;cmpq $1,statbuf+16(%rip);jne fail
    mov $-100,%edi;lea alias(%rip),%rsi;lea statbuf(%rip),%rdx;xor %r10d,%r10d;mov $262,%eax;syscall
    test %eax,%eax;jnz fail
    cmp %r12,statbuf+8(%rip);jne fail
    cmpl $0x11223344,canary(%rip);jne fail
    mov %ebx,%edi;lea sample(%rip),%rsi;mov $4,%edx;mov $3,%r10d;mov $17,%eax;syscall
    cmp $4,%eax;jne fail
    cmpl $0x36353433,sample(%rip);jne fail
    mov %ebx,%edi;mov $3,%eax;syscall

    /* Legacy FXSAVE image, software tail untouched; invalid MXCSR cannot be installed. */
    stmxcsr sample(%rip);cmpl $0x1f80,sample(%rip);jne fail
    movdqu pattern(%rip),%xmm7
    fxsave64 image(%rip)
    cmpw $0x37f,image(%rip);jne fail
    cmpq $123,image+272(%rip);jne fail
    cmpq $456,image+280(%rip);jne fail
    cmpl $0x55667788,image+464(%rip);jne fail
    movq $789,image+272(%rip);movl $0x3f80,image+24(%rip);fxrstor64 image(%rip)
    movq %xmm7,%rax;cmp $789,%rax;jne fail
    stmxcsr sample(%rip);cmpl $0x3f80,sample(%rip);jne fail
    mov $8,%edi;lea action(%rip),%rsi;xor %edx,%edx;mov $8,%r10d;mov $13,%eax;syscall
    test %eax,%eax;jnz fail
    /* #DE, including quotient overflow: check saved RIP, AX/DX and XMM in the handler. */
    mov $-1,%rax;mov $1,%edx;mov $1,%ecx
divsite: divq %rcx
divend:
    cmpl $1,seen(%rip);jne fail
    movq %xmm7,%rax;cmp $987,%rax;jne fail /* explicit edit to saved XMM, not stale live state */
    /* Child returns a malformed FP frame. Kernel must reject it, not resume. */
    mov $17,%edi;xor %esi,%esi;xor %edx,%edx;xor %r10d,%r10d;xor %r8d,%r8d;mov $56,%eax;syscall
    test %rax,%rax;js fail;jz badframe
    mov %rax,%rdi;lea status(%rip),%rsi;xor %edx,%edx;xor %r10d,%r10d;mov $61,%eax;syscall
    cmp %rdi,%rax;jne fail
    mov status(%rip),%eax;and $127,%eax;cmp $11,%eax;jne fail
    mov $1,%edi;lea iov(%rip),%rsi;mov $2,%edx;mov $20,%eax;syscall
    cmp $(endmsg-msg),%rax;jne fail
    mov $169,%eax;mov $0xfee1dead,%edi;mov $0x28121969,%esi;mov $0x4321fedc,%edx;xor %r10d,%r10d;syscall
fail:
    mov $55,%edi;mov $60,%eax;syscall;ud2
badframe:
    movl $1,bad(%rip);mov $789,%eax;movq %rax,%xmm7;mov $-1,%rax;mov $1,%edx;xor %ecx,%ecx;jmp divsite
handler:
    cmp $8,%edi;jne fail
    cmpl $1,8(%rsi);jne fail       /* FPE_INTDIV */
    lea divsite(%rip),%rax;cmp %rax,16(%rsi);jne fail
    cmp %rax,168(%rdx);jne fail
    cmpq $-1,144(%rdx);jne fail   /* saved RAX */
    cmpq $1,136(%rdx);jne fail    /* saved RDX */
    mov 224(%rdx),%rcx;test $63,%cl;jnz fail
    cmpq $789,272(%rcx);jne fail
    cmpl $0x3f80,24(%rcx);jne fail
    cmpl $0,bad(%rip);jne corrupt
    movq $987,272(%rcx);lea divend(%rip),%rax;mov %rax,168(%rdx);movl $1,seen(%rip);ret
corrupt: movl $-1,24(%rcx);ret
restorer: mov $15,%eax;syscall;ud2
.section .rodata
payload: .asciz "/payload"
alias: .asciz "/alias"
.balign 16
pattern: .quad 123,456
action: .quad handler,0x04000004,restorer,0
msg: .ascii "G5-ABI "
part2: .ascii "PASS openat/stat/pread64/writev FXSR #DE sigreturn\n"
endmsg:
.balign 8
iov: .quad msg,part2-msg,part2,endmsg-part2
.data
.balign 64
image: .zero 464; .long 0x55667788; .zero 44
.balign 8
statbuf: .zero 144
canary: .long 0x11223344
.bss
.balign 4
sample: .skip 4
seen: .skip 4
bad: .skip 4
status: .skip 4
.section .note.GNU-stack,"",@progbits
