/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Trusted static PID 1 fixtures, only run under the Chrix worker. */
.equ alow, 0x0123456789abcdef
.equ ahigh,0x8877665544332211
.equ blow, 0x1111111111111111
.equ bhigh,0x2222222222222222
.equ clow, 0xfedcba9876543210
.equ chigh,0x1122334455667788
.macro check128 loc,lo,hi
    movabs $(\lo),%rax
    cmp %rax,\loc(%rip)
    jne fail
    movabs $(\hi),%rax
    cmp %rax,\loc+8(%rip)
    jne fail
.endm
.macro say msg
    lea \msg(%rip),%rsi
    mov $(\msg\()_end-\msg),%edx
    mov $1,%edi
    mov $1,%eax
    syscall
.endm
.globl _start
.text
_start:
#if defined(CONTEXT)
    movdqu a(%rip),%xmm15
    pxor b(%rip),%xmm15
    movdqu c(%rip),%xmm9
    mov $56,%eax
    mov $0x111,%edi              /* CLONE_VM | SIGCHLD: two pt_regs, SAME page table */
    lea childstack_end(%rip),%rsi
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
    syscall                     /* wait for the child's distinct XMM writes */
    cmp %rdi,%rax
    jne fail
    cmpl $(37<<8),status(%rip)
    jne fail
    check128 inherited,alow^blow,ahigh^bhigh
    check128 inherited+16,clow,chigh
    check128 modified,alow^blow^clow,ahigh^bhigh^chigh
    check128 modified+16,0,0
    movdqu %xmm15,parent(%rip)
    movdqu %xmm9,parent+16(%rip)
    check128 parent,alow^blow,ahigh^bhigh
    check128 parent+16,clow,chigh
    jmp pass
child:
    movdqu %xmm15,inherited(%rip)
    movdqu %xmm9,inherited+16(%rip)
    pxor %xmm9,%xmm15
    pxor %xmm9,%xmm9
    mov $24,%eax                /* sched_yield */
    syscall
    movdqu %xmm15,modified(%rip)
    movdqu %xmm9,modified+16(%rip)
    mov $37,%edi
    jmp exit
#elif defined(SIGNAL_FRAME)
    mov $13,%eax                /* SIGUSR1, SA_SIGINFO | SA_RESTORER */
    mov $10,%edi
    lea action(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    syscall
    test %rax,%rax
    jnz fail
    movdqu c(%rip),%xmm15
    mov $39,%eax
    syscall
    mov %rax,%rdi
    mov $10,%esi
    mov $62,%eax
    syscall
    test %rax,%rax
    jnz fail
    cmpl $10,handled(%rip)
    jne fail
    movdqu %xmm15,parent(%rip)
    cmpq $0,fpstate(%rip)
    je missing_fpstate
    check128 parent,clow,chigh
    jmp pass
missing_fpstate:
    check128 parent,0,0
    say gap
    jmp fail                   /* do not turn a missing signal ABI into a pass */
handler:
    mov 224(%rdx),%rax         /* Linux x86-64 ucontext.mcontext.fpregs */
    mov %rax,fpstate(%rip)
    pxor %xmm15,%xmm15
    mov %edi,handled(%rip)
    ret
restorer:
    mov $15,%eax
    syscall
    ud2
#elif defined(ALIGN_SIGNAL)
    mov $7,%edi                /* distinguish the fixed kernel's SIGBUS from x86 #GP */
    call install
    mov $11,%edi
    call install
unaligned:
    pxor a+1(%rip),%xmm15
    jmp fail
install:
    mov $13,%eax
    lea action(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    syscall
    test %rax,%rax
    jnz fail
    ret
handler:
    lea unaligned(%rip),%rax
    cmp %rax,168(%rdx)         /* saved RIP must still point at PXOR */
    jne fail
    cmp $7,%edi
    je bus
    cmp $11,%edi
    jne fail
    cmpl $128,8(%rsi)         /* SIGSEGV/SI_KERNEL, si_addr=NULL */
    jne fail
    cmpq $0,16(%rsi)
    jne fail
    jmp pass
bus:
    cmpl $1,8(%rsi)           /* SIGBUS/BUS_ADRALN, si_addr=unaligned operand */
    jne fail
    lea a+1(%rip),%rax
    cmp %rax,16(%rsi)
    jne fail
    say gap
    jmp fail
restorer: ud2                 /* both handler outcomes terminate the guest */
#else
#error Select CONTEXT, SIGNAL_FRAME or ALIGN_SIGNAL
#endif
pass:
    say success
    mov $169,%eax              /* only PID 1 of this disposable guest */
    mov $0xfee1dead,%edi
    mov $0x28121969,%esi
    mov $0x4321fedc,%edx
    xor %r10d,%r10d
    syscall
fail:
    mov $55,%edi
exit:
    mov $60,%eax
    syscall
    ud2
.section .rodata
.balign 16
a: .quad alow,ahigh
b: .quad blow,bhigh
c: .quad clow,chigh
#ifdef CONTEXT
success: .ascii "XMM-CONTEXT PASS shared-mm clone/wait child=37\n"
#elif defined(SIGNAL_FRAME)
gap: .ascii "XMM-SIGNAL GAP fpstate=null, handler XMM15 clobber survived sigreturn\n"
gap_end:
success: .ascii "XMM-SIGNAL PASS fpstate and XMM15 restored\n"
#else
gap: .ascii "XMM-ALIGN GAP SIGBUS/BUS_ADRALN, x86 requires SIGSEGV/SI_KERNEL\n"
gap_end:
success: .ascii "XMM-ALIGN PASS SIGSEGV/SI_KERNEL\n"
#endif
success_end:
#ifndef CONTEXT
.data
.balign 8
action: .quad handler,0x04000004,restorer,0
#endif
.bss
.balign 16
parent: .skip 32
#ifdef CONTEXT
inherited: .skip 32
modified: .skip 32
status: .skip 4
.balign 16
childstack: .skip 16384
childstack_end:
#else
fpstate: .skip 8
handled: .skip 4
#endif
.section .note.GNU-stack,"",@progbits
