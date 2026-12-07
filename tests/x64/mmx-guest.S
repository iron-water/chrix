/* SPDX-License-Identifier: GPL-2.0-or-later. Only the Chrix guest runs these ELFs. */
.equ seed,0x7fff80000001ffff
.equ sat,0x7fff800000020001
.equ squared,0x0001000000040001
.equ edited,0x8877665544332211
.text
.globl _start
_start:
#ifdef MMX_TASK
    movabs $seed,%rax;movq %rax,%mm3;paddsw delta(%rip),%mm3
    mov $56,%eax;mov $0x111,%edi;lea childstack_end(%rip),%rsi;xor %edx,%edx;xor %r10d,%r10d;xor %r8d,%r8d;syscall
    test %rax,%rax;js fail;jz child
    mov %rax,%rdi;lea status(%rip),%rsi;xor %edx,%edx;xor %r10d,%r10d;mov $61,%eax;syscall
    cmp %rdi,%rax;jne fail;cmpl $(37<<8),status(%rip);jne fail
    movabs $squared,%rax;cmp %rax,child_value(%rip);jne fail
    movq %mm3,%rdx;movabs $sat,%rax;cmp %rax,%rdx;jne fail
    mov $10,%edi;call install
    mov $39,%eax;syscall;mov %rax,%rdi;mov $10,%esi;mov $62,%eax;syscall;test %rax,%rax;jnz fail
    cmpl $1,seen(%rip);jne fail;movq %mm3,%rdx;movabs $edited,%rax;cmp %rax,%rdx;jne fail
    emms;fxsave64 image(%rip);cmpb $0,image+4(%rip);jne fail;jmp pass
child:
    movq %mm3,%rdx;movabs $sat,%rax;cmp %rax,%rdx;jne fail
    pmullw %mm3,%mm3;mov $24,%eax;syscall;movq %mm3,child_value(%rip);emms
    mov $37,%edi;jmp terminate
handler:
    cmp $10,%edi;jne fail;mov 224(%rdx),%rcx;test %rcx,%rcx;jz fail
    cmpb $0xff,4(%rcx);jne fail;cmpw $-1,88(%rcx);jne fail
    movabs $sat,%rax;cmp %rax,80(%rcx);jne fail
    movabs $edited,%rax;mov %rax,80(%rcx);pxor %mm3,%mm3;emms;incl seen(%rip);ret
#elif defined(MMX_MF)
    mov $1,%eax;cpuid;cmp $0x01808110,%edx;jne noabi
    mov $8,%edi;call install
    lea inputs(%rip),%rbx
again:
    movzbl (%rbx),%r12d;test %r12d,%r12d;jz finished
    fxsave64 image(%rip);mov $0x37f,%eax;xor %r12d,%eax;mov %ax,image(%rip)
    mov %r12d,%eax;or $0x9880,%eax;mov %ax,image+2(%rip) /* TOP=3, ES/B, unmasked flags */
    fxrstor64 image(%rip);xor %r10d,%r10d
fault_site:
    paddw (%r10),%mm3 /* #MF before the bad data access, then retry using the handler's valid pointer */
    add $2,%rbx;jmp again
finished:
    cmpl $7,seen(%rip);jne fail;emms;jmp pass
handler:
    cmp $8,%edi;jne fail;cmpl $16,200(%rdx);jne fail
    lea fault_site(%rip),%rax;cmp %rax,168(%rdx);jne fail;cmp %rax,16(%rsi);jne fail
    movzbl 1(%rbx),%eax;cmp %eax,8(%rsi);jne fail
    mov 224(%rdx),%rcx;movzwl 2(%rcx),%eax;and $0x3f,%eax;cmp %eax,%r12d;jne fail
    movw $0x37f,(%rcx);andw $0x7f00,2(%rcx);lea delta(%rip),%rax;mov %rax,56(%rdx)
    incl seen(%rip);ret
noabi:
    lea missing(%rip),%rsi;mov $(missing_end-missing),%edx;call say;jmp fail
#elif defined(MMX_ADDRESS)
    mov $1,%eax;cpuid;cmp $0x01808110,%edx;jne fail
    mov $7,%edi;call install;mov $11,%edi;call install
    lea gpf(%rip),%r12;mov $13,%r13d;mov $11,%r14d;mov $128,%r15d
    movabs $0x1000000000000000,%r8
gpf: movq (%r8),%mm3
    lea ssf(%rip),%r12;mov $12,%r13d;mov $7,%r14d;movabs $0x1000000000000000,%rbp
ssf: movq (%rbp),%mm3
    lea acf(%rip),%r12;mov $17,%r13d;mov $1,%r15d;lea delta+1(%rip),%r8
    pushfq;orq $0x40000,(%rsp);popfq
acf: movq (%r8),%mm3
    cmpl $3,seen(%rip);jne fail;emms;jmp pass
handler:
    cmp %edi,%r14d;jne fail;cmp %r15d,8(%rsi);jne fail;cmpq $0,16(%rsi);jne fail
    cmp %r12,168(%rdx);jne fail;cmp %r13,200(%rdx);jne fail
    lea delta(%rip),%rax;cmp $17,%r13d;je align_retry
    mov %rax,40(%rdx);mov %rax,120(%rdx);jmp handled
align_retry:
    testl $0x40000,176(%rdx);jz fail;andl $~0x40000,176(%rdx)
handled: incl seen(%rip);ret
#elif defined(X87_ENV)
    fninit;fnstcw image(%rip);cmpw $0x37f,image(%rip);jne fail
    movw $0x77f,image(%rip);fldcw image(%rip);fnstcw image+2(%rip);cmpw $0x77f,image+2(%rip);jne fail
    fxsave64 image(%rip);movw $0x3801,image+2(%rip);fxrstor64 image(%rip)
    fwait;fnstsw %ax;cmpw $0x3801,%ax;jne fail;fnclex;fnstsw image(%rip);cmpw $0x3800,image(%rip);jne fail
    fninit;fnstsw %ax;cmpw $0,%ax;jne fail;jmp pass
#elif defined(MMX_OLD)
    mov $1,%eax;cpuid;cmp $0x01008110,%edx;jne fail;jmp pass
#else
#error unknown probe
#endif
#if !defined(MMX_OLD) && !defined(X87_ENV)
install:
    lea action(%rip),%rsi;xor %edx,%edx;mov $8,%r10d;mov $13,%eax;syscall;test %rax,%rax;jnz fail;ret
restorer: mov $15,%eax;syscall;ud2
#endif
pass:
    lea ok(%rip),%rsi;mov $(ok_end-ok),%edx;call say
    mov $169,%eax;mov $0xfee1dead,%edi;mov $0x28121969,%esi;mov $0x4321fedc,%edx;xor %r10d,%r10d;syscall
fail: mov $55,%edi
terminate: mov $60,%eax;syscall;ud2
say: mov $1,%edi;mov $1,%eax;syscall;ret
.section .rodata
.balign 8
delta: .quad 0x0001ffff00010002
#if !defined(MMX_OLD) && !defined(X87_ENV)
action: .quad handler,0x04000004,restorer,0
#endif
#ifdef MMX_TASK
ok: .ascii "MMX-TASK PASS shared-mm clone/wait child=37 and edited sigframe\n"
#elif defined(MMX_MF)
inputs: .byte 1,7,2,5,4,3,8,4,16,5,32,6,5,7,0,0
missing: .ascii "MMX-MF unavailable: guest kernel has no XFP2 handoff\n"
missing_end:
ok: .ascii "MMX-MF PASS cpuid, seven SIGFPE cases and same-RIP retry\n"
#elif defined(MMX_ADDRESS)
ok: .ascii "MMX-ADDRESS PASS #GP/#SS/#AC, siginfo, trapno and retry\n"
#elif defined(X87_ENV)
ok: .ascii "X87-ENV PASS control/status, FWAIT, FNCLEX and FNINIT\n"
#else
ok: .ascii "MMX-OLD PASS MMX bit withheld without XFP2\n"
#endif
ok_end:
.bss
.balign 64
image: .skip 512
seen: .skip 4
#ifdef MMX_TASK
status: .skip 4
child_value: .skip 8
.balign 16
childstack: .skip 16384
childstack_end:
#endif
.section .note.GNU-stack,"",@progbits
