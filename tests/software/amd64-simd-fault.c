/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Exercise the real Linux SIGFPE frame, not a stand-in exception in C#. */
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>
#ifndef REG_RIP
#define REG_RIP 16
#define REG_TRAPNO 20
#endif
static volatile sig_atomic_t seen;
static void fault(int sig,siginfo_t *info,void *context){
    ucontext_t *u=context;unsigned char *fx=(void*)u->uc_mcontext.fpregs;uint32_t mx;
    if(!fx||sig!=SIGFPE||info->si_code!=FPE_FLTDIV||u->uc_mcontext.gregs[REG_TRAPNO]!=19||(uintptr_t)info->si_addr!=(uintptr_t)u->uc_mcontext.gregs[REG_RIP]||seen)_exit(81);
    memcpy(&mx,fx+24,sizeof(mx));if(!(mx&4)||(mx&(1<<9)))_exit(82);
    mx|=1<<9;memcpy(fx+24,&mx,sizeof(mx));seen=1; /* retry same DIVSD, now masked */
}
int main(void){struct sigaction sa={0};sa.sa_sigaction=fault;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);if(sigaction(SIGFPE,&sa,0))return 83;
    uint32_t mx=0x1d80;uint64_t result;__asm__ volatile("ldmxcsr %1\n\tmovq %2,%%xmm0\n\tpxor %%xmm1,%%xmm1\n\tdivsd %%xmm1,%%xmm0\n\tmovq %%xmm0,%0":"=r"(result):"m"(mx),"r"(UINT64_C(0x3ff0000000000000)):"xmm0","xmm1","memory");
    if(seen!=1||result!=UINT64_C(0x7ff0000000000000))return 84;
    static const char msg[]="AMD64-XM vector=19 divide-by-zero frame-edit retry=inf\n";return write(1,msg,sizeof(msg)-1)==sizeof(msg)-1?0:85;
}
